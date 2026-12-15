#!/usr/bin/env python3
"""Generate one QEMU double fault and verify vector-8 delivery through IST1."""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from ovmf_firmware import are_distinct_files, resolve_ovmf_pair
from qemu_boot_test import (
    FATAL_MARKERS,
    READY_MARKER,
    _read_log,
    _stop_process,
    build_qemu_command,
    prepare_nvme_image,
    missing_exception_boot_progress,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"
DOUBLE_FAULT_DELIVERY_MARKER = "Project Assembly: double-fault vector 8 dispatched"
# x86-64 QEMU GDB register numbering: RSP=7, RIP=16.
GDB_REG_RSP = 7
GDB_REG_RIP = 16
# Non-canonical under both 4-level and 5-level paging. A PUSH faults while
# stacking #SS; failure to stack #SS causes #DF, which must use IST1.
DOUBLE_FAULT_BAD_RSP = 0x0200000000000008


def encode_rsp_packet(payload: str) -> bytes:
    """Encode one printable GDB remote-protocol packet with its checksum."""
    raw = payload.encode("ascii")
    checksum = sum(raw) & 0xFF
    return b"$" + raw + f"#{checksum:02x}".encode("ascii")


class QmpRemote:
    """Small bounded QMP client for pausing the private test VM."""

    def __init__(self, connection: socket.socket, timeout: float = 5.0):
        self.connection = connection
        self.connection.settimeout(timeout)
        greeting = self._read_message()
        if not isinstance(greeting.get("QMP"), dict):
            raise RuntimeError(f"QEMU did not send a QMP greeting: {greeting!r}")

    def _read_message(self) -> dict[str, object]:
        """Read one JSON object terminated by a newline."""
        payload = bytearray()
        while True:
            part = self.connection.recv(1)
            if not part:
                raise RuntimeError("QEMU QMP socket closed")
            if part in (b"\r",):
                continue
            if part == b"\n":
                break
            payload.extend(part)
        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("QEMU QMP returned malformed JSON") from exc
        if not isinstance(message, dict):
            raise RuntimeError("QEMU QMP returned a non-object message")
        return message

    def execute(self, command: str, request_id: str) -> dict[str, object]:
        """Execute one QMP command, ignoring asynchronous events until its reply."""
        request = json.dumps({"execute": command, "id": request_id}, separators=(",", ":"))
        self.connection.sendall(request.encode("utf-8") + b"\r\n")
        while True:
            response = self._read_message()
            if response.get("id") != request_id:
                continue
            if "error" in response:
                raise RuntimeError(f"QMP command {command!r} failed: {response['error']!r}")
            if "return" not in response:
                raise RuntimeError(f"QMP command {command!r} returned no result")
            return response


def _connect_qmp(path: Path, process: subprocess.Popen[bytes], timeout: float) -> socket.socket:
    """Connect to the private QMP socket with a bounded retry."""
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before its QMP socket became available (code {process.returncode})")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(1.0)
        try:
            connection.connect(str(path))
            return connection
        except OSError as exc:
            last_error = exc
            connection.close()
            time.sleep(0.05)
    raise RuntimeError(f"QEMU QMP socket did not become available: {last_error}")


class GdbRemote:
    """Small bounded subset of the GDB remote protocol used by the smoke test."""

    def __init__(self, connection: socket.socket, timeout: float = 5.0):
        self.connection = connection
        self.connection.settimeout(timeout)

    def _recv_exact(self, count: int) -> bytes:
        """Read exactly count bytes from the stream or fail on EOF."""
        chunks = bytearray()
        while len(chunks) < count:
            part = self.connection.recv(count - len(chunks))
            if not part:
                raise RuntimeError("QEMU GDB stub closed during a fixed-width read")
            chunks.extend(part)
        return bytes(chunks)

    def _read_packet(self, first: bytes | None = None) -> str:
        marker = first
        while marker != b"$":
            marker = self.connection.recv(1)
            if not marker:
                raise RuntimeError("QEMU GDB stub closed the connection")
            if marker in (b"+", b"-", b"\x00", b"\r", b"\n"):
                continue

        payload = bytearray()
        while True:
            part = self.connection.recv(1)
            if not part:
                raise RuntimeError("QEMU GDB stub closed inside a packet")
            if part == b"#":
                break
            payload.extend(part)
        checksum_text = self._recv_exact(2)
        if len(checksum_text) != 2:
            raise RuntimeError("QEMU GDB stub returned a truncated checksum")
        try:
            expected = int(checksum_text, 16)
        except ValueError as exc:
            raise RuntimeError("QEMU GDB stub returned an invalid checksum") from exc
        if (sum(payload) & 0xFF) != expected:
            self.connection.sendall(b"-")
            raise RuntimeError("QEMU GDB stub packet checksum mismatch")
        self.connection.sendall(b"+")
        return payload.decode("ascii", errors="strict")

    def request(self, command: str, retries: int = 2) -> str:
        """Send a request, tolerate ACK/NAK, and return its response packet."""
        packet = encode_rsp_packet(command)
        for _ in range(retries + 1):
            self.connection.sendall(packet)
            first = self.connection.recv(1)
            if first == b"-":
                continue
            if first == b"+":
                return self._read_packet()
            if first == b"$":
                return self._read_packet(first)
            if not first:
                raise RuntimeError("QEMU GDB stub closed the connection")
            raise RuntimeError(f"unexpected GDB acknowledgement byte: {first!r}")
        raise RuntimeError(f"QEMU GDB stub rejected request: {command}")

    def interrupt(self) -> str:
        """Interrupt a running guest and return its stop reply."""
        self.connection.sendall(b"\x03")
        reply = self._read_packet()
        if not reply.startswith(("T", "S", "W", "X")):
            raise RuntimeError(f"QEMU GDB stub did not report a stopped CPU: {reply!r}")
        return reply

    def read_register(self, register_number: int) -> int:
        response = self.request(f"p{register_number:x}")
        if response.startswith("E") or not response:
            raise RuntimeError(f"QEMU GDB stub could not read register {register_number}")
        try:
            raw = bytes.fromhex(response)
        except ValueError as exc:
            raise RuntimeError("QEMU GDB stub returned malformed register data") from exc
        if len(raw) != 8:
            raise RuntimeError(f"expected a 64-bit register, received {len(raw)} bytes")
        return int.from_bytes(raw, "little")

    def write_register(self, register_number: int, value: int) -> None:
        if value < 0 or value >= (1 << 64):
            raise ValueError("GDB register value must fit in 64 bits")
        raw = value.to_bytes(8, "little").hex()
        response = self.request(f"P{register_number:x}={raw}")
        if response != "OK":
            raise RuntimeError(f"QEMU GDB stub rejected register {register_number}: {response!r}")
        if self.read_register(register_number) != value:
            raise RuntimeError(f"QEMU GDB stub did not retain register {register_number}")

    def read_memory(self, address: int, size: int) -> bytes:
        if address < 0 or size <= 0:
            raise ValueError("GDB memory read requires a non-negative address and positive size")
        response = self.request(f"m{address:x},{size:x}")
        if response.startswith("E"):
            raise RuntimeError(f"QEMU GDB stub could not read guest memory at 0x{address:x}")
        try:
            data = bytes.fromhex(response)
        except ValueError as exc:
            raise RuntimeError("QEMU GDB stub returned malformed memory data") from exc
        if len(data) != size:
            raise RuntimeError(f"short GDB memory read: expected {size}, received {len(data)}")
        return data

    def write_memory(self, address: int, data: bytes) -> None:
        """Write a bounded byte string through the GDB remote M packet and verify it."""
        if address < 0 or not data:
            raise ValueError("GDB memory write requires a non-negative address and non-empty data")
        response = self.request(f"M{address:x},{len(data):x}:{data.hex()}")
        if response != "OK":
            raise RuntimeError(f"QEMU GDB stub rejected memory write at 0x{address:x}: {response!r}")
        if self.read_memory(address, len(data)) != data:
            raise RuntimeError(f"QEMU GDB memory write did not persist at 0x{address:x}")

    def continue_guest(self) -> None:
        # QEMU acknowledges the continue request before resuming the vCPU.
        self.connection.sendall(encode_rsp_packet("c"))


def parse_stopped_thread_id(stop_reply: str) -> str:
    """Extract the selected thread id from a QEMU GDB stop reply."""
    match = re.search(r"thread:([^;]+)", stop_reply)
    if match is None:
        raise ValueError(f"GDB stop reply omitted its thread id: {stop_reply!r}")
    return match.group(1)


def parse_current_thread_reply(reply: str) -> str:
    """Extract the thread id from a GDB qC reply such as 'QCp01.01' or 'QC01'."""
    if not reply.startswith("QC") or len(reply) == 2 or ";" in reply:
        raise ValueError(f"GDB qC reply omitted its thread id: {reply!r}")
    return reply[2:]


def parse_map_symbol(map_text: str, symbol: str) -> int:
    """Return the unique VMA for an exact lld map symbol."""
    matches: list[int] = []
    for line in map_text.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[-1] == symbol:
            try:
                matches.append(int(fields[0], 16))
            except ValueError:
                continue
    if len(matches) != 1:
        raise ValueError(f"kernel map must contain exactly one {symbol!r} symbol; found {len(matches)}")
    return matches[0]


def find_unique_image_offset(image: bytes, observed: bytes) -> int:
    """Locate a GDB-observed instruction window at one unique flat-image offset."""
    for size in (128, 96, 64, 48, 32, 24, 16):
        if len(observed) < size:
            continue
        window = observed[:size]
        first = image.find(window)
        if first < 0:
            continue
        if image.find(window, first + 1) < 0:
            return first
    raise ValueError("could not uniquely match the paused guest RIP to KERNEL.BIN")


def build_double_fault_qemu_command(
    qemu: str,
    esp: Path,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    serial_log: Path,
    gdb_socket: Path,
    qmp_socket: Path,
) -> list[str]:
    """Reuse the standard OVMF boot with private QMP and GDB Unix sockets."""
    command = build_qemu_command(qemu, esp, ovmf_code, ovmf_vars_copy, serial_log)
    command[command.index("-name") + 1] = "project-assembly-double-fault-delivery-test"
    command[command.index("-smp") + 1] = "1"  # QMP inject-nmi is broadcast to all x86 vCPUs
    command.extend([
        "-qmp", f"unix:{qmp_socket},server=on,wait=off",
        "-chardev", f"socket,path={gdb_socket},server=on,wait=off,id=gdb0",
        "-gdb", "chardev:gdb0",
    ])
    return command


def validate_double_fault_serial_output(output: str) -> tuple[bool, str]:
    """Require ordered READY, vector-8 double-fault, and generic fatal markers."""
    ready_at = output.find(READY_MARKER)
    if ready_at < 0:
        missing = missing_exception_boot_progress(output)
        detail = "kernel did not reach READY"
        if missing:
            detail += "; missing startup milestones: " + "; ".join(missing)
        return False, detail

    ready_end = ready_at + len(READY_MARKER)
    missing = missing_exception_boot_progress(output[:ready_end])
    if missing:
        return False, "kernel READY marker preceded or omitted startup milestones: " + "; ".join(missing)

    double_fault_at = output.find(DOUBLE_FAULT_DELIVERY_MARKER, ready_end)
    if double_fault_at < 0:
        return False, "no vector-8 double-fault dispatch marker appeared after READY"

    fatal_positions = [
        output.find(marker, double_fault_at + len(DOUBLE_FAULT_DELIVERY_MARKER))
        for marker in FATAL_MARKERS
    ]
    if not any(position >= 0 for position in fatal_positions):
        return False, "double-fault vector-8 marker appeared without the common fatal halt marker"
    return True, "QEMU generated a double fault, delivered vector 8 through IST1, and entered the fatal halt path"


def _connect_gdb(path: Path, process: subprocess.Popen[bytes], timeout: float) -> socket.socket:
    """Connect to the QEMU GDB socket with a bounded retry."""
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before its GDB stub became available (code {process.returncode})")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(1.0)
        try:
            connection.connect(str(path))
            return connection
        except OSError as exc:
            last_error = exc
            connection.close()
            time.sleep(0.05)
    raise RuntimeError(f"QEMU GDB socket did not become available: {last_error}")


def run_double_fault_delivery_test(
    *,
    qemu: str = "qemu-system-x86_64",
    esp: Path = DEFAULT_BUILD_DIR / "esp",
    kernel_map: Path = DEFAULT_BUILD_DIR / "kernel.map",
    kernel_image: Path = DEFAULT_BUILD_DIR / "esp" / "EFI" / "PROJECT" / "KERNEL.BIN",
    ovmf_code: Path | None = None,
    ovmf_vars: Path | None = None,
    serial_log: Path = DEFAULT_BUILD_DIR / "double-fault-test.serial.log",
    stderr_log: Path = DEFAULT_BUILD_DIR / "double-fault-test.qemu.stderr.log",
    timeout_seconds: float = 90.0,
) -> tuple[bool, str]:
    """Boot READY, redirect RIP/RSP through GDB, and require real vector-8 delivery."""
    if os.name != "posix" or not hasattr(socket, "AF_UNIX"):
        return False, "double-fault delivery test requires a POSIX QEMU GDB Unix socket"
    if timeout_seconds <= 0:
        return False, "timeout must be positive"

    qemu_path = shutil.which(qemu) if os.sep not in qemu else qemu
    if not qemu_path or not Path(qemu_path).is_file() or not os.access(qemu_path, os.X_OK):
        return False, f"QEMU executable unavailable: {qemu}"

    code, variables, detail = resolve_ovmf_pair(
        code_override=ovmf_code,
        vars_override=ovmf_vars,
    )
    if code is None or variables is None:
        return False, f"OVMF firmware pair unavailable: {detail}"
    code = code.resolve()
    variables = variables.resolve()
    esp = esp.resolve()
    kernel_map = kernel_map.resolve()
    kernel_image = kernel_image.resolve()
    if not code.is_file() or not variables.is_file():
        return False, "OVMF_CODE or OVMF_VARS is not a readable file"
    if code == variables or code.stat().st_size == 0 or variables.stat().st_size == 0:
        return False, "OVMF_CODE and OVMF_VARS must be distinct, non-empty files"
    if not are_distinct_files(code, variables):
        return False, "OVMF_CODE and OVMF_VARS must be distinct files (hard-link alias rejected)"
    loader = esp / "EFI" / "BOOT" / "BOOTX64.EFI"
    kernel = esp / "EFI" / "PROJECT" / "KERNEL.BIN"
    if not loader.is_file() or not kernel.is_file():
        return False, "ESP is missing BOOTX64.EFI or KERNEL.BIN; run make native-build first"
    if not kernel_map.is_file() or not kernel_image.is_file():
        return False, "kernel.map or KERNEL.BIN is missing; run make native-build first"

    try:
        image_bytes = kernel_image.read_bytes()
        map_text = kernel_map.read_text(encoding="utf-8")
        trigger_offset = parse_map_symbol(map_text, "double_fault_test_trigger")
        armed_offset = parse_map_symbol(map_text, "double_fault_test_armed")
    except (OSError, ValueError) as exc:
        return False, f"could not resolve the double-fault test trigger: {exc}"
    if len(image_bytes) < 32 or trigger_offset < 0 or trigger_offset + 2 > len(image_bytes):
        return False, "double-fault test trigger is outside the file-backed kernel image"
    runtime_size = int.from_bytes(image_bytes[24:32], "little")
    if runtime_size < len(image_bytes):
        return False, "kernel header runtime size is smaller than its file-backed image"

    serial_log = serial_log.resolve()
    stderr_log = stderr_log.resolve()
    serial_log.parent.mkdir(parents=True, exist_ok=True)
    stderr_log.parent.mkdir(parents=True, exist_ok=True)
    serial_log.write_text("", encoding="utf-8")

    process: subprocess.Popen[bytes] | None = None
    connection: socket.socket | None = None
    qmp_connection: socket.socket | None = None
    stage = "preparing isolated QEMU run"
    try:
        with tempfile.TemporaryDirectory(prefix="project-assembly-double-fault-") as temporary:
            temp = Path(temporary)
            variables_copy = temp / "OVMF_VARS.fd"
            shutil.copyfile(variables, variables_copy)
            gdb_path = temp / "gdb.sock"
            qmp_path = temp / "qmp.sock"
            prepare_nvme_image(serial_log.parent)
            command = build_double_fault_qemu_command(
                qemu_path, esp, code, variables_copy, serial_log, gdb_path, qmp_path
            )
            with stderr_log.open("wb") as stderr_stream:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_stream,
                    start_new_session=True,
                )
                deadline = time.monotonic() + timeout_seconds
                while time.monotonic() < deadline:
                    output = _read_log(serial_log)
                    if any(marker in output for marker in FATAL_MARKERS):
                        return False, "kernel faulted before the double-fault injection"
                    if READY_MARKER in output:
                        ready_end = output.find(READY_MARKER) + len(READY_MARKER)
                        missing = missing_exception_boot_progress(output[:ready_end])
                        if missing:
                            return False, "kernel readiness markers incomplete: " + "; ".join(missing)
                        break
                    if process.poll() is not None:
                        return False, f"QEMU exited before kernel READY (code {process.returncode})"
                    time.sleep(0.05)
                else:
                    return False, f"kernel did not reach READY within {timeout_seconds:g} seconds"

                stage = "connecting to private QMP socket"
                qmp_connection = _connect_qmp(qmp_path, process, min(10.0, timeout_seconds))
                qmp = QmpRemote(qmp_connection, timeout=5.0)
                stage = "enabling QMP command mode"
                qmp.execute("qmp_capabilities", "capabilities")
                stage = "pausing the test VM through QMP"
                qmp.execute("stop", "stop-after-ready")

                stage = "connecting to private QEMU GDB socket"
                connection = _connect_gdb(gdb_path, process, min(10.0, timeout_seconds))
                debugger = GdbRemote(connection, timeout=5.0)
                stage = "negotiating GDB remote protocol"
                debugger.request("qSupported:multiprocess+;qXfer:features:read+")
                stage = "querying paused CPU stop state"
                stop_reply = debugger.request("?")
                if not stop_reply.startswith(("T", "S")):
                    raise RuntimeError(f"QEMU GDB stub did not report a stopped CPU: {stop_reply!r}")
                try:
                    thread_id = parse_stopped_thread_id(stop_reply)
                except ValueError as exc:
                    # QEMU 11 omits thread: from the stop reply; ask for the
                    # current thread instead.
                    stage = "querying current GDB thread"
                    try:
                        thread_id = parse_current_thread_reply(debugger.request("qC"))
                    except ValueError as fallback_exc:
                        raise RuntimeError(f"{exc}; {fallback_exc}") from fallback_exc
                stage = f"selecting BSP GDB thread {thread_id}"
                if debugger.request(f"Hg{thread_id}") != "OK":
                    raise RuntimeError(f"QEMU GDB stub could not select BSP thread {thread_id!r}")

                stage = "reading guest RIP"
                current_rip = debugger.read_register(GDB_REG_RIP)
                stage = "reading paused guest instruction bytes"
                observed = debugger.read_memory(current_rip, 128)
                image_offset = find_unique_image_offset(image_bytes, observed)
                kernel_base = current_rip - image_offset
                if kernel_base < 0 or kernel_base & 0xFFF:
                    return False, f"derived kernel base is invalid: 0x{kernel_base:x}"
                trigger_address = kernel_base + trigger_offset
                armed_address = kernel_base + armed_offset
                if trigger_address < kernel_base or trigger_address >= kernel_base + len(image_bytes):
                    return False, "relocated double-fault test trigger is outside KERNEL.BIN"
                if armed_address < kernel_base or armed_address >= kernel_base + runtime_size:
                    return False, "relocated double-fault NMI arm byte is outside the in-memory kernel image"

                stage = "arming one-shot test-only NMI return"
                debugger.write_memory(armed_address, b"\x01")
                stage = "redirecting guest RIP to the test-only trigger"
                debugger.write_register(GDB_REG_RIP, trigger_address)
                stage = "injecting one wake-up NMI through QMP"
                qmp.execute("inject-nmi", "wake-up-nmi")
                stage = "resuming guest through QMP to trigger the double fault"
                qmp.execute("cont", "continue-trigger")
                stage = "verifying QEMU resumed the test VM"
                status_reply = qmp.execute("query-status", "status-after-continue")
                status = status_reply.get("return")
                if not isinstance(status, dict) or status.get("running") is not True:
                    raise RuntimeError(f"QEMU did not report a running VM after continue: {status!r}")

                injection_deadline = min(deadline, time.monotonic() + 10.0)
                while time.monotonic() < injection_deadline:
                    output = _read_log(serial_log)
                    success, result = validate_double_fault_serial_output(output)
                    if DOUBLE_FAULT_DELIVERY_MARKER in output:
                        if success:
                            if process.poll() is not None:
                                return False, "QEMU exited after vector-8 dispatch; fatal HLT loop did not remain active"
                            return True, result
                        if any(marker in output for marker in FATAL_MARKERS):
                            return False, result
                    if process.poll() is not None:
                        return False, f"QEMU exited before double-fault delivery completed (code {process.returncode})"
                    time.sleep(0.05)
                return False, "GDB-triggered stack fault produced no vector-8 fatal-path serial markers"
    except (OSError, RuntimeError, ValueError) as exc:
        return False, f"{stage}: {exc}"
    finally:
        if connection is not None:
            connection.close()
        if qmp_connection is not None:
            qmp_connection.close()
        if process is not None:
            _stop_process(process)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--esp", type=Path, default=DEFAULT_BUILD_DIR / "esp")
    parser.add_argument("--kernel-map", type=Path, default=DEFAULT_BUILD_DIR / "kernel.map")
    parser.add_argument("--kernel-image", type=Path, default=DEFAULT_BUILD_DIR / "esp" / "EFI" / "PROJECT" / "KERNEL.BIN")
    parser.add_argument("--ovmf-code", type=Path, default=None)
    parser.add_argument("--ovmf-vars", type=Path, default=None)
    parser.add_argument("--serial-log", type=Path, default=DEFAULT_BUILD_DIR / "double-fault-test.serial.log")
    parser.add_argument("--stderr-log", type=Path, default=DEFAULT_BUILD_DIR / "double-fault-test.qemu.stderr.log")
    args = parser.parse_args()
    passed, detail = run_double_fault_delivery_test(
        qemu=args.qemu,
        esp=args.esp,
        kernel_map=args.kernel_map,
        kernel_image=args.kernel_image,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"Double-fault delivery test: {'PASS' if passed else 'FAIL'} — {detail}")
    print(f"Serial log: {args.serial_log}")
    print(f"QEMU stderr: {args.stderr_log}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
