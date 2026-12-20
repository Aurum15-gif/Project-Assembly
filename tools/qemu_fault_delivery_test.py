#!/usr/bin/env python3
"""Inject an NMI or machine check after kernel readiness and verify fatal delivery."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import socket
import subprocess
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

@dataclass(frozen=True)
class Fault:
    name: str
    vector: int
    marker: str
    command: str


NMI = Fault("nmi", 2, "Project Assembly: NMI vector 2 dispatched", "nmi")
# CPU 0, bank 0, VAL|UC status, MCIP|RIPV MCG status, no address/misc.
MCE = Fault("mce", 18, "Project Assembly: machine-check vector 18 dispatched",
            "mce 0 0 0xa000000000000000 0x5 0 0")


def build_delivery_command(
    fault: Fault,
    qemu: str,
    esp: Path,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    serial_log: Path,
    monitor_socket: Path,
) -> list[str]:
    """Reuse the standard OVMF command but expose a private HMP Unix socket."""
    command = build_qemu_command(qemu, esp, ovmf_code, ovmf_vars_copy, serial_log)
    monitor_index = command.index("-monitor")
    command[monitor_index + 1] = f"unix:{monitor_socket},server=on,wait=off"
    command[command.index("-name") + 1] = f"project-assembly-{fault.name}-delivery-test"
    return command


def validate_delivery(fault: Fault, output: str) -> tuple[bool, str]:
    """Require READY, the selected dispatch marker and the fatal halt in order."""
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

    dispatch_at = output.find(fault.marker, ready_end)
    if dispatch_at < 0:
        return False, f"no vector-{fault.vector} {fault.name.upper()} dispatch marker appeared after READY"

    fatal_positions = [output.find(marker, dispatch_at + len(fault.marker)) for marker in FATAL_MARKERS]
    fatal_positions = [position for position in fatal_positions if position >= 0]
    if not fatal_positions:
        return False, f"{fault.name.upper()} vector-{fault.vector} marker appeared without the common fatal halt marker"
    return True, f"QEMU {fault.name.upper()} reached vector {fault.vector} after READY and entered the fatal halt path"


def _connect_monitor(path: Path, process: subprocess.Popen[bytes], timeout: float) -> socket.socket:
    """Connect to QEMU's private HMP socket with a bounded retry."""
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before its monitor became available (code {process.returncode})")
        monitor = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        monitor.settimeout(1.0)
        try:
            monitor.connect(str(path))
            return monitor
        except OSError as exc:
            last_error = exc
            monitor.close()
            time.sleep(0.05)
    raise RuntimeError(f"QEMU monitor socket did not become available: {last_error}")


def run_delivery_test(
    fault: Fault,
    *,
    qemu: str = "qemu-system-x86_64",
    esp: Path = DEFAULT_BUILD_DIR / "esp",
    ovmf_code: Path | None = None,
    ovmf_vars: Path | None = None,
    serial_log: Path,
    stderr_log: Path,
    timeout_seconds: float = 90.0,
) -> tuple[bool, str]:
    """Boot the ordinary image, inject the fault and inspect COM1."""
    if os.name != "posix" or not hasattr(socket, "AF_UNIX"):
        return False, f"{fault.name.upper()} delivery smoke test requires a POSIX QEMU monitor Unix socket"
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

    serial_log = serial_log.resolve()
    stderr_log = stderr_log.resolve()
    serial_log.parent.mkdir(parents=True, exist_ok=True)
    stderr_log.parent.mkdir(parents=True, exist_ok=True)
    serial_log.write_text("", encoding="utf-8")

    process: subprocess.Popen[bytes] | None = None
    monitor: socket.socket | None = None
    try:
        with tempfile.TemporaryDirectory(prefix=f"project-assembly-{fault.name}-") as temporary:
            temp = Path(temporary)
            variables_copy = temp / "OVMF_VARS.fd"
            shutil.copyfile(variables, variables_copy)
            monitor_path = temp / "monitor.sock"
            prepare_nvme_image(serial_log.parent)
            command = build_delivery_command(
                fault,
                qemu_path, esp, code, variables_copy, serial_log, monitor_path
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
                        return False, f"kernel faulted before the {fault.name.upper()} injection"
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

                monitor = _connect_monitor(monitor_path, process, min(10.0, timeout_seconds))
                monitor.settimeout(1.0)
                try:
                    monitor.recv(4096)  # consume the HMP greeting/prompt
                except socket.timeout:
                    pass
                monitor.sendall(fault.command.encode("ascii") + b"\n")

                injection_deadline = min(deadline, time.monotonic() + 10.0)
                while time.monotonic() < injection_deadline:
                    output = _read_log(serial_log)
                    success, result = validate_delivery(fault, output)
                    if fault.marker in output:
                        if success:
                            if process.poll() is not None:
                                return False, f"QEMU exited after reporting {fault.name.upper()} dispatch; fatal HLT loop did not remain active"
                            return True, result
                        if any(marker in output for marker in FATAL_MARKERS):
                            return False, result
                    if process.poll() is not None:
                        return False, f"QEMU exited before {fault.name.upper()} delivery completed (code {process.returncode})"
                    time.sleep(0.05)
                return False, f"QEMU monitor accepted the {fault.name.upper()} command but no vector-{fault.vector} fatal-path serial markers appeared"
    except (OSError, RuntimeError) as exc:
        return False, str(exc)
    finally:
        if monitor is not None:
            monitor.close()
        if process is not None:
            _stop_process(process)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault", choices=("nmi", "mce"), default="nmi")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--esp", type=Path, default=DEFAULT_BUILD_DIR / "esp")
    parser.add_argument("--ovmf-code", type=Path, default=None)
    parser.add_argument("--ovmf-vars", type=Path, default=None)
    parser.add_argument("--serial-log", type=Path)
    parser.add_argument("--stderr-log", type=Path)
    args = parser.parse_args()
    fault = MCE if args.fault == "mce" else NMI
    args.serial_log = args.serial_log or DEFAULT_BUILD_DIR / f"{fault.name}-test.serial.log"
    args.stderr_log = args.stderr_log or DEFAULT_BUILD_DIR / f"{fault.name}-test.qemu.stderr.log"
    passed, detail = run_delivery_test(
        fault,
        qemu=args.qemu,
        esp=args.esp,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"{fault.name.upper()} delivery test: {'PASS' if passed else 'FAIL'} — {detail}")
    print(f"Serial log: {args.serial_log}")
    print(f"QEMU stderr: {args.stderr_log}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
