#!/usr/bin/env python3
"""Stage 7 gate: boot stock Debian, authenticate over COM1, and run a shell command."""
from __future__ import annotations

import argparse
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time

from ovmf_firmware import resolve_ovmf_pair
from elf64_model import ELF64_STATUS_UNSUPPORTED
from qemu_boot_test import (
    INIT_EXITED_MARKER, INIT_FAILED_MARKER, NVME_IMAGE_SIGNATURE, build_qemu_command,
    nvme_image_path, _stop_process, classify_serial_output,
)

ROOT = Path(__file__).resolve().parents[1]
IMAGE_SIZE = 512 * 1024 * 1024
LOGIN = re.compile(rb"(?:^|\n)(?:[^\r\n]* )?login: *$", re.M)
PASSWORD = re.compile(rb"Password: *$", re.M)
LOGIN_INCORRECT = re.compile(rb"(?:^|\n)Login incorrect(?:\n|$)", re.M)
SHELL = re.compile(rb"(?:^|\n)[^\r\n]*\$ *$", re.M)
MARKER = b"PA_DEBIAN_LOGIN_OK"
DYNAMIC_EXECUTION_BLOCKED_STATUS = 0x420 | ELF64_STATUS_UNSUPPORTED


def reported_init_failure(output: str) -> int | None:
    match = re.search(
        re.escape(INIT_FAILED_MARKER) + r" ([0-9A-F]{16})\r?\n", output
    )
    return int(match.group(1), 16) if match else None


def classify_debian_output(output: str) -> str:
    """Distinguish the known dynamic-execution rejection from a kernel fatal."""
    if INIT_FAILED_MARKER in output:
        failure_status = reported_init_failure(output)
        if failure_status is None:
            return "INCOMPLETE"
        if failure_status == DYNAMIC_EXECUTION_BLOCKED_STATUS:
            return "DYNAMIC_EXECUTION_BLOCKED"
        return "KERNEL_FATAL"
    if classify_serial_output(output) == "FATAL":
        return "KERNEL_FATAL"
    if re.search(re.escape(INIT_EXITED_MARKER) + r" [0-9A-F]{16}\r?\n", output):
        return "INIT_EXITED"  # Debian's init never returns once it works.
    return "INCOMPLETE"


def last_lines(log: Path, count: int = 40) -> str:
    """The end of the serial log, readable in a CI step's own output."""
    try:
        text = log.read_bytes().decode("utf-8", "replace")
    except OSError:
        return "(no serial log)"
    return "\n".join(text.replace("\r", "").split("\n")[-count:])


# Deliberately split the expected marker so echoing the command is not proof.
COMMAND = b"printf 'PA_DEBIAN_%s\\n' 'LOGIN_OK'\n"


class LoginSession:
    """Incremental serial conversation; each transition consumes its prompt."""

    def __init__(self) -> None:
        self.state = "LOGIN_NOT_REACHED"
        self.pending = b""

    def feed(self, data: bytes) -> bytes | None:
        self.pending += data.replace(b"\r", b"")
        if self.state == "LOGIN_NOT_REACHED":
            pattern, next_state, reply = LOGIN, "PASSWORD_NOT_REACHED", b"stage7\n"
        elif self.state == "PASSWORD_NOT_REACHED":
            # A single serial read can contain the prompt and output produced
            # before this host has had a chance to answer it. Consume an
            # earlier Password prompt first; a later Login incorrect in the
            # same buffer cannot be the result of the response we are about
            # to send.
            password_match = PASSWORD.search(self.pending)
            incorrect_match = LOGIN_INCORRECT.search(self.pending)
            if password_match is not None and (
                incorrect_match is None or password_match.start() < incorrect_match.start()
            ):
                self.state = "SHELL_NOT_REACHED"
                self.pending = b""
                return b"assembly-test\n"
            if incorrect_match is not None:
                self.state = "AUTHENTICATION_FAILED"
                self.pending = b""
                return None
            return None
        elif self.state == "SHELL_NOT_REACHED":
            # A fresh login prompt means the password attempt was rejected.
            if LOGIN_INCORRECT.search(self.pending) or LOGIN.search(self.pending):
                self.state = "AUTHENTICATION_FAILED"
                self.pending = b""
                return None
            pattern, next_state, reply = SHELL, "COMMAND_NOT_CONFIRMED", COMMAND
        elif self.state == "COMMAND_NOT_CONFIRMED":
            if any(line == MARKER for line in self.pending.split(b"\n")[:-1]):
                self.state = "READY"
            self.pending = self.pending[-4096:]
            return None
        else:
            return None
        match = pattern.search(self.pending)
        if match:
            self.state = next_state
            self.pending = self.pending[match.end():]
            return reply
        self.pending = self.pending[-4096:]
        return None


def run(args: argparse.Namespace) -> str:
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        return "INVALID_TIMEOUT"
    qemu = shutil.which(args.qemu)
    if not qemu:
        return "MISSING_QEMU"
    if (args.image.is_symlink() or not args.image.is_file()
            or args.image.stat().st_size != IMAGE_SIZE):
        return "MISSING_OR_INVALID_FIXTURE"
    esp = args.esp.resolve()
    if not all((esp / p).is_file() for p in (
        "EFI/BOOT/BOOTX64.EFI", "EFI/PROJECT/KERNEL.BIN"
    )):
        return "MISSING_BUILD"
    code, variables, detail = resolve_ovmf_pair(
        code_override=args.ovmf_code, vars_override=args.ovmf_vars
    )
    if code is None or variables is None:
        print(detail)
        return "MISSING_FIRMWARE"

    args.serial_log.parent.mkdir(parents=True, exist_ok=True)
    args.stderr_log.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pa-debian-") as temp:
        directory = Path(temp)
        image = nvme_image_path(directory)
        shutil.copyfile(args.image, image)
        with image.open("r+b") as stream:
            stream.write(NVME_IMAGE_SIGNATURE)
        vars_copy = directory / "OVMF_VARS.fd"
        shutil.copyfile(variables, vars_copy)
        command = build_qemu_command(qemu, esp, code, vars_copy, directory / "serial.log")
        command[command.index("-serial") + 1] = "stdio"
        # No guest network device; the account is intentionally fixture-only.
        command += ["-nic", "none"]
        session = LoginSession()
        with args.serial_log.open("wb") as serial, args.stderr_log.open("wb") as stderr:
            process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                start_new_session=True,
            )
            try:
                assert process.stdin is not None and process.stdout is not None
                deadline = time.monotonic() + args.timeout
                transcript = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while time.monotonic() < deadline:
                        events = selector.select(min(0.2, max(0, deadline - time.monotonic())))
                        if not events:
                            if process.poll() is not None:
                                return "EARLY_EXIT_" + session.state
                            continue
                        data = os.read(process.stdout.fileno(), 65536)
                        if not data:
                            return "EARLY_EXIT_" + session.state
                        serial.write(data)
                        serial.flush()
                        transcript.extend(data)
                        status = classify_debian_output(transcript.decode("utf-8", "replace"))
                        if status in ("KERNEL_FATAL", "DYNAMIC_EXECUTION_BLOCKED", "INIT_EXITED"):
                            return status
                        reply = session.feed(data)
                        if reply is not None:
                            if reply == b"stage7\n":
                                print("PA_DEBIAN_HARNESS_SENT_USERNAME", flush=True)
                            elif reply == b"assembly-test\n":
                                print("PA_DEBIAN_HARNESS_SENT_PASSWORD", flush=True)
                            elif reply == COMMAND:
                                print("PA_DEBIAN_HARNESS_SENT_COMMAND", flush=True)
                            process.stdin.write(reply)
                            process.stdin.flush()
                        if session.state == "AUTHENTICATION_FAILED":
                            return "AUTHENTICATION_FAILED"
                        if session.state == "READY":
                            return "READY"
                return session.state
            finally:
                _stop_process(process)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--esp", type=Path, default=ROOT / "build/esp")
    parser.add_argument("--image", type=Path, default=ROOT / ".debian-fixture/nvme-ext4-debian.img")
    parser.add_argument("--ovmf-code", type=Path)
    parser.add_argument("--ovmf-vars", type=Path)
    parser.add_argument("--serial-log", type=Path, default=ROOT / "build/debian-test.serial.log")
    parser.add_argument("--stderr-log", type=Path, default=ROOT / "build/debian-test.qemu.stderr.log")
    parser.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args()
    try:
        status = run(args)
    except (OSError, ValueError) as exc:
        print(f"Debian QEMU test: LAUNCH_ERROR: {exc}")
        status = "LAUNCH_ERROR"
    if status != "READY":
        print(f"--- end of serial log\n{last_lines(args.serial_log)}\n---")
    print(f"Debian QEMU test: {status}")
    print(f"Serial log: {args.serial_log}")
    print(f"QEMU stderr: {args.stderr_log}")
    return 0 if status == "READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
