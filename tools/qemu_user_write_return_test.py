#!/usr/bin/env python3
"""Boot a patched fixture and prove a bad user write return traps in CPL3."""
from __future__ import annotations

import argparse
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable

from ovmf_firmware import are_distinct_files, resolve_ovmf_pair
from qemu_boot_test import (
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_HELLO_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    FATAL_MARKERS,
    _read_log,
    _stop_process,
    build_qemu_command,
    prepare_nvme_image,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"

# Encoded CPL3 sequence: cmp eax,7; je short +2; ud2.
# The negative boot changes only the comparison immediate to 6.
WRITE_RETURN_COMPARATOR = bytes.fromhex("83 f8 07 74 02 0f 0b")
BAD_WRITE_RETURN_COMPARATOR = bytes.fromhex("83 f8 06 74 02 0f 0b")
EXCEPTION_VECTOR_MARKER = "Project Assembly: exception vector (hex): "
EXCEPTION_RIP_MARKER = "Project Assembly: exception RIP (hex): "
EXCEPTION_CS_MARKER = "Project Assembly: exception CS (hex): "
EXPECTED_USER_UD_VECTOR = 6
EXPECTED_USER_UD_RIP = 0x40001B
EXPECTED_USER_CS_SELECTOR = 0x23


class UserWriteReturnTestError(ValueError):
    """The built image cannot be safely converted into the negative fixture."""


def patch_unique_kernel_image(
    kernel_binary: Path,
    signature: bytes,
    replacement: bytes,
    *,
    description: str,
) -> int:
    """Atomically replace one unique fixture byte signature in a private image."""
    if not signature or len(signature) != len(replacement):
        raise UserWriteReturnTestError("fixture patch must be non-empty and size-preserving")
    if kernel_binary.is_symlink():
        raise UserWriteReturnTestError("refusing to patch a symbolic-link kernel image")
    kernel_binary = kernel_binary.resolve(strict=True)
    if not kernel_binary.is_file():
        raise UserWriteReturnTestError("kernel image is not a regular file")

    image = kernel_binary.read_bytes()
    positions: list[int] = []
    start = 0
    while True:
        offset = image.find(signature, start)
        if offset < 0:
            break
        positions.append(offset)
        start = offset + 1

    if len(positions) != 1:
        raise UserWriteReturnTestError(
            f"expected exactly one {description} signature in KERNEL.BIN; "
            f"found {len(positions)}"
        )

    offset = positions[0]
    patched = image[:offset] + replacement + image[offset + len(signature):]
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{kernel_binary.name}.", suffix=".tmp", dir=kernel_binary.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(patched)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, stat.S_IMODE(kernel_binary.stat().st_mode))
        os.replace(temporary, kernel_binary)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass

    verified = kernel_binary.read_bytes()
    if verified[offset:offset + len(replacement)] != replacement:
        raise UserWriteReturnTestError(f"patched {description} did not persist")
    if len(verified) != len(image):
        raise UserWriteReturnTestError("patched KERNEL.BIN size changed")
    return offset


def patch_user_write_return_comparator(kernel_binary: Path) -> int:
    """Change only the embedded CPL3 comparison from seven to six."""
    return patch_unique_kernel_image(
        kernel_binary,
        WRITE_RETURN_COMPARATOR,
        BAD_WRITE_RETURN_COMPARATOR,
        description="CPL3 write-return comparator",
    )


def validate_user_fixture_ud_failure_output(
    output: str,
    *,
    expected_user_ud_rip: int,
    rejected_action: str,
) -> tuple[bool, str]:
    """Require user hello, then #UD at the expected CPL3 fallback instruction."""
    stack_position = output.find(ELF64_USER_STACK_READY_MARKER)
    if stack_position < 0:
        return False, "user stack was not validated before the negative CPL3 run"

    hello_position = output.find(
        ELF64_USER_HELLO_OUTPUT, stack_position + len(ELF64_USER_STACK_READY_MARKER)
    )
    if hello_position < 0:
        return False, "user-mode hello bytes were not emitted before the fault"

    fatal_positions = [output.find(marker, hello_position + len(ELF64_USER_HELLO_OUTPUT))
                       for marker in FATAL_MARKERS]
    fatal_positions = [position for position in fatal_positions if position >= 0]
    if not fatal_positions:
        if any(marker in output for marker in FATAL_MARKERS):
            return False, "a fatal exception appeared before user-mode hello output"
        return False, f"the fixture did not reach the kernel fatal exception path after {rejected_action}"
    fatal_position = min(fatal_positions)

    if ELF64_CPL3_READY_MARKER in output:
        return False, f"the fixture reached the successful CPL3/exit marker after {rejected_action}"
    if ELF64_USER_HELLO_READY_MARKER in output:
        return False, f"the fixture published hello/exit success after {rejected_action}"

    vector_position = output.find(EXCEPTION_VECTOR_MARKER, fatal_position)
    if vector_position < 0:
        return False, "fatal exception output omitted its vector diagnostic"
    vector_value_start = vector_position + len(EXCEPTION_VECTOR_MARKER)
    vector_match = re.match(r"([0-9A-F]{16})\r\n", output[vector_value_start:])
    if vector_match is None:
        return False, "fatal exception vector diagnostic was incomplete"
    vector = int(vector_match.group(1), 16)
    if vector != EXPECTED_USER_UD_VECTOR:
        return False, f"expected user #UD vector 6, observed vector {vector}"

    rip_position = output.find(EXCEPTION_RIP_MARKER, vector_match.end() + vector_value_start)
    if rip_position < 0:
        return False, "fatal exception output omitted its saved RIP diagnostic"
    rip_value_start = rip_position + len(EXCEPTION_RIP_MARKER)
    rip_match = re.match(r"([0-9A-F]{16})\r\n", output[rip_value_start:])
    if rip_match is None:
        return False, "fatal exception RIP diagnostic was incomplete"
    rip = int(rip_match.group(1), 16)
    if rip != expected_user_ud_rip:
        return False, f"expected CPL3 UD2 at 0x{expected_user_ud_rip:08X}, observed RIP 0x{rip:016X}"

    cs_position = output.find(EXCEPTION_CS_MARKER, rip_value_start + rip_match.end())
    if cs_position < 0:
        return False, "fatal exception output omitted its saved CS selector diagnostic"
    cs_value_start = cs_position + len(EXCEPTION_CS_MARKER)
    cs_match = re.match(r"([0-9A-F]{16})\r\n", output[cs_value_start:])
    if cs_match is None:
        return False, "fatal exception CS selector diagnostic was incomplete"
    cs_selector = int(cs_match.group(1), 16)
    if cs_selector != EXPECTED_USER_CS_SELECTOR:
        return False, (
            f"expected CPL3 code selector 0x{EXPECTED_USER_CS_SELECTOR:04X}, "
            f"observed CS 0x{cs_selector:016X}"
        )

    return True, f"CPL3 emitted hello, rejected {rejected_action} with UD2 at CS 0x23, and never reached exit"


def validate_user_write_return_failure_output(output: str) -> tuple[bool, str]:
    """Validate the CPL3 UD2 caused by a wrong write-return count."""
    return validate_user_fixture_ud_failure_output(
        output,
        expected_user_ud_rip=EXPECTED_USER_UD_RIP,
        rejected_action="the wrong write count",
    )


def build_user_fixture_negative_qemu_command(
    qemu: str,
    esp: Path,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    serial_log: Path,
    *,
    vm_name: str,
) -> list[str]:
    """Use the production QEMU/OVMF topology with an isolated negative-test VM name."""
    command = build_qemu_command(qemu, esp, ovmf_code, ovmf_vars_copy, serial_log)
    command[command.index("-name") + 1] = vm_name
    return command


def build_user_write_return_qemu_command(
    qemu: str,
    esp: Path,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    serial_log: Path,
) -> list[str]:
    return build_user_fixture_negative_qemu_command(
        qemu, esp, ovmf_code, ovmf_vars_copy, serial_log,
        vm_name="project-assembly-user-write-return-negative-test",
    )


def run_user_fixture_negative_boot(
    *,
    qemu: str,
    esp: Path,
    ovmf_code: Path | None,
    ovmf_vars: Path | None,
    serial_log: Path,
    stderr_log: Path,
    timeout_seconds: float,
    patch_fixture: Callable[[Path], int],
    validate_output: Callable[[str], tuple[bool, str]],
    vm_name: str,
    temp_prefix: str,
    patch_description: str,
    require_exception_diagnostics: bool = True,
) -> tuple[bool, str]:
    """Boot a private, patched ESP and require one specific CPL3 rejection path."""
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        return False, "timeout must be finite and positive"

    qemu_path = shutil.which(qemu) if os.sep not in qemu else qemu
    if not qemu_path or not Path(qemu_path).is_file() or not os.access(qemu_path, os.X_OK):
        return False, f"QEMU executable unavailable: {qemu}"

    code, variables, firmware_detail = resolve_ovmf_pair(
        code_override=ovmf_code, vars_override=ovmf_vars
    )
    if code is None or variables is None:
        return False, f"OVMF firmware pair unavailable: {firmware_detail}"
    code = code.resolve()
    variables = variables.resolve()
    if not code.is_file() or not variables.is_file():
        return False, "OVMF_CODE or OVMF_VARS is not a readable file"
    if code == variables or code.stat().st_size == 0 or variables.stat().st_size == 0:
        return False, "OVMF_CODE and OVMF_VARS must be distinct, non-empty files"
    if not are_distinct_files(code, variables):
        return False, "OVMF_CODE and OVMF_VARS must be distinct files"

    if esp.is_symlink():
        return False, "ESP root must not be a symbolic link"
    esp = esp.resolve()
    if not esp.is_dir():
        return False, f"ESP directory is unavailable: {esp}"
    if any(path.is_symlink() for path in esp.rglob("*")):
        return False, "ESP contains a symbolic link; refusing to copy an ambiguous boot tree"

    required_files = (
        esp / "EFI" / "BOOT" / "BOOTX64.EFI",
        esp / "EFI" / "PROJECT" / "KERNEL.BIN",
        esp / "EFI" / "PROJECT" / "APTRAMP.BIN",
    )
    for path in required_files:
        try:
            resolved = path.resolve(strict=True)
        except FileNotFoundError:
            return False, f"ESP is missing required boot file: {path.relative_to(esp)}"
        if not resolved.is_relative_to(esp):
            return False, f"ESP boot file resolves outside its tree: {path}"
        if not resolved.is_file():
            return False, f"ESP boot path is not a regular file: {path}"

    serial_log = serial_log.resolve()
    stderr_log = stderr_log.resolve()
    serial_log.parent.mkdir(parents=True, exist_ok=True)
    stderr_log.parent.mkdir(parents=True, exist_ok=True)

    process: subprocess.Popen[bytes] | None = None
    try:
        with tempfile.TemporaryDirectory(prefix=temp_prefix, dir=serial_log.parent) as temporary_directory:
            temporary = Path(temporary_directory)
            test_esp = temporary / "esp"
            shutil.copytree(esp, test_esp, symlinks=True)
            test_kernel = test_esp / "EFI" / "PROJECT" / "KERNEL.BIN"
            patch_offset = patch_fixture(test_kernel)

            variables_copy = temporary / "OVMF_VARS.fd"
            shutil.copyfile(variables, variables_copy)
            serial_log.write_bytes(b"")
            prepare_nvme_image(serial_log.parent)
            command = build_user_fixture_negative_qemu_command(
                qemu_path, test_esp, code, variables_copy, serial_log, vm_name=vm_name
            )
            with stderr_log.open("wb") as stderr_stream:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_stream,
                    start_new_session=(os.name == "posix"),
                )
                try:
                    deadline = time.monotonic() + timeout_seconds
                    while time.monotonic() < deadline:
                        output = _read_log(serial_log)
                        if any(marker in output for marker in FATAL_MARKERS):
                            # The fatal banner is emitted before vector/RIP/CS
                            # diagnostics. Do not race the serial writer: wait
                            # until the complete saved-CS line has arrived.
                            cs_diagnostic_complete = re.search(
                                re.escape(EXCEPTION_CS_MARKER) + r"[0-9A-F]{16}\r\n",
                                output,
                            )
                            if require_exception_diagnostics and not cs_diagnostic_complete:
                                if process.poll() is not None:
                                    return False, "QEMU exited before completing exception diagnostics"
                                time.sleep(0.05)
                                continue

                            passed, detail = validate_output(output)
                            if process.poll() is not None:
                                return False, "QEMU exited after exception output instead of remaining halted"
                            if not passed:
                                return False, (
                                    f"{detail}; patched {patch_description} at "
                                    f"KERNEL.BIN+0x{patch_offset:X}"
                                )
                            return True, detail

                        if ELF64_CPL3_READY_MARKER in output or ELF64_USER_HELLO_READY_MARKER in output:
                            return False, "negative fixture unexpectedly reached its successful user exit path"
                        if process.poll() is not None:
                            return False, (
                                f"QEMU exited before the expected CPL3 #UD (code {process.returncode})"
                            )
                        time.sleep(0.05)

                    return False, (
                        f"no expected CPL3 rejection appeared within {timeout_seconds:g} seconds; "
                        f"patched {patch_description} at KERNEL.BIN+0x{patch_offset:X}"
                    )
                finally:
                    if process is not None:
                        _stop_process(process)
                        process = None
    except (OSError, RuntimeError, UserWriteReturnTestError) as exc:
        return False, str(exc)
    finally:
        if process is not None:
            _stop_process(process)


def run_user_write_return_failure_test(
    *,
    qemu: str = "qemu-system-x86_64",
    esp: Path = DEFAULT_BUILD_DIR / "esp",
    ovmf_code: Path | None = None,
    ovmf_vars: Path | None = None,
    serial_log: Path = DEFAULT_BUILD_DIR / "user-write-return-test.serial.log",
    stderr_log: Path = DEFAULT_BUILD_DIR / "user-write-return-test.qemu.stderr.log",
    timeout_seconds: float = 90.0,
) -> tuple[bool, str]:
    """Boot the fixture with a bad write-return comparison and require CPL3 #UD."""
    return run_user_fixture_negative_boot(
        qemu=qemu,
        esp=esp,
        ovmf_code=ovmf_code,
        ovmf_vars=ovmf_vars,
        serial_log=serial_log,
        stderr_log=stderr_log,
        timeout_seconds=timeout_seconds,
        patch_fixture=patch_user_write_return_comparator,
        validate_output=validate_user_write_return_failure_output,
        vm_name="project-assembly-user-write-return-negative-test",
        temp_prefix="project-assembly-user-write-return-",
        patch_description="write-return comparator",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--esp", type=Path, default=DEFAULT_BUILD_DIR / "esp")
    parser.add_argument("--ovmf-code", type=Path, default=None)
    parser.add_argument("--ovmf-vars", type=Path, default=None)
    parser.add_argument(
        "--serial-log", type=Path,
        default=DEFAULT_BUILD_DIR / "user-write-return-test.serial.log",
    )
    parser.add_argument(
        "--stderr-log", type=Path,
        default=DEFAULT_BUILD_DIR / "user-write-return-test.qemu.stderr.log",
    )
    args = parser.parse_args()
    passed, detail = run_user_write_return_failure_test(
        qemu=args.qemu,
        esp=args.esp,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"User write-return negative boot: {'PASS' if passed else 'FAIL'} — {detail}")
    print(f"Serial log: {args.serial_log}")
    print(f"QEMU stderr: {args.stderr_log}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
