#!/usr/bin/env python3
"""Boot the static ELF with exit status 43 and require the kernel to report it exactly."""
from __future__ import annotations

import argparse
from pathlib import Path

from qemu_boot_test import (
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_HELLO_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
)
from qemu_user_write_return_test import (
    DEFAULT_BUILD_DIR,
    patch_unique_kernel_image,
    run_user_fixture_negative_boot,
)

# M228: exit(status) follows Linux semantics, so any status is legal. The
# kernel must report the program's exact status and must not publish the
# fixture's success markers when the status is not the expected 42.
USER_EXIT_STATUS_MARKER = "Project Assembly: user process exited with status (hex): "
USER_EXIT_FAILED_MARKER = "Project Assembly: ELF64 CPL3 entry/exit transition failed; status (hex): "
PATCHED_EXIT_STATUS = 43

# mov eax,60; mov edi,42; syscall; ud2
# The private negative image changes the exit argument from 42 to 43.
USER_EXIT_STATUS_SYSCALL = bytes.fromhex(
    "b8 3c 00 00 00 bf 2a 00 00 00 0f 05 0f 0b"
)
BAD_USER_EXIT_STATUS_SYSCALL = bytes.fromhex(
    "b8 3c 00 00 00 bf 2b 00 00 00 0f 05 0f 0b"
)


def patch_user_exit_status_argument(kernel_binary: Path) -> int:
    """Change only the embedded fixture's exit argument from 42 to 43."""
    return patch_unique_kernel_image(
        kernel_binary,
        USER_EXIT_STATUS_SYSCALL,
        BAD_USER_EXIT_STATUS_SYSCALL,
        description="static ELF exit-status syscall sequence",
    )


def validate_user_exit_status_failure_output(output: str) -> tuple[bool, str]:
    """Require hello, then the exact reported status 43, and no success markers."""
    stack_position = output.find(ELF64_USER_STACK_READY_MARKER)
    if stack_position < 0:
        return False, "the user stack marker is missing"
    hello_position = output.find(ELF64_USER_HELLO_OUTPUT, stack_position)
    if hello_position < 0:
        return False, "the user fixture did not write hello"
    expected = USER_EXIT_STATUS_MARKER + f"{PATCHED_EXIT_STATUS:016X}"
    status_position = output.find(expected, hello_position)
    if status_position < 0:
        if USER_EXIT_STATUS_MARKER in output:
            return False, "the kernel reported a different exit status than 43"
        return False, "the kernel did not report the user exit status"
    if USER_EXIT_FAILED_MARKER not in output[status_position:]:
        return False, "the kernel did not treat exit status 43 as an unexpected result"
    for marker in (ELF64_CPL3_READY_MARKER, ELF64_USER_HELLO_READY_MARKER):
        if marker in output:
            return False, "the kernel published hello/exit success for exit status 43"
    return True, "CPL3 emitted hello, exited with status 43, and the kernel reported it exactly without publishing success"


def run_user_exit_status_failure_test(
    *,
    qemu: str = "qemu-system-x86_64",
    esp: Path = DEFAULT_BUILD_DIR / "esp",
    ovmf_code: Path | None = None,
    ovmf_vars: Path | None = None,
    serial_log: Path = DEFAULT_BUILD_DIR / "user-exit-status-test.serial.log",
    stderr_log: Path = DEFAULT_BUILD_DIR / "user-exit-status-test.qemu.stderr.log",
    timeout_seconds: float = 90.0,
) -> tuple[bool, str]:
    """Boot a private ESP whose user fixture requests the forbidden exit status."""
    return run_user_fixture_negative_boot(
        qemu=qemu,
        esp=esp,
        ovmf_code=ovmf_code,
        ovmf_vars=ovmf_vars,
        serial_log=serial_log,
        stderr_log=stderr_log,
        timeout_seconds=timeout_seconds,
        patch_fixture=patch_user_exit_status_argument,
        validate_output=validate_user_exit_status_failure_output,
        vm_name="project-assembly-user-exit-status-negative-test",
        require_exception_diagnostics=False,
        temp_prefix="project-assembly-user-exit-status-",
        patch_description="user exit-status syscall",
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
        default=DEFAULT_BUILD_DIR / "user-exit-status-test.serial.log",
    )
    parser.add_argument(
        "--stderr-log", type=Path,
        default=DEFAULT_BUILD_DIR / "user-exit-status-test.qemu.stderr.log",
    )
    args = parser.parse_args()
    passed, detail = run_user_exit_status_failure_test(
        qemu=args.qemu,
        esp=args.esp,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"User exit-status negative boot: {'PASS' if passed else 'FAIL'} — {detail}")
    print(f"Serial log: {args.serial_log}")
    print(f"QEMU stderr: {args.stderr_log}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
