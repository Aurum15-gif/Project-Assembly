#!/usr/bin/env python3
"""Boot the static ELF with an invalid exit status and require CPL3 rejection."""
from __future__ import annotations

import argparse
from pathlib import Path

from qemu_user_write_return_test import (
    DEFAULT_BUILD_DIR,
    patch_unique_kernel_image,
    run_user_fixture_negative_boot,
    validate_user_fixture_ud_failure_output,
)

# mov eax,60; mov edi,42; int 0x80; ud2
# The private negative image changes the exit argument from 42 to 43.
USER_EXIT_STATUS_SYSCALL = bytes.fromhex(
    "b8 3c 00 00 00 bf 2a 00 00 00 cd 80 0f 0b"
)
BAD_USER_EXIT_STATUS_SYSCALL = bytes.fromhex(
    "b8 3c 00 00 00 bf 2b 00 00 00 cd 80 0f 0b"
)
EXPECTED_EXIT_REJECTION_UD_RIP = 0x400024


def patch_user_exit_status_argument(kernel_binary: Path) -> int:
    """Change only the embedded fixture's exit argument from 42 to 43."""
    return patch_unique_kernel_image(
        kernel_binary,
        USER_EXIT_STATUS_SYSCALL,
        BAD_USER_EXIT_STATUS_SYSCALL,
        description="static ELF exit-status syscall sequence",
    )


def validate_user_exit_status_failure_output(output: str) -> tuple[bool, str]:
    """Require the kernel to reject status 43 and return to the CPL3 UD2."""
    return validate_user_fixture_ud_failure_output(
        output,
        expected_user_ud_rip=EXPECTED_EXIT_REJECTION_UD_RIP,
        rejected_action="exit status 43",
    )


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
