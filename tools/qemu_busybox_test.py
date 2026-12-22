#!/usr/bin/env python3
"""Run the Stage 6 BusyBox-on-ext4 QEMU smoke and report the current blocker."""
from __future__ import annotations

import argparse
import math
from dataclasses import dataclass
from pathlib import Path

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import BootTestResult, _read_log, run_boot_test

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"
NVME_IMAGE_SIZE = 16 * 1024 * 1024

BUSYBOX_SCRIPT_BEGIN = "PA_BUSYBOX_SCRIPT_BEGIN"
BUSYBOX_SCRIPT_TEST_OK = "PA_BUSYBOX_SCRIPT_TEST_OK"
BUSYBOX_SCRIPT_EXEC_OK = "PA_BUSYBOX_SCRIPT_EXEC_OK"
BUSYBOX_SCRIPT_DONE = "PA_BUSYBOX_SCRIPT_DONE"
# The script has opened the keyboard and waits for this key.
BUSYBOX_KEY_PRESS = ("PA_BUSYBOX_WAITS_FOR_KEY", "a")
BUSYBOX_SCRIPT_MARKERS = (
    BUSYBOX_SCRIPT_BEGIN,
    BUSYBOX_SCRIPT_TEST_OK,
    BUSYBOX_SCRIPT_EXEC_OK,
    BUSYBOX_SCRIPT_DONE,
)


@dataclass(frozen=True)
class BusyBoxTestResult:
    success: bool
    status: str
    detail: str
    serial_log: Path
    stderr_log: Path


def validate_busybox_output(output: str) -> tuple[bool, str]:
    """Require the ordered markers emitted only by the ext4 shell script."""
    positions = [output.find(marker) for marker in BUSYBOX_SCRIPT_MARKERS]
    missing = [
        marker for marker, position in zip(BUSYBOX_SCRIPT_MARKERS, positions)
        if position < 0
    ]
    if missing:
        return False, "missing BusyBox script output: " + ", ".join(missing)
    if positions != sorted(positions) or len(set(positions)) != len(positions):
        return False, "BusyBox script output markers are out of order"
    return True, "BusyBox read and completed the scripted ext4 shell test"


def program_output(output: str, lines: int = 20) -> str:
    """The last lines that programs wrote, or the kernel wrote about init."""
    _, begin, rest = output.partition(BUSYBOX_SCRIPT_BEGIN)
    kept = [
        line for line in (begin + rest).splitlines()
        if line.strip() not in ("", "A", "B")
        and (not line.startswith("Project Assembly:") or ": init:" in line)
    ]
    return "\n".join(kept[-lines:])


def run_busybox_test(
    *,
    qemu: str = "qemu-system-x86_64",
    esp: Path = DEFAULT_BUILD_DIR / "esp",
    nvme_image: Path = DEFAULT_BUILD_DIR / "nvme-ext4-busybox.img",
    ovmf_code: Path | None = None,
    ovmf_vars: Path | None = None,
    serial_log: Path = DEFAULT_BUILD_DIR / "busybox-test.serial.log",
    stderr_log: Path = DEFAULT_BUILD_DIR / "busybox-test.qemu.stderr.log",
    timeout_seconds: float = 120.0,
) -> BusyBoxTestResult:
    """Boot with the BusyBox ext4 image and require successful shell output."""
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        return BusyBoxTestResult(
            False, "INVALID", "timeout must be finite and positive", serial_log, stderr_log
        )
    if nvme_image.is_symlink():
        return BusyBoxTestResult(
            False, "INVALID", "BusyBox NVMe image must not be a symbolic link", serial_log, stderr_log
        )
    try:
        image = nvme_image.resolve(strict=True)
    except OSError as exc:
        return BusyBoxTestResult(False, "MISSING_FIXTURE", str(exc), serial_log, stderr_log)
    try:
        image_size = image.stat().st_size
    except OSError as exc:
        return BusyBoxTestResult(False, "MISSING_FIXTURE", str(exc), serial_log, stderr_log)
    if not image.is_file() or image_size != NVME_IMAGE_SIZE:
        return BusyBoxTestResult(
            False, "INVALID", "BusyBox NVMe image must be a regular 16 MiB file",
            serial_log, stderr_log,
        )

    code, variables, firmware_detail = resolve_ovmf_pair(
        code_override=ovmf_code, vars_override=ovmf_vars
    )
    if code is None or variables is None:
        return BusyBoxTestResult(
            False, "MISSING_FIRMWARE", firmware_detail, serial_log, stderr_log
        )

    boot: BootTestResult = run_boot_test(
        qemu=qemu,
        ovmf_code=code,
        ovmf_vars=variables,
        esp=esp,
        serial_log=serial_log,
        stderr_log=stderr_log,
        timeout_seconds=timeout_seconds,
        nvme_image=image,
        required_followup_markers=BUSYBOX_SCRIPT_MARKERS,
        followup_timeout_seconds=10.0,
        key_press=BUSYBOX_KEY_PRESS,
    )
    if not boot.success:
        return BusyBoxTestResult(
            False, boot.status, boot.detail, boot.serial_log, boot.stderr_log
        )

    passed, detail = validate_busybox_output(_read_log(boot.serial_log))
    if passed:
        return BusyBoxTestResult(
            True, "READY", detail, boot.serial_log, boot.stderr_log
        )

    return BusyBoxTestResult(
        False,
        "BUSYBOX_NOT_RUN",
        (
            "kernel reached its normal READY marker with the BusyBox ext4 image, "
            + detail
            + "; the image's /init script did not run to completion under "
              "BusyBox sh (see the kernel's init: lines in the serial log)"
        ),
        boot.serial_log,
        boot.stderr_log,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--esp", type=Path, default=DEFAULT_BUILD_DIR / "esp")
    parser.add_argument(
        "--nvme-image", type=Path, default=DEFAULT_BUILD_DIR / "nvme-ext4-busybox.img"
    )
    parser.add_argument("--ovmf-code", type=Path, default=None)
    parser.add_argument("--ovmf-vars", type=Path, default=None)
    parser.add_argument(
        "--serial-log", type=Path,
        default=DEFAULT_BUILD_DIR / "busybox-test.serial.log",
    )
    parser.add_argument(
        "--stderr-log", type=Path,
        default=DEFAULT_BUILD_DIR / "busybox-test.qemu.stderr.log",
    )
    args = parser.parse_args()
    result = run_busybox_test(
        qemu=args.qemu,
        esp=args.esp,
        nvme_image=args.nvme_image,
        ovmf_code=args.ovmf_code,
        ovmf_vars=args.ovmf_vars,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"BusyBox QEMU test: {result.status} — {result.detail}")
    if not result.success and result.serial_log.is_file():
        print(program_output(_read_log(result.serial_log)))
    print(f"Serial log: {result.serial_log}")
    print(f"QEMU stderr: {result.stderr_log}")
    return 0 if result.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
