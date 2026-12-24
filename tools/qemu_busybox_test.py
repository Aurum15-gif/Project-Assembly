#!/usr/bin/env python3
"""Run the Stage 6 BusyBox-on-ext4 QEMU smoke and report the current blocker."""
from __future__ import annotations

import argparse
import math
import sys
from array import array
from dataclasses import dataclass
from pathlib import Path

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import BootTestResult, _read_log, run_boot_test

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"
NVME_IMAGE_SIZE = 24 * 1024 * 1024

# The graphics card draws with both kinds of OpenGL.
GRAPHICS_STARTED = "Project Rust: graphics card started and draws in languages (hex): 0000000000000006"
BUSYBOX_SCRIPT_BEGIN = "PA_BUSYBOX_SCRIPT_BEGIN"
BUSYBOX_SCRIPT_TEST_OK = "PA_BUSYBOX_SCRIPT_TEST_OK"
BUSYBOX_SCRIPT_EXEC_OK = "PA_BUSYBOX_SCRIPT_EXEC_OK"
BUSYBOX_SCRIPT_DONE = "PA_BUSYBOX_SCRIPT_DONE"
# The script has opened the keyboard and waits for this key.
BUSYBOX_KEY_PRESS = ("PA_BUSYBOX_WAITS_FOR_KEY", "a")
BUSYBOX_SCRIPT_MARKERS = (
    GRAPHICS_STARTED,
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


def picture_fault(ppm: bytes) -> str | None:
    """What is wrong with the screen: its left half is red, the right one blue."""
    fields = ppm.split(maxsplit=4)
    if len(fields) < 4 or fields[0] != b"P6" or fields[3] != b"255":
        return "QEMU saved no picture of the screen"
    width, height = int(fields[1]), int(fields[2])
    pixels = ppm[-width * height * 3:]
    for name, first, last, color in (
        ("left", 0, width // 2 - 1, b"\xff\0\0"), ("right", width // 2, width - 1, b"\0\0\xff"),
    ):
        for x in (first, last):
            for y in (0, height // 2, height - 1):
                place = (y * width + x) * 3
                if pixels[place:place + 3] != color:
                    return f"wrong color {pixels[place:place + 3].hex()} at {x},{y} in the {name} half"
    return None


def heard_frames(recording: bytes) -> list[tuple[int, int]]:
    """The frames that are not silent."""
    samples = array("h", recording[44:len(recording) - len(recording) % 4])
    if sys.byteorder == "big":
        samples.byteswap()
    return [pair for pair in zip(samples[::2], samples[1::2]) if pair != (0, 0)]


def is_frame(heard: tuple[int, int], number: int) -> bool:
    """Whether this is the frame with this number of the programs' pattern."""
    # The volume that QEMU's sound card starts with.
    volume = 240 / 255
    sample = (number * 25717 + 0x8000) % 0x10000 - 0x8000
    return abs(heard[0] - sample * volume) <= 1 and abs(heard[1] - (-1 - sample) * volume) <= 1


def sound_fault(heard: list[tuple[int, int]], frames: int = 48000) -> str | None:
    """What is wrong with the sound, which follows the pattern of the program."""
    if len(heard) != frames:
        return f"heard {len(heard)} frames instead of {frames}"
    for number, frame in enumerate(heard):
        if not is_frame(frame, number):
            return f"frame {number} is {frame[0]}, {frame[1]}"
    return None


def program_output(output: str, lines: int = 20) -> str:
    """The last lines that programs wrote, or the kernel wrote about init or
    the fault that stopped it."""
    _, begin, rest = output.partition(BUSYBOX_SCRIPT_BEGIN)
    kept = [
        line for line in (begin + rest).splitlines()
        if line.strip() not in ("", "A", "B")
        and (not line.startswith("Project Rust:") or any(
            word in line for word in (": init:", "fatal", "exception", "fault-frame")
        ))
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
            False, "INVALID", "BusyBox NVMe image must be a regular 24 MiB file",
            serial_log, stderr_log,
        )

    code, variables, firmware_detail = resolve_ovmf_pair(
        code_override=ovmf_code, vars_override=ovmf_vars
    )
    if code is None or variables is None:
        return BusyBoxTestResult(
            False, "MISSING_FIRMWARE", firmware_detail, serial_log, stderr_log
        )

    screenshot = serial_log.with_suffix(".ppm")
    screenshot.unlink(missing_ok=True)
    recording = serial_log.with_suffix(".wav")
    recording.unlink(missing_ok=True)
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
        screenshot=screenshot,
        recording=recording,
        microphone=True,
        graphics=True,
    )
    if not boot.success:
        return BusyBoxTestResult(
            False, boot.status, boot.detail, boot.serial_log, boot.stderr_log
        )

    passed, detail = validate_busybox_output(_read_log(boot.serial_log))
    if passed:
        fault = picture_fault(screenshot.read_bytes() if screenshot.is_file() else b"")
        if fault is not None:
            return BusyBoxTestResult(False, "WRONG_PICTURE", fault, boot.serial_log, boot.stderr_log)
        fault = sound_fault(heard_frames(recording.read_bytes() if recording.is_file() else b""))
        if fault is not None:
            return BusyBoxTestResult(False, "WRONG_SOUND", fault, boot.serial_log, boot.stderr_log)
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
