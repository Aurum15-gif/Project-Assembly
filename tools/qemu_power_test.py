#!/usr/bin/env python3
"""Let a program restart the computer and then turn it off.

/init creates a file, does not save it and restarts. After the second start it
finds the file and turns the computer off, which must end QEMU. The disk must
then be free of errors and hold the file.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import (
    _read_log, _stop_process, build_qemu_command, nvme_image_path, prepare_nvme_image,
)
from qemu_init_test import compile_probe

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
EXPECTED = (
    "PA_POWER_FIRST_START",
    "Project Rust: restarting the computer",
    "Project Rust: kernel entry reached",
    "PA_POWER_SECOND_START",
    "Project Rust: turning the computer off",
)
CONTENTS = b"saved without fsync\n"


def output_fault(output: str) -> str | None:
    """The first expected line that is missing after the one before it."""
    place = 0
    for line in EXPECTED:
        place = output.find(line, place)
        if place < 0:
            return f"missing: {line}"
    return None


def debugfs(image: Path, *arguments: str) -> bytes:
    return subprocess.run(["debugfs", *arguments, str(image)], check=True, capture_output=True).stdout


def run(args: argparse.Namespace, directory: Path) -> str | None:
    """What went wrong, or None."""
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        return detail
    probe = directory / "init"
    compile_probe("power_probe.rs", probe, "--image-base=0x400000")
    prepare_nvme_image(directory, None)
    image = nvme_image_path(directory)
    for command in (f"write {probe} init", "set_inode_field /init mode 0100755"):
        debugfs(image, "-w", "-R", command)
    vars_copy = directory / "OVMF_VARS.fd"
    shutil.copyfile(variables, vars_copy)
    serial_log = directory / "serial.log"
    command = build_qemu_command(args.qemu, args.esp.resolve(), code, vars_copy, serial_log)
    for option in ("-no-reboot", "-no-shutdown"):
        command.remove(option)
    with (BUILD / "power-test.qemu.stderr.log").open("wb") as stderr:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=stderr, start_new_session=True)
        try:
            ended = process.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            ended = None
        finally:
            _stop_process(process)
    output = _read_log(serial_log)
    shutil.copyfile(serial_log, args.serial_log)
    fault = output_fault(output)
    if fault is not None:
        return fault
    if ended != 0:
        return "the computer stayed on" if ended is None else f"QEMU ended with {ended}"
    if debugfs(image, "-R", "cat /restarted") != CONTENTS:
        return "the file is not on the disk"
    check = subprocess.run(["e2fsck", "-fn", str(image)], capture_output=True, text=True)
    return None if check.returncode == 0 else f"the disk has errors: {check.stdout}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--esp", type=Path, default=BUILD / "esp")
    parser.add_argument("--serial-log", type=Path, default=BUILD / "power-test.serial.log")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="project-rust-power-") as work:
        fault = run(args, Path(work))
    print(f"Power test: {'PASS' if fault is None else 'FAIL — ' + fault}")
    print(f"Serial log: {args.serial_log}")
    return 0 if fault is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
