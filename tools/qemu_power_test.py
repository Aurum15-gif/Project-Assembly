#!/usr/bin/env python3
"""Let a program restart the computer and then turn it off.

/init creates a file, does not save it and restarts. After the second start it
finds the file and turns the computer off, which must end QEMU. The disk must
then be free of errors and hold the file.

It does so twice: with the loader on another disk, and with only one disk, whose partitions
the installer has made and from which the firmware starts.
"""
from __future__ import annotations

import argparse
import os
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
PARTITION = "Project Rust: the disk has a partition for the system; first sector (hex): 0000000000100800"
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


def install(directory: Path, esp: Path, system: Path) -> tuple[Path, int]:
    """Make a disk with the loader and this file system. Says where the latter begins."""
    program, disk = directory / "installer", directory / "installed.img"
    subprocess.run(["rustc", "--edition=2021", "-O", "-Dwarnings", str(ROOT / "installer/main.rs"), "-o", str(program)],
                   check=True)
    with disk.open("wb") as stream:
        # What another system has left.
        stream.write(b"\xff" * (4 << 20))
        stream.truncate((600 << 20) + 512 * 5)
    place, size = map(int, subprocess.run([str(program), str(disk), str(esp / "EFI")], check=True, capture_output=True).stdout.split())
    if system.stat().st_size > size:
        raise RuntimeError(f"the partition has only {size} bytes")
    with disk.open("r+b") as stream:
        stream.seek(place)
        stream.write(system.read_bytes())
    return disk, place


def start(args: argparse.Namespace, directory: Path, source: str, disk_options: str = "",
          files: dict[str, bytes] = {}, installed: bool = False) -> tuple[str, str]:
    """Run this /init until it turns the computer off. Returns what went wrong,
    if anything, and the serial output."""
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        return detail, ""
    probe = directory / "init"
    compile_probe(source, probe, "--image-base=0x400000")
    prepare_nvme_image(directory, None)
    image = nvme_image_path(directory)
    for command in (f"write {probe} init", "set_inode_field /init mode 0100755"):
        debugfs(image, "-w", "-R", command)
    for name, contents in files.items():
        (directory / name).write_bytes(contents)
        debugfs(image, "-w", "-R", f"write {directory / name} {name}")
    vars_copy = directory / "OVMF_VARS.fd"
    shutil.copyfile(variables, vars_copy)
    serial_log = directory / "serial.log"
    command = build_qemu_command(args.qemu, args.esp.resolve(), code, vars_copy, serial_log)
    for option in ("-no-reboot", "-no-shutdown"):
        command.remove(option)
    drive = next(at for at, word in enumerate(command) if "id=pa-nvme0" in word)
    command[drive] += disk_options
    if installed:
        disk, place = install(directory, args.esp.resolve(), image)
        command[drive] = command[drive].replace(str(image), str(disk))
        loader = next(at for at, word in enumerate(command) if "file=fat:" in word)
        del command[loader - 1:loader + 1]
    with args.serial_log.with_name(args.serial_log.name.replace(".serial.log", "") + ".qemu.stderr.log").open("wb") as stderr:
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
    if ended != 0:
        return "the computer stayed on" if ended is None else f"QEMU ended with {ended}", output
    if installed:
        with disk.open("rb") as stream, image.open("r+b") as target:
            size = os.fstat(target.fileno()).st_size
            stream.seek(place)
            target.write(stream.read(size))
    check = subprocess.run(["e2fsck", "-fn", str(image)], capture_output=True, text=True)
    return "" if check.returncode == 0 else f"the disk has errors: {check.stdout}", output


def run(args: argparse.Namespace, directory: Path) -> str | None:
    """What went wrong, or None."""
    for installed in (False, True):
        fault, output = start(args, directory, "power_probe.rs", installed=installed)
        fault = output_fault(output) or fault
        if not fault and debugfs(nvme_image_path(directory), "-R", "cat /restarted") != CONTENTS:
            fault = "the file is not on the disk"
        if not fault and (PARTITION in output) != installed:
            fault = "the wrong part of the disk was used"
        if fault:
            return f"{'one disk with partitions' if installed else 'two disks'}: {fault}"
    return None


def main(name: str = "Power", run=run, description: str | None = __doc__) -> int:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--esp", type=Path, default=BUILD / "esp")
    parser.add_argument("--serial-log", type=Path, default=BUILD / f"{name.lower()}-test.serial.log")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix=f"project-rust-{name.lower()}-") as work:
        fault = run(args, Path(work))
    print(f"{name} test: {'PASS' if fault is None else 'FAIL — ' + fault}")
    print(f"Serial log: {args.serial_log}")
    return 0 if fault is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
