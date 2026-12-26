#!/usr/bin/env python3
"""Let a program restart the computer and then turn it off.

/init creates a file, does not save it and restarts. After the second start it
finds the file and turns the computer off, which must end QEMU. The disk must
then be free of errors and hold the file.

It does so twice: with the loader on another disk, and with only one disk, from which the
firmware starts. The installer has put the system there, in a start from its stick, after ERASE was
typed. Another answer has changed nothing before.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import tempfile
import time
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
SYSTEM_PLACE = 0x100800 * 512
# The size of the target PC's disk.
DISK_SIZE = 256_060_514_304
PARTITION = f"Project Rust: the disk has a partition for the system; first sector (hex): {SYSTEM_PLACE // 512:016X}"
QUESTION = "Anything else changes nothing: "
INSTALLED = "Project Rust is installed."
REFUSED = "Not installed: nothing was changed"
CONTENTS = b"saved without fsync\n"


def output_fault(output: str) -> str | None:
    """The first expected line that is missing after the one before it."""
    place = 0
    for line in EXPECTED:
        place = output.find(line, place)
        if place < 0:
            return f"missing: {line}"
    return None


def debugfs(image: Path | str, *arguments: str) -> bytes:
    return subprocess.run(["debugfs", *arguments, str(image)], check=True, capture_output=True).stdout


def compile_static(source: Path, program: Path) -> None:
    """Compile an ordinary program that needs no libraries."""
    subprocess.run(["rustc", "--edition=2021", "-O", "-Dwarnings", "-Ctarget-feature=+crt-static",
                    "-Crelocation-model=static", str(source), "-o", str(program)],
                   check=True)


def emulate(args: argparse.Namespace, directory: Path, disk: Path, esp: Path | None, disk_options: str = "",
            answer: str = "") -> tuple[str, str]:
    """Run the computer with this disk until it turns off. Returns what went wrong, if
    anything, and the serial output. Without `esp` the firmware starts from the disk. The
    keyboard types the answer when the installer asks."""
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        return detail, ""
    vars_copy = directory / "OVMF_VARS.fd"
    shutil.copyfile(variables, vars_copy)
    serial_log = directory / "serial.log"
    serial_log.unlink(missing_ok=True)
    command = build_qemu_command(args.qemu, esp or args.esp.resolve(), code, vars_copy, serial_log)
    for option in ("-no-reboot", "-no-shutdown"):
        command.remove(option)
    drive = next(at for at, word in enumerate(command) if "id=pa-nvme0" in word)
    command[drive] = command[drive].replace(str(nvme_image_path(directory)), str(disk)) + disk_options
    if esp is None:
        loader = next(at for at, word in enumerate(command) if "file=fat:" in word)
        del command[loader - 1:loader + 1]
    command[command.index("-monitor") + 1] = "stdio"
    end = time.monotonic() + args.timeout
    with args.serial_log.with_name(args.serial_log.name.replace(".serial.log", "") + ".qemu.stderr.log").open("wb") as stderr:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                   stderr=stderr, start_new_session=True)
        try:
            while (ended := process.poll()) is None and time.monotonic() < end:
                if answer and QUESTION in _read_log(serial_log):
                    picture = args.serial_log.with_name("installer.ppm")
                    keys = [f"sendkey {key}\n" for key in (*answer.lower(), "ret")]
                    for line in (*keys[:-1], f"screendump {picture.resolve()}\n", keys[-1]):
                        process.stdin.write(line.encode())
                        process.stdin.flush()
                        # A key is down for a tenth of a second.
                        time.sleep(0.3)
                    answer = ""
                time.sleep(0.1)
        finally:
            _stop_process(process)
            process.stdin.close()
    output = _read_log(serial_log)
    shutil.copyfile(serial_log, args.serial_log)
    if ended != 0:
        return "the computer stayed on" if ended is None else f"QEMU ended with {ended}", output
    return "", output


def disk_stick(args: argparse.Namespace, directory: Path) -> Path:
    """A stick whose /init tries the computer's disk."""
    stick, files = directory / "stick", directory / "files"
    files.mkdir()
    compile_static(ROOT / "tools/fixtures/disk_probe.rs", files / "init")
    # The kernel reads this file at the start.
    (files / "hello.txt").write_bytes(b"Hello from the Project Rust ext4 test image.\n")
    shutil.copytree(args.esp.resolve(), stick)
    image = stick / "EFI/PROJECT/DISK.IMG"
    subprocess.run(["mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "root_owner=0:0", "-d", str(files),
                    str(image), "64M"], check=True, capture_output=True)
    # The files belong to whoever runs this test, but the kernel's first program expects root's.
    for field in ("uid", "gid"):
        debugfs(image, "-w", "-R", f"set_inode_field /hello.txt {field} 0")
    return stick


def install(args: argparse.Namespace, directory: Path, system: Path) -> tuple[str, Path]:
    """Install this file system on the computer's disk. Returns what went wrong, if anything,
    and the disk."""
    disk = directory / "installed.img"
    with disk.open("wb") as stream:
        # What another system has left.
        for place, size in ((0, 4 << 20), (SYSTEM_PLACE, 300 << 20)):
            stream.seek(place)
            for _ in range(size >> 20):
                stream.write(b"\xff" * (1 << 20))
        stream.truncate(DISK_SIZE + 512 * 5)
    fault, output = emulate(args, directory, disk, disk_stick(args, directory))
    if "PA_DISK_DONE" not in output:
        return next((line for line in output.splitlines() if "PA_DISK_FAILED" in line), fault or "the disk was not tried"), disk

    stick = directory / "installer"
    subprocess.run([str(ROOT / "tools/make_install_stick.sh"), str(system), str(stick)],
                   check=True, stdout=subprocess.DEVNULL)

    def state() -> tuple[bytes, int]:
        with disk.open("rb") as stream:
            return stream.read(4 << 20), os.stat(disk).st_blocks

    before = state()
    fault, output = emulate(args, directory, disk, stick, answer="erases")
    if fault or REFUSED not in output or state() != before:
        return fault or "the installer changed the disk after another answer", disk
    fault, output = emulate(args, directory, disk, stick, answer="erase")
    if not fault and INSTALLED not in output:
        fault = next((line for line in output.splitlines() if "Not installed" in line), "nothing was installed")
    return fault, disk


def start(args: argparse.Namespace, directory: Path, source: str, disk_options: str = "",
          files: dict[str, bytes] = {}, installed: bool = False,
          expected: dict[str, bytes] = {}) -> tuple[str, str]:
    """Run this /init until it turns the computer off. Returns what went wrong,
    if anything, and the serial output."""
    probe = directory / "init"
    compile_probe(source, probe, "--image-base=0x400000")
    prepare_nvme_image(directory, None)
    image = nvme_image_path(directory)
    for command in (f"write {probe} init", "set_inode_field /init mode 0100755"):
        debugfs(image, "-w", "-R", command)
    for name, contents in files.items():
        (directory / name).write_bytes(contents)
        debugfs(image, "-w", "-R", f"write {directory / name} {name}")
    disk, esp = image, args.esp.resolve()
    if installed:
        fault, disk = install(args, directory, image)
        if fault:
            return fault, ""
        esp = None
    fault, output = emulate(args, directory, disk, esp, disk_options)
    if fault:
        return fault, output
    if installed:
        disk = f"{disk}?offset={SYSTEM_PLACE}"
    check = subprocess.run(["e2fsck", "-fn", str(disk)], capture_output=True, text=True)
    fault = "" if check.returncode == 0 else f"the disk has errors: {check.stdout}"
    for name, contents in expected.items():
        if not fault and debugfs(disk, "-R", f"cat {name}") != contents:
            fault = f"{name} is not on the disk"
    return fault, output


def run(args: argparse.Namespace, directory: Path) -> str | None:
    """What went wrong, or None."""
    for installed in (False, True):
        fault, output = start(args, directory, "power_probe.rs", installed=installed,
                              expected={"/restarted": CONTENTS})
        fault = fault if installed and not output else output_fault(output) or fault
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
    if fault is not None:
        # Two kernel threads print single letters while nothing else happens.
        lines = [line for line in _read_log(args.serial_log).splitlines() if len(line) > 1]
        print("It ends with:", *lines[-25:], sep="\n  ")
    return 0 if fault is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
