#!/usr/bin/env python3
"""Boot disposable ext4 trees through the real NVMe and CPL3 paths."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import re
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import (
    EXT4_FILE_MARKER, EXT4_NAMESPACE_PREFIX, EXT4_WRITE_MARKER, READY_MARKER,
    _read_log, nvme_image_path, prepare_nvme_image, run_boot_test,
)


BUILD = Path(__file__).resolve().parents[1] / "build"
BLOCK_SIZE = 4096


def indexed_root(image: Path) -> int:
    """Grow the fixture root twice with e2fsprogs and locate the first child."""
    subprocess.run(
        ["debugfs", "-w", str(image)],
        input="extent_open <2>\nroot\nsplit\nroot\nsplit\nextent_close\nquit\n",
        text=True, check=True, capture_output=True, timeout=15,
    )
    subprocess.run(["e2fsck", "-fn", str(image)], check=True, timeout=30, capture_output=True)
    # The checked-in 16 MiB fixture has one group with 4 KiB blocks.
    # Use its actual inode size and table address, independent of mkfs version.
    data = image.read_bytes()
    inode_size, = struct.unpack_from("<H", data, 1024 + 0x58)
    table, = struct.unpack_from("<I", data, BLOCK_SIZE + 8)
    root = table * BLOCK_SIZE + inode_size + 0x28
    magic, count, _, depth = struct.unpack_from("<HHHH", data, root)
    key, lo, hi = struct.unpack_from("<IIH", data, root + 12)
    child = ((hi << 32) | lo) * BLOCK_SIZE
    if (magic, count, depth, key) != (0xF30A, 1, 2, 0) or not 0 < child < len(data):
        raise ValueError("debugfs did not create a depth-two root extent tree")
    if struct.unpack_from("<HHHH", data, child)[3] != 1:
        raise ValueError("expected a depth-one external index node")
    return child


def multiblock_root(image: Path) -> int:
    """Fill block zero and relink the existing /hello.txt inode in block one."""
    # In the pinned image, dot, dot-dot and lost+found occupy 44 bytes.
    # 16*240 + 200 more bytes leaves only the 12-byte metadata checksum.
    names = [f"{n:02d}" + "a" * 230 for n in range(17)]
    names.insert(16, "b" * 192)
    commands = ["unlink /hello.txt", *(f"write /dev/null /{name}" for name in names),
                "link <12> /hello.txt", "quit"]
    subprocess.run(["debugfs", "-w", str(image)], input="\n".join(commands) + "\n",
                   text=True, check=True, capture_output=True, timeout=15)
    subprocess.run(["e2fsck", "-fn", str(image)], check=True, timeout=30, capture_output=True)

    def block(logical: int) -> int:
        result = subprocess.run(["debugfs", "-R", f"bmap <2> {logical}", str(image)],
                                text=True, check=True, capture_output=True, timeout=15)
        return int(result.stdout) * BLOCK_SIZE

    first, second = block(0), block(1)
    data = image.read_bytes()
    if (not first or not second or second == first + BLOCK_SIZE
            or b"hello.txt" in data[first:first + BLOCK_SIZE]
            or data[second + 248:second + 257] != b"hello.txt"
            or struct.unpack_from("<IH", data, second)[1] != 240):
        raise ValueError("expected /hello.txt after a 240-byte entry in a noncontiguous block")
    return first + BLOCK_SIZE - 12


HELLO = b"Hello from the Project Rust ext4 test image.\n"
PAYLOAD = "/lost+found/nested/payload"


def debugfs(image: Path, command: str) -> bytes:
    return subprocess.run(["debugfs", "-R", command, str(image)],
                          check=True, capture_output=True, timeout=15).stdout


def nested_files(image: Path, contents: bytes = b"end") -> int:
    """Add a nested directory, a file and a relative fast link."""
    payload = image.parent / "payload"
    with payload.open("wb") as stream:
        # Blocks of zeros become holes, which debugfs keeps.
        for start in range(0, len(contents), BLOCK_SIZE):
            block = contents[start:start + BLOCK_SIZE]
            if any(block):
                stream.seek(start)
                stream.write(block)
        stream.truncate(len(contents))
    path = "/lost+found/nested"
    commands = [f"mkdir {path}", f'write "{payload}" {path}/payload',
                f"symlink {path}/link payload", "quit"]
    subprocess.run(["debugfs", "-w", str(image)], input="\n".join(commands) + "\n",
                   text=True, check=True, capture_output=True, timeout=15)
    subprocess.run(["e2fsck", "-fn", str(image)], check=True, timeout=30, capture_output=True)
    start = int(debugfs(image, f"bmap {path} 0")) * BLOCK_SIZE
    block = image.read_bytes()[start:start + BLOCK_SIZE]
    if not start or block[20:22] != b".." or b"payload" not in block:
        raise ValueError("debugfs did not create the nested directory")
    return start + 12


def payloads():
    """Files with extent trees of every depth, and what the program in the
    kernel makes of them: it writes XY12 across two new blocks. It then cuts a
    short file, in steps that depend on its size."""
    short = b"A" * BLOCK_SIZE + b"B" * BLOCK_SIZE
    # Every other block is a hole, so each block of data has its own extent.
    pieces = lambda count: (b"A" * BLOCK_SIZE + bytes(BLOCK_SIZE)) * count
    grown = lambda data: data + bytes(BLOCK_SIZE - 2) + b"XY12"
    yield "emptied", short + b"end", 0, b""
    yield "emptied-tree", short + b"end", 1, b""
    yield "one-byte-in-block", short + b"tail", 1, b""
    yield "one-block-kept", short + b"whole", 1, b"A" * BLOCK_SIZE
    yield "deep-tree-emptied", short + b"end", 2, b""
    yield "new-tree", pieces(170), 0, grown(pieces(170))
    yield "full-leaf", pieces(340), 0, grown(pieces(340))
    yield "full-root", pieces(4 * 340), 0, grown(pieces(4 * 340))
    yield "deep-tree", pieces(5 * 340), 0, grown(pieces(5 * 340))


def saved_payload(name: str, contents: bytes, split: int, expected: bytes) -> None:
    """Boot with this file. The disk must then have what the program saved, and
    must start again."""
    with tempfile.TemporaryDirectory(prefix="project-rust-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        nested_files(image, contents)
        if split:
            commands = f"extent_open {PAYLOAD}\n" + "root\nsplit\n" * split + "extent_close\nquit\n"
            subprocess.run(["debugfs", "-w", str(image)], input=commands,
                           text=True, check=True, capture_output=True, timeout=15)
            subprocess.run(["e2fsck", "-fn", str(image)], check=True, timeout=30, capture_output=True)
        # The mount knows only the root and /hello.txt. The other files are
        # found when the program walks to them.
        for turn in ("first", "again"):
            logs = f"{name}-{turn}"
            boot(image, logs, inodes=2)
            # QEMU's own copy of the disk, not the image that it came from.
            disk = nvme_image_path(BUILD / "ext4-test" / logs)
            subprocess.run(["e2fsck", "-fn", str(disk)], check=True, timeout=30, capture_output=True)
            if turn == "first" and debugfs(disk, f"cat {PAYLOAD}") != expected:
                raise RuntimeError(f"{name}: the file on the disk differs from what was saved")
            again = Path(work) / "again.img"
            data = bytearray(disk.read_bytes())
            # Each start expects this text and replaces it.
            text = int(debugfs(disk, "bmap /hello.txt 0")) * BLOCK_SIZE
            data[text:text + len(HELLO)] = HELLO
            again.write_bytes(data)
            image = again
    print(f"{name}: contents, allocation and a second start passed")


def shows_text(ppm: Path) -> bool:
    """Whether the kernel's messages are on the screen: text in one color on another."""
    if not ppm.is_file():
        return False
    picture = ppm.read_bytes()
    # One byte ends the header. Splitting at all blanks would also take the first byte
    # of the dark color, a form feed.
    header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", picture)
    if header is None or len(picture) - header.end() != 3 * int(header[1]) * int(header[2]):
        return False
    pixels = picture[header.end():]
    colors = Counter(pixels[place:place + 3] for place in range(0, len(pixels) - 2, 3))
    paper, ink = b"\x1f\x14\x0c", b"\xf0\xe8\xd0"
    return set(colors) in ({paper, ink}, {paper[::-1], ink[::-1]}) and min(colors.values()) * 50 > len(pixels) // 3


def disk_in_memory(work: Path) -> None:
    """Start with the disk next to the kernel. The computer's own disk, which belongs to
    another system, must stay as it is, also when the file has been forgotten."""
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        raise RuntimeError(detail)
    foreign = work / "foreign.img"
    blocks = range((16 << 20) // 32)
    foreign.write_bytes(b"".join(hashlib.sha256(b"%d" % number).digest() for number in blocks))
    esp = work / "esp"
    shutil.copytree(BUILD / "esp", esp)
    for has_file in (True, False):
        name = "in-memory" if has_file else "forgotten"
        disk = esp / "EFI/PROJECT/DISK.IMG"
        if has_file:
            (work / "source").mkdir()
            shutil.copyfile(prepare_nvme_image(work / "source"), disk)
        else:
            disk.unlink()
        logs = BUILD / "ext4-test" / name
        result = run_boot_test(
            qemu="qemu-system-x86_64", ovmf_code=code, ovmf_vars=variables, esp=esp,
            serial_log=logs / "serial.log", stderr_log=logs / "qemu.log",
            nvme_image=foreign, timeout_seconds=90,
            key_press=("two kernel threads alternated", "a"), screenshot=logs / "screen.ppm",
        )
        output = _read_log(result.serial_log)
        used = [EXT4_FILE_MARKER, EXT4_WRITE_MARKER, f"{EXT4_NAMESPACE_PREFIX}{2:016X}",
                READY_MARKER]
        if has_file:
            passed = (all(marker in output for marker in used)
                      and "the disk is in memory, and no other is used; bytes (hex): 0000000001000000" in output
                      and "NVMe controller enabled" not in output
                      and shows_text(logs / "screen.ppm"))
        else:
            passed = "NVMe namespace 1 has no valid ext4 superblock" in output and not any(
                marker in output for marker in used)
        # The harness puts its signature into the first bytes of its own copy.
        after = nvme_image_path(logs).read_bytes()
        if not passed or after[4096:] != foreign.read_bytes()[4096:] or after[512:4096] != foreign.read_bytes()[512:4096]:
            raise RuntimeError(f"{name} failed ({result.status}, {result.detail}), see {logs}")
        print(f"{name} passed, and the other system's disk is unchanged")


def boot(image: Path, name: str, *, rejected_stage: int | None = None,
         inodes: int | None = None, rejected_directory: bool = False) -> None:
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        raise RuntimeError(detail)
    logs = BUILD / "ext4-test" / name
    result = run_boot_test(
        qemu="qemu-system-x86_64", ovmf_code=code, ovmf_vars=variables,
        esp=BUILD / "esp", serial_log=logs / "serial.log", stderr_log=logs / "qemu.log",
        nvme_image=image, timeout_seconds=90,
    )
    output = _read_log(result.serial_log)
    passed = result.success
    if inodes is not None:
        passed = passed and f"{EXT4_NAMESPACE_PREFIX}{inodes:016X}" in output
    if rejected_directory:
        # The mount does not read it. The program that walks to it gets an error.
        passed = (result.status == "FATAL" and EXT4_WRITE_MARKER in output
                  and EXT4_NAMESPACE_PREFIX in output)
    if rejected_stage is not None:
        message = f"ext4 /hello.txt read failed; stage (hex): {rejected_stage:016X}"
        passed = (result.status == "FATAL" and message in output
                  and EXT4_FILE_MARKER not in output and EXT4_WRITE_MARKER not in output)
    if not passed:
        raise RuntimeError(f"{name} failed ({result.status}, {result.detail}), see {logs}")
    print(f"{name} passed ({result.status}), see {result.serial_log}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--writeback-only", action="store_true",
                        help="run only the fixtures whose files the kernel changes")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="project-rust-ext4-") as work:
        disk_in_memory(Path(work))
    with tempfile.TemporaryDirectory(prefix="project-rust-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        parent_field = nested_files(image)
        for name, payload, split, expected in payloads():
            saved_payload(name, payload, split, expected)
        # More original regular files than the fixed row table can hold.
        # The mount must still reach READY with only the root
        # and bootstrap hello row; all other metadata stays undiscovered.
        with tempfile.TemporaryDirectory(prefix="project-rust-ext4-sparse-") as large:
            volume = prepare_nvme_image(Path(large))
            commands = "".join(f"write /dev/null /extra-{i:03d}\n" for i in range(150))
            subprocess.run(["debugfs", "-w", str(volume)], input=commands + "quit\n",
                           text=True, check=True, capture_output=True, timeout=30)
            subprocess.run(["e2fsck", "-fn", str(volume)], check=True,
                           capture_output=True, timeout=30)
            boot(volume, "sparse-regular-rows", inodes=2)
        if args.writeback_only:
            return
        with image.open("r+b") as stream:
            stream.seek(parent_field)
            stream.write(struct.pack("<I", 2))  # should point at /lost+found
        boot(image, "wrong-parent", rejected_directory=True)

    with tempfile.TemporaryDirectory(prefix="project-rust-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        tail = multiblock_root(image)
        boot(image, "multiblock")
        # Absorb the next block's first record into this block's deleted tail.
        # A validator using only the total size would still find /hello.txt.
        with image.open("r+b") as stream:
            stream.seek(tail + 4)
            stream.write(struct.pack("<H", 12 + 240))
        boot(image, "cross-block", rejected_stage=0xE406)

    with tempfile.TemporaryDirectory(prefix="project-rust-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        child = indexed_root(image)
        boot(image, "indexed")
        # Wrong remaining depth must fail before using any of the child entries.
        with image.open("r+b") as stream:
            stream.seek(child + 6)
            stream.write(struct.pack("<H", 2))
        boot(image, "invalid-depth", rejected_stage=0xE404)


if __name__ == "__main__":
    main()
