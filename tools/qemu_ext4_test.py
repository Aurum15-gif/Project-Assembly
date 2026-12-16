#!/usr/bin/env python3
"""Boot disposable ext4 trees through the real NVMe and CPL3 paths."""
from __future__ import annotations

import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import (
    EXT4_FILE_MARKER, EXT4_NAMESPACE_FAILED, EXT4_NAMESPACE_PREFIX, EXT4_WRITE_MARKER,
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


def nested_files(image: Path) -> int:
    """Add a nested directory, a multi-page file and a relative fast link."""
    payload = image.parent / "payload"
    payload.write_bytes(b"A" * BLOCK_SIZE + b"B" * BLOCK_SIZE + b"end")
    path = "/lost+found/nested"
    commands = [f"mkdir {path}", f'write "{payload}" {path}/payload',
                f"symlink {path}/link payload", "quit"]
    subprocess.run(["debugfs", "-w", str(image)], input="\n".join(commands) + "\n",
                   text=True, check=True, capture_output=True, timeout=15)
    subprocess.run(["e2fsck", "-fn", str(image)], check=True, timeout=30, capture_output=True)
    mapping = subprocess.run(["debugfs", "-R", f"bmap {path} 0", str(image)],
                             text=True, check=True, capture_output=True, timeout=15)
    start = int(mapping.stdout) * BLOCK_SIZE
    block = image.read_bytes()[start:start + BLOCK_SIZE]
    if not start or block[20:22] != b".." or b"payload" not in block:
        raise ValueError("debugfs did not create the nested directory")
    return start + 12


def boot(image: Path, name: str, *, rejected_stage: int | None = None,
         inodes: int | None = None, mount_error: int | None = None) -> None:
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
    if mount_error is not None:
        passed = (result.status == "FATAL" and EXT4_WRITE_MARKER in output
                  and f"{EXT4_NAMESPACE_FAILED}{mount_error:016X}" in output
                  and EXT4_NAMESPACE_PREFIX not in output)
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
                        help="run the nested mapped-file writeback fixture only")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="assembly-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        parent_field = nested_files(image)
        # The new subdirectory increases lost+found's link count, activating
        # the embedded CPL3 probe of its link, fd stat, SEEK_END and tail bytes.
        # READY requires that probe to return normally as well as mount success.
        boot(image, "nested", inodes=6)
        # Inspect the QEMU-owned disk copy, not the original fixture. The
        # CPL3 appends two initialized blocks, then releases both.
        disk = nvme_image_path(BUILD / "ext4-test" / "nested")
        result = subprocess.run(
            ["debugfs", "-R", "cat /lost+found/nested/payload", str(disk)],
            check=True, capture_output=True, timeout=15,
        )
        expected = b"A" * BLOCK_SIZE + b"B" * BLOCK_SIZE + b"en"
        if result.stdout != expected:
            raise RuntimeError("nested mapped-file disk readback differs from expected bytes")
        path = "/lost+found/nested/payload"
        def mapping(volume, logical):
            result = subprocess.run(
                ["debugfs", "-R", f"bmap {path} {logical}", str(volume)],
                check=True, capture_output=True, timeout=15,
            )
            return int(result.stdout)
        if [mapping(disk, i) for i in range(3)] != [mapping(image, i) for i in range(3)]:
            raise RuntimeError("sparse growth changed the original physical mapping")
        if any(mapping(volume, i) for volume in (image, disk) for i in (3, 4)):
            raise RuntimeError("both appended logical blocks must be unmapped")
        def free_blocks(volume):
            with volume.open("rb") as stream:
                stream.seek(1024 + 12)
                return struct.unpack("<I", stream.read(4))[0]
        if free_blocks(disk) != free_blocks(image):
            raise RuntimeError("both appended blocks must return to the free count")
        def allocated(volume, block):
            data = volume.read_bytes()
            bitmap, = struct.unpack_from("<I", data, BLOCK_SIZE)
            return bool(data[bitmap * BLOCK_SIZE + block // 8] & (1 << (block % 8)))
        original = image.read_bytes()
        total, = struct.unpack_from("<I", original, 1024 + 4)
        bitmap, = struct.unpack_from("<I", original, BLOCK_SIZE)
        free = [b for b in range(2, total)
                if not original[bitmap * BLOCK_SIZE + b // 8] & (1 << (b % 8))]
        released = free[:2]
        if len(released) != 2 or any(allocated(disk, b) for b in released):
            raise RuntimeError("incorrect released allocation bitmap bits")
        with disk.open("rb") as stream:
            # Freed data is not wiped: verify both blocks were initialized
            # before the two-block release, and the retained tail is zeroed.
            for block, contents in ((released[0], b"\0" * (BLOCK_SIZE - 2) + b"XY"),
                                    (released[1], b"12" + b"\0" * (BLOCK_SIZE - 2)),
                                    (mapping(disk, 2), b"en" + b"\0" * (BLOCK_SIZE - 2))):
                stream.seek(block * BLOCK_SIZE)
                if stream.read(BLOCK_SIZE) != contents:
                    raise RuntimeError("allocated block initialization or shrink tail mismatch")
        subprocess.run(["e2fsck", "-fn", str(disk)], check=True, timeout=30, capture_output=True)
        print("M429 multi-block release, bitmap, counters and filesystem check passed")
        if args.writeback_only:
            return
        with image.open("r+b") as stream:
            stream.seek(parent_field)
            stream.write(struct.pack("<I", 2))  # should point at /lost+found
        boot(image, "wrong-parent", mount_error=5)

    with tempfile.TemporaryDirectory(prefix="assembly-ext4-") as work:
        image = prepare_nvme_image(Path(work))
        tail = multiblock_root(image)
        boot(image, "multiblock")
        # Absorb the next block's first record into this block's deleted tail.
        # A validator using only the total size would still find /hello.txt.
        with image.open("r+b") as stream:
            stream.seek(tail + 4)
            stream.write(struct.pack("<H", 12 + 240))
        boot(image, "cross-block", rejected_stage=0xE406)

    with tempfile.TemporaryDirectory(prefix="assembly-ext4-") as work:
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
