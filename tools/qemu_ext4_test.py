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
        # The root-only demand mount retains the root and bootstrap file
        # row. The subdirectory raises lost+found's link count, activating the
        # CPL3 nested-link/fd-stat/SEEK_END probe, which must discover rows on demand.
        boot(image, "nested", inodes=2)
        # Inspect the QEMU-owned disk copy, not the original fixture. The
        # CPL3 appends two initialized blocks beyond a hole, then truncates to zero.
        disk = nvme_image_path(BUILD / "ext4-test" / "nested")
        result = subprocess.run(
            ["debugfs", "-R", "cat /lost+found/nested/payload", str(disk)],
            check=True, capture_output=True, timeout=15,
        )
        expected = b""
        if result.stdout != expected:
            raise RuntimeError("nested mapped-file disk readback differs from expected bytes")
        path = "/lost+found/nested/payload"
        def mapping(volume, logical):
            result = subprocess.run(
                ["debugfs", "-R", f"bmap {path} {logical}", str(volume)],
                check=True, capture_output=True, timeout=15,
            )
            return int(result.stdout)
        old_blocks = [mapping(image, i) for i in range(3)]
        if not all(old_blocks) or any(mapping(disk, i) for i in range(6)):
            raise RuntimeError("zero-length inode must have no mapped blocks")
        def free_blocks(volume):
            with volume.open("rb") as stream:
                stream.seek(1024 + 12)
                return struct.unpack("<I", stream.read(4))[0]
        if free_blocks(disk) != free_blocks(image) + len(old_blocks):
            raise RuntimeError("all original and appended blocks must return to the free count")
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
        if len(released) != 2 or any(allocated(disk, b) for b in released + old_blocks):
            raise RuntimeError("incorrect released allocation bitmap bits")
        with disk.open("rb") as stream:
            # Freed data is not wiped: verify both appended blocks were initialized.
            for block, contents in ((released[0], b"\0" * (BLOCK_SIZE - 2) + b"XY"),
                                    (released[1], b"12" + b"\0" * (BLOCK_SIZE - 2))):
                stream.seek(block * BLOCK_SIZE)
                if stream.read(BLOCK_SIZE) != contents:
                    raise RuntimeError("allocated block initialization or shrink tail mismatch")
        subprocess.run(["e2fsck", "-fn", str(disk)], check=True, timeout=30, capture_output=True)
        print("M430 zero-length sparse release, bitmap, counters and filesystem check passed")

        # Append, shrink and collapse an existing single-child external leaf.
        indexed = image.with_name("indexed-payload.img")
        indexed.write_bytes(image.read_bytes())
        subprocess.run(["debugfs", "-w", str(indexed)],
                       input=f"extent_open {path}\nroot\nsplit\nextent_close\nquit\n",
                       text=True, check=True, capture_output=True, timeout=15)
        subprocess.run(["e2fsck", "-fn", str(indexed)], check=True, timeout=30, capture_output=True)
        def inode_info(volume):
            stat = subprocess.run(["debugfs", "-R", f"stat {path}", str(volume)],
                                  text=True, check=True, capture_output=True, timeout=15)
            ino = int(stat.stdout.split()[1])
            data = volume.read_bytes()
            inode_size, = struct.unpack_from("<H", data, 1024 + 0x58)
            table, = struct.unpack_from("<I", data, BLOCK_SIZE + 8)
            pos = table * BLOCK_SIZE + (ino - 1) * inode_size
            sectors, = struct.unpack_from("<I", data, pos + 0x1c)
            magic, count, _, depth = struct.unpack_from("<HHHH", data, pos + 0x28)
            if (magic, count, depth) == (0xF30A, 0, 0):
                return 0, sectors, data[pos + 0x28:pos + 0x28 + 60]
            key, lo, hi = struct.unpack_from("<IIH", data, pos + 0x28 + 12)
            if (magic, count, depth, key, hi) != (0xF30A, 1, 1, 0, 0) or not lo:
                raise RuntimeError("expected a single-child depth-one payload")
            return lo, sectors, data[pos + 0x28:pos + 0x28 + 60]
        leaf, sectors, root = inode_info(indexed)
        if sectors != 32 or not allocated(indexed, leaf):
            raise RuntimeError("indexed fixture must have three data blocks and one leaf")
        # Every indexed-payload derivative starts from the same demand-mounted
        # root: the initial mount marker counts root + /hello.txt only. The
        # nested directory/file/symlink rows are discovered during CPL3 walks.
        boot(indexed, "indexed-payload", inodes=2)
        indexed_disk = nvme_image_path(BUILD / "ext4-test" / "indexed-payload")
        empty_root = struct.pack("<HHHHI", 0xF30A, 0, 4, 0, 0) + bytes(48)
        if inode_info(indexed_disk) != (0, 0, empty_root):
            raise RuntimeError("collapsed inode must have an empty inline root and zero sectors")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(indexed_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout or any(mapping(indexed_disk, i) for i in range(6)):
            raise RuntimeError("collapsed inode must have zero bytes and no data mappings")
        original_indexed = indexed.read_bytes()
        bitmap_indexed, = struct.unpack_from("<I", original_indexed, BLOCK_SIZE)
        new_blocks = [b for b in range(2, total)
                      if not original_indexed[bitmap_indexed * BLOCK_SIZE + b // 8]
                      & (1 << (b % 8))][:2]
        if (len(new_blocks) != 2 or len(set(new_blocks + old_blocks + [leaf])) != 6
                or any(allocated(indexed_disk, b) for b in new_blocks + old_blocks + [leaf])
                or free_blocks(indexed_disk) != free_blocks(indexed) + 4):
            raise RuntimeError("collapsed leaf and data must all return to the free count")
        with indexed_disk.open("rb") as stream:
            for block, contents in ((new_blocks[0], b"\0" * (BLOCK_SIZE - 2) + b"XY"),
                                    (new_blocks[1], b"12" + b"\0" * (BLOCK_SIZE - 2)),
                                    (old_blocks[1], b"B" + b"\0" * (BLOCK_SIZE - 1))):
                stream.seek(block * BLOCK_SIZE)
                if stream.read(BLOCK_SIZE) != contents:
                    raise RuntimeError("indexed append initialization or retained tail mismatch")
        subprocess.run(["e2fsck", "-fn", str(indexed_disk)], check=True, timeout=30, capture_output=True)
        print("M433 indexed append, tail release and empty-leaf collapse, bitmap, counters and filesystem check passed")
        # M434: split the original data runs between two authenticated depth-one
        # leaves. Build the small fixture directly to force the topology rather
        # than relying on an allocator or debugfs split heuristic.
        multi = image.with_name("multi-child-payload.img")
        data = bytearray(indexed.read_bytes())
        sb, gd = 1024, BLOCK_SIZE
        stat = subprocess.run(["debugfs", "-R", f"stat {path}", str(indexed)],
                              text=True, check=True, capture_output=True, timeout=15)
        ino = int(stat.stdout.split()[1])
        inode_size, = struct.unpack_from("<H", data, sb + 0x58)
        table, = struct.unpack_from("<I", data, gd + 8)
        pos = table * BLOCK_SIZE + (ino - 1) * inode_size
        generation, = struct.unpack_from("<I", data, pos + 0x64)

        def crc32c(seed, payload):
            for byte in payload:
                seed ^= byte
                for _ in range(8):
                    seed = (seed >> 1) ^ (0x82F63B78 if seed & 1 else 0)
            return seed

        incompat, = struct.unpack_from("<I", data, sb + 0x60)
        seed = (struct.unpack_from("<I", data, sb + 0x270)[0]
                if incompat & 0x2000 else crc32c(0xFFFFFFFF, data[sb + 0x68:sb + 0x78]))
        inode_seed = crc32c(seed, struct.pack("<II", ino, generation))
        second = new_blocks[0]
        if allocated(indexed, second):
            raise RuntimeError("second fixture leaf must start free")
        def make_leaf(block, logical_blocks):
            payload = bytearray(BLOCK_SIZE)
            runs = []
            for logical, physical in logical_blocks:
                if (runs and runs[-1][0] + runs[-1][1] == logical
                        and runs[-1][2] + runs[-1][1] == physical):
                    start, length, physical_start = runs[-1]
                    runs[-1] = (start, length + 1, physical_start)
                else:
                    runs.append((logical, 1, physical))
            struct.pack_into("<HHHHI", payload, 0, 0xF30A, len(runs), 340, 0, 0)
            for i, (logical, length, physical) in enumerate(runs):
                struct.pack_into("<IHHI", payload, 12 + i * 12, logical, length, 0, physical)
            struct.pack_into("<I", payload, 4092, crc32c(inode_seed, payload[:4092]))
            data[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = payload

        make_leaf(leaf, [(0, old_blocks[0])])
        make_leaf(second, list(enumerate(old_blocks[1:], 1)))
        struct.pack_into("<H", data, pos + 0x28 + 2, 2)
        struct.pack_into("<IIHH", data, pos + 0x28 + 24, 1, second, 0, 0)
        struct.pack_into("<I", data, pos + 0x1c, 40)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        bitmap_start = bitmap_indexed * BLOCK_SIZE
        data[bitmap_start + second // 8] |= 1 << (second % 8)
        group_blocks, = struct.unpack_from("<I", data, sb + 0x20)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 1)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(indexed) - 1)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        multi.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(multi)], check=True, timeout=30, capture_output=True)
        boot(multi, "multi-child-payload", inodes=2)
        multi_disk = nvme_image_path(BUILD / "ext4-test" / "multi-child-payload")
        final = multi_disk.read_bytes()
        retained_root = bytearray(data[pos + 0x28:pos + 0x28 + 60])
        struct.pack_into("<H", retained_root, 2, 1)
        retained_root[24:36] = bytes(12)
        if (final[pos + 0x28:pos + 0x28 + 60] != retained_root
                or final[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE] != data[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE]
                or struct.unpack_from("<I", final, pos + 0x1c)[0] != 16):
            raise RuntimeError("rightmost child removal changed retained root/leaf or sector accounting")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(multi_disk)],
                                check=True, capture_output=True, timeout=15)
        expected = b"A" * BLOCK_SIZE
        if result.stdout != expected:
            raise RuntimeError("rightmost child removal data mismatch")
        added = [b for b in range(2, total)
                 if not data[bitmap_start + b // 8] & (1 << (b % 8))][:2]
        if (mapping(multi_disk, 0) != old_blocks[0]
                or any(mapping(multi_disk, i) for i in range(1, 6))
                or len(added) != 2
                or len(set(added + old_blocks + [leaf, second])) != 7
                or any(allocated(multi_disk, b) for b in added + old_blocks[1:] + [second])
                or not all(allocated(multi_disk, b) for b in [old_blocks[0], leaf])
                or free_blocks(multi_disk) != free_blocks(multi) + 3):
            raise RuntimeError("rightmost child removal mapping or allocation metadata mismatch")
        # The freed rightmost leaf still contains its last durable nonempty
        # state: M435 shrink happened before M436 unlinked the child.
        right = final[second * BLOCK_SIZE:(second + 1) * BLOCK_SIZE]
        if (struct.unpack_from("<HHHH", right) != (0xF30A, 1, 340, 0)
                or struct.unpack_from("<IHHI", right, 12) != (1, 1, 0, old_blocks[1])
                or struct.unpack_from("<I", right, 4092)[0] != crc32c(inode_seed, right[:4092])):
            raise RuntimeError("released leaf did not preserve its last durable checksum")
        with multi_disk.open("rb") as stream:
            for block, contents in ((added[0], b"\0" * (BLOCK_SIZE - 2) + b"XY"),
                                    (added[1], b"12" + b"\0" * (BLOCK_SIZE - 2)),
                                    (old_blocks[1], b"BB" + b"\0" * (BLOCK_SIZE - 2))):
                stream.seek(block * BLOCK_SIZE)
                if stream.read(BLOCK_SIZE) != contents:
                    raise RuntimeError("multi-child append initialization or retained tail mismatch")
        subprocess.run(["e2fsck", "-fn", str(multi_disk)], check=True, timeout=30, capture_output=True)
        print("M436 rightmost child removal after append and shrink, preserved sibling, bitmap, counters and filesystem check passed")
        # M437: add a third checksummed child, then truncate every leaf
        # in one sync after the same two-block sparse append.
        triple = image.with_name("three-child-payload.img")
        third = new_blocks[1]
        make_leaf(second, [(1, old_blocks[1])])
        make_leaf(third, [(2, old_blocks[2])])
        struct.pack_into("<H", data, pos + 0x28 + 2, 3)
        struct.pack_into("<IIHH", data, pos + 0x28 + 36, 2, third, 0, 0)
        struct.pack_into("<I", data, pos + 0x1c, 48)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        data[bitmap_start + third // 8] |= 1 << (third % 8)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 1)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(multi) - 1)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        triple.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(triple)], check=True, timeout=30, capture_output=True)
        boot(triple, "three-child-payload", inodes=2)
        triple_disk = nvme_image_path(BUILD / "ext4-test" / "three-child-payload")
        appended = [b for b in range(2, total)
                    if not data[bitmap_start + b // 8] & (1 << (b % 8))][:2]
        released = old_blocks + [leaf, second, third] + appended
        if (inode_info(triple_disk) != (0, 0, empty_root)
                or len(set(released)) != 8
                or any(allocated(triple_disk, b) for b in released)
                or free_blocks(triple_disk) != free_blocks(triple) + 6
                or any(mapping(triple_disk, i) for i in range(6))):
            raise RuntimeError("multi-leaf collapse mapping or allocation mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(triple_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout:
            raise RuntimeError("multi-leaf collapse retained file data")
        subprocess.run(["e2fsck", "-fn", str(triple_disk)], check=True, timeout=30, capture_output=True)
        print("M437 three-child single-sync collapse, bitmap, counters and filesystem check passed")
        # M438: force a full inline root during the sparse append. Relocate
        # one original data block so the first two free blocks are fragmented.
        promote = image.with_name("promote-inline-payload.img")
        data = bytearray(image.read_bytes())
        relocated = None
        for i, old in enumerate(old_blocks):
            for destination in free[:8]:
                candidates = sorted((set(free) - {destination}) | {old})
                if candidates[1] != candidates[0] + 1:
                    relocated = (i, old, destination, candidates[:3])
                    break
            if relocated:
                break
        if relocated is None:
            raise RuntimeError("could not construct a fragmented free pool")
        i, old, destination, (first_data, second_data, new_leaf) = relocated
        mapped = old_blocks.copy()
        mapped[i] = destination
        data[destination * BLOCK_SIZE:(destination + 1) * BLOCK_SIZE] = data[old * BLOCK_SIZE:(old + 1) * BLOCK_SIZE]
        data[bitmap_start + destination // 8] |= 1 << (destination % 8)
        data[bitmap_start + old // 8] &= ~(1 << (old % 8))
        data[pos + 0x28:pos + 0x28 + 60] = bytes(60)
        struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 3, 4, 0, 0)
        for logical, physical in enumerate(mapped):
            struct.pack_into("<IHHI", data, pos + 0x28 + 12 + logical * 12,
                             logical, 1, 0, physical)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        promote.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(promote)], check=True, timeout=30, capture_output=True)
        boot(promote, "promote-inline-payload", inodes=2)
        promoted_disk = nvme_image_path(BUILD / "ext4-test" / "promote-inline-payload")
        final = promoted_disk.read_bytes()
        # The probe sees 48 sectors after promotion, shrinks the indexed
        # leaf to two mappings, then collapses it. Inspect the last durable leaf.
        external = final[new_leaf * BLOCK_SIZE:(new_leaf + 1) * BLOCK_SIZE]
        if (inode_info(promoted_disk) != (0, 0, empty_root)
                or any(allocated(promoted_disk, b) for b in mapped + [first_data, second_data, new_leaf])
                or free_blocks(promoted_disk) != free_blocks(promote) + 3
                or struct.unpack_from("<HHHH", external) != (0xF30A, 2, 340, 0)
                or struct.unpack_from("<IHHI", external, 12) != (0, 1, 0, mapped[0])
                or struct.unpack_from("<IHHI", external, 24) != (1, 1, 0, mapped[1])
                or struct.unpack_from("<I", external, 4092)[0] != crc32c(inode_seed, external[:4092])
                or final[first_data * BLOCK_SIZE:(first_data + 1) * BLOCK_SIZE] != b"\0" * 4094 + b"XY"
                or final[second_data * BLOCK_SIZE:(second_data + 1) * BLOCK_SIZE] != b"12" + b"\0" * 4094):
            raise RuntimeError("inline promotion, checksum or release mismatch")
        subprocess.run(["e2fsck", "-fn", str(promoted_disk)], check=True, timeout=30, capture_output=True)
        print("M438 inline promotion, initialized data, leaf checksum, collapse and e2fsck passed")
        # M439: a 339-entry leaf becomes full during the first appended
        # block; the second must allocate a sibling. Use fragmented physical
        # mappings so adjacent logical blocks cannot coalesce.
        grow = image.with_name("full-external-payload.img")
        data = bytearray(indexed.read_bytes())
        available = [b for b in range(2, total)
                     if not data[bitmap_start + b // 8] & (1 << (b % 8))]
        # Reserve the second free block for file data, leaving a gap between
        # the first and second subsequent allocations. Keep the original
        # three allocations but reorder them so no run coalesces.
        mapped = [old_blocks[2], old_blocks[1], old_blocks[0], available[1]] + available[8:8 + 2 * 335:2]
        if len(mapped) != 339 or len(set(mapped)) != 339 or any(b == a + 1 for a, b in zip(mapped, mapped[1:])):
            raise RuntimeError("cannot build fragmented external leaf")
        for block in mapped:
            data[bitmap_start + block // 8] |= 1 << (block % 8)
            data[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = b"A" * BLOCK_SIZE
        make_leaf(leaf, list(enumerate(mapped)))
        struct.pack_into("<I", data, pos + 4, 339 * BLOCK_SIZE)
        struct.pack_into("<I", data, pos + 0x1c, 340 * 8)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 336)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(indexed) - 336)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        grow.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(grow)], check=True, timeout=30, capture_output=True)
        boot(grow, "full-external-payload", inodes=2)
        grown = nvme_image_path(BUILD / "ext4-test" / "full-external-payload")
        final = grown.read_bytes()
        allocated_now = [b for b in range(2, total)
                         if not data[bitmap_start + b // 8] & (1 << (b % 8))][:3]
        first_data, second_data, sibling = allocated_now
        root = final[pos + 0x28:pos + 0x28 + 60]
        first_leaf = final[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE]
        second_leaf = final[sibling * BLOCK_SIZE:(sibling + 1) * BLOCK_SIZE]
        if (struct.unpack_from("<HHHH", root) != (0xF30A, 2, 4, 1)
                or struct.unpack_from("<IIHH", root, 12) != (0, leaf, 0, 0)
                or struct.unpack_from("<IIHH", root, 24) != (340, sibling, 0, 0)
                or struct.unpack_from("<HHHH", first_leaf) != (0xF30A, 340, 340, 0)
                or struct.unpack_from("<IHHI", first_leaf, 12 + 339 * 12) != (339, 1, 0, first_data)
                or first_leaf[12:12 + 339 * 12] != data[leaf * BLOCK_SIZE + 12:leaf * BLOCK_SIZE + 12 + 339 * 12]
                or struct.unpack_from("<HHHH", second_leaf) != (0xF30A, 1, 340, 0)
                or struct.unpack_from("<IHHI", second_leaf, 12) != (340, 1, 0, second_data)
                or any(struct.unpack_from("<I", block, 4092)[0] != crc32c(inode_seed, block[:4092])
                       for block in (first_leaf, second_leaf))
                or struct.unpack_from("<I", final, pos + 0x1c)[0] != 343 * 8
                or free_blocks(grown) != free_blocks(grow) - 3
                or not all(allocated(grown, b) for b in allocated_now + mapped + [leaf])):
            raise RuntimeError("external leaf growth topology, checksum or allocation mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(grown)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (339 * BLOCK_SIZE) + bytes(4094) + b"XY12":
            raise RuntimeError("external leaf growth data mismatch")
        subprocess.run(["e2fsck", "-fn", str(grown)], check=True, timeout=30, capture_output=True)
        print("M439 external leaf growth, retained mappings, checksums, counts and e2fsck passed")
        # M440: fill all four inline indexes, keeping 339 runs in the
        # rightmost leaf. The same two-block append now needs a new parent.
        promote_root = image.with_name("full-indexed-root-payload.img")
        data = bytearray(grow.read_bytes())
        available = [b for b in range(2, total)
                     if not data[bitmap_start + b // 8] & (1 << (b % 8))]
        # Leave the first four free candidates for the two appended data
        # blocks, new sibling and parent; take the fixture blocks above them.
        extra = available[12:18:2]
        siblings = available[20:23]
        expanded = mapped + extra
        if len(extra) != 3 or len(siblings) != 3 or any(
                b == a + 1 for a, b in zip(expanded[3:], expanded[4:])):
            raise RuntimeError("cannot build full indexed root")
        for block in extra + siblings:
            data[bitmap_start + block // 8] |= 1 << (block % 8)
        for block in extra:
            data[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = b"A" * BLOCK_SIZE
        children = [(0, siblings[0]), (1, siblings[1]), (2, siblings[2]), (3, leaf)]
        for key, block in children[:3]:
            make_leaf(block, [(key, expanded[key])])
        make_leaf(leaf, list(enumerate(expanded[3:], 3)))
        struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 4, 4, 1, 0)
        for slot, (key, block) in enumerate(children):
            struct.pack_into("<IIHH", data, pos + 0x28 + 12 + slot * 12, key, block, 0, 0)
        struct.pack_into("<I", data, pos + 4, 342 * BLOCK_SIZE)
        struct.pack_into("<I", data, pos + 0x1c, 346 * 8)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 6)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(grow) - 6)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        promote_root.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(promote_root)], check=True, timeout=30, capture_output=True)
        boot(promote_root, "full-indexed-root-payload", inodes=2)
        promoted = nvme_image_path(BUILD / "ext4-test" / "full-indexed-root-payload")
        final = promoted.read_bytes()
        first_data, second_data, sibling, parent = available[:4]
        root = final[pos + 0x28:pos + 0x28 + 60]
        index = final[parent * BLOCK_SIZE:(parent + 1) * BLOCK_SIZE]
        previous = final[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE]
        new = final[sibling * BLOCK_SIZE:(sibling + 1) * BLOCK_SIZE]
        if (struct.unpack_from("<HHHH", root) != (0xF30A, 1, 4, 2)
                or struct.unpack_from("<IIHH", root, 12) != (0, parent, 0, 0)
                or struct.unpack_from("<HHHH", index) != (0xF30A, 5, 340, 1)
                or [struct.unpack_from("<IIHH", index, 12 + 12 * i) for i in range(5)]
                != [(key, block, 0, 0) for key, block in children + [(343, sibling)]]
                or struct.unpack_from("<HHHH", previous) != (0xF30A, 340, 340, 0)
                or struct.unpack_from("<IHHI", previous, 12 + 339 * 12) != (342, 1, 0, first_data)
                or struct.unpack_from("<HHHH", new) != (0xF30A, 1, 340, 0)
                or struct.unpack_from("<IHHI", new, 12) != (343, 1, 0, second_data)
                or any(struct.unpack_from("<I", block, 4092)[0] != crc32c(inode_seed, block[:4092])
                       for block in (index, previous, new))
                or any(final[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE] != data[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
                       for b in siblings)
                or struct.unpack_from("<I", final, pos + 0x1c)[0] != 350 * 8
                or free_blocks(promoted) != free_blocks(promote_root) - 4
                or not all(allocated(promoted, b) for b in expanded + siblings + [leaf] + available[:4])):
            raise RuntimeError("indexed root promotion topology, checksum or allocation mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(promoted)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (342 * BLOCK_SIZE) + bytes(4094) + b"XY12":
            raise RuntimeError("indexed root promotion data mismatch")
        subprocess.run(["e2fsck", "-fn", str(promoted)], check=True, timeout=30, capture_output=True)
        print("M440 indexed root promotion, preserved children, checksums, counts and e2fsck passed")
        # M441: use the promoted payload's durable tree and allocation
        # state, but retain the pristine hello inode/data for the boot probe.
        depth_two = image.with_name("depth-two-append-payload.img")
        fixture = bytearray(promote_root.read_bytes())
        fixture[:2 * BLOCK_SIZE] = final[:2 * BLOCK_SIZE]
        fixture[bitmap_start:bitmap_start + BLOCK_SIZE] = final[bitmap_start:bitmap_start + BLOCK_SIZE]
        fixture[pos:pos + inode_size] = final[pos:pos + inode_size]
        for block in [leaf, sibling, parent, first_data, second_data]:
            fixture[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = final[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE]
        depth_two.write_bytes(fixture)
        subprocess.run(["e2fsck", "-fn", str(depth_two)], check=True, timeout=30, capture_output=True)
        boot(depth_two, "depth-two-append-payload", inodes=2)
        appended_disk = nvme_image_path(BUILD / "ext4-test" / "depth-two-append-payload")
        appended_final = appended_disk.read_bytes()
        appended_block = next(b for b in range(2, total)
                              if not fixture[bitmap_start + b // 8] & (1 << (b % 8)))
        rightmost = appended_final[sibling * BLOCK_SIZE:(sibling + 1) * BLOCK_SIZE]
        # The old file ends two bytes into logical block 343; the probe
        # appends four bytes at logical block 344's start.
        if (appended_final[pos + 0x28:pos + 0x28 + 60] != root
                or appended_final[parent * BLOCK_SIZE:(parent + 1) * BLOCK_SIZE] != index
                or any(appended_final[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE] != fixture[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
                       for _, b in children)
                or struct.unpack_from("<I", rightmost, 4092)[0] != crc32c(inode_seed, rightmost[:4092])
                or mapping(appended_disk, 343) != second_data
                or mapping(appended_disk, 344) != appended_block
                or struct.unpack_from("<I", appended_final, pos + 0x1c)[0] != 351 * 8
                or free_blocks(appended_disk) != free_blocks(depth_two) - 1
                or not allocated(appended_disk, appended_block)):
            raise RuntimeError("depth-two append changed indexes or allocation incorrectly")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(appended_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (342 * BLOCK_SIZE) + bytes(4094) + b"XY12" + bytes(4094) + b"XY12":
            raise RuntimeError("depth-two append data mismatch")
        subprocess.run(["e2fsck", "-fn", str(appended_disk)], check=True, timeout=30, capture_output=True)
        print("M441 existing depth-two append, unchanged indexes, checksum, counts and e2fsck passed")
        # M442: make an existing depth-two parent with five children and
        # 339 runs in its last leaf, leaving the first three free candidates
        # fragmented for the two data blocks and new sixth leaf.
        growth = image.with_name("depth-two-growth-payload.img")
        data = bytearray(promote_root.read_bytes())
        pool = [b for b in range(2, total)
                if not data[bitmap_start + b // 8] & (1 << (b % 8))]
        parent_block, extra_leaf, extra_data = pool[8:11]
        expanded_growth = expanded + [extra_data]
        if any(b == a + 1 for a, b in zip(expanded_growth[4:], expanded_growth[5:])):
            raise RuntimeError("cannot construct fragmented rightmost depth-two leaf")
        for block in (parent_block, extra_leaf, extra_data):
            data[bitmap_start + block // 8] |= 1 << (block % 8)
        data[extra_data * BLOCK_SIZE:(extra_data + 1) * BLOCK_SIZE] = b"A" * BLOCK_SIZE
        growth_children = children[:3] + [(3, extra_leaf), (4, leaf)]
        make_leaf(extra_leaf, [(3, expanded_growth[3])])
        make_leaf(leaf, list(enumerate(expanded_growth[4:], 4)))
        parent_bytes = bytearray(BLOCK_SIZE)
        struct.pack_into("<HHHHI", parent_bytes, 0, 0xF30A, 5, 340, 1, 0)
        for slot, (key, block) in enumerate(growth_children):
            struct.pack_into("<IIHH", parent_bytes, 12 + slot * 12, key, block, 0, 0)
        struct.pack_into("<I", parent_bytes, 4092, crc32c(inode_seed, parent_bytes[:4092]))
        data[parent_block * BLOCK_SIZE:(parent_block + 1) * BLOCK_SIZE] = parent_bytes
        data[pos + 0x28:pos + 0x28 + 60] = bytes(60)
        struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 1, 4, 2, 0)
        struct.pack_into("<IIHH", data, pos + 0x28 + 12, 0, parent_block, 0, 0)
        struct.pack_into("<I", data, pos + 4, 343 * BLOCK_SIZE)
        struct.pack_into("<I", data, pos + 0x1c, 349 * 8)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 3)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(promote_root) - 3)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        growth.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(growth)], check=True, timeout=30, capture_output=True)
        boot(growth, "depth-two-growth-payload", inodes=2)
        growth_disk = nvme_image_path(BUILD / "ext4-test" / "depth-two-growth-payload")
        durable = growth_disk.read_bytes()
        data1, data2, leaf6 = pool[:3]
        parent_after = durable[parent_block * BLOCK_SIZE:(parent_block + 1) * BLOCK_SIZE]
        prior = durable[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE]
        newest = durable[leaf6 * BLOCK_SIZE:(leaf6 + 1) * BLOCK_SIZE]
        if (durable[pos + 0x28:pos + 0x28 + 60] != data[pos + 0x28:pos + 0x28 + 60]
                or struct.unpack_from("<HHHH", parent_after) != (0xF30A, 6, 340, 1)
                or [struct.unpack_from("<IIHH", parent_after, 12 + 12 * i) for i in range(6)]
                != [(key, block, 0, 0) for key, block in growth_children + [(344, leaf6)]]
                or struct.unpack_from("<HHHH", prior) != (0xF30A, 340, 340, 0)
                or struct.unpack_from("<IHHI", prior, 12 + 339 * 12) != (343, 1, 0, data1)
                or prior[12:12 + 339 * 12] != data[leaf * BLOCK_SIZE + 12:leaf * BLOCK_SIZE + 12 + 339 * 12]
                or struct.unpack_from("<HHHH", newest) != (0xF30A, 1, 340, 0)
                or struct.unpack_from("<IHHI", newest, 12) != (344, 1, 0, data2)
                or any(struct.unpack_from("<I", block, 4092)[0] != crc32c(inode_seed, block[:4092])
                       for block in (parent_after, prior, newest))
                or any(durable[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE] != data[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
                       for _, b in growth_children[:-1])
                or struct.unpack_from("<I", durable, pos + 0x1c)[0] != 352 * 8
                or free_blocks(growth_disk) != free_blocks(growth) - 3
                or not all(allocated(growth_disk, b) for b in pool[:3] + [parent_block])):
            raise RuntimeError("depth-two leaf growth topology, checksum or allocation mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(growth_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (343 * BLOCK_SIZE) + bytes(4094) + b"XY12":
            raise RuntimeError("depth-two leaf growth data mismatch")
        subprocess.run(["e2fsck", "-fn", str(growth_disk)], check=True, timeout=30, capture_output=True)
        print("M442 depth-two leaf growth, retained parent, six children, checksums, counts and e2fsck passed")
        # M443: use the two- and three-leaf fixtures with a new external
        # parent. The existing probe fully truncates the two-child case;
        # the three-child case shrinks across leaves to one retained block.
        for source, count in ((multi, 2), (triple, 3)):
            release_image = image.with_name(f"depth-two-release-{count}.img")
            data = bytearray(source.read_bytes())
            pool = [b for b in range(2, total)
                    if not data[bitmap_start + b // 8] & (1 << (b % 8))]
            parent_block = pool[0]
            original_root = data[pos + 0x28:pos + 0x28 + 60]
            original_children = [struct.unpack_from("<IIHH", original_root, 12 + i * 12)
                                 for i in range(count)]
            child_blocks = [child[1] for child in original_children]
            parent_bytes = bytearray(BLOCK_SIZE)
            struct.pack_into("<HHHHI", parent_bytes, 0, 0xF30A, count, 340, 1, 0)
            parent_bytes[12:12 + 12 * count] = original_root[12:12 + 12 * count]
            struct.pack_into("<I", parent_bytes, 4092, crc32c(inode_seed, parent_bytes[:4092]))
            data[parent_block * BLOCK_SIZE:(parent_block + 1) * BLOCK_SIZE] = parent_bytes
            data[bitmap_start + parent_block // 8] |= 1 << (parent_block % 8)
            data[pos + 0x28:pos + 0x28 + 60] = bytes(60)
            struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 1, 4, 2, 0)
            struct.pack_into("<IIHH", data, pos + 0x28 + 12, 0, parent_block, 0, 0)
            struct.pack_into("<I", data, pos + 0x1c, 8 * (4 + count))
            struct.pack_into("<H", data, pos + 0x7c, 0)
            struct.pack_into("<H", data, pos + 0x82, 0)
            checksum = crc32c(inode_seed, data[pos:pos + inode_size])
            struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
            struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
            checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
            struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
            struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
            struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 1)
            struct.pack_into("<H", data, gd + 0x1e, 0)
            checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
            struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
            struct.pack_into("<I", data, sb + 0x0c, free_blocks(source) - 1)
            struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
            release_image.write_bytes(data)
            subprocess.run(["e2fsck", "-fn", str(release_image)], check=True, timeout=30, capture_output=True)
            boot(release_image, f"depth-two-release-{count}", inodes=2)
            released_disk = nvme_image_path(BUILD / "ext4-test" / f"depth-two-release-{count}")
            durable = released_disk.read_bytes()
            if count == 2:
                retained = []
                freed = old_blocks + child_blocks + [parent_block] + pool[1:3]
                if inode_info(released_disk) != (0, 0, empty_root):
                    raise RuntimeError("depth-two full collapse did not produce empty root")
            else:
                retained = [old_blocks[0], child_blocks[0], parent_block]
                freed = old_blocks[1:] + child_blocks[1:] + pool[1:3]
                surviving_parent = durable[parent_block * BLOCK_SIZE:(parent_block + 1) * BLOCK_SIZE]
                if (durable[pos + 0x28:pos + 0x28 + 60] != data[pos + 0x28:pos + 0x28 + 60]
                        or struct.unpack_from("<HHHH", surviving_parent) != (0xF30A, 1, 340, 1)
                        or struct.unpack_from("<IIHH", surviving_parent, 12) != original_children[0]
                        or any(surviving_parent[24:48])
                        or struct.unpack_from("<I", surviving_parent, 4092)[0] != crc32c(inode_seed, surviving_parent[:4092])
                        or durable[child_blocks[0] * BLOCK_SIZE:(child_blocks[0] + 1) * BLOCK_SIZE]
                        != data[child_blocks[0] * BLOCK_SIZE:(child_blocks[0] + 1) * BLOCK_SIZE]
                        or struct.unpack_from("<I", durable, pos + 0x1c)[0] != 24):
                    raise RuntimeError("depth-two partial collapse changed retained mappings")
            if (any(allocated(released_disk, b) for b in freed)
                    or not all(allocated(released_disk, b) for b in retained)
                    or free_blocks(released_disk) != free_blocks(release_image) + 4 + count - len(retained)
                    or any(mapping(released_disk, i) for i in range(bool(retained), 6))):
                raise RuntimeError("depth-two release mapping or allocation mismatch")
            result = subprocess.run(["debugfs", "-R", f"cat {path}", str(released_disk)],
                                    check=True, capture_output=True, timeout=15)
            if result.stdout != (b"A" * BLOCK_SIZE if retained else b""):
                raise RuntimeError("depth-two release retained data mismatch")
            subprocess.run(["e2fsck", "-fn", str(released_disk)], check=True, timeout=30, capture_output=True)
        print("M443 depth-two tail release, retained parent, full collapse, counts and e2fsck passed")
        # M444: split the five-child depth-two fixture into two parents,
        # leaving the rightmost leaf with space for the usual append.
        multi_parent = image.with_name("multiple-parent-append-payload.img")
        data = bytearray(depth_two.read_bytes())
        first_parent = next(b for b in range(2, total)
                            if not data[bitmap_start + b // 8] & (1 << (b % 8)))
        data[bitmap_start + first_parent // 8] |= 1 << (first_parent % 8)
        parent_entries = [struct.unpack_from("<IIHH", index, 12 + i * 12) for i in range(5)]
        for block, entries in ((first_parent, parent_entries[:2]), (parent, parent_entries[2:])):
            payload = bytearray(BLOCK_SIZE)
            struct.pack_into("<HHHHI", payload, 0, 0xF30A, len(entries), 340, 1, 0)
            for slot, entry in enumerate(entries):
                struct.pack_into("<IIHH", payload, 12 + slot * 12, *entry)
            struct.pack_into("<I", payload, 4092, crc32c(inode_seed, payload[:4092]))
            data[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = payload
        struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 2, 4, 2, 0)
        struct.pack_into("<IIHH", data, pos + 0x28 + 12, 0, first_parent, 0, 0)
        struct.pack_into("<IIHH", data, pos + 0x28 + 24, parent_entries[2][0], parent, 0, 0)
        struct.pack_into("<I", data, pos + 0x1c, 351 * 8)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 1)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(depth_two) - 1)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        multi_parent.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(multi_parent)], check=True, timeout=30, capture_output=True)
        boot(multi_parent, "multiple-parent-append-payload", inodes=2)
        multi_parent_disk = nvme_image_path(BUILD / "ext4-test" / "multiple-parent-append-payload")
        durable = multi_parent_disk.read_bytes()
        new_data = next(b for b in range(2, total)
                        if not data[bitmap_start + b // 8] & (1 << (b % 8)))
        final_leaf = durable[sibling * BLOCK_SIZE:(sibling + 1) * BLOCK_SIZE]
        if (durable[pos + 0x28:pos + 0x28 + 60] != data[pos + 0x28:pos + 0x28 + 60]
                or any(durable[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE] != data[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
                       for b in [first_parent, parent] + [entry[1] for entry in parent_entries[:-1]])
                or struct.unpack_from("<I", final_leaf, 4092)[0] != crc32c(inode_seed, final_leaf[:4092])
                or mapping(multi_parent_disk, 343) != second_data
                or mapping(multi_parent_disk, 344) != new_data
                or struct.unpack_from("<I", durable, pos + 0x1c)[0] != 352 * 8
                or free_blocks(multi_parent_disk) != free_blocks(multi_parent) - 1
                or not all(allocated(multi_parent_disk, b) for b in [new_data, parent, first_parent])):
            raise RuntimeError("multiple-parent append metadata mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(multi_parent_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (342 * BLOCK_SIZE) + bytes(4094) + b"XY12" + bytes(4094) + b"XY12":
            raise RuntimeError("multiple-parent append data mismatch")
        subprocess.run(["e2fsck", "-fn", str(multi_parent_disk)], check=True, timeout=30, capture_output=True)
        print("M444 multiple-parent append, unchanged indexes, checksums, counts and e2fsck passed")
        # M445: split the original M442 growth fixture into two parents,
        # preserving the fragmented first three free candidates.
        multi_growth = image.with_name("multiple-parent-growth-payload.img")
        data = bytearray(growth.read_bytes())
        pool = [b for b in range(2, total)
                if not data[bitmap_start + b // 8] & (1 << (b % 8))]
        first_parent = pool[8]
        last_parent = struct.unpack_from("<I", data, pos + 0x28 + 16)[0]
        data[bitmap_start + first_parent // 8] |= 1 << (first_parent % 8)
        for block, entries in ((first_parent, growth_children[:2]), (last_parent, growth_children[2:])):
            parent_bytes = bytearray(BLOCK_SIZE)
            struct.pack_into("<HHHHI", parent_bytes, 0, 0xF30A, len(entries), 340, 1, 0)
            for slot, (key, child) in enumerate(entries):
                struct.pack_into("<IIHH", parent_bytes, 12 + slot * 12, key, child, 0, 0)
            struct.pack_into("<I", parent_bytes, 4092, crc32c(inode_seed, parent_bytes[:4092]))
            data[block * BLOCK_SIZE:(block + 1) * BLOCK_SIZE] = parent_bytes
        struct.pack_into("<HHHHI", data, pos + 0x28, 0xF30A, 2, 4, 2, 0)
        struct.pack_into("<IIHH", data, pos + 0x28 + 12, 0, first_parent, 0, 0)
        struct.pack_into("<IIHH", data, pos + 0x28 + 24, 2, last_parent, 0, 0)
        struct.pack_into("<I", data, pos + 0x1c, 350 * 8)
        struct.pack_into("<H", data, pos + 0x7c, 0)
        struct.pack_into("<H", data, pos + 0x82, 0)
        checksum = crc32c(inode_seed, data[pos:pos + inode_size])
        struct.pack_into("<H", data, pos + 0x7c, checksum & 0xffff)
        struct.pack_into("<H", data, pos + 0x82, checksum >> 16)
        checksum = crc32c(seed, data[bitmap_start:bitmap_start + group_blocks // 8])
        struct.pack_into("<H", data, gd + 0x18, checksum & 0xffff)
        struct.pack_into("<H", data, gd + 0x38, checksum >> 16)
        struct.pack_into("<H", data, gd + 0x0c, struct.unpack_from("<H", data, gd + 0x0c)[0] - 1)
        struct.pack_into("<H", data, gd + 0x1e, 0)
        checksum = crc32c(crc32c(seed, bytes(4)), data[gd:gd + 64])
        struct.pack_into("<H", data, gd + 0x1e, checksum & 0xffff)
        struct.pack_into("<I", data, sb + 0x0c, free_blocks(growth) - 1)
        struct.pack_into("<I", data, sb + 0x3fc, crc32c(0xFFFFFFFF, data[sb:sb + 0x3fc]))
        multi_growth.write_bytes(data)
        subprocess.run(["e2fsck", "-fn", str(multi_growth)], check=True, timeout=30, capture_output=True)
        boot(multi_growth, "multiple-parent-growth-payload", inodes=2)
        multi_growth_disk = nvme_image_path(BUILD / "ext4-test" / "multiple-parent-growth-payload")
        durable = multi_growth_disk.read_bytes()
        data1, data2, leaf6 = pool[:3]
        parent_after = durable[last_parent * BLOCK_SIZE:(last_parent + 1) * BLOCK_SIZE]
        prior = durable[leaf * BLOCK_SIZE:(leaf + 1) * BLOCK_SIZE]
        newest = durable[leaf6 * BLOCK_SIZE:(leaf6 + 1) * BLOCK_SIZE]
        if (durable[pos + 0x28:pos + 0x28 + 60] != data[pos + 0x28:pos + 0x28 + 60]
                or struct.unpack_from("<HHHH", parent_after) != (0xF30A, 4, 340, 1)
                or [struct.unpack_from("<IIHH", parent_after, 12 + 12 * i) for i in range(4)]
                != [(key, block, 0, 0) for key, block in growth_children[2:] + [(344, leaf6)]]
                or struct.unpack_from("<HHHH", prior) != (0xF30A, 340, 340, 0)
                or struct.unpack_from("<IHHI", prior, 12 + 339 * 12) != (343, 1, 0, data1)
                or prior[12:12 + 339 * 12] != data[leaf * BLOCK_SIZE + 12:leaf * BLOCK_SIZE + 12 + 339 * 12]
                or struct.unpack_from("<HHHH", newest) != (0xF30A, 1, 340, 0)
                or struct.unpack_from("<IHHI", newest, 12) != (344, 1, 0, data2)
                or any(struct.unpack_from("<I", block, 4092)[0] != crc32c(inode_seed, block[:4092])
                       for block in (parent_after, prior, newest))
                or any(durable[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE] != data[b * BLOCK_SIZE:(b + 1) * BLOCK_SIZE]
                       for b in [first_parent] + [b for _, b in growth_children[:-1]])
                or struct.unpack_from("<I", durable, pos + 0x1c)[0] != 353 * 8
                or free_blocks(multi_growth_disk) != free_blocks(multi_growth) - 3
                or not all(allocated(multi_growth_disk, b) for b in pool[:3] + [first_parent, last_parent])):
            raise RuntimeError("multiple-parent leaf growth metadata mismatch")
        result = subprocess.run(["debugfs", "-R", f"cat {path}", str(multi_growth_disk)],
                                check=True, capture_output=True, timeout=15)
        if result.stdout != b"A" * (343 * BLOCK_SIZE) + bytes(4094) + b"XY12":
            raise RuntimeError("multiple-parent leaf growth data mismatch")
        subprocess.run(["e2fsck", "-fn", str(multi_growth_disk)], check=True, timeout=30, capture_output=True)
        print("M445 multiple-parent leaf growth, preserved earlier indexes, checksums, counts and e2fsck passed")
        # More original regular files than the fixed row table can hold.
        # The M501 demand mount must still reach READY with only the root
        # and bootstrap hello row; all other metadata stays undiscovered.
        with tempfile.TemporaryDirectory(prefix="assembly-ext4-sparse-") as large:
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
