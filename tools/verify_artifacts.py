#!/usr/bin/env python3
"""Validate generated UEFI and kernel artifacts after a full NASM build."""
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
ESP = ROOT / "build" / "esp"
EFI_PATH = ESP / "EFI" / "BOOT" / "BOOTX64.EFI"
KERNEL_PATH = ESP / "EFI" / "PROJECT" / "KERNEL.BIN"
MAX_KERNEL_BYTES = 4 * 1024 * 1024
KERNEL_MAGIC = 0x314E52454B534150


def fail(message: str) -> None:
    raise SystemExit(f"Artifact validation failed: {message}")


def main() -> None:
    if not EFI_PATH.is_file() or not KERNEL_PATH.is_file():
        fail("expected EFI and kernel outputs are missing")

    pe = EFI_PATH.read_bytes()
    if len(pe) < 0x100 or pe[:2] != b"MZ":
        fail("bootloader is not a valid DOS/PE image")
    pe_offset = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe_offset + 24 + 70 > len(pe) or pe[pe_offset:pe_offset + 4] != b"PE\0\0":
        fail("PE signature or optional header is missing")
    machine = struct.unpack_from("<H", pe, pe_offset + 4)[0]
    optional_magic = struct.unpack_from("<H", pe, pe_offset + 24)[0]
    subsystem = struct.unpack_from("<H", pe, pe_offset + 24 + 68)[0]
    if machine != 0x8664:
        fail(f"unexpected PE machine type 0x{machine:04X}; expected AMD64")
    if optional_magic != 0x20B:
        fail(f"unexpected optional-header magic 0x{optional_magic:04X}; expected PE32+")
    if subsystem != 10:
        fail(f"unexpected PE subsystem {subsystem}; expected EFI application (10)")

    kernel = KERNEL_PATH.read_bytes()
    if len(kernel) < 32 or len(kernel) >= MAX_KERNEL_BYTES:
        fail(f"kernel file size {len(kernel)} is outside the accepted range")
    magic, version, header_size, entry_offset, memory_size = struct.unpack_from("<QIIQQ", kernel, 0)
    if magic != KERNEL_MAGIC:
        fail("kernel image magic does not match")
    if version != 1 or header_size != 32:
        fail("unsupported kernel image header version or size")
    if not (header_size <= entry_offset < len(kernel)):
        fail("kernel entry offset is outside the file payload")
    if not (len(kernel) <= memory_size <= MAX_KERNEL_BYTES):
        fail("kernel in-memory footprint is smaller than the file or exceeds 4 MiB")

    print("Generated artifact checks passed.")
    print(f"UEFI application: {len(pe)} bytes, AMD64 PE32+, EFI subsystem")
    print(f"Kernel image:     {len(kernel)} file bytes, {memory_size} runtime bytes, entry offset {entry_offset}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, struct.error) as exc:
        fail(str(exc))
