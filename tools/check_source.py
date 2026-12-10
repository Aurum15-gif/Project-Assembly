#!/usr/bin/env python3
"""Lightweight source-structure checks; this does not replace NASM or boot tests."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BOOTINFO = (ROOT / "boot/uefi/bootinfo.inc").read_text()
BOOT = (ROOT / "boot/uefi/bootloader.asm").read_text()
KERNEL = (ROOT / "kernel/entry.asm").read_text()


def macro(name: str) -> int:
    match = re.search(rf"^%define\s+{re.escape(name)}\s+(0x[0-9A-Fa-f]+|[0-9]+)", BOOTINFO, re.M)
    if not match:
        raise AssertionError(f"Missing boot protocol constant: {name}")
    return int(match.group(1), 0)


# Confirm the protocol header's declared size covers every defined field.
size = macro("BOOTINFO_SIZE")
fields = re.findall(r"^%define\s+(BI_[A-Z0-9_]+)\s+([0-9]+)\s*;", BOOTINFO, re.M)
for field, offset_text in fields:
    offset = int(offset_text)
    if offset >= size:
        raise AssertionError(f"{field} offset {offset} is outside boot-info size {size}")
if size != 160:
    raise AssertionError(f"Unexpected boot-info size: {size}")
if macro("BOOTINFO_VERSION") != 1:
    raise AssertionError("Unexpected boot-info protocol version")

# Check that the loader's key transition steps are present and correctly ordered.
required_boot_tokens = [
    "EFI_BOOT_SERVICES.HandleProtocol",
    "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.OpenVolume",
    "EFI_FILE_PROTOCOL.Read",
    "EFI_BOOT_SERVICES.LocateProtocol",
    "EFI_BOOT_SERVICES.GetMemoryMap",
    "EFI_BOOT_SERVICES.ExitBootServices",
    "jmp rax",
]
positions = []
for token in required_boot_tokens:
    position = BOOT.find(token)
    if position < 0:
        raise AssertionError(f"Bootloader is missing required operation: {token}")
    positions.append(position)
if positions != sorted(positions):
    raise AssertionError("Bootloader operations are not in the expected order")

# Check that kernel and loader share the same boot contract and entry convention.
for token in ("BOOTINFO_MAGIC", "BOOTINFO_VERSION", "BI_MEMORY_MAP", "BI_FRAMEBUFFER_BASE", "BI_CPU_VENDOR", "BI_CONVENTIONAL_MEMORY_BYTES"):
    if token not in BOOTINFO or token not in KERNEL:
        raise AssertionError(f"Boot protocol field is not shared with kernel: {token}")
if "RDI = boot information pointer" not in (ROOT / "README.md").read_text():
    raise AssertionError("README is missing the kernel entry convention")
if "cpuid" not in KERNEL.lower() or "ExitBootServices" not in BOOT:
    raise AssertionError("CPU identification or UEFI handoff code is missing")
if "KERNEL_IMAGE_MAGIC" not in BOOTINFO or "KERNEL_IMAGE_MAGIC" not in BOOT:
    raise AssertionError("Kernel image header validation is missing")
if "section .kernel_header" not in KERNEL:
    raise AssertionError("Kernel image header is not emitted")

print("Source structure checks passed.")
print(f"Boot information protocol: version {macro('BOOTINFO_VERSION')}, {size} bytes")
print("Note: these checks do not assemble, link, emulate, or validate firmware behavior.")
