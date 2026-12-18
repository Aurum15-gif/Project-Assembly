#!/usr/bin/env python3
"""Audit the kernel's flat-image linker contract before native linking.

This is deliberately a source/build-contract check. It does not parse NASM
objects, apply relocations, or establish that LLD accepts the complete image.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def audit(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    linker_path = root / "kernel/linker.ld"
    entry_path = root / "kernel/entry.asm"
    boot_path = root / "boot/uefi/bootloader.asm"
    build_path = root / "build.sh"
    try:
        linker = linker_path.read_text(encoding="utf-8")
        entry = entry_path.read_text(encoding="utf-8")
        boot = boot_path.read_text(encoding="utf-8")
        build = build_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"cannot read linker contract input: {exc}"]

    required_linker = (
        (r"\bENTRY\s*\(\s*kernel_entry\s*\)", "kernel_entry linker entry"),
        (r"(?m)^\s*\.\s*=\s*0\s*;", "zero-based flat image origin"),
        (r"__image_start\s*=\s*\.\s*;", "image start symbol"),
        (r"\.kernel_header\s+ALIGN\s*\(\s*4096\s*\)", "page-aligned kernel header"),
        (r"\.text\s+ALIGN\s*\(\s*4096\s*\)", "page-aligned executable text"),
        (r"\.rodata\s+ALIGN\s*\(\s*4096\s*\)", "page-aligned read-only data"),
        (r"\.data\s+ALIGN\s*\(\s*4096\s*\)", "page-aligned writable data"),
        (r"\.bss\s+ALIGN\s*\(\s*4096\s*\)\s*\(\s*NOLOAD\s*\)", "page-aligned non-file BSS"),
        (r"KEEP\s*\(\s*\*\s*\(\.kernel_header\)\s*\)", "retained image header"),
        (r"__image_file_end\s*=\s*SIZEOF\s*\(\s*\.data\s*\)\s*>\s*0\s*\?\s*__kernel_data_end\s*:\s*\(\s*SIZEOF\s*\(\s*\.rodata\s*\)\s*>\s*0\s*\?\s*__kernel_rodata_end\s*:\s*__kernel_text_end\s*\)\s*;", "last populated file-backed section end"),
        (r"__kernel_memory_end\s*=\s*__bss_end\s*;", "runtime image end"),
        (r"__kernel_memory_size\s*=\s*__kernel_memory_end\s*-\s*__image_start\s*;", "runtime image-size symbol"),
        (r"ASSERT\s*\(\s*__kernel_header_start\s*==\s*0", "zero-offset header link assertion"),
        (r"ASSERT\s*\(\s*__kernel_header_end\s*-\s*__kernel_header_start\s*==\s*32", "32-byte header link assertion"),
        (r"ASSERT\s*\(\s*__kernel_text_start\s*%\s*4096\s*==\s*0", "page-aligned text link assertion"),
        (r"ASSERT\s*\(\s*__kernel_rodata_start\s*%\s*4096\s*==\s*0", "page-aligned rodata link assertion"),
        (r"ASSERT\s*\(\s*__kernel_data_start\s*%\s*4096\s*==\s*0", "page-aligned data link assertion"),
        (r"ASSERT\s*\(\s*__bss_start\s*%\s*4096\s*==\s*0", "page-aligned BSS link assertion"),
        (r"ASSERT\s*\(\s*__kernel_memory_size\s*<=\s*4\s*\*\s*1024\s*\*\s*1024", "4-MiB runtime image link assertion"),
        (r"ASSERT\s*\(\s*__image_file_end\s*<=\s*__bss_start", "file-before-BSS link assertion"),
    )
    for pattern, description in required_linker:
        if not re.search(pattern, linker):
            errors.append(f"linker script is missing {description}")

    section_names = (".kernel_header", ".text", ".rodata", ".data", ".bss")
    positions = []
    for name in section_names:
        match = re.search(rf"(?m)^\s*{re.escape(name)}\s+ALIGN\s*\(", linker)
        if match is None:
            # The required-pattern checks above report malformed declarations.
            continue
        positions.append((match.start(), name))
    if len(positions) == len(section_names):
        ordered = [name for _, name in sorted(positions)]
        if ordered != list(section_names):
            errors.append("linker output sections are not ordered header/text/rodata/data/bss")

    # The transport format is exactly five fields and 32 bytes. The entry
    # address is an image-relative offset because the linker origin is zero.
    header_match = re.search(
        r"(?ms)^section\s+\.kernel_header\s+progbits\s+alloc\s+noexec\s+nowrite\s+align=8\s*\n(?P<body>.*?)(?=^section\s)",
        entry,
    )
    if not header_match:
        errors.append("kernel entry does not define the expected non-executable image header section")
    else:
        body = header_match.group("body")
        fields = (
            "dq KERNEL_IMAGE_MAGIC",
            "dd KERNEL_IMAGE_VERSION",
            "dd KERNEL_IMAGE_HEADER_SIZE",
            "dq kernel_entry",
            "dq __kernel_memory_size",
        )
        for field in fields:
            if field not in body:
                errors.append(f"kernel image header is missing field: {field}")
        if sum(1 for line in body.splitlines() if re.match(r"\s*(?:dq|dd)\s+", line)) != 5:
            errors.append("kernel image header must contain exactly five integer fields (32 bytes)")

    # The bootloader adds the header's entry offset to the allocated image base
    # and transfers control only after range/header validation.
    handoff = re.search(
        r"mov\s+rax,\s*\[rel\s+g_kernel_base\].*?\n\s*add\s+rax,\s*\[rel\s+g_kernel_entry_offset\].*?\n\s*xor\s+rbp,\s*rbp.*?\n\s*jmp\s+rax",
        boot,
        re.IGNORECASE | re.DOTALL,
    )
    if handoff is None:
        errors.append("UEFI loader does not transfer to allocated image base plus validated entry offset")

    # Require the flat binary linker mode and persistent map output. Linking
    # must occur after all 23 ELF64 object files have been produced.
    link_match = re.search(r"(?ms)^ld\.lld\s+(.+?)(?=\n\s*\n|\n[A-Za-z#]|\Z)", build)
    if link_match is None:
        errors.append("build script has no ld.lld kernel-link command")
    else:
        command = link_match.group(0)
        for token, description in (
            ("-T \"$ROOT/kernel/linker.ld\"", "kernel linker script"),
            ("--oformat=binary", "flat binary output mode"),
            ("-Map \"$BUILD/kernel.map\"", "linker map output"),
            ("-o \"$ESP/EFI/PROJECT/KERNEL.BIN\"", "kernel binary output path"),
        ):
            if token not in command:
                errors.append(f"kernel link command is missing {description}")
        if "--emit-relocs" in command or "-r" in command.split():
            errors.append("kernel link command requests relocatable output rather than a finalized flat image")

    reloc_link_match = re.search(r"(?ms)^ld\.lld\s+(.+?)(?=\n\s*\n|\n[A-Za-z#]|\Z)", build[link_match.end():]) if link_match is not None else None
    if reloc_link_match is None:
        errors.append("build script has no second kernel link preserving ELF relocation records")
    else:
        reloc_command = reloc_link_match.group(0)
        for token, description in (
            ("-T \"$ROOT/kernel/linker.ld\"", "kernel linker script for relocation ELF"),
            ("--emit-relocs", "retained relocation records"),
            ("-Map \"$BUILD/kernel-reloc.map\"", "relocation ELF map output"),
            ("-o \"$BUILD/kernel-reloc.elf\"", "relocation ELF output path"),
        ):
            if token not in reloc_command:
                errors.append(f"relocation-preserving kernel link is missing {description}")
    if 'python3 "$ROOT/tools/check_relocations.py" "$BUILD/kernel-reloc.elf"' not in build:
        errors.append("build script does not audit retained kernel ELF relocation records")
    if 'python3 "$ROOT/tools/verify_artifacts.py"' not in build:
        errors.append("build script does not run generated-artifact verification after linking")
    return errors


def main() -> int:
    errors = audit()
    if errors:
        for error in errors:
            print(f"[FAIL] {error}")
        return 1
    print("Linker layout contract: entry point, ordered page-separated W^X sections, 32-byte image header, BSS footprint, flat output, and UEFI handoff verified.")
    print("Note: this is a static contract audit; native linking and relocation validation still require NASM/LLD execution.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
