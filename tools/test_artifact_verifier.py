#!/usr/bin/env python3
"""Regression tests for PE and flat-kernel post-link validation."""
from __future__ import annotations

import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from test_relocations import _elf_fixture
from verify_artifacts import (
    KERNEL_MAGIC,
    main as verify_main,
    validate_ap_trampoline,
    validate_kernel,
    validate_pe,
)


def make_pe(entry_rva: int = 0x1000, executable: bool = True) -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, entry_rva)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, optional + 68, 10)
    section = optional + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x180, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020 if executable else 0x40000040)
    return bytes(data)


def make_ap_trampoline() -> bytes:
    image = bytearray(4096)
    struct.pack_into("<IHHIIIIII", image, 16, 0x50525441, 1, 32, 4096, 64, 80, 144, 0, 0)
    struct.pack_into("<8I6Q", image, 64, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)
    return bytes(image)


BSS_END = 0x271810

# Linked BSS allocations whose placement validate_boot_allocations checks.
BOOT_ALLOCATION_SYMBOLS = (
    (0x1C2920, "boot_map_plan_info_record"),
    (0x1C2978, "boot_map_plan_info_record_end"),
    (0x1C29D0, "boot_map_context_record"),
    (0x1C2A48, "boot_map_context_record_end"),
    (0x1C2A50, "boot_map_ranges"),
    (0x1C5B10, "boot_map_ranges_end"),
    (0x1C67C0, "kernel_stack_bottom"),
    (0x1CA7C0, "kernel_stack_top"),
)


def make_kernel_and_map(*, empty_data: bool = False, entry: int = 0x1000) -> tuple[bytes, str]:
    file_end = 0x51000 if empty_data else 0x52000
    bss_start = file_end
    memory_end = BSS_END
    image = bytearray(file_end)
    struct.pack_into("<QIIQQ", image, 0, KERNEL_MAGIC, 1, 32, entry, memory_end)
    data_size = 0 if empty_data else 0x1000
    map_lines = [
        "               0                0       20     1 .kernel_header",
        "               0                0        0     1         __kernel_header_start = .",
        "              20               20        0     1         __kernel_header_end = .",
        "            1000             1000    4f000  4096 .text",
        "            1000             1000        0     1                 kernel_entry",
        "           50000            50000     1000  4096 .rodata",
        "           51000            51000        0     1         __kernel_data_start = .",
        f"           51000            51000 {data_size:5x}  4096 .data",
        f"           {file_end:5x}            {file_end:5x}        0     1 __image_file_end = .",
        f"           {bss_start:5x}            {bss_start:5x} {memory_end - bss_start:6x}  4096 .bss",
        f"           {bss_start:5x}            {bss_start:5x}        0     1         __bss_start = .",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1         __bss_end = .",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1 __kernel_memory_end = __bss_end",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1 __kernel_memory_size = __kernel_memory_end - __image_start",
    ]
    map_lines.extend(f"{address:x} {address:x} 0 1 {name}" for address, name in BOOT_ALLOCATION_SYMBOLS)
    return bytes(image), "\n".join(map_lines) + "\n"


class ArtifactVerifierTests(unittest.TestCase):
    def test_valid_ap_trampoline_page_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(make_ap_trampoline())
            info = validate_ap_trampoline(path)
        self.assertEqual(info["size"], 4096)
        self.assertEqual(info["mailbox_offset"], 64)
        self.assertEqual(info["entry_offset"], 144)

    def test_ap_trampoline_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(make_ap_trampoline()[:-1])
            with self.assertRaisesRegex(ValueError, "exactly 4096"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_nonempty_template_mailbox(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 64, 1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "empty state"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_noncanonical_entry_offset(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 16 + 20, 145)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "fixed mailbox ABI"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_invalid_header(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 16, 0)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "magic/version"):
                validate_ap_trampoline(path)

    def test_valid_amd64_efi_pe_passes(self) -> None:
        info = validate_pe(make_pe())
        self.assertEqual(info["entry_rva"], 0x1000)
        self.assertEqual(info["section_count"], 1)

    def test_pe_entry_must_be_in_executable_section(self) -> None:
        with self.assertRaisesRegex(ValueError, "entry point"):
            validate_pe(make_pe(executable=False))

    def test_pe_entry_outside_sections_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "entry point"):
            validate_pe(make_pe(entry_rva=0x3000))

    def test_kernel_header_matches_linker_map(self) -> None:
        kernel, map_text = make_kernel_and_map()
        info = validate_kernel(kernel, map_text)
        self.assertEqual(info["entry_offset"], 0x1000)
        self.assertEqual(info["memory_size"], BSS_END)
        self.assertEqual(info["bss_offset"], 0x52000)

    def test_empty_aligned_data_uses_final_elf_file_end_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map(empty_data=True)
        info = validate_kernel(
            kernel, map_text, _elf_fixture(
                file_end=0x51000, memory_size=BSS_END,
                text_address=0x1000, text_size=0x4f000,
                rodata_address=0x50000, rodata_size=0x1000,
                data_address=0x51000, data_size=0,
                bss_address=0x51000, bss_size=BSS_END - 0x51000,
            )
        )
        self.assertEqual(info["file_size"], 0x51000)
        self.assertEqual(info["file_end"], 0x51000)
        self.assertEqual(info["bss_offset"], 0x51000)

    def test_boot_allocation_rejects_incorrect_extent(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for old, new, symbol in (
            ("1c2978", "1c2977", "boot_map_plan_info_record_end"),
            ("1c2a48", "1c2a49", "boot_map_context_record_end"),
            ("1c5b10", "1c5b28", "boot_map_ranges_end"),
            ("1ca7c0", "1ca7d0", "kernel_stack_top"),
        ):
            bad = map_text.replace(f"{old} {old} 0 1 {symbol}\n",
                                   f"{new} {new} 0 1 {symbol}\n")
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "boot allocation.*extent"):
                validate_kernel(kernel, bad)

    def test_boot_allocation_rejects_overlapping_array(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace("1c2a50 1c2a50 0 1 boot_map_ranges\n",
                               "1c29e0 1c29e0 0 1 boot_map_ranges\n")
        bad = bad.replace("1c5b10 1c5b10 0 1 boot_map_ranges_end\n",
                          "1c5aa0 1c5aa0 0 1 boot_map_ranges_end\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot allocation.*overlaps"):
            validate_kernel(kernel, bad)

    def test_boot_allocation_rejects_stack_outside_bss(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace("1c67c0 1c67c0 0 1 kernel_stack_bottom\n",
                               "270000 270000 0 1 kernel_stack_bottom\n")
        bad = bad.replace("1ca7c0 1ca7c0 0 1 kernel_stack_top\n",
                          "274000 274000 0 1 kernel_stack_top\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot allocation.*outside BSS"):
            validate_kernel(kernel, bad)

    def test_kernel_entry_must_match_linker_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map(entry=0x2000)
        with self.assertRaisesRegex(ValueError, "disagrees with linker map"):
            validate_kernel(kernel, map_text)

    def test_kernel_file_size_must_match_linker_end(self) -> None:
        kernel, map_text = make_kernel_and_map()
        map_text = map_text.replace("52000            52000        0     1 __image_file_end", "51000            51000        0     1 __image_file_end")
        with self.assertRaisesRegex(ValueError, "file end"):
            validate_kernel(kernel, map_text)

    def test_kernel_header_must_occupy_exactly_32_bytes_in_map(self) -> None:
        kernel, map_text = make_kernel_and_map()
        map_text = map_text.replace("              20               20", "              18               18")
        with self.assertRaisesRegex(ValueError, "exact 32-byte header"):
            validate_kernel(kernel, map_text)

    def test_kernel_requires_page_aligned_entry_offset(self) -> None:
        kernel, map_text = make_kernel_and_map(entry=0x1008)
        with self.assertRaisesRegex(ValueError, "page-aligned"):
            validate_kernel(kernel, map_text)

    def test_verifier_accepts_an_explicit_staging_build_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build_dir = Path(temporary)
            efi = build_dir / "esp/EFI/BOOT/BOOTX64.EFI"
            kernel = build_dir / "esp/EFI/PROJECT/KERNEL.BIN"
            map_file = build_dir / "kernel.map"
            relocation_elf = build_dir / "kernel-reloc.elf"
            trampoline = build_dir / "esp/EFI/PROJECT/APTRAMP.BIN"
            for path in (efi, kernel, map_file, relocation_elf, trampoline):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            output = StringIO()
            with (
                patch("verify_artifacts.validate_pe", return_value={"size": 7, "entry_rva": 1, "section_count": 1, "size_of_image": 1}),
                patch("verify_artifacts.validate_kernel", return_value={"file_size": 7, "memory_size": 8, "entry_offset": 1, "file_end": 7, "bss_offset": 7}),
                patch("verify_artifacts.validate_ap_trampoline", return_value={"size": 4096, "entry_offset": 144, "mailbox_offset": 64, "mailbox_size": 80}),
                redirect_stdout(output),
            ):
                verify_main(["--build-dir", str(build_dir)])
            self.assertIn("Generated artifact checks passed", output.getvalue())
            self.assertIn("Kernel image: 7 file bytes", output.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
