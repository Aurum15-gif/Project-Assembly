#!/usr/bin/env python3
"""Tests of the check of exported symbols and stack alignment."""
from __future__ import annotations

import unittest
from pathlib import Path

import tempfile

from check_abi import _first_call_site, _labels, audit, rust_exports, rust_global_asm_blocks


class AbiAuditTests(unittest.TestCase):
    def test_repository_symbols_and_call_frames_pass(self) -> None:
        errors, global_count, checked_calls = audit()
        self.assertEqual(errors, [])
        self.assertGreaterEqual(global_count, 50)
        # Ensure the audit checks live call sites.
        self.assertGreater(checked_calls, 0)

    def test_rust_sysv_exports_are_found(self) -> None:
        self.assertIn("pcie_ecam_validate_physical_address", rust_exports())
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "lib.rs"
            source.write_text(
                '#[no_mangle]\npub unsafe extern "sysv64" fn exported_one(x: u64) -> u64 { x }\n'
                '#[no_mangle]\n#[inline(never)]\npub extern "sysv64" fn exported_two() {}\n'
                '#[no_mangle]\n#[link_section = ".bss.ready"]\nstatic ready: u8 = 0;\n'
                'static hidden: u8 = 0;\n'
                'pub extern "sysv64" fn not_exported() {}\n'
                '#[no_mangle]\npub extern "C" fn other_abi() {}\n',
                encoding="utf-8",
            )
            self.assertEqual(set(rust_exports(Path(directory))), {"exported_one", "exported_two", "ready"})

    def test_rust_global_asm_exports_are_linked_and_stack_checked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "lib.rs"
            source.write_text(
                'core::arch::global_asm!(\n'
                '    ".text",\n'
                '    ".global wrapped_export",\n'
                '    "wrapped_export:",\n'
                '    "push rbx",\n'
                '    "call inner",\n'
                '    "pop rbx",\n'
                '    "ret",\n'
                ');\n',
                encoding="utf-8",
            )
            self.assertIn("wrapped_export", rust_exports(Path(directory)))
            blocks = rust_global_asm_blocks(Path(directory))
            self.assertEqual(len(blocks), 1)
            _path, lines, exports = blocks[0]
            self.assertEqual(exports, ["wrapped_export"])
            labels = _labels(lines)
            call = _first_call_site(
                source, lines, labels["wrapped_export"], "wrapped_export"
            )
            self.assertIsNotNone(call)
            assert call is not None
            self.assertEqual(call.rsp_mod16, 0)

    def test_misaligned_sysv_call_is_detected(self) -> None:
        lines = ["bad_entry:", "    call target", "target:", "    ret"]
        labels = _labels(lines)
        call = _first_call_site(Path("synthetic.rs"), lines, labels["bad_entry"], "bad_entry")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 8)

    def test_single_push_aligns_sysv_call(self) -> None:
        lines = ["good_entry:", "    push rbx", "    call target", "target:", "    ret"]
        labels = _labels(lines)
        call = _first_call_site(Path("synthetic.rs"), lines, labels["good_entry"], "good_entry")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 0)

    def test_pushes_and_a_frame_add_up(self) -> None:
        lines = ["efi_main:", "    push rbp", "    push r12", "    push r13", "    push r14", "    push r15", "    push rbx", "    push rsi", "    push rdi", "    sub rsp, 40", "    call firmware", "firmware:", "    ret"]
        labels = _labels(lines)
        call = _first_call_site(Path("synthetic.rs"), lines, labels["efi_main"], "efi_main")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
