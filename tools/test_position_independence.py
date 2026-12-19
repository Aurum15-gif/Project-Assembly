#!/usr/bin/env python3
"""Regression tests for the kernel's position-independence source audit."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from check_position_independence import ROOT, audit, scan_sources


class PositionIndependenceTests(unittest.TestCase):
    def test_repository_kernel_modules_use_relative_addressing(self) -> None:
        # The NASM inventory shrinks with each Rust port. Check every input
        # passed to the real scanner, including nested architecture modules.
        expected = {
            str(path.relative_to(ROOT)): path.read_text(encoding="utf-8")
            for path in (ROOT / "kernel").glob("**/*.asm")
        }
        self.assertIn("kernel/entry.asm", expected)
        with patch("check_position_independence.scan_sources", wraps=scan_sources) as scan:
            result = audit()
        scan.assert_called_once_with(expected)
        self.assertEqual(result.errors, ())
        self.assertEqual(result.source_count, len(expected))
        self.assertEqual(result.header_offset_fields, 2)
        self.assertGreaterEqual(result.checked_symbol_operands, 2)

    def test_direct_map_callback_is_materialized_as_runtime_address(self) -> None:
        source = (ROOT / "kernel/mm/direct_map_install.asm").read_text(encoding="utf-8")
        self.assertIn("lea rdx, [rel direct_map_install_target_validate]", source)
        self.assertNotIn("mov rdx, direct_map_install_target_validate", source)

    def test_missing_default_rel_is_rejected(self) -> None:
        result = scan_sources({"kernel/test.asm": "bits 64\nsection .text\nentry:\n    ret\n"})
        self.assertTrue(any("missing DEFAULT REL" in error for error in result.errors))

    def test_default_abs_is_rejected(self) -> None:
        result = scan_sources({"kernel/test.asm": "bits 64\ndefault abs\nsection .text\nentry:\n    ret\n"})
        self.assertTrue(any("DEFAULT ABS" in error for error in result.errors))

    def test_explicit_abs_memory_operand_is_rejected(self) -> None:
        source = "bits 64\ndefault rel\nsection .text\nentry:\n    mov rax, [abs target]\ntarget:\n    ret\n"
        result = scan_sources({"kernel/test.asm": source})
        self.assertTrue(any("explicit ABS memory operand" in error for error in result.errors))

    def test_symbol_valued_immediate_is_rejected(self) -> None:
        source = "bits 64\ndefault rel\nsection .text\nentry:\n    mov rax, target\ntarget:\n    ret\n"
        result = scan_sources({"kernel/test.asm": source})
        self.assertTrue(any("symbol-valued immediate" in error for error in result.errors))

    def test_unapproved_static_pointer_initializer_is_rejected(self) -> None:
        source = "bits 64\ndefault rel\nsection .rodata\ntarget:\n    ret\n    dq target\n"
        result = scan_sources({"kernel/test.asm": source})
        self.assertTrue(any("address-bearing DQ initializer" in error for error in result.errors))

    def test_kernel_header_entry_and_size_fields_are_allowed(self) -> None:
        source = (
            "bits 64\ndefault rel\nsection .kernel_header\n"
            "    dq kernel_entry\n    dq __kernel_memory_size\n"
            "section .text\nkernel_entry:\n    ret\n"
        )
        result = scan_sources({"kernel/test.asm": source})
        self.assertEqual(result.errors, ())
        self.assertEqual(result.header_offset_fields, 2)

    def test_base_cancelling_symbol_difference_is_allowed(self) -> None:
        source = (
            "bits 64\ndefault rel\nsection .rodata\n"
            "start_label:\n    db 0\nend_label:\n"
            "    dw end_label - start_label - 1\n"
            "    dq end_label - $\n"
        )
        result = scan_sources({"kernel/test.asm": source})
        self.assertEqual(result.errors, ())

    def test_symbol_plus_register_memory_operand_is_rejected(self) -> None:
        source = "bits 64\ndefault rel\nsection .text\nentry:\n    mov rax, [target + rbx]\ntarget:\n    ret\n"
        result = scan_sources({"kernel/test.asm": source})
        self.assertTrue(any("symbol-plus-register memory operand" in error for error in result.errors))

    def test_symbol_only_memory_reference_and_relative_call_are_allowed(self) -> None:
        source = (
            "bits 64\ndefault rel\nsection .text\nentry:\n"
            "    lea rax, [rel target]\n    call target\n"
            "    mov rbx, [target + 8]\ntarget:\n    ret\n"
        )
        result = scan_sources({"kernel/test.asm": source})
        self.assertEqual(result.errors, ())


if __name__ == "__main__":
    unittest.main(verbosity=2)
