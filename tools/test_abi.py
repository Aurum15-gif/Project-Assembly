#!/usr/bin/env python3
"""Regression tests for source-level x86-64 ABI/linkage auditing."""
from __future__ import annotations

import unittest
from pathlib import Path

import tempfile

from check_abi import ROOT, _first_call_site, _labels, _macro_callers, _defines, audit, rust_exports


class AbiAuditTests(unittest.TestCase):
    def test_repository_symbols_and_call_frames_pass(self) -> None:
        errors, global_count, checked_calls = audit()
        self.assertEqual(errors, [])
        self.assertGreaterEqual(global_count, 50)
        self.assertGreaterEqual(checked_calls, 40)

    def test_rust_sysv_exports_resolve_nasm_externs(self) -> None:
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

    def test_misaligned_sysv_call_is_detected(self) -> None:
        lines = ["bad_entry:", "    call target", "target:", "    ret"]
        top_level, _ = _labels(lines)
        call = _first_call_site(Path("synthetic.asm"), lines, top_level["bad_entry"], {}, {}, "sysv", "bad_entry")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 8)

    def test_single_push_aligns_sysv_call(self) -> None:
        lines = ["good_entry:", "    push rbx", "    call target", "target:", "    ret"]
        top_level, _ = _labels(lines)
        call = _first_call_site(Path("synthetic.asm"), lines, top_level["good_entry"], {}, {}, "sysv", "good_entry")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 0)

    def test_win64_shadow_space_is_visible_at_first_call(self) -> None:
        lines = ["efi_main:", "    push rbp", "    push r12", "    push r13", "    push r14", "    push r15", "    push rbx", "    push rsi", "    push rdi", "    sub rsp, 40", "    call firmware", "firmware:", "    ret"]
        top_level, _ = _labels(lines)
        call = _first_call_site(Path("synthetic.asm"), lines, top_level["efi_main"], {}, {}, "win64", "efi_main")
        self.assertIsNotNone(call)
        assert call is not None
        self.assertEqual(call.rsp_mod16, 0)
        self.assertGreaterEqual(call.stack_depth or 0, 32)

    def test_local_helper_scan_stops_at_its_return(self) -> None:
        lines = [
            "entry:",
            "    call .helper",
            "    ret",
            ".helper:",
            "    push rbx",
            "    pop rbx",
            "    ret",
            ".next_helper:",
            "    call target",
            "    ret",
            "target:",
            "    ret",
        ]
        _, local = _labels(lines)
        call = _first_call_site(
            Path("synthetic.asm"), lines, local["entry.helper"], {}, {}, "sysv", "entry.helper",
            stop_at_return=True,
        )
        self.assertIsNone(call)

    def test_aml_namestring_unwinds_before_setting_carry(self) -> None:
        source = (ROOT / "kernel/firmware/aml.asm").read_text(encoding="utf-8")
        start = source.index("aml_parse_namestring:")
        end = source.index("; aml_walk_package_terms", start)
        body = source[start:end]
        self.assertLess(body.index("sub rsp, 8"), body.index("call aml_name_end"))
        self.assertLess(body.index("call aml_name_end"), body.index("add rsp, 8"))
        self.assertIn("cmp rax, 1\n    ret", body)
        self.assertLess(body.index("add rsp, 8"), body.index("cmp rax, 1"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
