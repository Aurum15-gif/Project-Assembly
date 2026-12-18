#!/usr/bin/env python3
"""Check which CI checks each kind of change selects."""
from __future__ import annotations

import unittest

from ci_scope import classify
from invalidate_certificate_modules import invalidate
from tempfile import TemporaryDirectory
from pathlib import Path


class CiScopeTests(unittest.TestCase):
    def test_proof_only_change_runs_only_lean(self):
        self.assertEqual(classify(["formal/ProjectAssembly/EcamWidth.lean"]),
                         {"host": False, "boot": False, "lean": True})

    def test_certificate_change_also_runs_the_host_verifier_tests(self):
        self.assertEqual(classify(["formal/ProjectAssembly/EcamWidth.hex"]),
                         {"host": True, "boot": False, "lean": True})

    def test_kernel_change_runs_host_and_boot_but_not_lean(self):
        self.assertEqual(classify(["kernel/mm/boot_map.asm"]),
                         {"host": True, "boot": True, "lean": False})

    def test_documentation_change_runs_nothing(self):
        self.assertEqual(classify(["AGENTS.md", "docs/VISION.md"]),
                         {"host": False, "boot": False, "lean": False})

    def test_host_tool_change_skips_boot_and_lean(self):
        self.assertEqual(classify(["tools/test_page_allocator.py"]),
                         {"host": True, "boot": False, "lean": False})

    def test_qemu_tool_change_runs_boot(self):
        self.assertTrue(classify(["tools/qemu_init_test.py"])["boot"])

    def test_workflow_change_runs_everything(self):
        self.assertEqual(classify([".github/workflows/native-validation.yml"]),
                         {"host": True, "boot": True, "lean": True})


    def test_init_boot_inputs_select_qemu(self):
        for path in ("tools/test_elf64.py", "tools/elf64_model.py",
                     "tools/fixtures/init_probe.asm", "tools/fixtures/dynamic_interpreter_entry.asm"):
            self.assertTrue(classify([path])["boot"], path)

    def test_scope_and_cache_tools_require_lean(self):
        for name in ("ci_scope", "invalidate_certificate_modules"):
            self.assertTrue(classify([f"tools/{name}.py"])["lean"])


class CertificateInvalidationTests(unittest.TestCase):
    def test_restored_cache_tracks_actual_certificate_bytes(self):
        with TemporaryDirectory() as root:
            formal, build = Path(root) / "formal", Path(root) / "build"
            src = formal / "ProjectAssembly"
            out = build / "lib/lean/ProjectAssembly"
            src.mkdir(parents=True)
            out.mkdir(parents=True)
            for name in ("A", "B"):
                (src / f"{name}.lean").write_text(f'def code := include_str "{name}.hex"')
                (src / f"{name}.hex").write_text("00")
            stale = out / "A.olean"
            stale.touch()
            invalidate(formal, build)
            self.assertFalse(stale.exists())
            out.mkdir(parents=True, exist_ok=True)
            other = out / "B.olean"
            stale.touch()
            other.touch()
            invalidate(formal, build)
            self.assertTrue(stale.exists())
            (src / "A.hex").write_text("01")
            invalidate(formal, build)
            self.assertFalse(stale.exists())
            self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
