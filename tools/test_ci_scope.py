#!/usr/bin/env python3
"""Check which CI checks each kind of change selects."""
from __future__ import annotations

import unittest

from ci_scope import classify
from invalidate_certificate_modules import modules_embedding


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


class CertificateInvalidationTests(unittest.TestCase):
    def test_changed_certificate_selects_the_module_that_embeds_it(self):
        self.assertEqual(modules_embedding(["ElfInterpreterPair.hex"]),
                         ["ProjectAssembly.ElfInterpreterPair"])

    def test_unrelated_names_select_nothing(self):
        self.assertEqual(modules_embedding(["NoSuchCertificate.hex"]), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
