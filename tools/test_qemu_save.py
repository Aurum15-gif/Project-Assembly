#!/usr/bin/env python3
"""Host tests for the verdict of the test with a slow disk."""
from __future__ import annotations

import unittest

from qemu_save_test import LONGEST_PAUSE, output_fault


class SaveVerdictTests(unittest.TestCase):
    def test_a_slow_save_with_short_pauses_passes(self) -> None:
        self.assertIsNone(output_fault(f"x\r\nPA_SAVE_PAUSE {LONGEST_PAUSE} of 9000 ms\r\n"))

    def test_a_long_pause_a_fast_disk_or_no_result_fails(self) -> None:
        self.assertIn("still", output_fault(f"PA_SAVE_PAUSE {LONGEST_PAUSE + 1} of 9000 ms"))
        self.assertIn("slow", output_fault("PA_SAVE_PAUSE 1 of 90 ms"))
        self.assertIn("end", output_fault("PA_SAVE_FAILED"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
