#!/usr/bin/env python3
"""Host tests for the verdict of the power test."""
from __future__ import annotations

import unittest

from qemu_power_test import EXPECTED, output_fault


class PowerVerdictTests(unittest.TestCase):
    def test_all_lines_in_order_pass(self) -> None:
        # The first start prints the line about the kernel, too.
        self.assertIsNone(output_fault("\r\n".join((EXPECTED[2], *EXPECTED))))

    def test_a_missing_or_early_line_fails(self) -> None:
        for number, line in enumerate(EXPECTED):
            rest = EXPECTED[:number] + EXPECTED[number + 1:]
            self.assertEqual(output_fault("\n".join(rest)), f"missing: {line}")
        self.assertIsNotNone(output_fault("\n".join(reversed(EXPECTED))))


if __name__ == "__main__":
    unittest.main(verbosity=2)
