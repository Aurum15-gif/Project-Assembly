#!/usr/bin/env python3
"""Host tests for the verdict of the test with a slow disk."""
from __future__ import annotations

import unittest

from qemu_save_test import JOBS, LONGEST_PAUSE, output_fault


def report(**changes: str) -> str:
    lines = {job: f"_PAUSE {LONGEST_PAUSE} of 9000 ms" for job in JOBS} | changes
    return "\r\n".join(["PA_MEMORY_KEPT", "PA_GROWTH_KEPT", *(f"PA_{job}{line}" for job, line in lines.items())])


class SaveVerdictTests(unittest.TestCase):
    def test_slow_jobs_with_short_pauses_pass(self) -> None:
        self.assertIsNone(output_fault(report()))

    def test_a_long_pause_a_fast_disk_or_no_result_fails(self) -> None:
        for job in JOBS:
            for line, fault in ((f"_PAUSE {LONGEST_PAUSE + 1} of 9000 ms", "still"), ("_PAUSE 1 of 90 ms", "slow"),
                                ("_FAILED", "end")):
                self.assertRegex(output_fault(report(**{job: line})) or "", f"{job}: .*{fault}")

    def test_a_failed_file_in_memory_or_mapping_fails(self) -> None:
        for name in ("MEMORY", "GROWTH"):
            self.assertRegex(output_fault(report().replace(f"{name}_KEPT", f"{name}_FAILED")) or "", name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
