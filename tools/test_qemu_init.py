#!/usr/bin/env python3
"""Host tests for the /init QEMU test verdicts."""
from __future__ import annotations

import unittest

from qemu_boot_test import INIT_EXITED_MARKER, INIT_FAILED_MARKER, INIT_SKIPPED_MARKER
from qemu_init_test import (
    CASES,
    PT_INTERP_MISSING_STATUS,
    PT_INTERP_PERMISSION_STATUS,
    PT_INTERP_STATIC_STATUS,
    MISSING_INTERPRETER_STATUS,
    NOT_EXECUTABLE_STATUS,
    PROBE_EXIT_STATUS,
    PROBE_FAIL,
    PROBE_OK,
    SCRIPT_EXIT_STATUS,
    check_case,
    reported_value,
)

PROBE_CASE, REFUSED_CASE, SCRIPT_CASE, MISSING_CASE, DYNAMIC_MISSING_CASE, DYNAMIC_STATIC_CASE, DYNAMIC_PERMISSION_CASE, DYNAMIC_VALID_CASE, MAIN_JMPREL_CASE = CASES


def exited(status: int) -> str:
    return f"{INIT_EXITED_MARKER} {status:016X}\r\n"


def failed(status: int) -> str:
    return f"{INIT_FAILED_MARKER} {status:016X}\r\n"


class InitVerdictTests(unittest.TestCase):
    def test_cases_cover_a_started_probe_and_a_refused_one(self) -> None:
        self.assertEqual((PROBE_CASE.mode, PROBE_CASE.exit_status), (0o100755, PROBE_EXIT_STATUS))
        self.assertEqual((REFUSED_CASE.mode, REFUSED_CASE.failure_status), (0o100644, NOT_EXECUTABLE_STATUS))
        self.assertEqual(NOT_EXECUTABLE_STATUS, 0x20D)  # execute-permission stage, EACCES

    def test_script_cases(self) -> None:
        # The probe exits with 6 + argc: /init-link, "-x  y" and /init.
        self.assertEqual(SCRIPT_EXIT_STATUS, 6 + 3)
        self.assertEqual(PROBE_EXIT_STATUS, 6 + 1)
        self.assertEqual((SCRIPT_CASE.mode, SCRIPT_CASE.exit_status), (0o100755, SCRIPT_EXIT_STATUS))
        self.assertEqual(MISSING_CASE.failure_status, MISSING_INTERPRETER_STATUS)
        self.assertEqual(MISSING_INTERPRETER_STATUS, 0xB02)  # interpreter stage, ENOENT
        self.assertIsNone(check_case(SCRIPT_CASE, f"{PROBE_OK}\n" + exited(9), "READY"))
        self.assertIn("exit status", check_case(SCRIPT_CASE, f"{PROBE_OK}\n" + exited(7), "READY"))
        self.assertIsNone(check_case(MISSING_CASE, failed(0xB02), "FATAL"))
        self.assertIn("failure status", check_case(MISSING_CASE, failed(0x102), "FATAL"))

    def test_a_main_image_with_plt_relocations_must_start(self) -> None:
        self.assertIsNone(check_case(MAIN_JMPREL_CASE, exited(0), "READY"))
        self.assertIsNotNone(check_case(MAIN_JMPREL_CASE, exited(43), "READY"))
        self.assertIsNotNone(check_case(MAIN_JMPREL_CASE, failed(0x58F), "FATAL"))

    def test_dynamic_interpreter_resolution_verdicts_cover_missing_static_and_valid_targets(self) -> None:
        self.assertEqual(DYNAMIC_MISSING_CASE.failure_status, PT_INTERP_MISSING_STATUS)
        self.assertEqual(DYNAMIC_STATIC_CASE.failure_status, PT_INTERP_STATIC_STATUS)
        self.assertEqual(DYNAMIC_PERMISSION_CASE.failure_status, PT_INTERP_PERMISSION_STATUS)
        self.assertEqual((DYNAMIC_VALID_CASE.exit_status, DYNAMIC_VALID_CASE.failure_status), (0, None))
        self.assertEqual((PT_INTERP_MISSING_STATUS, PT_INTERP_STATIC_STATUS, PT_INTERP_PERMISSION_STATUS), (0x422, 0x453, 0x43D))
        self.assertIsNone(check_case(DYNAMIC_MISSING_CASE, failed(0x422), "FATAL"))
        self.assertIsNone(check_case(DYNAMIC_STATIC_CASE, failed(0x453), "FATAL"))
        self.assertIsNone(check_case(DYNAMIC_PERMISSION_CASE, failed(0x43D), "FATAL"))
        self.assertIsNone(check_case(DYNAMIC_VALID_CASE, exited(0), "READY"))
        self.assertIn("exit status", check_case(DYNAMIC_VALID_CASE, exited(42), "READY"))

    def test_reported_value_reads_the_hex_word_after_a_marker(self) -> None:
        self.assertEqual(reported_value("x\r\n" + exited(7), INIT_EXITED_MARKER), 7)
        self.assertEqual(reported_value(failed(0x20D), INIT_FAILED_MARKER), 0x20D)
        self.assertIsNone(reported_value(exited(7), INIT_FAILED_MARKER))
        self.assertIsNone(reported_value(INIT_EXITED_MARKER + " 7\r\n", INIT_EXITED_MARKER))

    def test_probe_passes_only_after_its_ok_line_and_exit_status_7(self) -> None:
        good = f"{PROBE_OK}\n" + exited(PROBE_EXIT_STATUS)
        self.assertIsNone(check_case(PROBE_CASE, good, "READY"))
        self.assertIn("FATAL", check_case(PROBE_CASE, good, "FATAL"))
        self.assertIn("failed check", check_case(PROBE_CASE, f"{PROBE_FAIL}\n" + exited(19), "READY"))
        self.assertIn("did not report", check_case(PROBE_CASE, exited(PROBE_EXIT_STATUS), "READY"))
        self.assertIn("exit status", check_case(PROBE_CASE, f"{PROBE_OK}\n" + exited(0), "READY"))
        self.assertIn("preceded", check_case(PROBE_CASE, exited(PROBE_EXIT_STATUS) + f"{PROBE_OK}\n", "READY"))
        self.assertIn("did not report", check_case(PROBE_CASE, INIT_SKIPPED_MARKER + "\r\n", "READY"))

    def test_refused_init_must_fail_with_eacces_before_running(self) -> None:
        self.assertIsNone(check_case(REFUSED_CASE, failed(NOT_EXECUTABLE_STATUS), "FATAL"))
        self.assertIn("expected the init failure", check_case(REFUSED_CASE, exited(PROBE_EXIT_STATUS), "READY"))
        self.assertIn("failure status", check_case(REFUSED_CASE, failed(0x10D), "FATAL"))
        self.assertIn("ran anyway", check_case(REFUSED_CASE, f"{PROBE_OK}\n" + failed(NOT_EXECUTABLE_STATUS), "FATAL"))


if __name__ == "__main__":
    unittest.main()
