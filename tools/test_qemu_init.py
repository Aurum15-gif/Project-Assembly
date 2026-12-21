#!/usr/bin/env python3
"""Host tests for the /init QEMU test verdicts and the ELF64 reference model."""Host tests for the M470 /init QEMU test: its serial-log verdicts, and the
probe executable's process layout under the ELF64 reference model."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from elf64_model import (
    ELF64_AT_ENTRY,
    ELF64_AT_PHDR,
    ELF64_AT_PHNUM,
    ELF64_PAGE_SIZE,
    LinuxExecArgs,
    append_process_reserves,
    build_linux_initial_stack,
    build_load_plan,
    build_page_plan,
    materialize_page_backing,
    parse_script_interpreter,
    phdr_address,
    process_syscall_state,
    script_argv,
)
from qemu_boot_test import INIT_EXITED_MARKER, INIT_FAILED_MARKER, INIT_SKIPPED_MARKER
from qemu_init_test import (
    CASES,
    PT_INTERP_MISSING_STATUS,
    PT_INTERP_PERMISSION_STATUS,
    PT_INTERP_STATIC_STATUS,
    MISSING_INTERPRETER_SCRIPT,
    MISSING_INTERPRETER_STATUS,
    NOT_EXECUTABLE_STATUS,
    PROBE_EXIT_STATUS,
    PROBE_FAIL,
    PROBE_OK,
    SCRIPT_EXIT_STATUS,
    build_probe,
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

    def test_script_cases_follow_the_binfmt_script_model(self) -> None:
        # The probe exits with 6 + argc; as the script's interpreter its argv
        # is the one Linux builds, which it compares string by string.
        argv = script_argv(*parse_script_interpreter(SCRIPT_CASE.script), b"/init")
        self.assertEqual(argv, (b"/init-link", b"-x  y", b"/init"))
        self.assertEqual(SCRIPT_EXIT_STATUS, 6 + len(argv))
        self.assertEqual(PROBE_EXIT_STATUS, 6 + 1)
        self.assertEqual((SCRIPT_CASE.mode, SCRIPT_CASE.exit_status), (0o100755, SCRIPT_EXIT_STATUS))
        self.assertEqual(parse_script_interpreter(MISSING_INTERPRETER_SCRIPT), (b"/missing/sh", None))
        self.assertEqual(MISSING_CASE.failure_status, MISSING_INTERPRETER_STATUS)
        self.assertEqual(MISSING_INTERPRETER_STATUS, 0xB02)  # interpreter stage, ENOENT
        self.assertIsNone(check_case(SCRIPT_CASE, f"{PROBE_OK}\n" + exited(9), "READY"))
        self.assertIn("exit status", check_case(SCRIPT_CASE, f"{PROBE_OK}\n" + exited(7), "READY"))
        self.assertIsNone(check_case(MISSING_CASE, failed(0xB02), "FATAL"))
        self.assertIn("failure status", check_case(MISSING_CASE, failed(0x102), "FATAL"))

    def test_main_jmprel_requires_exact_refusal(self) -> None:
        self.assertIsNone(check_case(MAIN_JMPREL_CASE, failed(0x58F), "FATAL"))
        self.assertIsNotNone(check_case(MAIN_JMPREL_CASE, failed(0x58E), "FATAL"))
        self.assertIsNotNone(check_case(MAIN_JMPREL_CASE, exited(0), "READY"))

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


@unittest.skipIf(shutil.which("nasm") is None, "nasm is required to assemble the probe")
class InitProbeLayoutTests(unittest.TestCase):
    """The probe's checks hold for the layout the reference model gives it."""

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cls.image = build_probe(Path(directory)).read_bytes()

    def test_probe_is_a_two_load_static_executable_with_mapped_headers(self) -> None:
        plan = build_load_plan(self.image)
        self.assertEqual(plan.entry_point, 0x400000 + 64 + 4 * 56)
        self.assertEqual([(s.virtual_address, s.memory_size) for s in plan.segments],
                         [(0x400000, plan.segments[0].file_size), (0x401000, 0x1800)])
        full, layout = append_process_reserves(plan)
        build_page_plan(full)
        self.assertEqual(phdr_address(self.image, full, layout.image_segment_count), 0x400040)
        # Check 19: the break starts on the page after the probe's bss.
        self.assertEqual(layout.heap_base, 0x403000)

    def test_probe_entry_stack_and_reserves(self) -> None:
        full, layout = append_process_reserves(build_load_plan(self.image))
        pages = build_page_plan(full)
        backing = materialize_page_backing(self.image, pages)
        args = LinuxExecArgs(
            argv=(b"/init",), envp=(b"HOME=/", b"TERM=linux"), execfn=b"/init",
            entry=pages.entry_point, phdr=phdr_address(self.image, full, 2), phnum=4,
            random=bytes(range(1, 17)),
        )
        _prepared, initial = build_linux_initial_stack(pages, backing, layout.stack_segment_index, args)
        auxv = dict(initial.auxv)
        self.assertEqual((auxv[ELF64_AT_PHDR], auxv[ELF64_AT_PHNUM], auxv[ELF64_AT_ENTRY]),
                         (0x400040, 4, 0x400120))
        state = process_syscall_state(layout)
        # Checks 20-21 and 27: brk grows 0x21000 inside a 1 MiB heap, and
        # RLIMIT_STACK is the 0x40000-byte stack reserve.
        self.assertGreaterEqual(layout.heap_limit, layout.heap_base + 0x21000)
        self.assertEqual(layout.heap_limit - layout.heap_base, 0x100000)
        self.assertEqual(state.stack_bytes, 0x40000)
        # Check 23: mmap memory lies above the heap reserve and below the stack.
        self.assertGreaterEqual(layout.mmap_base, layout.heap_limit)
        self.assertLess(layout.mmap_limit, initial.rsp)
        self.assertEqual(state.stack_bytes, 64 * ELF64_PAGE_SIZE)


if __name__ == "__main__":
    unittest.main()
