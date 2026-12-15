#!/usr/bin/env python3
"""Host tests for rejection of an invalid CPL3 process exit status."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from elf64_model import (
    ELF64_BOOTSTRAP_TEST_EXIT_CODE,
    ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP,
    ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL,
)
from qemu_boot_test import (
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_HELLO_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    FATAL_MARKERS,
)
from qemu_user_exit_status_test import (
    BAD_USER_EXIT_STATUS_SYSCALL,
    EXPECTED_EXIT_REJECTION_UD_RIP,
    USER_EXIT_STATUS_SYSCALL,
    patch_user_exit_status_argument,
    validate_user_exit_status_failure_output,
)
from qemu_user_write_return_test import (
    EXCEPTION_CS_MARKER,
    EXCEPTION_RIP_MARKER,
    EXCEPTION_VECTOR_MARKER,
    build_user_fixture_negative_qemu_command,
)


def expected_exit_failure_output(
    *,
    hello: str = ELF64_USER_HELLO_OUTPUT,
    vector: int = 6,
    rip: int = EXPECTED_EXIT_REJECTION_UD_RIP,
    cs: int = 0x23,
) -> str:
    return (
        ELF64_USER_STACK_READY_MARKER + "\r\n"
        + hello
        + FATAL_MARKERS[0] + "\r\n"
        + EXCEPTION_VECTOR_MARKER + f"{vector:016X}\r\n"
        + EXCEPTION_RIP_MARKER + f"{rip:016X}\r\n"
        + EXCEPTION_CS_MARKER + f"{cs:016X}\r\n"
    )


class UserExitStatusPatchTests(unittest.TestCase):
    def test_expected_syscall_bytes_match_shared_fixture_abi(self) -> None:
        expected = (
            bytes.fromhex("B8") + struct.pack("<I", ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL)
            + bytes.fromhex("BF") + struct.pack("<I", ELF64_BOOTSTRAP_TEST_EXIT_CODE)
            + bytes.fromhex("0F 05 0F 0B")  # M227: SYSCALL, then UD2
        )
        self.assertEqual(USER_EXIT_STATUS_SYSCALL, expected)
        self.assertEqual(EXPECTED_EXIT_REJECTION_UD_RIP, ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP)

    def test_patch_changes_only_the_exit_status_immediate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            prefix = b"prefix\x00"
            suffix = b"\x90\x90suffix"
            original = prefix + USER_EXIT_STATUS_SYSCALL + suffix
            path.write_bytes(original)

            offset = patch_user_exit_status_argument(path)

            expected = prefix + BAD_USER_EXIT_STATUS_SYSCALL + suffix
            self.assertEqual(offset, len(prefix))
            self.assertEqual(path.read_bytes(), expected)
            self.assertEqual(len(path.read_bytes()), len(original))

    def test_patch_rejects_missing_signature_without_changing_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            original = b"no matching exit syscall"
            path.write_bytes(original)

            with self.assertRaisesRegex(ValueError, "found 0"):
                patch_user_exit_status_argument(path)

            self.assertEqual(path.read_bytes(), original)

    def test_patch_rejects_ambiguous_signature_without_changing_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            original = USER_EXIT_STATUS_SYSCALL + b"middle" + USER_EXIT_STATUS_SYSCALL
            path.write_bytes(original)

            with self.assertRaisesRegex(ValueError, "found 2"):
                patch_user_exit_status_argument(path)

            self.assertEqual(path.read_bytes(), original)

    def test_patch_rejects_symlink_without_touching_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "real-KERNEL.BIN"
            original = USER_EXIT_STATUS_SYSCALL
            target.write_bytes(original)
            alias = root / "KERNEL.BIN"
            alias.symlink_to(target)

            with self.assertRaisesRegex(ValueError, "symbolic-link"):
                patch_user_exit_status_argument(alias)

            self.assertEqual(target.read_bytes(), original)


class UserExitStatusSerialValidationTests(unittest.TestCase):
    def test_exact_status_43_rejection_is_accepted(self) -> None:
        passed, detail = validate_user_exit_status_failure_output(expected_exit_failure_output())
        self.assertTrue(passed, detail)
        self.assertIn("exit status 43", detail)
        self.assertIn("CS 0x23", detail)

    def test_missing_user_hello_is_rejected(self) -> None:
        passed, detail = validate_user_exit_status_failure_output(
            expected_exit_failure_output(hello="not-user-output\r\n")
        )
        self.assertFalse(passed)
        self.assertIn("hello", detail)

    def test_wrong_exception_vector_is_rejected(self) -> None:
        passed, detail = validate_user_exit_status_failure_output(
            expected_exit_failure_output(vector=13)
        )
        self.assertFalse(passed)
        self.assertIn("vector 6", detail)

    def test_wrong_fallback_rip_is_rejected(self) -> None:
        passed, detail = validate_user_exit_status_failure_output(
            expected_exit_failure_output(rip=0x400026)
        )
        self.assertFalse(passed)
        self.assertIn("expected CPL3 UD2", detail)

    def test_ring_zero_selector_is_rejected(self) -> None:
        passed, detail = validate_user_exit_status_failure_output(
            expected_exit_failure_output(cs=0x08)
        )
        self.assertFalse(passed)
        self.assertIn("expected CPL3 code selector", detail)

    def test_missing_cs_selector_is_rejected(self) -> None:
        output = expected_exit_failure_output().split(EXCEPTION_CS_MARKER, 1)[0]
        passed, detail = validate_user_exit_status_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("saved CS selector", detail)

    def test_success_markers_after_invalid_exit_are_rejected(self) -> None:
        for marker in (ELF64_CPL3_READY_MARKER, ELF64_USER_HELLO_READY_MARKER):
            with self.subTest(marker=marker):
                passed, detail = validate_user_exit_status_failure_output(
                    expected_exit_failure_output() + marker + "\r\n"
                )
                self.assertFalse(passed)
                self.assertRegex(detail, "successful CPL3|published hello/exit success")

    def test_fatal_marker_before_hello_is_rejected(self) -> None:
        output = (
            ELF64_USER_STACK_READY_MARKER + "\r\n"
            + FATAL_MARKERS[0] + "\r\n"
            + ELF64_USER_HELLO_OUTPUT
            + EXCEPTION_VECTOR_MARKER + "0000000000000006\r\n"
            + EXCEPTION_RIP_MARKER + f"{EXPECTED_EXIT_REJECTION_UD_RIP:016X}\r\n"
            + EXCEPTION_CS_MARKER + "0000000000000023\r\n"
        )
        passed, detail = validate_user_exit_status_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("fatal exception appeared before", detail)


class UserExitStatusQemuCommandTests(unittest.TestCase):
    def test_negative_test_uses_standard_qemu_topology_and_private_name(self) -> None:
        command = build_user_fixture_negative_qemu_command(
            "qemu-system-x86_64",
            Path("build/test-esp"),
            Path("CODE.fd"),
            Path("VARS-copy.fd"),
            Path("negative.serial.log"),
            vm_name="project-assembly-user-exit-status-negative-test",
        )
        self.assertEqual(
            command[command.index("-name") + 1],
            "project-assembly-user-exit-status-negative-test",
        )
        self.assertIn("q35,accel=tcg", command)
        self.assertIn("-no-reboot", command)
        self.assertIn("-no-shutdown", command)
        self.assertIn("file:negative.serial.log", command)
        self.assertEqual(command[command.index("-monitor") + 1], "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
