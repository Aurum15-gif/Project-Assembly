#!/usr/bin/env python3
"""Host tests for the real QEMU CPL3 bad write-return boot test."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from qemu_boot_test import (
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_HELLO_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    FATAL_MARKERS,
)
from qemu_user_write_return_test import (
    BAD_WRITE_RETURN_COMPARATOR,
    WRITE_RETURN_COMPARATOR,
    EXCEPTION_RIP_MARKER,
    EXCEPTION_CS_MARKER,
    EXCEPTION_VECTOR_MARKER,
    build_user_write_return_qemu_command,
    patch_user_write_return_comparator,
    validate_user_write_return_failure_output,
)


def expected_failure_output(
    *,
    hello: str = ELF64_USER_HELLO_OUTPUT,
    vector: int = 6,
    rip: int = 0x40001B,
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


class UserWriteReturnPatchTests(unittest.TestCase):
    def test_patch_changes_only_the_fixture_comparison_immediate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            prefix = b"prefix\x00"
            suffix = b"\x90\x90suffix"
            original = prefix + WRITE_RETURN_COMPARATOR + suffix
            path.write_bytes(original)

            offset = patch_user_write_return_comparator(path)

            expected = prefix + BAD_WRITE_RETURN_COMPARATOR + suffix
            self.assertEqual(offset, len(prefix))
            self.assertEqual(path.read_bytes(), expected)
            self.assertEqual(len(path.read_bytes()), len(original))

    def test_patch_rejects_missing_signature_without_changing_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            original = b"no fixture comparator"
            path.write_bytes(original)

            with self.assertRaisesRegex(ValueError, "found 0"):
                patch_user_write_return_comparator(path)

            self.assertEqual(path.read_bytes(), original)

    def test_patch_rejects_symlink_without_touching_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "real-KERNEL.BIN"
            original = WRITE_RETURN_COMPARATOR
            target.write_bytes(original)
            alias = root / "KERNEL.BIN"
            alias.symlink_to(target)

            with self.assertRaisesRegex(ValueError, "symbolic-link"):
                patch_user_write_return_comparator(alias)

            self.assertEqual(target.read_bytes(), original)

    def test_patch_rejects_ambiguous_signature_without_changing_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "KERNEL.BIN"
            original = WRITE_RETURN_COMPARATOR + b"middle" + WRITE_RETURN_COMPARATOR
            path.write_bytes(original)

            with self.assertRaisesRegex(ValueError, "found 2"):
                patch_user_write_return_comparator(path)

            self.assertEqual(path.read_bytes(), original)


class UserWriteReturnSerialValidationTests(unittest.TestCase):
    def test_exact_user_ud2_after_hello_is_accepted(self) -> None:
        passed, detail = validate_user_write_return_failure_output(expected_failure_output())
        self.assertTrue(passed, detail)
        self.assertIn("CPL3", detail)

    def test_missing_user_hello_is_rejected(self) -> None:
        passed, detail = validate_user_write_return_failure_output(
            expected_failure_output(hello="not-user-output\r\n")
        )
        self.assertFalse(passed)
        self.assertIn("hello", detail)

    def test_missing_stack_proof_is_rejected(self) -> None:
        output = expected_failure_output().replace(ELF64_USER_STACK_READY_MARKER + "\r\n", "")
        passed, detail = validate_user_write_return_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("user stack", detail)

    def test_wrong_exception_vector_is_rejected(self) -> None:
        passed, detail = validate_user_write_return_failure_output(
            expected_failure_output(vector=13)
        )
        self.assertFalse(passed)
        self.assertIn("vector 6", detail)

    def test_wrong_ud2_rip_is_rejected(self) -> None:
        passed, detail = validate_user_write_return_failure_output(
            expected_failure_output(rip=0x400018)
        )
        self.assertFalse(passed)
        self.assertIn("expected CPL3 UD2", detail)

    def test_ring_zero_cs_selector_is_rejected(self) -> None:
        passed, detail = validate_user_write_return_failure_output(
            expected_failure_output(cs=0x08)
        )
        self.assertFalse(passed)
        self.assertIn("expected CPL3 code selector", detail)

    def test_missing_cs_selector_diagnostic_is_rejected(self) -> None:
        output = expected_failure_output().split(EXCEPTION_CS_MARKER, 1)[0]
        passed, detail = validate_user_write_return_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("saved CS selector", detail)

    def test_success_markers_after_bad_return_are_rejected(self) -> None:
        output = expected_failure_output() + ELF64_CPL3_READY_MARKER + "\r\n"
        passed, detail = validate_user_write_return_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("successful CPL3", detail)

    def test_fatal_before_user_output_is_rejected(self) -> None:
        output = (
            ELF64_USER_STACK_READY_MARKER + "\r\n"
            + FATAL_MARKERS[0] + "\r\n"
            + ELF64_USER_HELLO_OUTPUT
            + EXCEPTION_VECTOR_MARKER + "0000000000000006\r\n"
            + EXCEPTION_RIP_MARKER + "0000000000400016\r\n"
        )
        passed, detail = validate_user_write_return_failure_output(output)
        self.assertFalse(passed)
        self.assertIn("hello", detail)


class UserWriteReturnQemuCommandTests(unittest.TestCase):
    def test_negative_test_uses_standard_qemu_topology_and_private_name(self) -> None:
        command = build_user_write_return_qemu_command(
            "qemu-system-x86_64",
            Path("build/test-esp"),
            Path("CODE.fd"),
            Path("VARS-copy.fd"),
            Path("negative.serial.log"),
        )
        self.assertEqual(
            command[command.index("-name") + 1],
            "project-assembly-user-write-return-negative-test",
        )
        self.assertIn("q35,accel=tcg", command)
        self.assertIn("-no-reboot", command)
        self.assertIn("-no-shutdown", command)
        self.assertIn("file:negative.serial.log", command)
        self.assertEqual(command[command.index("-monitor") + 1], "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
