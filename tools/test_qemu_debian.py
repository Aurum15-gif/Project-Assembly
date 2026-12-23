#!/usr/bin/env python3
"""Exercise the serial protocol without claiming a Debian boot passed."""
import unittest
from pathlib import Path

from qemu_debian_test import (
    COMMAND, DYNAMIC_EXECUTION_BLOCKED_STATUS, INIT_FAILED_MARKER,
    LoginSession, MARKER, classify_debian_output, page_fault, window_fault,
)

ROOT = Path(__file__).resolve().parents[1]


class DebianFixtureTrustTests(unittest.TestCase):
    def test_an_init_that_ends_is_reported_once_its_status_is_complete(self):
        from qemu_boot_test import INIT_EXITED_MARKER
        from qemu_debian_test import classify_debian_output
        line = f"{INIT_EXITED_MARKER} {127:016X}"
        self.assertEqual(classify_debian_output(line), "INCOMPLETE")
        self.assertEqual(classify_debian_output(line + "\r\n"), "INIT_EXITED")

    def test_fixture_builder_inspects_unmodified_init_and_interpreter(self):
        source = (ROOT / "tools" / "make_debian_ext4_fixture.sh").read_text(encoding="utf-8")
        self.assertIn("--include=sysvinit-core", source)
        self.assertIn('python3 "$ROOT/tools/inspect_debian_elf.py" "$CONTENT"', source)
        self.assertLess(
            source.index('python3 "$ROOT/tools/inspect_debian_elf.py" "$CONTENT"'),
            source.index('ln -s sbin/init "$CONTENT/init"'),
        )


    def test_snapshot_uses_explicit_debian_archive_signing_keyring(self):
        source = (ROOT / "tools" / "make_debian_ext4_fixture.sh").read_text(encoding="utf-8")
        self.assertIn("debian-archive-keyring", source)
        self.assertIn("signed-by=/usr/share/keyrings/debian-archive-keyring.gpg", source)
        self.assertIn("check-valid-until=no", source)
        self.assertNotIn("trusted=yes", source)
        self.assertNotIn("allow-unauthenticated", source)


class DebianDiagnosticClassificationTest(unittest.TestCase):
    def test_expected_dynamic_execution_guard_is_not_misreported_as_kernel_fatal(self):
        output = (
            "Project Assembly: kernel READY\n"
            + INIT_FAILED_MARKER
            + f" {DYNAMIC_EXECUTION_BLOCKED_STATUS:016X}\n"
        )
        self.assertEqual(classify_debian_output(output), "DYNAMIC_EXECUTION_BLOCKED")

    def test_fragmented_dynamic_guard_status_is_not_misclassified(self):
        prefix = "Project Assembly: kernel READY\n" + INIT_FAILED_MARKER
        self.assertEqual(classify_debian_output(prefix), "INCOMPLETE")
        suffix = f" {DYNAMIC_EXECUTION_BLOCKED_STATUS:016X}\n"
        self.assertEqual(classify_debian_output(prefix + suffix), "DYNAMIC_EXECUTION_BLOCKED")

    def test_other_init_failure_remains_a_kernel_fatal_diagnostic(self):
        output = (
            "Project Assembly: kernel READY\n"
            + INIT_FAILED_MARKER
            + " 000000000000020D\n"
        )
        self.assertEqual(classify_debian_output(output), "KERNEL_FATAL")


class LoginSessionTest(unittest.TestCase):
    def test_fragmented_login_and_command(self):
        session = LoginSession()
        self.assertIsNone(session.feed(b"kernel READY\r\nassembly log"))
        self.assertEqual(session.feed(b"in: "), b"stage7\n")
        self.assertIsNone(session.feed(b"stage7\r\nPass"))
        self.assertEqual(session.feed(b"word: "), b"assembly-test\n")
        self.assertEqual(session.feed(b"\r\nWelcome\r\n$ "), COMMAND)
        self.assertNotIn(MARKER, COMMAND)
        self.assertIsNone(session.feed(COMMAND))
        self.assertEqual(session.state, "COMMAND_NOT_CONFIRMED")
        self.assertIsNone(session.feed(MARKER[:9]))
        self.assertIsNone(session.feed(MARKER[9:] + b"\r\n"))
        self.assertEqual(session.state, "READY")

    def test_no_false_success(self):
        session = LoginSession()
        for data in (MARKER + b"\n", b"Password: ", b"\n$ "):
            self.assertIsNone(session.feed(data))
        self.assertEqual(session.state, "LOGIN_NOT_REACHED")

    def test_login_failure_does_not_pass(self):
        session = LoginSession()
        session.feed(b"assembly login: ")
        session.feed(b"\nPassword: ")
        session.feed(b"\nLogin incorrect\nassembly login: ")
        self.assertEqual(session.state, "SHELL_NOT_REACHED")

    def test_marker_must_be_complete_output_line(self):
        session = LoginSession()
        session.feed(b"login: ")
        session.feed(b"\nPassword: ")
        session.feed(b"\n$ ")
        session.feed(b"prefix " + MARKER + b"\n" + MARKER)
        self.assertEqual(session.state, "COMMAND_NOT_CONFIRMED")
        session.feed(b"\n")
        self.assertEqual(session.state, "READY")


class WindowPictureTest(unittest.TestCase):
    @staticmethod
    def picture(color) -> bytes:
        pixels = b"".join(bytes(color(x, y)) for y in range(120) for x in range(160))
        return b"P6\n160 120\n255\n" + pixels

    def test_a_window_has_many_colors_and_changes(self):
        first = self.picture(lambda x, y: (x, y, 0))
        second = self.picture(lambda x, y: (x, y, 9))
        self.assertIsNone(window_fault(first, second))
        self.assertIn("change", window_fault(first, first))

    def test_a_page_has_the_color_that_its_script_got(self):
        picture = b"P6\n120 100\n255\n" + bytes((1, 2, 255)) * 12_000
        self.assertIsNone(page_fault(picture, b"#0102ff"))
        self.assertIn("#0102ff", page_fault(picture, b"#0102fe"))
        self.assertIn("2 colors", page_fault(picture[:-3 * 60] + bytes(3 * 60), b"#0102ff"))
        self.assertIn("no picture", page_fault(b"", b"#0102ff"))

    def test_other_pictures_do_not_pass(self):
        plain = self.picture(lambda x, y: (1, 2, 3))
        moving = self.picture(lambda x, y: (x, y, 0))
        self.assertIn("colors", window_fault(plain, moving))
        self.assertIn("no picture", window_fault(b"", moving))
        self.assertIn("complete", window_fault(moving[:200], moving))


if __name__ == "__main__":
    unittest.main()
