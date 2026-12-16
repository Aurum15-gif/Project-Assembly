#!/usr/bin/env python3
"""Exercise the serial protocol without claiming a Debian boot passed."""
import unittest

from qemu_debian_test import COMMAND, LoginSession, MARKER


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


if __name__ == "__main__":
    unittest.main()
