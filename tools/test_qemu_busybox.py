#!/usr/bin/env python3
"""Host-side regression tests for the optional BusyBox QEMU runner."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qemu_boot_test import BootTestResult
from qemu_busybox_test import (
    BUSYBOX_SCRIPT_BEGIN,
    BUSYBOX_SCRIPT_DONE,
    BUSYBOX_SCRIPT_EXEC_OK,
    BUSYBOX_SCRIPT_TEST_OK,
    GRAPHICS_STARTED,
    picture_fault,
    program_output,
    run_busybox_test,
    heard_frames,
    sound_fault,
    validate_busybox_output,
)


class BusyBoxQemuTests(unittest.TestCase):
    def test_script_markers_must_all_be_present_in_order(self) -> None:
        output = "\r\n".join((
            GRAPHICS_STARTED,
            BUSYBOX_SCRIPT_BEGIN,
            BUSYBOX_SCRIPT_TEST_OK,
            BUSYBOX_SCRIPT_EXEC_OK,
            BUSYBOX_SCRIPT_DONE,
        ))
        self.assertEqual(
            validate_busybox_output(output),
            (True, "BusyBox read and completed the scripted ext4 shell test"),
        )

    def test_missing_script_output_is_not_a_success(self) -> None:
        passed, detail = validate_busybox_output("kernel reached READY\r\n")
        self.assertFalse(passed)
        self.assertIn(GRAPHICS_STARTED, detail)
        self.assertIn(BUSYBOX_SCRIPT_BEGIN, detail)
        self.assertIn(BUSYBOX_SCRIPT_TEST_OK, detail)
        self.assertIn(BUSYBOX_SCRIPT_EXEC_OK, detail)
        self.assertIn(BUSYBOX_SCRIPT_DONE, detail)

    def test_the_picture_must_be_red_and_blue(self) -> None:
        row = b"\xff\0\0" * 2 + b"\0\0\xff" * 2
        header = b"P6\n4 3\n255\n"
        self.assertIsNone(picture_fault(header + row * 3))
        self.assertIn("left", picture_fault(header + b"\0" * 36))
        self.assertIn("right", picture_fault(header + b"\xff\0\0" * 12))
        self.assertIsNotNone(picture_fault(header + row))
        self.assertIsNotNone(picture_fault(b""))

    def test_the_sound_must_be_complete_and_in_order(self) -> None:
        def record(numbers) -> bytes:
            samples = ((number * 25717 + 0x8000) % 0x10000 - 0x8000 for number in numbers)
            return bytes(44) + b"".join(
                struct.pack("<hh", int(sample * 240 / 255), int((-1 - sample) * 240 / 255) - (sample == 0))
                for sample in samples
            )
        self.assertIsNone(sound_fault(heard_frames(record(range(50)) + bytes(8)), 50))
        self.assertIn("49 frames", sound_fault(heard_frames(record(range(49))), 50))
        self.assertIn("frame 7 ", sound_fault(heard_frames(record([*range(7), 8, 7, *range(9, 50)])), 50))
        self.assertIn("frame 9 ", sound_fault(heard_frames(record([*range(9), *range(8, 49)])), 50))
        self.assertIn("0 frames", sound_fault(heard_frames(b""), 50))

    def test_a_failure_shows_what_the_programs_said(self) -> None:
        output = (
            "Project Rust: early init\nPA_BUSYBOX_SCRIPT_BEGIN\nA\nB\n"
            "/init: line 56: rm: not found\nProject Rust: READY\n"
            "Project Rust: init: /init exited with status (hex): 42\nA\n"
            "Project Rust: exception RIP (hex): 1234\n"
        )
        self.assertEqual(program_output(output).splitlines(), [
            "PA_BUSYBOX_SCRIPT_BEGIN", "/init: line 56: rm: not found",
            "Project Rust: init: /init exited with status (hex): 42",
            "Project Rust: exception RIP (hex): 1234",
        ])

    def test_out_of_order_script_output_is_rejected(self) -> None:
        output = "\n".join((
            GRAPHICS_STARTED,
            BUSYBOX_SCRIPT_BEGIN,
            BUSYBOX_SCRIPT_EXEC_OK,
            BUSYBOX_SCRIPT_DONE,
            BUSYBOX_SCRIPT_TEST_OK,
        ))
        passed, detail = validate_busybox_output(output)
        self.assertFalse(passed)
        self.assertIn("out of order", detail)

    def test_kernel_ready_without_shell_output_reports_baseline_blocker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / "nvme-ext4-busybox.img"
            image.write_bytes(b"\0" * (24 * 1024 * 1024))
            serial = root / "serial.log"
            stderr = root / "stderr.log"
            serial.write_text("kernel reached READY\r\n", encoding="utf-8")
            boot = BootTestResult(True, "READY", "kernel reached its idle loop", serial, stderr)

            with mock.patch("qemu_busybox_test.resolve_ovmf_pair", return_value=(
                root / "CODE.fd", root / "VARS.fd", "found test pair"
            )), mock.patch("qemu_busybox_test.run_boot_test", return_value=boot) as run:
                result = run_busybox_test(
                    qemu="qemu-system-x86_64",
                    esp=root / "esp",
                    nvme_image=image,
                    ovmf_code=root / "CODE.fd",
                    ovmf_vars=root / "VARS.fd",
                    serial_log=serial,
                    stderr_log=stderr,
                    timeout_seconds=1,
                )

            self.assertFalse(result.success)
            self.assertEqual(result.status, "BUSYBOX_NOT_RUN")
            self.assertIn("/init script", result.detail)
            self.assertIn("init: lines", result.detail)
            self.assertEqual(run.call_args.kwargs["nvme_image"], image.resolve())

    def test_script_completion_after_kernel_ready_is_success(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / "nvme-ext4-busybox.img"
            image.write_bytes(b"\0" * (24 * 1024 * 1024))
            serial = root / "serial.log"
            stderr = root / "stderr.log"
            serial.write_text("\n".join((
                GRAPHICS_STARTED,
                BUSYBOX_SCRIPT_BEGIN,
                BUSYBOX_SCRIPT_TEST_OK,
                BUSYBOX_SCRIPT_EXEC_OK,
                BUSYBOX_SCRIPT_DONE,
            )), encoding="utf-8")
            boot = BootTestResult(True, "READY", "kernel reached its idle loop", serial, stderr)

            def boot_with_results(**arguments: object) -> BootTestResult:
                arguments["screenshot"].write_bytes(b"P6\n2 1\n255\n\xff\0\0\0\0\xff")
                arguments["recording"].write_bytes(b"recording")
                return boot

            with mock.patch("qemu_busybox_test.resolve_ovmf_pair", return_value=(
                root / "CODE.fd", root / "VARS.fd", "found test pair"
            )), mock.patch("qemu_busybox_test.run_boot_test", side_effect=boot_with_results), \
                    mock.patch("qemu_busybox_test.heard_frames", side_effect=lambda recording: recording), \
                    mock.patch("qemu_busybox_test.sound_fault", return_value=None) as sound:
                result = run_busybox_test(
                    nvme_image=image,
                    ovmf_code=root / "CODE.fd",
                    ovmf_vars=root / "VARS.fd",
                    esp=root / "esp",
                    serial_log=serial,
                    stderr_log=stderr,
                    timeout_seconds=1,
                )
            self.assertTrue(result.success)
            self.assertEqual(result.status, "READY")
            sound.assert_called_once_with(b"recording")

    def test_wrong_image_size_is_rejected_before_qemu(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / "wrong.img"
            image.write_bytes(b"wrong")
            with mock.patch("qemu_busybox_test.run_boot_test") as run:
                result = run_busybox_test(
                    nvme_image=image,
                    serial_log=root / "serial.log",
                    stderr_log=root / "stderr.log",
                )
            self.assertEqual(result.status, "INVALID")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
