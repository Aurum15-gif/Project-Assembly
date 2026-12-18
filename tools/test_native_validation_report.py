#!/usr/bin/env python3
"""Exercise the always-run CI validation report and artifact manifest."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import native_validation_report as report_module
from qemu_boot_test import (
    APIC_TIMER_MARKER,
    AP_INIT_MARKER,
    AP_INIT_COMPLETE_MARKER,
    AP_TRAMPOLINE_READY_MARKER,
    AP_TRAMPOLINE_ARRIVED_MARKER,
    AP_SCHEDULER_READY_MARKER,
    AP_SCHEDULER_IDLE_MARKER,
    AP_ONLINE_MARKER,
    AP_REMOTE_TLB_MARKER,
    AP_LOCAL_TIMER_MARKER,
    AP_LOCAL_TIMER_COUNT_MARKER,
    AP_LOCAL_SCHEDULER_MARKER,
    AP_LOCAL_SCHEDULER_A_RUNS_MARKER,
    AP_LOCAL_SCHEDULER_B_RUNS_MARKER,
    AP_LOCAL_SCHEDULER_SWITCHES_MARKER,
    AP_RESOURCE_RESERVED_MARKER,
    AP_RESOURCE_BATCH_MARKER,
    AP_RESOURCE_GATE_MARKER,
    AP_RESOURCE_MAPPED_MARKER,
    AP_RESOURCE_MAP_GATE_MARKER,
    BOOT_PROGRESS_MARKERS,
    FATAL_MARKERS,
    READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    SCHEDULER_MARKER,
    SCHEDULER_OUTPUT_SEQUENCE,
    QEMU_VCPU_COUNT,
)

# A complete boot log includes the timer count and real thread-output gate.
def _boot_log_lines() -> tuple[str, ...]:
    lines = []
    apic_ids = range(1, QEMU_VCPU_COUNT)
    for marker in BOOT_PROGRESS_MARKERS:
        if marker == APIC_TIMER_MARKER:
            lines.append(f"{marker} 00000000000003E8")
        elif marker == AP_RESOURCE_BATCH_MARKER:
            lines.extend(
                f"{AP_RESOURCE_RESERVED_MARKER} {apic_id:016X}"
                for apic_id in apic_ids
            )
            lines.append(f"{marker} {QEMU_VCPU_COUNT - 1:016X}")
        elif marker == AP_RESOURCE_GATE_MARKER:
            lines.append(marker)
        elif marker == AP_RESOURCE_MAP_GATE_MARKER:
            lines.extend(
                f"{AP_RESOURCE_MAPPED_MARKER} {apic_id:016X}"
                for apic_id in apic_ids
            )
            lines.append(marker)
        elif marker == AP_TRAMPOLINE_READY_MARKER:
            for apic_id in apic_ids:
                value = f" {apic_id:016X}"
                lines.extend((
                    AP_INIT_MARKER + value,
                    AP_TRAMPOLINE_READY_MARKER + value,
                    AP_TRAMPOLINE_ARRIVED_MARKER + value,
                    AP_SCHEDULER_READY_MARKER + value,
                    AP_SCHEDULER_IDLE_MARKER + value,
                ))
        elif marker in (
            AP_TRAMPOLINE_ARRIVED_MARKER,
            AP_SCHEDULER_READY_MARKER,
            AP_SCHEDULER_IDLE_MARKER,
        ):
            continue
        elif marker in (AP_ONLINE_MARKER, AP_REMOTE_TLB_MARKER):
            lines.extend(f"{marker} {apic_id:016X}" for apic_id in apic_ids)
        elif marker == AP_LOCAL_TIMER_MARKER:
            for apic_id in apic_ids:
                lines.extend((
                    f"{marker} {apic_id:016X}",
                    f"{AP_LOCAL_TIMER_COUNT_MARKER} 0000000000000001",
                ))
        elif marker == AP_LOCAL_SCHEDULER_MARKER:
            for apic_id in apic_ids:
                lines.extend((
                    f"{marker} {apic_id:016X}",
                    f"{AP_LOCAL_SCHEDULER_A_RUNS_MARKER} 0000000000000001",
                    f"{AP_LOCAL_SCHEDULER_B_RUNS_MARKER} 0000000000000001",
                    f"{AP_LOCAL_SCHEDULER_SWITCHES_MARKER} 0000000000000002",
                ))
        elif marker == AP_INIT_COMPLETE_MARKER:
            lines.append(marker)
        elif marker == SCHEDULER_MARKER:
            lines.extend((SCHEDULER_OUTPUT_SEQUENCE, marker))
        else:
            lines.append(marker)
    return tuple(lines)


BOOT_LOG_LINES = _boot_log_lines()
from qemu_fault_delivery_test import NMI_DELIVERY_MARKER
from qemu_mce_delivery_test import MCE_DELIVERY_MARKER
from qemu_double_fault_delivery_test import DOUBLE_FAULT_DELIVERY_MARKER
from qemu_user_write_return_test import EXCEPTION_VECTOR_MARKER, EXCEPTION_RIP_MARKER


class NativeValidationReportTests(unittest.TestCase):
    def _empty_env(self, **values: str) -> dict[str, str]:
        return {**values}

    def test_report_records_step_outcomes_without_assuming_missing_steps_passed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            report = report_module.collect_report(
                build_dir=build,
                root=Path(temporary),
                environ=self._empty_env(
                    NATIVE_STEP_BOOTSTRAP="success",
                    NATIVE_STEP_NATIVE_BUILD="skipped",
                ),
            )
        self.assertEqual(report["step_outcomes"]["toolchain_bootstrap"], "success")
        self.assertEqual(report["step_outcomes"]["native_build"], "skipped")
        self.assertEqual(report["step_outcomes"]["qemu_boot"], "not_reported")
        self.assertEqual(report["step_outcomes"]["qemu_nmi_test"], "not_reported")
        self.assertEqual(report["step_outcomes"]["qemu_mce_test"], "not_reported")
        self.assertEqual(report["step_outcomes"]["qemu_double_fault_test"], "not_reported")
        self.assertEqual(report["step_outcomes"]["qemu_user_write_return_test"], "not_reported")
        self.assertEqual(report["step_outcomes"]["debian_login_shell_test"], "not_reported")
        self.assertFalse(report["nmi_delivery_verified"])
        self.assertFalse(report["mce_delivery_verified"])
        self.assertFalse(report["double_fault_delivery_verified"])
        self.assertFalse(report["user_write_return_failure_verified"])
        self.assertFalse(report["native_build_verified"])
        self.assertFalse(report["virtual_boot_verified"])

    def test_debian_login_shell_outcome_and_serial_log_are_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir(parents=True)
            (build / "debian-test.serial.log").write_text(
                "PA_DEBIAN_LOGIN_OK\\n", encoding="ascii"
            )
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_DEBIAN_TEST="success"),
            )
        self.assertEqual(report["step_outcomes"]["debian_login_shell_test"], "success")
        artifact = next(item for item in report["artifacts"] if item["path"] == "debian-test.serial.log")
        self.assertTrue(artifact["exists"])
        self.assertEqual(artifact["status"], "present")
    def test_artifact_manifest_records_size_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            path = build / "esp/EFI/BOOT/BOOTX64.EFI"
            path.parent.mkdir(parents=True)
            payload = b"verified efi fixture"
            path.write_bytes(payload)
            item = report_module._artifact_record(build, "esp/EFI/BOOT/BOOTX64.EFI")
        self.assertTrue(item["exists"])
        self.assertEqual(item["size_bytes"], len(payload))
        self.assertEqual(item["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(item["status"], "present")

    def test_missing_artifact_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            item = report_module._artifact_record(Path(temporary), "kernel-reloc.elf")
        self.assertFalse(item["exists"])
        self.assertEqual(item["status"], "missing")

    def test_artifact_symlink_cannot_escape_build_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build = root / "build"
            build.mkdir()
            outside = root / "secret"
            outside.write_text("not an artifact", encoding="utf-8")
            (build / "kernel-reloc.elf").symlink_to(outside)
            item = report_module._artifact_record(build, "kernel-reloc.elf")
        self.assertFalse(item["exists"])
        self.assertEqual(item["status"], "unsafe_path")

    def test_native_build_requires_success_outcome_and_all_primary_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            for relative in report_module.ARTIFACT_PATHS[:5]:
                path = build / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            # Missing the sixth primary artifact (kernel-reloc.map) must prevent verification.
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_NATIVE_BUILD="success"),
            )
        self.assertFalse(report["native_build_verified"])

    def test_native_build_is_verified_only_when_six_artifacts_exist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            for relative in report_module.ARTIFACT_PATHS[:6]:
                path = build / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_NATIVE_BUILD="success"),
            )
        self.assertTrue(report["native_build_verified"])

    def test_virtual_boot_requires_success_and_ready_serial_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "boot-test.serial.log").write_text(
                "\n".join((*BOOT_LOG_LINES, READY_MARKER)) + "\n", encoding="utf-8"
            )
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_BOOT="success"),
            )
        self.assertEqual(report["serial_classification"], "READY")
        self.assertTrue(report["virtual_boot_verified"])

    def test_nmi_delivery_report_requires_step_success_and_ordered_serial_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "nmi-test.serial.log").write_text(
                "\n".join((*BOOT_LOG_LINES, READY_MARKER, NMI_DELIVERY_MARKER, FATAL_MARKERS[0])) + "\n",
                encoding="utf-8",
            )
            passed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_NMI_TEST="success"),
            )
            failed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_NMI_TEST="failure"),
            )
        self.assertTrue(passed["nmi_delivery_verified"])
        self.assertFalse(failed["nmi_delivery_verified"])
        self.assertIn("vector 2", passed["nmi_delivery_detail"])

    def test_machine_check_delivery_report_requires_step_success_and_ordered_serial_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "mce-test.serial.log").write_text(
                "\n".join((*BOOT_LOG_LINES, READY_MARKER, MCE_DELIVERY_MARKER, FATAL_MARKERS[0])) + "\n",
                encoding="utf-8",
            )
            passed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_MCE_TEST="success"),
            )
            failed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_MCE_TEST="failure"),
            )
        self.assertTrue(passed["mce_delivery_verified"])
        self.assertFalse(failed["mce_delivery_verified"])
        self.assertIn("vector 18", passed["mce_delivery_detail"])

    def test_double_fault_delivery_report_requires_step_success_and_ordered_serial_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "double-fault-test.serial.log").write_text(
                "\n".join((*BOOT_LOG_LINES, READY_MARKER, DOUBLE_FAULT_DELIVERY_MARKER, FATAL_MARKERS[0])) + "\n",
                encoding="utf-8",
            )
            passed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_DOUBLE_FAULT_TEST="success"),
            )
            failed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_DOUBLE_FAULT_TEST="failure"),
            )
        self.assertTrue(passed["double_fault_delivery_verified"])
        self.assertFalse(failed["double_fault_delivery_verified"])
        self.assertIn("vector 8", passed["double_fault_delivery_detail"])

    def test_user_write_return_failure_report_requires_step_success_and_exact_cpl3_fault(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            output = (
                ELF64_USER_STACK_READY_MARKER + "\r\n"
                + ELF64_USER_HELLO_OUTPUT
                + FATAL_MARKERS[0] + "\r\n"
                + EXCEPTION_VECTOR_MARKER + "0000000000000006\r\n"
                + EXCEPTION_RIP_MARKER + "000000000040001B\r\n"
                + "Project Assembly: exception CS (hex): 0000000000000023\r\n"
            )
            (build / "user-write-return-test.serial.log").write_bytes(output.encode("ascii"))
            passed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_USER_WRITE_RETURN_TEST="success"),
            )
            failed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_USER_WRITE_RETURN_TEST="failure"),
            )
        self.assertTrue(passed["user_write_return_failure_verified"])
        self.assertFalse(failed["user_write_return_failure_verified"])
        self.assertIn("CPL3", passed["user_write_return_failure_detail"])

    def test_user_exit_status_failure_report_requires_step_success_and_exact_cpl3_fault(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            output = (
                ELF64_USER_STACK_READY_MARKER + "\r\n"
                + ELF64_USER_HELLO_OUTPUT
                + "Project Assembly: user process exited with status (hex): 000000000000002B\r\n"
                + "Project Assembly: ELF64 CPL3 entry/exit transition failed; status (hex): 000000000000002B\r\n"
            )
            (build / "user-exit-status-test.serial.log").write_bytes(output.encode("ascii"))
            passed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_USER_EXIT_STATUS_TEST="success"),
            )
            failed = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_USER_EXIT_STATUS_TEST="failure"),
            )
        self.assertTrue(passed["user_exit_status_failure_verified"])
        self.assertFalse(failed["user_exit_status_failure_verified"])
        self.assertIn("status 43", passed["user_exit_status_failure_detail"])

    def test_idle_marker_without_startup_milestones_is_not_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "boot-test.serial.log").write_text(
                READY_MARKER + "\n", encoding="utf-8"
            )
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_BOOT="success"),
            )
        self.assertFalse(report["virtual_boot_verified"])
        self.assertEqual(report["serial_classification"], "INCOMPLETE")

    def test_qemu_success_without_ready_marker_is_not_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary) / "build"
            build.mkdir()
            (build / "boot-test.serial.log").write_text("still booting\n", encoding="utf-8")
            report = report_module.collect_report(
                build_dir=build, root=Path(temporary),
                environ=self._empty_env(NATIVE_STEP_QEMU_BOOT="success"),
            )
        self.assertFalse(report["virtual_boot_verified"])
        self.assertEqual(report["serial_classification"], "WAIT")

    def test_main_writes_json_markdown_and_github_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build = root / "build"
            output = root / "reports/native.json"
            summary = root / "step-summary.md"
            summary.write_text("existing summary\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}, clear=False):
                result = report_module.main(["--build-dir", str(build), "--output", str(output)])
            self.assertEqual(result, 0)
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema_version"], 1)
            self.assertTrue(output.with_suffix(".md").is_file())
            self.assertIn("existing summary", summary.read_text(encoding="utf-8"))
            self.assertIn("Project Assembly native validation report", summary.read_text(encoding="utf-8"))

    def test_markdown_disclaims_native_validation_when_steps_are_not_successful(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = report_module.collect_report(
                build_dir=Path(temporary) / "build", root=Path(temporary),
                environ=self._empty_env(),
            )
        markdown = report_module.render_markdown(report)
        self.assertIn("does not establish native assembly, linking, or firmware boot", markdown)
        self.assertIn("Native build verified: **no**", markdown)
        self.assertIn("Virtual boot verified: **no**", markdown)


if __name__ == "__main__":
    unittest.main(verbosity=2)
