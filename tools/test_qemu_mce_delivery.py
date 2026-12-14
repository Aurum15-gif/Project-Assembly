#!/usr/bin/env python3
"""Host-side tests for the bounded QEMU MCE delivery smoke-test harness."""
from __future__ import annotations

import unittest
from pathlib import Path

from qemu_boot_test import (APIC_TIMER_MARKER, AP_INIT_MARKER, AP_INIT_COMPLETE_MARKER, AP_TRAMPOLINE_READY_MARKER, AP_TRAMPOLINE_ARRIVED_MARKER, AP_SCHEDULER_READY_MARKER, AP_SCHEDULER_IDLE_MARKER, AP_ONLINE_MARKER, AP_REMOTE_TLB_MARKER, AP_REMOTE_TLB_SKIPPED_MARKER, AP_LOCAL_TIMER_MARKER, AP_LOCAL_TIMER_COUNT_MARKER, AP_LOCAL_SCHEDULER_MARKER, AP_LOCAL_SCHEDULER_A_RUNS_MARKER, AP_LOCAL_SCHEDULER_B_RUNS_MARKER, AP_LOCAL_SCHEDULER_SWITCHES_MARKER, AP_RESOURCE_RESERVED_MARKER, AP_RESOURCE_BATCH_MARKER, AP_RESOURCE_GATE_MARKER, AP_RESOURCE_MAPPED_MARKER, AP_RESOURCE_MAP_GATE_MARKER, BOOT_PROGRESS_MARKERS, FATAL_MARKERS, READY_MARKER, SCHEDULER_MARKER, SCHEDULER_OUTPUT_SEQUENCE, QEMU_VCPU_COUNT)
from qemu_mce_delivery_test import (
    MCE_DELIVERY_MARKER,
    MCE_HMP_COMMAND,
    build_mce_qemu_command,
    validate_mce_serial_output,
)


def _ready_markers(markers=BOOT_PROGRESS_MARKERS):
    progress = list(markers)
    if APIC_TIMER_MARKER in progress:
        progress[progress.index(APIC_TIMER_MARKER)] += " 0000000000000001"
    if AP_RESOURCE_BATCH_MARKER in progress:
        index = progress.index(AP_RESOURCE_BATCH_MARKER)
        for apic_id in range(QEMU_VCPU_COUNT - 1, 0, -1):
            progress.insert(index, AP_RESOURCE_RESERVED_MARKER + f" {apic_id:016X}")
        progress[index + QEMU_VCPU_COUNT - 1] = (
            AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}"
        )
    if AP_RESOURCE_MAP_GATE_MARKER in progress:
        progress.insert(
            progress.index(AP_RESOURCE_MAP_GATE_MARKER),
            AP_RESOURCE_MAPPED_MARKER + " 0000000000000001",
        )
    if AP_TRAMPOLINE_READY_MARKER in progress:
        index = progress.index(AP_TRAMPOLINE_READY_MARKER)
        progress.insert(index, AP_INIT_MARKER + " 0000000000000001")
        progress[index + 1] = AP_TRAMPOLINE_READY_MARKER + " 0000000000000001"
    if AP_TRAMPOLINE_ARRIVED_MARKER in progress:
        index = progress.index(AP_TRAMPOLINE_ARRIVED_MARKER)
        progress[index] = AP_TRAMPOLINE_ARRIVED_MARKER + " 0000000000000001"
    if AP_SCHEDULER_READY_MARKER in progress:
        index = progress.index(AP_SCHEDULER_READY_MARKER)
        progress[index] = AP_SCHEDULER_READY_MARKER + " 0000000000000001"
    if AP_SCHEDULER_IDLE_MARKER in progress:
        index = progress.index(AP_SCHEDULER_IDLE_MARKER)
        progress[index] = AP_SCHEDULER_IDLE_MARKER + " 0000000000000001"
    if AP_ONLINE_MARKER in progress:
        index = progress.index(AP_ONLINE_MARKER)
        progress[index] = AP_ONLINE_MARKER + " 0000000000000001"
    if AP_REMOTE_TLB_MARKER in progress:
        index = progress.index(AP_REMOTE_TLB_MARKER)
        progress[index] = AP_REMOTE_TLB_MARKER + " 0000000000000001"
    if AP_LOCAL_TIMER_MARKER in progress:
        index = progress.index(AP_LOCAL_TIMER_MARKER)
        progress[index] = AP_LOCAL_TIMER_MARKER + " 0000000000000001"
        progress.insert(index + 1, AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001")
    if AP_LOCAL_SCHEDULER_MARKER in progress:
        index = progress.index(AP_LOCAL_SCHEDULER_MARKER)
        progress[index] = AP_LOCAL_SCHEDULER_MARKER + " 0000000000000001"
        progress[index + 1:index + 1] = (
            AP_LOCAL_SCHEDULER_A_RUNS_MARKER + " 0000000000000001",
            AP_LOCAL_SCHEDULER_B_RUNS_MARKER + " 0000000000000001",
            AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000002",
        )
    if SCHEDULER_MARKER in progress:
        progress.insert(progress.index(SCHEDULER_MARKER), SCHEDULER_OUTPUT_SEQUENCE)
    return tuple(progress)


class QemuMceDeliveryTests(unittest.TestCase):
    def _ready_output(self) -> str:
        return "\n".join((*_ready_markers(), READY_MARKER))

    def test_mce_marker_and_fatal_halt_must_follow_ready(self) -> None:
        output = "\n".join((self._ready_output(), MCE_DELIVERY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_mce_serial_output(output)
        self.assertTrue(passed, detail)

    def test_identity_plan_unavailable_cannot_claim_ready(self) -> None:
        markers = list(_ready_markers())
        markers[7] = "Project Assembly: boot-continuity identity-map plan unavailable"
        output = "\n".join((*markers, READY_MARKER, MCE_DELIVERY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_mce_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("kernel READY marker preceded or omitted startup milestones", detail)

    def test_generic_fatal_without_vector_two_marker_is_not_mce_pass(self) -> None:
        output = "\n".join((self._ready_output(), FATAL_MARKERS[0]))
        passed, detail = validate_mce_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("vector-18", detail)

    def test_mce_marker_without_fatal_halt_is_not_pass(self) -> None:
        output = "\n".join((self._ready_output(), MCE_DELIVERY_MARKER))
        passed, detail = validate_mce_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("fatal halt", detail)

    def test_mce_marker_before_ready_is_rejected(self) -> None:
        output = "\n".join((MCE_DELIVERY_MARKER, *_ready_markers(), READY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_mce_serial_output(output)
        self.assertFalse(passed)
        self.assertIn("after READY", detail)

    def test_hmp_command_targets_one_cpu_with_uncorrected_valid_status(self) -> None:
        self.assertEqual(MCE_HMP_COMMAND, "mce 0 0 0xa000000000000000 0x5 0 0")

    def test_qemu_command_exposes_only_the_test_monitor_socket(self) -> None:
        command = build_mce_qemu_command(
            "qemu-system-x86_64",
            Path("build/esp"),
            Path("CODE.fd"),
            Path("VARS.fd"),
            Path("mce.serial.log"),
            Path("/tmp/pa-mce-monitor.sock"),
        )
        monitor = command.index("-monitor")
        self.assertEqual(command[monitor + 1], "unix:/tmp/pa-mce-monitor.sock,server=on,wait=off")
        self.assertNotEqual(command[monitor + 1], "none")
        self.assertIn("-serial", command)
        self.assertIn("file:mce.serial.log", command)


if __name__ == "__main__":
    unittest.main(verbosity=2)
