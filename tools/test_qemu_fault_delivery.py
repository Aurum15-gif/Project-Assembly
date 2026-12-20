#!/usr/bin/env python3
"""Host-side tests for the bounded QEMU fault delivery smoke-test harness."""
from __future__ import annotations

import unittest
from pathlib import Path

from qemu_boot_test import (APIC_TIMER_MARKER, AP_INIT_MARKER, AP_TRAMPOLINE_READY_MARKER, AP_TRAMPOLINE_ARRIVED_MARKER, AP_SCHEDULER_READY_MARKER, AP_SCHEDULER_IDLE_MARKER, AP_ONLINE_MARKER, AP_REMOTE_TLB_MARKER, AP_LOCAL_TIMER_MARKER, AP_LOCAL_TIMER_COUNT_MARKER, AP_LOCAL_SCHEDULER_MARKER, AP_LOCAL_SCHEDULER_A_RUNS_MARKER, AP_LOCAL_SCHEDULER_B_RUNS_MARKER, AP_LOCAL_SCHEDULER_SWITCHES_MARKER, AP_RESOURCE_RESERVED_MARKER, AP_RESOURCE_BATCH_MARKER, AP_RESOURCE_MAPPED_MARKER, AP_RESOURCE_MAP_GATE_MARKER, BOOT_PROGRESS_MARKERS, FATAL_MARKERS, READY_MARKER, SCHEDULER_MARKER, SCHEDULER_OUTPUT_SEQUENCE, QEMU_VCPU_COUNT)
from qemu_fault_delivery_test import MCE, NMI, build_delivery_command, validate_delivery


def ready_markers(markers=BOOT_PROGRESS_MARKERS):
    progress = list(markers)
    apic_ids = range(1, QEMU_VCPU_COUNT)
    if APIC_TIMER_MARKER in progress:
        progress[progress.index(APIC_TIMER_MARKER)] += " 0000000000000001"
    if AP_RESOURCE_BATCH_MARKER in progress:
        index = progress.index(AP_RESOURCE_BATCH_MARKER)
        reservations = [
            AP_RESOURCE_RESERVED_MARKER + f" {apic_id:016X}"
            for apic_id in apic_ids
        ]
        progress[index:index + 1] = [
            *reservations,
            AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}",
        ]
    if AP_RESOURCE_MAP_GATE_MARKER in progress:
        index = progress.index(AP_RESOURCE_MAP_GATE_MARKER)
        progress[index:index] = [
            AP_RESOURCE_MAPPED_MARKER + f" {apic_id:016X}"
            for apic_id in apic_ids
        ]
    if AP_TRAMPOLINE_READY_MARKER in progress:
        index = progress.index(AP_TRAMPOLINE_READY_MARKER)
        groups = []
        for apic_id in apic_ids:
            value = f" {apic_id:016X}"
            groups.extend((
                AP_INIT_MARKER + value,
                AP_TRAMPOLINE_READY_MARKER + value,
                AP_TRAMPOLINE_ARRIVED_MARKER + value,
                AP_SCHEDULER_READY_MARKER + value,
                AP_SCHEDULER_IDLE_MARKER + value,
            ))
        progress[index:index + 4] = groups
    if AP_ONLINE_MARKER in progress:
        index = progress.index(AP_ONLINE_MARKER)
        progress[index:index + 1] = [
            AP_ONLINE_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
        ]
    if AP_REMOTE_TLB_MARKER in progress:
        index = progress.index(AP_REMOTE_TLB_MARKER)
        progress[index:index + 1] = [
            AP_REMOTE_TLB_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
        ]
    if AP_LOCAL_TIMER_MARKER in progress:
        index = progress.index(AP_LOCAL_TIMER_MARKER)
        timer_records = []
        for apic_id in apic_ids:
            timer_records.extend((
                AP_LOCAL_TIMER_MARKER + f" {apic_id:016X}",
                AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001",
            ))
        progress[index:index + 1] = timer_records
    if AP_LOCAL_SCHEDULER_MARKER in progress:
        index = progress.index(AP_LOCAL_SCHEDULER_MARKER)
        scheduler_records = []
        for apic_id in apic_ids:
            scheduler_records.extend((
                AP_LOCAL_SCHEDULER_MARKER + f" {apic_id:016X}",
                AP_LOCAL_SCHEDULER_A_RUNS_MARKER + " 0000000000000001",
                AP_LOCAL_SCHEDULER_B_RUNS_MARKER + " 0000000000000001",
                AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000002",
            ))
        progress[index:index + 1] = scheduler_records
    if SCHEDULER_MARKER in progress:
        progress.insert(progress.index(SCHEDULER_MARKER), SCHEDULER_OUTPUT_SEQUENCE)
    return tuple(progress)


class DeliveryChecks:
    def _ready_output(self) -> str:
        return "\n".join((*ready_markers(), READY_MARKER))

    def test_dispatch_marker_and_fatal_halt_must_follow_ready(self) -> None:
        output = "\n".join((self._ready_output(), self.fault.marker, FATAL_MARKERS[0]))
        passed, detail = validate_delivery(self.fault, output)
        self.assertTrue(passed, detail)

    def test_identity_plan_unavailable_cannot_claim_ready_without_sealed_inactive_root(self) -> None:
        markers = list(ready_markers())
        markers[7] = "Project Assembly: boot-continuity identity-map plan unavailable"
        output = "\n".join((*markers, READY_MARKER, self.fault.marker, FATAL_MARKERS[0]))
        passed, detail = validate_delivery(self.fault, output)
        self.assertFalse(passed)
        self.assertIn("kernel READY marker preceded or omitted startup milestones", detail)

    def test_generic_fatal_without_expected_vector_is_rejected(self) -> None:
        output = "\n".join((self._ready_output(), FATAL_MARKERS[0]))
        passed, detail = validate_delivery(self.fault, output)
        self.assertFalse(passed)
        self.assertIn(f"vector-{self.fault.vector}", detail)

    def test_dispatch_marker_without_fatal_halt_is_not_pass(self) -> None:
        output = "\n".join((self._ready_output(), self.fault.marker))
        passed, detail = validate_delivery(self.fault, output)
        self.assertFalse(passed)
        self.assertIn("fatal halt", detail)

    def test_dispatch_marker_before_ready_is_rejected(self) -> None:
        output = "\n".join((self.fault.marker, *ready_markers(), READY_MARKER, FATAL_MARKERS[0]))
        passed, detail = validate_delivery(self.fault, output)
        self.assertFalse(passed)
        self.assertIn("after READY", detail)

    def test_qemu_command_exposes_only_the_test_monitor_socket(self) -> None:
        command = build_delivery_command(
            self.fault,
            "qemu-system-x86_64",
            Path("build/esp"),
            Path("CODE.fd"),
            Path("VARS.fd"),
            Path(f"{self.fault.name}.serial.log"),
            Path(f"/tmp/pa-{self.fault.name}-monitor.sock"),
        )
        self.assertIn(f"project-assembly-{self.fault.name}-delivery-test", command)
        monitor = command.index("-monitor")
        self.assertEqual(command[monitor + 1], f"unix:/tmp/pa-{self.fault.name}-monitor.sock,server=on,wait=off")
        self.assertNotEqual(command[monitor + 1], "none")
        self.assertIn("-serial", command)
        self.assertIn(f"file:{self.fault.name}.serial.log", command)


class QemuNmiDeliveryTests(DeliveryChecks, unittest.TestCase):
    fault = NMI

    def test_nmi_command(self):
        self.assertEqual(NMI.command, "nmi")


class QemuMceDeliveryTests(DeliveryChecks, unittest.TestCase):
    fault = MCE

    def test_hmp_command_targets_one_cpu_with_uncorrected_valid_status(self):
        self.assertEqual(MCE.command, "mce 0 0 0xa000000000000000 0x5 0 0")

    def test_nmi_cannot_satisfy_machine_check(self):
        output = "\n".join((self._ready_output(), NMI.marker, FATAL_MARKERS[0]))
        self.assertFalse(validate_delivery(MCE, output)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
