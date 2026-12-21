#!/usr/bin/env python3
"""Host-side tests for the QEMU boot-test harness; no QEMU/firmware needed."""
from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock
from pathlib import Path

import ovmf_firmware

from qemu_boot_test import (
    APIC_TIMER_MARKER,
    AP_INIT_MARKER,
    AP_INIT_SKIPPED_MARKER,
    AP_INIT_COMPLETE_MARKER,
    AP_TRAMPOLINE_READY_MARKER,
    AP_TRAMPOLINE_SKIPPED_MARKER,
    AP_TRAMPOLINE_ARRIVED_MARKER,
    AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER,
    AP_SCHEDULER_READY_MARKER,
    AP_SCHEDULER_SKIPPED_MARKER,
    AP_SCHEDULER_IDLE_MARKER,
    AP_SCHEDULER_IDLE_SKIPPED_MARKER,
    AP_ONLINE_MARKER,
    AP_REMOTE_TLB_MARKER,
    AP_REMOTE_TLB_SKIPPED_MARKER,
    AP_LOCAL_TIMER_MARKER,
    AP_LOCAL_TIMER_COUNT_MARKER,
    AP_LOCAL_TIMER_SKIPPED_MARKER,
    AP_LOCAL_SCHEDULER_MARKER,
    AP_LOCAL_SCHEDULER_A_RUNS_MARKER,
    AP_LOCAL_SCHEDULER_B_RUNS_MARKER,
    AP_LOCAL_SCHEDULER_SWITCHES_MARKER,
    AP_LOCAL_SCHEDULER_SKIPPED_MARKER,
    AP_ONLINE_SKIPPED_MARKER,
    AP_RESOURCE_RESERVED_MARKER,
    AP_RESOURCE_SKIPPED_MARKER,
    AP_RESOURCE_BATCH_MARKER,
    AP_RESOURCE_GATE_MARKER,
    AP_RESOURCE_MAPPED_MARKER,
    AP_RESOURCE_MAP_SKIPPED_MARKER,
    AP_RESOURCE_MAP_GATE_MARKER,
    USER_MAPPING_MARKER,
    USER_DESCRIPTORS_READY_MARKER,
    ELF64_BACKING_READY_MARKER,
    ELF64_INITIAL_STACK_READY_MARKER,
    ELF64_INITIAL_STACK_FAILED_MARKER,
    ELF64_PROCESS_MAP_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_EXT4_READ_MARKER,
    ELF64_USER_HELLO_READY_MARKER,
    ELF64_CPL3_FAILED_MARKER,
    ELF64_PROCESS_MAP_FAILED_MARKER,
    SCHEDULER_MARKER,
    SCHEDULER_OUTPUT_SEQUENCE,
    BOOT_PROGRESS_MARKERS,
    NVME_LBA0_MARKER,
    NVME_LBA0_PREFIX,
    EXT4_SUPERBLOCK_MARKER,
    EXT4_SUPERBLOCK_PREFIX,
    EXT4_FILE_MARKER,
    EXT4_FILE_PREFIX,
    EXT4_WRITE_MARKER,
    EXT4_WRITE_PREFIX,
    FATAL_MARKERS,
    READY_MARKER,
    apic_timer_tick_count,
    ap_init_target_id,
    ap_trampoline_target_id,
    ap_trampoline_arrived_target_id,
    ap_scheduler_target_id,
    ap_scheduler_idle_target_id,
    ap_online_target_id,
    ap_remote_tlb_target_id,
    ap_local_timer_target_id,
    ap_local_timer_tick_count,
    ap_local_scheduler_target_id,
    missing_ap_local_timer_progress,
    missing_ap_local_scheduler_progress,
    missing_ap_online_progress,
    missing_ap_remote_tlb_progress,
    missing_ap_trampoline_progress,
    missing_boot_progress,
    ap_startup_resource_target_id,
    ap_startup_resource_target_ids,
    ap_startup_resource_batch_count,
    ap_startup_resource_mapped_target_id,
    missing_ap_startup_resource_progress,
    missing_ap_startup_resource_mapping_progress,
    build_qemu_command,
    QEMU_VCPU_COUNT,
    classify_serial_output,
    missing_exception_boot_progress,
    discover_firmware_pair,
    run_boot_test,
    _read_log,
)



def ready_progress_output(markers=BOOT_PROGRESS_MARKERS, *, ap_init="delivered", ap_resource=None, ap_resource_map=None) -> str:
    progress = list(markers)
    apic_ids = range(1, QEMU_VCPU_COUNT)
    if APIC_TIMER_MARKER in progress:
        progress[progress.index(APIC_TIMER_MARKER)] += " 0000000000000001"
    if ap_resource is None:
        ap_resource = "reserved" if ap_init == "delivered" else "skipped"
    if AP_RESOURCE_GATE_MARKER in progress:
        batch_index = progress.index(AP_RESOURCE_BATCH_MARKER)
        if ap_resource == "reserved":
            reservations = [
                AP_RESOURCE_RESERVED_MARKER + f" {apic_id:016X}"
                for apic_id in apic_ids
            ]
            progress[batch_index:batch_index + 1] = [
                *reservations,
                AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}",
            ]
        elif ap_resource == "skipped":
            progress.insert(batch_index, AP_RESOURCE_SKIPPED_MARKER)
            progress[batch_index + 1] = AP_RESOURCE_BATCH_MARKER + " 0000000000000000"
        else:
            raise ValueError("unknown AP resource fixture mode")
    if ap_resource_map is None:
        ap_resource_map = "mapped" if ap_init == "delivered" else "skipped"
    if AP_RESOURCE_MAP_GATE_MARKER in progress:
        index = progress.index(AP_RESOURCE_MAP_GATE_MARKER)
        if ap_resource_map == "mapped":
            progress[index:index] = [
                AP_RESOURCE_MAPPED_MARKER + f" {apic_id:016X}"
                for apic_id in apic_ids
            ]
        elif ap_resource_map == "skipped":
            progress.insert(index, AP_RESOURCE_MAP_SKIPPED_MARKER)
        else:
            raise ValueError("unknown AP resource mapping fixture mode")
    if AP_INIT_COMPLETE_MARKER in progress:
        index = progress.index(AP_TRAMPOLINE_READY_MARKER)
        if ap_init == "delivered":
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
        elif ap_init == "skipped":
            progress[index:index + 4] = [
                AP_TRAMPOLINE_SKIPPED_MARKER,
                AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER,
                AP_SCHEDULER_SKIPPED_MARKER,
                AP_SCHEDULER_IDLE_SKIPPED_MARKER,
            ]
            progress.insert(index, AP_INIT_SKIPPED_MARKER)
        else:
            raise ValueError("unknown AP INIT fixture mode")
    if AP_ONLINE_MARKER in progress:
        index = progress.index(AP_ONLINE_MARKER)
        if ap_init == "delivered":
            progress[index:index + 1] = [
                AP_ONLINE_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
            ]
        elif ap_init == "skipped":
            progress[index] = AP_ONLINE_SKIPPED_MARKER
        else:
            raise ValueError("unknown AP admission fixture mode")
    if AP_REMOTE_TLB_MARKER in progress:
        index = progress.index(AP_REMOTE_TLB_MARKER)
        if ap_init == "delivered":
            progress[index:index + 1] = [
                AP_REMOTE_TLB_MARKER + f" {apic_id:016X}" for apic_id in apic_ids
            ]
        elif ap_init == "skipped":
            progress[index] = AP_REMOTE_TLB_SKIPPED_MARKER
        else:
            raise ValueError("unknown AP admission fixture mode")
    if AP_LOCAL_TIMER_MARKER in progress:
        index = progress.index(AP_LOCAL_TIMER_MARKER)
        if ap_init == "delivered":
            records = []
            for apic_id in apic_ids:
                records.extend((
                    AP_LOCAL_TIMER_MARKER + f" {apic_id:016X}",
                    AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001",
                ))
            progress[index:index + 1] = records
        elif ap_init == "skipped":
            progress[index] = AP_LOCAL_TIMER_SKIPPED_MARKER
        else:
            raise ValueError("unknown AP timer fixture mode")
    if AP_LOCAL_SCHEDULER_MARKER in progress:
        index = progress.index(AP_LOCAL_SCHEDULER_MARKER)
        if ap_init == "delivered":
            records = []
            for apic_id in apic_ids:
                records.extend((
                    AP_LOCAL_SCHEDULER_MARKER + f" {apic_id:016X}",
                    AP_LOCAL_SCHEDULER_A_RUNS_MARKER + " 0000000000000001",
                    AP_LOCAL_SCHEDULER_B_RUNS_MARKER + " 0000000000000001",
                    AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000002",
                ))
            progress[index:index + 1] = records
        elif ap_init == "skipped":
            progress[index] = AP_LOCAL_SCHEDULER_SKIPPED_MARKER
        else:
            raise ValueError("unknown AP scheduler dispatch fixture mode")
    if SCHEDULER_MARKER in progress:
        progress.insert(progress.index(SCHEDULER_MARKER), SCHEDULER_OUTPUT_SEQUENCE)
    return "\n".join((*progress, READY_MARKER))


class QemuBootHarnessTests(unittest.TestCase):
    def test_remote_tlb_marker_must_match_the_admitted_ap(self):
        output = ready_progress_output()
        self.assertEqual(ap_remote_tlb_target_id(output), 1)
        self.assertEqual(missing_ap_remote_tlb_progress(output), ())
        mismatch = output.replace(AP_REMOTE_TLB_MARKER + " 0000000000000001",
                                 AP_REMOTE_TLB_MARKER + " 0000000000000002")
        self.assertEqual(missing_ap_remote_tlb_progress(mismatch),
                         (AP_REMOTE_TLB_MARKER,))
        missing = output.replace(AP_REMOTE_TLB_MARKER + " 0000000000000001", "")
        self.assertEqual(missing_ap_remote_tlb_progress(missing),
                         (AP_REMOTE_TLB_MARKER,))

    def test_no_ap_fixture_requires_remote_tlb_skip_marker(self):
        output = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_REMOTE_TLB_SKIPPED_MARKER, output)
        self.assertEqual(missing_ap_remote_tlb_progress(output), ())

    def test_ap_local_timer_tick_must_match_the_admitted_cpu(self):
        output = ready_progress_output()
        self.assertEqual(ap_local_timer_target_id(output), 1)
        self.assertEqual(ap_local_timer_tick_count(output), 1)
        self.assertEqual(missing_ap_local_timer_progress(output), ())
        wrong_cpu = output.replace(AP_LOCAL_TIMER_MARKER + " 0000000000000001",
                                   AP_LOCAL_TIMER_MARKER + " 0000000000000002")
        self.assertEqual(missing_ap_local_timer_progress(wrong_cpu),
                         (AP_LOCAL_TIMER_MARKER,))
        zero_ticks = output.replace(AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001",
                                    AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000000")
        self.assertEqual(missing_ap_local_timer_progress(zero_ticks),
                         (AP_LOCAL_TIMER_MARKER,))
        missing_count = output.replace(AP_LOCAL_TIMER_COUNT_MARKER + " 0000000000000001", "")
        self.assertEqual(missing_ap_local_timer_progress(missing_count),
                         (AP_LOCAL_TIMER_MARKER,))

    def test_no_ap_fixture_requires_explicit_ap_timer_skip(self):
        output = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_LOCAL_TIMER_SKIPPED_MARKER, output)
        self.assertEqual(missing_ap_local_timer_progress(output), ())

    def test_ap_local_scheduler_requires_both_threads_on_the_admitted_cpu(self):
        output = ready_progress_output()
        self.assertEqual(ap_local_scheduler_target_id(output), 1)
        self.assertEqual(missing_ap_local_scheduler_progress(output), ())
        wrong_cpu = output.replace(
            AP_LOCAL_SCHEDULER_MARKER + " 0000000000000001",
            AP_LOCAL_SCHEDULER_MARKER + " 0000000000000002",
        )
        self.assertEqual(missing_ap_local_scheduler_progress(wrong_cpu),
                         (AP_LOCAL_SCHEDULER_MARKER,))
        for marker in (AP_LOCAL_SCHEDULER_A_RUNS_MARKER,
                       AP_LOCAL_SCHEDULER_B_RUNS_MARKER):
            zero = output.replace(marker + " 0000000000000001",
                                  marker + " 0000000000000000")
            self.assertEqual(missing_ap_local_scheduler_progress(zero),
                             (AP_LOCAL_SCHEDULER_MARKER,))
        insufficient_switches = output.replace(
            AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000002",
            AP_LOCAL_SCHEDULER_SWITCHES_MARKER + " 0000000000000001",
        )
        self.assertEqual(missing_ap_local_scheduler_progress(insufficient_switches),
                         (AP_LOCAL_SCHEDULER_MARKER,))

    def test_no_ap_fixture_requires_explicit_ap_scheduler_skip(self):
        output = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_LOCAL_SCHEDULER_SKIPPED_MARKER, output)
        self.assertEqual(missing_ap_local_scheduler_progress(output), ())

    def test_ap_online_marker_must_match_the_started_idle_thread(self):
        output = ready_progress_output()
        self.assertEqual(ap_online_target_id(output), 1)
        self.assertEqual(missing_ap_online_progress(output), ())
        mismatch = output.replace(AP_ONLINE_MARKER + " 0000000000000001",
                                 AP_ONLINE_MARKER + " 0000000000000002")
        self.assertEqual(missing_ap_online_progress(mismatch), (AP_ONLINE_MARKER,))
        missing = output.replace(AP_ONLINE_MARKER + " 0000000000000001", "")
        self.assertEqual(missing_ap_online_progress(missing), (AP_ONLINE_MARKER,))

    def test_no_ap_fixture_requires_explicit_online_admission_skip(self):
        output = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_ONLINE_SKIPPED_MARKER, output)
        self.assertEqual(missing_ap_online_progress(output), ())

    def test_ap_scheduler_context_marker_is_required_and_matches_arrival_id(self):
        output = ready_progress_output()
        self.assertEqual(ap_scheduler_target_id(output), 1)
        self.assertEqual(missing_ap_trampoline_progress(output), ())
        mismatch = output.replace(AP_SCHEDULER_READY_MARKER + " 0000000000000001",
                                 AP_SCHEDULER_READY_MARKER + " 0000000000000002")
        self.assertEqual(missing_ap_trampoline_progress(mismatch), (AP_SCHEDULER_READY_MARKER,))
        skipped = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_SCHEDULER_SKIPPED_MARKER, skipped)
        self.assertEqual(missing_ap_trampoline_progress(skipped), ())

    def test_ap_idle_thread_marker_is_required_and_matches_arrival_id(self):
        output = ready_progress_output()
        self.assertEqual(ap_scheduler_idle_target_id(output), 1)
        self.assertEqual(missing_ap_trampoline_progress(output), ())
        mismatch = output.replace(AP_SCHEDULER_IDLE_MARKER + " 0000000000000001",
                                 AP_SCHEDULER_IDLE_MARKER + " 0000000000000002")
        self.assertEqual(missing_ap_trampoline_progress(mismatch), (AP_SCHEDULER_IDLE_MARKER,))
        skipped = ready_progress_output(ap_init="skipped")
        self.assertIn(AP_SCHEDULER_IDLE_SKIPPED_MARKER, skipped)
        self.assertEqual(missing_ap_trampoline_progress(skipped), ())

    def test_boot_progress_markers_match_kernel_serial_call_order(self):
        root = Path(__file__).resolve().parents[1]
        entry = (root / "kernel" / "entry.asm").read_text(encoding="utf-8")
        scheduler = (root / "kernel" / "rust" / "src" / "scheduler.rs").read_text(encoding="utf-8")
        serial_labels = (
            "serial_user_descriptors_ready",
            "serial_syscall_ready",
            "serial_cpu_discovery",
            "serial_memory_map_complete",
            "serial_memory_usable_complete",
            "serial_direct_map_cache_verified",
            "serial_acpi_discovery",
            "serial_madt_discovery",
            "serial_pci_discovery",
            "serial_nvme_found",
            "serial_paging_root_inventory_ready",
            "serial_nvme_claim_ready",
            "serial_boot_map_planned",
            "serial_page_allocator_ready",
            "serial_page_allocator_runtime_smoke_ready",
            "serial_ap_resource_runtime_smoke_ready",
            "serial_ap_resource_zero_gate_ready",
            "serial_ap_resource_batch_ready",
            "serial_ap_startup_resources_ready",
            "serial_page_access_ready",
            "serial_paging_space_active_root_rejected",
            "serial_allocator_inactive_root_ready",
            "serial_allocator_inactive_mapping_ready",
            "serial_allocator_inactive_multi_mapping_ready",
            "serial_allocator_inactive_unmap_ready",
            "serial_allocator_inactive_user_permissions_ready",
            "serial_ap_startup_resources_map_gate_ready",
            "serial_address_space_build_ready",
            "serial_address_space_activation_ready",
            "serial_kernel_root_inventory_preflight_ready",
            "serial_mcfg_discovery",
            "serial_kernel_root_activated",
            "serial_kernel_root_walk_ready",
            "serial_kernel_root_isolation_ready",
            "serial_nvme_registers_ready",
            "serial_nvme_enabled",
            "serial_nvme_identify_ready",
            "serial_nvme_io_queues_ready",
            "serial_nvme_lba0_read",
            "serial_nvme_write_verified",
            "serial_ext4_superblock_ready",
            "serial_ext4_file_read",
            "serial_ext4_file_written",
            "serial_kernel_elf64_plan_ready",
            "serial_kernel_elf64_page_plan_ready",
            "serial_ext4_namespace_ready",
            "serial_ext4_directories_deferred",
            "serial_kernel_elf64_backing_ready",
            "serial_kernel_elf64_initial_stack_ready",
            "serial_kernel_elf64_process_map_ready",
            "serial_kernel_elf64_user_stack_ready",
            "serial_kernel_elf64_cpl3_roundtrip_ready",
            "serial_kernel_elf64_user_hello_ready",
            "serial_init_absent",
            "serial_breakpoint_exception_ready",
            "serial_irq_dispatch_smoke_ready",
            "serial_apic_timer_ready",
            "serial_ap_trampoline_ready",
            "serial_ap_trampoline_arrived",
            "serial_ap_scheduler_ready",
            "serial_ap_scheduler_idle_running",
            "serial_ap_init_complete",
            "serial_tlb_ipi_ready",
            "serial_ap_online",
            "serial_remote_tlb_ready",
            "serial_ap_timer_ready",
            "serial_ap_dispatch_ready",
        )
        # The user program, not the kernel, prints ELF64_USER_HELLO_OUTPUT and
        # ELF64_USER_EXT4_READ_MARKER (M385).
        # The NVMe LBA 0 marker ends with the image signature the disk returns;
        # the kernel itself prints only the prefix.
        kernel_markers = tuple(
            {NVME_LBA0_MARKER: NVME_LBA0_PREFIX, EXT4_SUPERBLOCK_MARKER: EXT4_SUPERBLOCK_PREFIX, EXT4_FILE_MARKER: EXT4_FILE_PREFIX, EXT4_WRITE_MARKER: EXT4_WRITE_PREFIX}.get(m, m)
            for m in BOOT_PROGRESS_MARKERS if m not in (ELF64_USER_HELLO_OUTPUT, ELF64_USER_EXT4_READ_MARKER, "Project Assembly: two kernel threads alternated output A-B-A-B")
        )
        self.assertEqual(len(serial_labels), len(kernel_markers))
        call_positions = []
        for marker, label in zip(kernel_markers, serial_labels):
            with self.subTest(marker=marker):
                self.assertIn(marker, entry)
                call = f"lea rdi, [rel {label}]"
                self.assertIn(call, entry)
                position = entry.index(call)
                self.assertIn("call arch_serial_write", entry[position:position + 160])
                call_positions.append(position)
        self.assertEqual(call_positions, sorted(call_positions))
        self.assertIn("Project Assembly: two kernel threads alternated output A-B-A-B", scheduler)
        report = scheduler.split("fn report_ready()", 1)[1].split("\n    }", 1)[0]
        self.assertIn("BSP_SCHEDULER_READY_MESSAGE.as_ptr()", report)
        self.assertIn("BSP_KERNEL_IDLE_MESSAGE.as_ptr()", report)
        self.assertNotIn("serial_scheduler_ready:", entry)
        self.assertNotIn("serial_kernel_idle:", entry)

    def test_inactive_space_smoke_rejects_the_active_root_before_mapping(self):
        entry = (Path(__file__).resolve().parents[1] / "kernel" / "entry.asm").read_text(encoding="utf-8")
        smoke = entry[entry.index("Exercise the real inactive-space initializer's active-root rejection."):entry.index(".paging_space_active_root_smoke_done:")]
        for token in (
            "paging_space_active_root_smoke_target_info",
            "PAGING_SPACE_CONTEXT.target_paging_info",
            "PAGING_SPACE_CONTEXT.active_paging_info",
            "mov ecx, PAGING_INFO_size / 8",
            "rep movsq",
            "call paging_space_init",
            "PAGING_SPACE_ERROR_ACTIVE_ROOT",
            "PAGING_SPACE_INFO.last_error",
            "PAGING_SPACE_MAPPING.virtual_base",
            "PAGING_SPACE_MAPPING.physical_base",
            "PAGING_SPACE_MAPPING.page_count",
            "PAGING_SPACE_MAPPING.owner_id",
            "PAGING_SPACE_MAPPING.map_flags",
            "PAGING_SPACE_MAPPING.flags",
            "PAGING_SPACE_MAPPING.reserved",
        ):
            with self.subTest(token=token):
                self.assertIn(token, smoke)
        self.assertIn("serial_paging_space_active_root_rejected", smoke)
        self.assertIn("serial_paging_space_active_root_failed", smoke)
        self.assertNotIn("call ap_trampoline_resources_map", smoke)
        self.assertNotIn("call paging_commit_map_4k_full", smoke)

    def test_serial_log_reader_preserves_crlf_user_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            serial_log = Path(temporary) / "serial.log"
            serial_log.write_bytes(b"hello\r\nProject Assembly: marker\r\n")
            self.assertEqual(
                _read_log(serial_log),
                "hello\r\nProject Assembly: marker\r\n",
            )

    def test_ready_marker_classification_requires_ordered_startup_progress(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")

    def test_idle_marker_without_startup_progress_is_incomplete(self):
        self.assertEqual(classify_serial_output(READY_MARKER), "INCOMPLETE")

    def test_ap_init_marker_requires_a_real_non_bsp_apic_id(self):
        marker = AP_INIT_MARKER
        self.assertEqual(ap_init_target_id(marker + " 0000000000000001\r\n"), 1)
        self.assertEqual(ap_init_target_id(marker + " 0000000000000000\n"), 0)
        self.assertIsNone(ap_init_target_id(marker + " 000000000000000G\n"))
        self.assertIsNone(ap_init_target_id(marker + " 0000000000000001"))

    def test_ap_startup_resource_reservation_matches_every_qemu_ap(self):
        output = ready_progress_output()
        self.assertEqual(ap_startup_resource_target_id(output), 1)
        self.assertEqual(ap_startup_resource_target_ids(output), (1, 2, 3))
        self.assertEqual(ap_startup_resource_batch_count(output), QEMU_VCPU_COUNT - 1)
        self.assertEqual(missing_ap_startup_resource_progress(output), ())
        missing = output.replace(AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}", "")
        self.assertEqual(missing_ap_startup_resource_progress(missing), (AP_RESOURCE_BATCH_MARKER,))
        short = output.replace(AP_RESOURCE_BATCH_MARKER + f" {QEMU_VCPU_COUNT - 1:016X}",
                               AP_RESOURCE_BATCH_MARKER + " 0000000000000001")
        self.assertEqual(missing_ap_startup_resource_progress(short), (AP_RESOURCE_BATCH_MARKER,))
        duplicate = output.replace(
            AP_RESOURCE_RESERVED_MARKER + " 0000000000000003",
            AP_RESOURCE_RESERVED_MARKER + " 0000000000000002",
        )
        self.assertEqual(missing_ap_startup_resource_progress(duplicate), (AP_RESOURCE_BATCH_MARKER,))
        mismatch = output.replace(
            AP_RESOURCE_RESERVED_MARKER + " 0000000000000001",
            AP_RESOURCE_RESERVED_MARKER + " 0000000000000002",
        )
        self.assertEqual(classify_serial_output(mismatch), "INCOMPLETE")
        skipped = ready_progress_output(ap_init="skipped")
        self.assertEqual(missing_ap_startup_resource_progress(skipped), ())
        self.assertEqual(classify_serial_output(skipped), "READY")
        self.assertEqual(classify_serial_output(
            skipped.replace(AP_RESOURCE_SKIPPED_MARKER, "")
        ), "INCOMPLETE")

    def test_ap_startup_mapping_matches_reservation_and_later_init_target(self):
        output = ready_progress_output()
        self.assertEqual(ap_startup_resource_mapped_target_id(output), 1)
        self.assertEqual(missing_ap_startup_resource_mapping_progress(output), ())
        mismatch = output.replace(
            AP_RESOURCE_MAPPED_MARKER + " 0000000000000001",
            AP_RESOURCE_MAPPED_MARKER + " 0000000000000002",
        )
        self.assertEqual(classify_serial_output(mismatch), "INCOMPLETE")
        skipped = ready_progress_output(ap_init="skipped")
        self.assertEqual(missing_ap_startup_resource_mapping_progress(skipped), ())
        self.assertEqual(classify_serial_output(skipped), "READY")
        self.assertEqual(classify_serial_output(
            skipped.replace(AP_RESOURCE_MAP_SKIPPED_MARKER, "")
        ), "INCOMPLETE")

    def test_ap_init_transport_runs_after_timer_and_before_tlb_ipi(self):
        entry = (Path(__file__).resolve().parents[1] / "kernel" / "entry.asm").read_text(encoding="utf-8")
        prepare = entry.index("call apic_prepare_startup_sequence")
        send = entry.index("call apic_send_init_sequence")
        marker = entry.index("lea rdi, [rel serial_ap_init_ready]")
        tlb = entry.index("call apic_send_fixed_ipi")
        scheduler = entry.index("call kernel_scheduler_init")
        self.assertLess(prepare, send)
        self.assertLess(send, marker)
        self.assertLess(marker, tlb)
        self.assertLess(tlb, scheduler)
        self.assertIn("PAGING_SMP_INFO.online_count], 1", entry[marker:tlb])

    def test_ap_init_delivery_or_valid_no_candidate_skip_is_required_before_ready(self):
        delivered = ready_progress_output()
        marker = AP_INIT_MARKER + " 0000000000000001"
        self.assertEqual(classify_serial_output(delivered), "READY")
        self.assertEqual(missing_exception_boot_progress(delivered), ())
        self.assertEqual(classify_serial_output(delivered.replace(marker, AP_INIT_MARKER)), "INCOMPLETE")
        self.assertIn(AP_INIT_MARKER, missing_exception_boot_progress(
            delivered.replace(marker, AP_INIT_MARKER)
        ))
        self.assertEqual(classify_serial_output(
            delivered.replace(marker, AP_INIT_MARKER + " 000000000000000G\n")
        ), "INCOMPLETE")
        skipped = ready_progress_output(ap_init="skipped")
        self.assertEqual(classify_serial_output(skipped), "READY")
        self.assertEqual(missing_exception_boot_progress(skipped), ())
        self.assertEqual(classify_serial_output(
            skipped.replace(AP_INIT_SKIPPED_MARKER, "")
        ), "INCOMPLETE")
        conflicting = skipped.replace(
            AP_INIT_SKIPPED_MARKER,
            AP_INIT_SKIPPED_MARKER + "\n" + marker,
        )
        self.assertEqual(classify_serial_output(conflicting), "INCOMPLETE")


    def test_ap_trampoline_mailbox_and_arrival_match_the_reserved_init_target(self):
        output = ready_progress_output()
        self.assertEqual(ap_trampoline_target_id(output), 1)
        self.assertEqual(ap_trampoline_arrived_target_id(output), 1)
        self.assertEqual(missing_ap_trampoline_progress(output), ())
        mismatch = output.replace(
            AP_TRAMPOLINE_ARRIVED_MARKER + " 0000000000000001",
            AP_TRAMPOLINE_ARRIVED_MARKER + " 0000000000000002",
        )
        self.assertEqual(classify_serial_output(mismatch), "INCOMPLETE")
        missing = output.replace(AP_TRAMPOLINE_ARRIVED_MARKER + " 0000000000000001", "")
        self.assertEqual(missing_ap_trampoline_progress(missing), (AP_TRAMPOLINE_ARRIVED_MARKER,))
        skipped = ready_progress_output(ap_init="skipped")
        self.assertEqual(missing_ap_trampoline_progress(skipped), ())
        self.assertEqual(classify_serial_output(skipped), "READY")
        self.assertEqual(classify_serial_output(
            skipped.replace(AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER, "")
        ), "INCOMPLETE")

    def test_ap_arrival_marker_must_follow_ready_and_precede_init_complete(self):
        output = ready_progress_output()
        ready = AP_TRAMPOLINE_READY_MARKER + " 0000000000000001"
        arrived = AP_TRAMPOLINE_ARRIVED_MARKER + " 0000000000000001"
        self.assertLess(output.index(ready), output.index(arrived))
        self.assertLess(output.index(arrived), output.index(AP_INIT_COMPLETE_MARKER))
        reordered = output.replace(ready + "\n" + arrived, arrived + "\n" + ready)
        self.assertIn(AP_TRAMPOLINE_ARRIVED_MARKER, missing_boot_progress(reordered))

    def test_ap_resource_binding_mailbox_sipi_and_arrival_precede_tlb_ipi(self):
        entry = (Path(__file__).resolve().parents[1] / "kernel" / "entry.asm").read_text(encoding="utf-8")
        init_send = entry.index("call apic_send_init_sequence")
        bind = entry.index("call ap_trampoline_resources_bind")
        prepare = entry.index("call ap_trampoline_prepare")
        ready = entry.index("lea rdi, [rel serial_ap_trampoline_ready]")
        sipi = entry.index("call apic_send_startup_sequence")
        arrived = entry.index("lea rdi, [rel serial_ap_trampoline_arrived]")
        tlb = entry.index("call apic_send_fixed_ipi")
        self.assertLess(init_send, bind)
        self.assertLess(bind, prepare)
        self.assertLess(prepare, ready)
        self.assertLess(ready, sipi)
        self.assertLess(sipi, arrived)
        self.assertLess(arrived, tlb)
        self.assertIn("AP_TRAMPOLINE_STATE_READY", entry[ready - 3000:ready])
        self.assertIn("AP_TRAMPOLINE_STATE_LONG_MODE", entry[sipi:arrived])
        ap_entry = (Path(__file__).resolve().parents[1] / "kernel" / "rust" / "src" / "cpu" / "ap_entry" / "kernel.rs").read_text(encoding="utf-8")
        arrival_store = "ptr::write_volatile(ptr::addr_of_mut!((*record).state),AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED)"
        self.assertIn(arrival_store, ap_entry)
        self.assertLess(ap_entry.index("kernel_scheduler_ap_init(cpu_local)"), ap_entry.index(arrival_store))
        self.assertIn("PAGING_SMP_INFO.online_count], 1", entry[sipi:arrived])

    def test_tlb_ipi_marker_requires_hardware_self_delivery_before_scheduler(self):
        entry = (Path(__file__).resolve().parents[1] / "kernel" / "entry.asm").read_text(encoding="utf-8")
        sender = entry.index("call apic_send_fixed_ipi")
        enable = entry.index("sti", sender)
        wait = entry.index(".tlb_ipi_wait:", enable)
        marker = entry.index("lea rdi, [rel serial_tlb_ipi_ready]", wait)
        scheduler = entry.index("call kernel_scheduler_init", marker)
        vector = entry.index("mov edx, PAGING_SMP_VECTOR_TLB")
        self.assertLess(vector, sender)
        self.assertLess(sender, enable)
        self.assertLess(enable, wait)
        self.assertLess(wait, marker)
        self.assertLess(marker, scheduler)
        self.assertIn("apic_send_fixed_ipi", entry[vector:enable])
        self.assertIn("paging_smp_ipi_smoke_count", entry[wait:marker])
        self.assertIn("call paging_smp_set_ipi_sender", entry[:sender])

    def test_scheduler_marker_requires_actual_alternating_thread_output(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        crlf_output = output.replace(
            SCHEDULER_OUTPUT_SEQUENCE, SCHEDULER_OUTPUT_SEQUENCE.replace("\n", "\r\n")
        )
        self.assertEqual(classify_serial_output(crlf_output), "READY")
        self.assertEqual(
            classify_serial_output(output.replace(SCHEDULER_OUTPUT_SEQUENCE, "")),
            "INCOMPLETE",
        )

    def test_kernel_prints_tick_count_immediately_after_timer_marker_before_ready(self):
        root = Path(__file__).resolve().parents[1]
        entry = (root / "kernel" / "entry.asm").read_text(encoding="utf-8")
        scheduler = (root / "kernel" / "rust" / "src" / "scheduler.rs").read_text(encoding="utf-8")
        self.assertIn("db 'Project Assembly: APIC timer ticks counted on serial for 1 s: ', 0", entry)
        marker = entry.index("lea rdi, [rel serial_apic_timer_ready]")
        marker_write = entry.index("call arch_serial_write", marker)
        count_load = entry.index("mov rdi, [rel kernel_apic_timer_ticks]", marker_write)
        count_write = entry.index("call arch_serial_write_hex64", count_load)
        scheduler_start = entry.index("call kernel_scheduler_init", count_write)
        report = scheduler.split("fn report_ready()", 1)[1].split("\n    }", 1)[0]
        self.assertIn("BSP_KERNEL_IDLE_MESSAGE.as_ptr()", report)
        self.assertLess(marker, marker_write)
        self.assertEqual(entry[marker_write:count_load].count("call arch_serial_write"), 1)
        self.assertLess(marker_write, count_load)
        self.assertLess(count_load, count_write)
        self.assertLess(count_write, scheduler_start)

    def test_timer_tick_parser_requires_exact_sixteen_digit_hex_and_line_end(self):
        self.assertEqual(apic_timer_tick_count(APIC_TIMER_MARKER + " 00000000000000AF\r\n"), 0xAF)
        self.assertEqual(apic_timer_tick_count(APIC_TIMER_MARKER + " 0000000000000000\n"), 0)
        self.assertIsNone(apic_timer_tick_count(APIC_TIMER_MARKER + "00000000000000AF\n"))
        duplicate_marker = (
            APIC_TIMER_MARKER + " malformed\n"
            + APIC_TIMER_MARKER + " 00000000000000AF\n"
        )
        self.assertIsNone(apic_timer_tick_count(duplicate_marker))
        for suffix in (" 00000000000000G1\n", " 00000000000000A\n", " 000000000000000AF\n", " 00000000000000AF"):
            with self.subTest(suffix=suffix):
                self.assertIsNone(apic_timer_tick_count(APIC_TIMER_MARKER + suffix))

    def test_timer_marker_requires_a_printed_nonzero_hex_tick_count(self):
        valid = ready_progress_output()
        tick = APIC_TIMER_MARKER + " 0000000000000001"
        missing_count = valid.replace(tick, APIC_TIMER_MARKER)
        zero_count = valid.replace(tick, APIC_TIMER_MARKER + " 0000000000000000")
        late_count = missing_count.replace(READY_MARKER, READY_MARKER + "\n 0000000000000001")
        self.assertEqual(classify_serial_output(missing_count), "INCOMPLETE")
        self.assertEqual(classify_serial_output(zero_count), "INCOMPLETE")
        self.assertEqual(classify_serial_output(late_count), "INCOMPLETE")
        self.assertEqual(classify_serial_output(valid), "READY")

    def test_private_root_user_permission_smoke_is_required(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(USER_MAPPING_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(USER_MAPPING_MARKER, "")),
            "INCOMPLETE",
        )

    def test_elf64_backing_population_smoke_is_required(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_BACKING_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_BACKING_READY_MARKER, "")),
            "INCOMPLETE",
        )

    def test_elf64_initial_sysv_stack_frame_is_required_for_ready(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_INITIAL_STACK_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_INITIAL_STACK_READY_MARKER, "")),
            "INCOMPLETE",
        )

    def test_elf64_initial_stack_builder_failure_is_fatal(self):
        self.assertEqual(classify_serial_output(ELF64_INITIAL_STACK_FAILED_MARKER), "FATAL")

    def test_elf64_retained_inactive_process_root_is_required_for_ready(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_PROCESS_MAP_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_PROCESS_MAP_READY_MARKER, "")),
            "INCOMPLETE",
        )
        self.assertEqual(classify_serial_output(ELF64_PROCESS_MAP_FAILED_MARKER), "FATAL")

    def test_elf64_user_stack_guard_and_alignment_smoke_is_required(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_USER_STACK_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_USER_STACK_READY_MARKER, "")),
            "INCOMPLETE",
        )

    def test_elf64_cpl3_entry_and_exit_roundtrip_is_required_for_ready(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_CPL3_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_CPL3_READY_MARKER, "")),
            "INCOMPLETE",
        )
        self.assertEqual(classify_serial_output(ELF64_CPL3_FAILED_MARKER), "FATAL")

    def test_elf64_user_fixture_must_write_hello_before_exit_marker(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(ELF64_USER_HELLO_OUTPUT, output)
        self.assertIn(ELF64_USER_EXT4_READ_MARKER, output)
        self.assertIn(ELF64_USER_HELLO_READY_MARKER, output)
        self.assertLess(output.index(ELF64_USER_HELLO_OUTPUT), output.index(ELF64_USER_EXT4_READ_MARKER))
        self.assertLess(output.index(ELF64_USER_EXT4_READ_MARKER), output.index(ELF64_CPL3_READY_MARKER))
        self.assertLess(
            output.index(ELF64_USER_HELLO_OUTPUT),
            output.index(ELF64_CPL3_READY_MARKER),
        )
        self.assertLess(
            output.index(ELF64_CPL3_READY_MARKER),
            output.index(ELF64_USER_HELLO_READY_MARKER),
        )
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_USER_HELLO_OUTPUT, "")),
            "INCOMPLETE",
        )
        self.assertEqual(
            classify_serial_output(output.replace(ELF64_USER_HELLO_READY_MARKER, "")),
            "INCOMPLETE",
        )

    def test_ring3_descriptor_verification_is_required_for_ready(self):
        output = ready_progress_output()
        self.assertEqual(classify_serial_output(output), "READY")
        self.assertIn(USER_DESCRIPTORS_READY_MARKER, output)
        self.assertEqual(
            classify_serial_output(output.replace(USER_DESCRIPTORS_READY_MARKER, "")),
            "INCOMPLETE",
        )

    def test_out_of_order_startup_progress_is_incomplete(self):
        markers = list(BOOT_PROGRESS_MARKERS)
        markers[0], markers[1] = markers[1], markers[0]
        self.assertEqual(classify_serial_output("\n".join((*markers, READY_MARKER))), "INCOMPLETE")

    def test_fault_delivery_progress_requires_boot_continuity_plan(self):
        output = ready_progress_output().replace(
            BOOT_PROGRESS_MARKERS[7],
            "Project Assembly: boot-continuity identity-map plan unavailable",
        )
        self.assertEqual(missing_exception_boot_progress(output), (BOOT_PROGRESS_MARKERS[7],))

    def test_fault_delivery_progress_still_requires_all_other_markers(self):
        output = ready_progress_output().replace(BOOT_PROGRESS_MARKERS[3], "missing required progress")
        self.assertEqual(missing_exception_boot_progress(output), (BOOT_PROGRESS_MARKERS[3],))

    def test_fault_delivery_readiness_does_not_repeat_stage_two_sequence_gate(self):
        output = ready_progress_output().replace(SCHEDULER_OUTPUT_SEQUENCE + "\n", "")
        self.assertIn(SCHEDULER_MARKER, missing_boot_progress(output))
        self.assertEqual(missing_exception_boot_progress(output), ())

    def test_fault_delivery_progress_requires_nonzero_timer_count(self):
        valid = ready_progress_output()
        tick = APIC_TIMER_MARKER + " 0000000000000001"
        missing_count = valid.replace(tick, APIC_TIMER_MARKER)
        zero_count = valid.replace(tick, APIC_TIMER_MARKER + " 0000000000000000")
        late_count = missing_count.replace(READY_MARKER, READY_MARKER + "\n 0000000000000001")
        self.assertEqual(missing_exception_boot_progress(missing_count), (APIC_TIMER_MARKER,))
        self.assertEqual(missing_exception_boot_progress(zero_count), (APIC_TIMER_MARKER,))
        self.assertEqual(missing_exception_boot_progress(late_count), (APIC_TIMER_MARKER,))
        self.assertEqual(missing_exception_boot_progress(valid), ())

    def test_fatal_markers_take_precedence(self):
        for marker in FATAL_MARKERS:
            self.assertEqual(classify_serial_output(READY_MARKER + "\n" + marker), "FATAL")

    def test_unknown_output_waits(self):
        self.assertEqual(classify_serial_output("Project Assembly: kernel entry reached"), "WAIT")

    def test_command_is_headless_and_uses_generated_esp(self):
        command = build_qemu_command("qemu", Path("build/esp"), Path("CODE.fd"), Path("VARS.fd"), Path("serial.log"))
        self.assertIn("-display", command)
        self.assertEqual(command[command.index("-smp") + 1], str(QEMU_VCPU_COUNT))
        self.assertEqual(command[command.index("-display") + 1], "none")
        self.assertEqual(command[command.index("-monitor") + 1], "none")
        self.assertIn("file:serial.log", command)
        self.assertIn("format=raw,file=fat:rw:build/esp", command)
        self.assertFalse(any("/dev/" in token for token in command))

    def _fixture(self, root: Path) -> tuple[Path, Path, Path, Path]:
        qemu = root / "fake-qemu"
        # Write the exact READY log (including the user program's CRLF) to a
        # file the fake QEMU copies, instead of re-quoting it through printf.
        ready_log = root / "ready-serial.log"
        ready_log.write_bytes((ready_progress_output() + "\n").encode("utf-8"))
        ready_printf = 'cat "' + str(ready_log) + '" > "$SERIAL"'
        qemu.write_text(textwrap.dedent("""\
            #!/bin/sh
            SERIAL=
            while [ "$#" -gt 0 ]; do
                if [ "$1" = "-drive" ]; then
                    shift
                    case "$1" in
                        if=pflash,format=raw,file=*)
                            VARS_PATH="${1##*file=}"
                            if [ -n "${ASSEMBLY_FAKE_QEMU_CAPTURE_PATH:-}" ]; then
                                printf '%s\\n' "$VARS_PATH" > "$ASSEMBLY_FAKE_QEMU_CAPTURE_PATH"
                            fi
                            if [ -n "${ASSEMBLY_FAKE_QEMU_CAPTURE_BYTES:-}" ]; then
                                cp "$VARS_PATH" "$ASSEMBLY_FAKE_QEMU_CAPTURE_BYTES"
                            fi
                            ;;
                    esac
                elif [ "$1" = "-serial" ]; then
                    shift
                    SERIAL="${1#file:}"
                fi
                shift
            done
            case "${ASSEMBLY_FAKE_QEMU_BEHAVIOR:-ready}" in
                ready)
                    READY_PRINTF_PLACEHOLDER
                    sleep 20
                    ;;
                ready-followup)
                    READY_PRINTF_PLACEHOLDER
                    sleep 0.1
                    printf '%s\\n' 'PA_FAKE_FOLLOWUP_OK' >> "$SERIAL"
                    sleep 20
                    ;;
                incomplete)
                    printf '%s\\n' 'Project Assembly: kernel reached idle loop' > "$SERIAL"
                    sleep 20
                    ;;
                fatal)
                    printf '%s\\n' 'Project Assembly: fatal CPU exception; system halted' > "$SERIAL"
                    sleep 20
                    ;;
                timeout) sleep 20 ;;
                exit) exit 9 ;;
            esac
        """).replace("READY_PRINTF_PLACEHOLDER", ready_printf), encoding="utf-8")
        qemu.chmod(0o755)
        code = root / "OVMF_CODE.fd"
        vars_template = root / "OVMF_VARS.fd"
        code.write_bytes(b"code")
        vars_template.write_bytes(b"vars")
        esp = root / "esp"
        (esp / "EFI" / "BOOT").mkdir(parents=True)
        (esp / "EFI" / "PROJECT").mkdir(parents=True)
        (esp / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(b"efi")
        (esp / "EFI" / "PROJECT" / "KERNEL.BIN").write_bytes(b"kernel")
        return qemu, code, vars_template, esp

    def _run_fake(self, behavior: str, timeout: float = 0.5):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        qemu, code, vars_template, esp = self._fixture(root)
        log_dir = root / "logs"
        log_dir.mkdir()
        legacy_overlay = log_dir / "OVMF_VARS.boot-test.fd"
        legacy_overlay.write_bytes(b"preserve-existing-file")
        capture_path = root / "captured-vars-path.txt"
        capture_bytes = root / "captured-vars-bytes.fd"
        result = run_boot_test(
            qemu=str(qemu),
            ovmf_code=code,
            ovmf_vars=vars_template,
            esp=esp,
            serial_log=log_dir / "serial.log",
            stderr_log=log_dir / "stderr.log",
            timeout_seconds=timeout,
            process_env={
                **os.environ,
                "ASSEMBLY_FAKE_QEMU_BEHAVIOR": behavior,
                "ASSEMBLY_FAKE_QEMU_CAPTURE_PATH": str(capture_path),
                "ASSEMBLY_FAKE_QEMU_CAPTURE_BYTES": str(capture_bytes),
            },
        )
        self.assertTrue(capture_path.is_file(), "fake QEMU did not receive a writable VARS overlay")
        overlay = Path(capture_path.read_text(encoding="utf-8").strip())
        self.assertTrue(capture_bytes.is_file())
        self.assertEqual(capture_bytes.read_bytes(), b"vars")
        self.assertFalse(overlay.exists(), "per-run OVMF VARS overlay was not cleaned up")
        self.assertFalse(overlay.parent.exists(), "per-run OVMF temporary directory was not cleaned up")
        self.assertEqual(vars_template.read_bytes(), b"vars", "firmware VARS template was modified")
        self.assertEqual(legacy_overlay.read_bytes(), b"preserve-existing-file")
        return result

    def test_fake_qemu_ready_is_success(self):
        result = self._run_fake("ready")
        self.assertTrue(result.success, result.detail)
        self.assertEqual(result.status, "READY")

    def test_fake_qemu_waits_for_requested_post_ready_markers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qemu, code, vars_template, esp = self._fixture(root)
            result = run_boot_test(
                qemu=str(qemu),
                ovmf_code=code,
                ovmf_vars=vars_template,
                esp=esp,
                serial_log=root / "serial.log",
                stderr_log=root / "stderr.log",
                timeout_seconds=1.0,
                process_env={
                    **os.environ,
                    "ASSEMBLY_FAKE_QEMU_BEHAVIOR": "ready-followup",
                },
                required_followup_markers=("PA_FAKE_FOLLOWUP_OK",),
                followup_timeout_seconds=0.5,
            )
            self.assertTrue(result.success, result.detail)
            self.assertEqual(result.status, "READY")
            self.assertIn("PA_FAKE_FOLLOWUP_OK", result.serial_log.read_text(encoding="utf-8"))

    def test_fake_qemu_reports_ready_when_followup_marker_never_arrives(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qemu, code, vars_template, esp = self._fixture(root)
            result = run_boot_test(
                qemu=str(qemu),
                ovmf_code=code,
                ovmf_vars=vars_template,
                esp=esp,
                serial_log=root / "serial.log",
                stderr_log=root / "stderr.log",
                timeout_seconds=1.0,
                process_env={
                    **os.environ,
                    "ASSEMBLY_FAKE_QEMU_BEHAVIOR": "ready",
                },
                required_followup_markers=("PA_FAKE_MISSING_OK",),
                followup_timeout_seconds=0.1,
            )
        self.assertTrue(result.success, result.detail)
        self.assertEqual(result.status, "READY")
        self.assertIn("PA_FAKE_MISSING_OK", result.detail)

    def test_fake_qemu_idle_marker_without_progress_is_failure(self):
        result = self._run_fake("incomplete")
        self.assertFalse(result.success)
        self.assertEqual(result.status, "INCOMPLETE")
        self.assertIn("omitted or reordered startup milestones", result.detail)

    def test_fake_qemu_fatal_is_failure(self):
        result = self._run_fake("fatal")
        self.assertFalse(result.success)
        self.assertEqual(result.status, "FATAL")

    def test_fake_qemu_timeout_is_failure(self):
        result = self._run_fake("timeout", timeout=0.25)
        self.assertFalse(result.success)
        self.assertEqual(result.status, "TIMEOUT")

    @unittest.skipUnless(os.name == "posix", "process-group cleanup is POSIX-specific")
    def test_qemu_helper_process_group_is_terminated(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qemu, code, vars_template, esp = self._fixture(root)
            launched = []
            real_popen = subprocess.Popen

            def capture_popen(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                launched.append(process)
                return process

            with mock.patch("qemu_boot_test.subprocess.Popen", side_effect=capture_popen):
                result = run_boot_test(
                    qemu=str(qemu), ovmf_code=code, ovmf_vars=vars_template,
                    esp=esp, serial_log=root / "serial.log",
                    stderr_log=root / "stderr.log", timeout_seconds=0.25,
                    process_env={**os.environ, "ASSEMBLY_FAKE_QEMU_BEHAVIOR": "timeout"},
                )
            self.assertEqual(result.status, "TIMEOUT")
            self.assertEqual(len(launched), 1)
            # A terminated descendant can briefly remain as a zombie until
            # the container init reaps it; only a live group member is a leak.
            process_table = subprocess.run(
                ["ps", "-eo", "pgid=,stat="],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                timeout=5,
            ).stdout.splitlines()
            live_members = [
                line.strip() for line in process_table
                if line.split() and line.split()[0] == str(launched[0].pid)
                and not line.split()[1].startswith("Z")
            ]
            self.assertEqual(live_members, [])

    def test_fake_qemu_early_exit_is_failure(self):
        result = self._run_fake("exit")
        self.assertFalse(result.success)
        self.assertEqual(result.status, "EARLY_EXIT")

    def test_launch_error_cleans_temporary_vars_overlay(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qemu, code, vars_template, esp = self._fixture(root)
            log_dir = root / "logs"
            log_dir.mkdir()
            legacy_overlay = log_dir / "OVMF_VARS.boot-test.fd"
            legacy_overlay.write_bytes(b"preserve-existing-file")
            captured_overlays: list[Path] = []
            real_build_command = build_qemu_command

            def capture_command(qemu_arg, esp_arg, code_arg, vars_arg, serial_arg):
                captured_overlays.append(vars_arg)
                return real_build_command(qemu_arg, esp_arg, code_arg, vars_arg, serial_arg)

            with (
                mock.patch("qemu_boot_test.build_qemu_command", side_effect=capture_command),
                mock.patch("qemu_boot_test.subprocess.Popen", side_effect=OSError("simulated launch failure")),
            ):
                result = run_boot_test(
                    qemu=str(qemu),
                    ovmf_code=code,
                    ovmf_vars=vars_template,
                    esp=esp,
                    serial_log=log_dir / "serial.log",
                    stderr_log=log_dir / "stderr.log",
                    timeout_seconds=1,
                )

            self.assertEqual(result.status, "LAUNCH_ERROR")
            self.assertEqual(len(captured_overlays), 1)
            self.assertFalse(captured_overlays[0].exists())
            self.assertFalse(captured_overlays[0].parent.exists())
            self.assertEqual(vars_template.read_bytes(), b"vars")
            self.assertEqual(legacy_overlay.read_bytes(), b"preserve-existing-file")

    def test_missing_qemu_is_reported_before_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "CODE.fd"
            variables = root / "VARS.fd"
            code.write_bytes(b"same")
            variables.write_bytes(b"same")
            result = run_boot_test(
                qemu=str(root / "does-not-exist"),
                ovmf_code=code, ovmf_vars=variables,
                esp=root / "missing-esp", serial_log=root / "serial.log",
                stderr_log=root / "stderr.log", timeout_seconds=1,
            )
        self.assertEqual(result.status, "MISSING_TOOL")

    def test_invalid_explicit_firmware_is_not_ignored(self):
        self.assertEqual(discover_firmware_pair(env={"OVMF_CODE": "/missing/CODE.fd"}), (None, None))

    def test_non_finite_timeout_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = run_boot_test(
                qemu="/bin/sh", ovmf_code=root / "CODE.fd", ovmf_vars=root / "VARS.fd",
                esp=root / "esp", serial_log=root / "serial.log",
                stderr_log=root / "stderr.log", timeout_seconds=float("nan"),
            )
        self.assertEqual(result.status, "INVALID")

    def test_different_size_ovmf_files_are_allowed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "CODE.fd"
            variables = root / "VARS.fd"
            code.write_bytes(b"code-image")
            variables.write_bytes(b"small-variable-store")
            result = run_boot_test(
                qemu="/bin/sh", ovmf_code=code, ovmf_vars=variables,
                esp=root / "esp", serial_log=root / "serial.log",
                stderr_log=root / "stderr.log", timeout_seconds=1,
            )
        self.assertEqual(result.status, "MISSING_BUILD")

    def test_automatic_firmware_discovery_keeps_pair_together(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "OVMF_CODE.fd"
            variables = root / "OVMF_VARS.fd"
            code.write_bytes(b"code")
            variables.write_bytes(b"vars")
            with mock.patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ((code, variables),)):
                self.assertEqual(discover_firmware_pair(env={}), (code, variables))


    def test_explicit_firmware_paths_must_be_supplied_as_a_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            code.write_bytes(b"code")
            self.assertEqual(discover_firmware_pair(code_override=code, env={}), (None, None))

    def test_automatic_discovery_does_not_cross_pair_variants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code_a = root / "a" / "OVMF_CODE.fd"
            vars_a = root / "a" / "OVMF_VARS.fd"
            code_b = root / "b" / "OVMF_CODE_4M.fd"
            vars_b = root / "b" / "OVMF_VARS_4M.fd"
            code_a.parent.mkdir()
            vars_b.parent.mkdir()
            code_a.write_bytes(b"code-a")
            vars_b.write_bytes(b"vars-b")
            with mock.patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ((code_a, vars_a), (code_b, vars_b))):
                self.assertEqual(discover_firmware_pair(env={}), (None, None))


    def test_explicit_firmware_hardlink_alias_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "OVMF_CODE.fd"
            variables = root / "OVMF_VARS.fd"
            code.write_bytes(b"one-firmware-image")
            try:
                os.link(code, variables)
            except OSError as exc:
                self.skipTest(f"hard links are unavailable: {exc}")

            resolved_code, resolved_vars, detail = ovmf_firmware.resolve_ovmf_pair(
                env={}, code_override=code, vars_override=variables
            )

            self.assertIsNone(resolved_code)
            self.assertIsNone(resolved_vars)
            self.assertIn("different files", detail)

    def test_automatic_firmware_discovery_rejects_hardlink_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "OVMF_CODE.fd"
            variables = root / "OVMF_VARS.fd"
            code.write_bytes(b"one-firmware-image")
            try:
                os.link(code, variables)
            except OSError as exc:
                self.skipTest(f"hard links are unavailable: {exc}")
            with mock.patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ((code, variables),)):
                self.assertEqual(discover_firmware_pair(env={}), (None, None))

    def test_run_boot_test_rejects_hardlink_alias_before_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "OVMF_CODE.fd"
            variables = root / "OVMF_VARS.fd"
            code.write_bytes(b"one-firmware-image")
            try:
                os.link(code, variables)
            except OSError as exc:
                self.skipTest(f"hard links are unavailable: {exc}")

            with mock.patch("qemu_boot_test.subprocess.Popen") as popen:
                result = run_boot_test(
                    qemu="/bin/sh", ovmf_code=code, ovmf_vars=variables,
                    esp=root / "missing-esp", serial_log=root / "serial.log",
                    stderr_log=root / "stderr.log", timeout_seconds=1,
                )

            self.assertEqual(result.status, "INVALID")
            self.assertIn("different files", result.detail)
            popen.assert_not_called()


    def test_run_boot_test_fails_closed_when_file_identity_cannot_be_checked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code = root / "OVMF_CODE.fd"
            variables = root / "OVMF_VARS.fd"
            code.write_bytes(b"code-image")
            variables.write_bytes(b"vars-template")

            with mock.patch(
                "ovmf_firmware.os.path.samefile",
                side_effect=OSError("identity unavailable"),
            ):
                result = run_boot_test(
                    qemu="/bin/sh", ovmf_code=code, ovmf_vars=variables,
                    esp=root / "missing-esp", serial_log=root / "serial.log",
                    stderr_log=root / "stderr.log", timeout_seconds=1,
                )

            self.assertEqual(result.status, "INVALID")
            self.assertIn("identity could not be verified", result.detail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
