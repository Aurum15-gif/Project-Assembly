#!/usr/bin/env python3
"""Run a bounded headless QEMU/OVMF boot and classify kernel COM1 output."""
from __future__ import annotations

import argparse
import contextlib
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from ovmf_firmware import are_distinct_files, resolve_ovmf_pair
from usb_microphone import Microphone
from virtual_screen import VirtualScreen

ROOT = Path(__file__).resolve().parents[1]
QEMU_VCPU_COUNT = 4
READY_MARKER = "Project Rust: kernel reached idle loop"
APIC_TIMER_MARKER = "Project Rust: APIC timer ticks counted on serial for 1 s:"
AP_INIT_MARKER = "Project Rust: BSP INIT delivered to APIC ID:"
AP_INIT_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; INIT transport skipped"
AP_INIT_COMPLETE_MARKER = "Project Rust: AP INIT startup gate complete"
AP_TRAMPOLINE_READY_MARKER = "Project Rust: AP trampoline mailbox READY for APIC ID:"
AP_TRAMPOLINE_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP trampoline preparation skipped"
USER_DESCRIPTORS_READY_MARKER = "Project Rust: ring-3 GDT descriptors, DPL3 exit gate and BSP TSS RSP0 stack verified"
AP_TRAMPOLINE_ARRIVED_MARKER = "Project Rust: AP passed local cache qualification and published ARRIVED for APIC ID:"
AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP entry launch skipped"
AP_SCHEDULER_READY_MARKER = "Project Rust: AP-local scheduler context initialized offline for APIC ID:"
AP_SCHEDULER_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP scheduler initialization skipped"
AP_SCHEDULER_IDLE_MARKER = "Project Rust: AP entered its local idle thread for APIC ID:"
AP_SCHEDULER_IDLE_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP idle thread startup skipped"
AP_ONLINE_MARKER = "Project Rust: AP admitted online with interrupts enabled for APIC ID:"
AP_ONLINE_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; online admission skipped"
AP_REMOTE_TLB_MARKER = "Project Rust: remote global TLB invalidation completed and AP acknowledged generation for APIC ID:"
AP_REMOTE_TLB_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; remote TLB invalidation skipped"
AP_LOCAL_TIMER_MARKER = "Project Rust: AP-local APIC timer ticks observed for APIC ID:"
AP_LOCAL_TIMER_COUNT_MARKER = "Project Rust: AP-local APIC timer tick count:"
AP_LOCAL_TIMER_SKIPPED_MARKER = "Project Rust: no admitted AP; AP-local timer delivery skipped"
AP_LOCAL_SCHEDULER_MARKER = "Project Rust: AP-local scheduler ran both threads for APIC ID:"
ELF64_PLAN_READY_MARKER = "Project Rust: ELF64 static executable load-plan validation passed; no user transition yet"
ELF64_PAGE_PLAN_READY_MARKER = "Project Rust: ELF64 page-granular mapping plan passed; ELF segment pages not mapped yet"
ELF64_BACKING_READY_MARKER = "Project Rust: ELF64 image pages allocated, verified, zeroed and populated; still supervisor-only"
ELF64_BACKING_FAILED_MARKER = "Project Rust: ELF64 physical backing population failed; status (hex):"
ELF64_PROCESS_MAP_READY_MARKER = "Project Rust: ELF64 process root has verified supervisor direct-map and boot-continuity mappings plus user image and guarded stack; CPL3 smoke follows"
ELF64_USER_STACK_READY_MARKER = "Project Rust: ELF64 user stack verified as 16 KiB RW+NX with a non-present lower guard page and 16-byte-aligned top"
ELF64_USER_HELLO_OUTPUT = "hello\r\n"
ELF64_USER_EXT4_READ_MARKER = "Project Rust: CPL3 ext4 open/read verified /hello.txt\r\n"
ELF64_CPL3_READY_MARKER = "Project Rust: ELF64 CPL3 entry and vector-0x80 exit returned to the kernel root; status 42 verified"
ELF64_USER_HELLO_READY_MARKER = "Project Rust: ELF64 user fixture wrote hello, read ext4 /hello.txt, and exited with status 42"
# After the smoke, the kernel starts /init from the ext4 snapshot.
PROGRAM_PROCESSORS_MARKER = f"Project Rust: processors for programs (hex): {QEMU_VCPU_COUNT:016X}"
ONE_PROGRAM_PROCESSOR_MARKER = f"Project Rust: processors for programs (hex): {1:016X}"
INIT_SKIPPED_MARKER = "Project Rust: init: no /init in the ext4 snapshot; skipped"
INIT_EXITED_MARKER = "Project Rust: init: /init exited with status (hex):"
INIT_FAILED_MARKER = "Project Rust: init: /init could not be started; status (hex):"
ELF64_CPL3_FAILED_MARKER = "Project Rust: ELF64 CPL3 entry/exit transition failed; status (hex):"
ELF64_INITIAL_STACK_READY_MARKER = "Project Rust: ELF64 initial user stack frame verified: argc=1 argv[0]=hello envp=empty auxv=AT_PAGESZ,AT_ENTRY,AT_NULL RSP aligned"
ELF64_INITIAL_STACK_FAILED_MARKER = "Project Rust: ELF64 initial user stack frame preparation failed; status (hex): "
ELF64_PROCESS_MAP_FAILED_MARKER = "Project Rust: ELF64 private process-root mapping/teardown smoke failed; status (hex):"
USER_MAPPING_MARKER = "Project Rust: private inactive root verified user RX and RW+NX page permissions; root remains inactive"
USER_MAPPING_FAILED_MARKER = "Project Rust: inactive-root user mapping smoke failed; stage (hex):"
ELF64_PLAN_FAILED_MARKER = "Project Rust: ELF64 load-plan validation failed; status (hex):"
ELF64_PAGE_PLAN_FAILED_MARKER = "Project Rust: ELF64 page-plan preparation failed; status (hex):"
AP_LOCAL_SCHEDULER_A_RUNS_MARKER = "Project Rust: AP-local scheduler thread A run count:"
AP_LOCAL_SCHEDULER_B_RUNS_MARKER = "Project Rust: AP-local scheduler thread B run count:"
AP_LOCAL_SCHEDULER_SWITCHES_MARKER = "Project Rust: AP-local scheduler switch count:"
AP_LOCAL_SCHEDULER_SKIPPED_MARKER = "Project Rust: no admitted AP; AP-local thread dispatch skipped"
AP_RESOURCE_RESERVED_MARKER = "Project Rust: AP startup resources reserved for APIC ID:"
AP_RESOURCE_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP startup resources skipped"
AP_RESOURCE_BATCH_MARKER = "Project Rust: AP startup resource reservations completed for enabled AP count:"
AP_RESOURCE_GATE_MARKER = "Project Rust: AP startup resource reservation gate complete"
AP_RESOURCE_MAPPED_MARKER = "Project Rust: AP startup resources mapped and initialized for APIC ID:"
AP_RESOURCE_MAP_SKIPPED_MARKER = "Project Rust: no enabled AP candidate; AP resource mapping and initialization skipped"
AP_RESOURCE_MAP_GATE_MARKER = "Project Rust: AP startup resource mapping and initialization gate complete"
SCHEDULER_MARKER = "Project Rust: two kernel threads alternated output A-B-A-B"
SCHEDULER_OUTPUT_SEQUENCE = "A\nB\nA\nB"
# These ordered milestones define the startup work that must complete before
# the kernel may claim READY. Before that come the
# activation-readiness gate and the kernel-root inventory handoff preflight. After the BSP CR3
# handoff, Stage 1 must also deliver vector-32 APIC timer ticks for a PIT-
# referenced second and report the nonzero count before READY.
NVME_IMAGE_SIGNATURE = b"PA-NVME-TEST-LBA0-SIGNATURE-0001"
NVME_LBA0_PREFIX = "Project Rust: NVMe read LBA 0 of namespace 1: "
NVME_LBA0_MARKER = NVME_LBA0_PREFIX + NVME_IMAGE_SIGNATURE.decode()
EXT4_SUPERBLOCK_PREFIX = "Project Rust: ext4 superblock valid on NVMe namespace 1; volume label: "
EXT4_SUPERBLOCK_MARKER = EXT4_SUPERBLOCK_PREFIX + "PA-STAGE5; block size (hex): 0000000000001000"
EXT4_NAMESPACE_PREFIX = "Project Rust: ext4 namespace loaded, unique inodes (hex): "
EXT4_NAMESPACE_FAILED = "Project Rust: ext4 namespace rejected, status (hex): "
EXT4_DIRECTORIES_DEFERRED_MARKER = "Project Rust: ext4 original directory backing deferred at mount; symlink backing also deferred"
EXT4_FILE_PREFIX = "Project Rust: ext4 read /hello.txt: "
EXT4_FILE_MARKER = EXT4_FILE_PREFIX + "Hello from the Project Rust ext4 test image."
EXT4_WRITE_PREFIX = "Project Rust: ext4 rewrote /hello.txt and read back: "
EXT4_WRITE_MARKER = EXT4_WRITE_PREFIX + "Overwritten in place by the Project Rust OS."
# The keyboard, the mouse and the sound card.
USB_DEVICES_MARKER = "Project Rust: USB devices found (hex): 0000000000000003"
USB_DEVICES_WITH_MICROPHONE_MARKER = "Project Rust: USB devices found (hex): 0000000000000004"
BOOT_PROGRESS_MARKERS = (
    USER_DESCRIPTORS_READY_MARKER,
    "Project Rust: SYSCALL entry enabled (EFER.SCE, STAR, LSTAR, SFMASK)",
    "Project Rust: CPU capability discovery complete",
    "Project Rust: physical memory inventory complete",
    "Project Rust: physical memory candidate plan complete",
    "Project Rust: direct-map effective WB policy verified; mapping not installed",
    "Project Rust: ACPI root tables validated",
    "Project Rust: MADT topology parsed",
    "Project Rust: PCI configuration scan complete",
    "Project Rust: NVMe controller found with a 64-bit memory BAR0",
    "Project Rust: complete inherited page-table root inventory sealed",
    "Project Rust: NVMe BAR0 register pages claimed as exclusive UC MMIO; not mapped",
    "Project Rust: kernel/boot/ACPI/framebuffer identity-map plan complete; not installed",
    "Project Rust: physical page allocator metadata initialized",
    "Project Rust: physical page allocator allocate/release runtime smoke passed",
    "Project Rust: AP stack/CPU-local physical resource reservation runtime smoke passed",
    "Project Rust: AP resource zeroing rejected without a verified writable-WB access alias",
    AP_RESOURCE_BATCH_MARKER,
    AP_RESOURCE_GATE_MARKER,
    "Project Rust: verified page-access registry initialized; no mappings yet",
    "Project Rust: inactive address-space initialization rejected the active CR3 root without touching mapping storage",
    "Project Rust: allocator-owned empty inactive root registered with an empty mapping ledger; not activation-ready",
    "Project Rust: inactive-root two-range mapping smoke completed with verified allocator ownership; not activation-ready",
    "Project Rust: four allocator-owned pages mapped as two disjoint 2-page inactive-root ledger ranges with a one-page hole; not activation-ready",
    "Project Rust: first disjoint mapping range fully unmapped while second survived; both ranges then removed; shared tables reclaimed; data pages and inactive root retained",
    USER_MAPPING_MARKER,
    AP_RESOURCE_MAP_GATE_MARKER,
    "Project Rust: allocator-RAM direct map and boot-continuity mappings installed, ledger-registered, and sealed in private inactive root; page-access registry verified; root not activated",
    "Project Rust: software activation-readiness preconditions passed; paging-space metadata sealed; PCID 0 flush required; candidate root remains inactive",
    "Project Rust: kernel-active root inventory handoff preflight passed; firmware root remains active",
    "Project Rust: PCIe ECAM allocation inventory complete; windows not mapped",
    "Project Rust: CR3 handed off to sealed kernel root (PCID 0, full TLB flush); firmware root inactive",
    "Project Rust: kernel root self-walk via high direct map verified code RX, stack RW+NX, and root-table alias",
    "Project Rust: firmware root page and null page are not present in the live kernel root",
    "Project Rust: NVMe controller registers readable; version 1.0 or newer",
    "Project Rust: NVMe controller enabled with a 16-entry admin queue pair",
    "Project Rust: NVMe Identify Controller completed; model: ",
    "Project Rust: NVMe I/O queue pair 1 created",
    NVME_LBA0_MARKER,
    "Project Rust: NVMe wrote LBA 1 and read it back identical",
    EXT4_SUPERBLOCK_MARKER,
    EXT4_FILE_MARKER,
    EXT4_WRITE_MARKER,
    "Project Rust: USB controller started and answered a command",
    "Project Rust: USB keyboard is set up",
    "Project Rust: USB mouse is set up",
    "Project Rust: USB sound is set up",
    USB_DEVICES_MARKER,
    "Project Rust: recoverable breakpoint exception preserved all GPRs, RSP, and DF/IF RFLAGS through IRETQ",
    "Project Rust: software interrupt vector 32 frame, error-code, IF-clear, dispatch, duplicate-registration, and IRET smoke passed",
    AP_TRAMPOLINE_READY_MARKER,
    AP_TRAMPOLINE_ARRIVED_MARKER,
    AP_SCHEDULER_READY_MARKER,
    AP_SCHEDULER_IDLE_MARKER,
    AP_INIT_COMPLETE_MARKER,
    ELF64_PLAN_READY_MARKER,
    ELF64_PAGE_PLAN_READY_MARKER,
    EXT4_NAMESPACE_PREFIX,
    EXT4_DIRECTORIES_DEFERRED_MARKER,
    ELF64_BACKING_READY_MARKER,
    ELF64_INITIAL_STACK_READY_MARKER,
    ELF64_PROCESS_MAP_READY_MARKER,
    ELF64_USER_STACK_READY_MARKER,
    ELF64_USER_HELLO_OUTPUT,
    ELF64_USER_EXT4_READ_MARKER,
    ELF64_CPL3_READY_MARKER,
    ELF64_USER_HELLO_READY_MARKER,
    PROGRAM_PROCESSORS_MARKER,
    INIT_SKIPPED_MARKER,
    "Project Rust: APIC timer ticks counted on serial for 1 s:",
    "Project Rust: BSP TLB IPI vector delivered, validated, and EOI completed",
    AP_ONLINE_MARKER,
    AP_REMOTE_TLB_MARKER,
    AP_LOCAL_TIMER_MARKER,
    AP_LOCAL_SCHEDULER_MARKER,
    SCHEDULER_MARKER,
)
FATAL_MARKERS = (
    "Project Rust: fatal CPU exception; system halted",
    "Project Rust: kernel halted during startup",
    "Project Rust: BSP TLB IPI transport or self-delivery failed",
    "Project Rust: AP online admission failed; stage (hex):",
    "Project Rust: remote TLB shootdown or AP acknowledgement failed",
    "Project Rust: remote TLB invalidation failed; status (hex):",
    "Project Rust: AP-local APIC timer delivery failed",
    "Project Rust: BSP AP INIT transport failed",
    "Project Rust: AP resource binding or trampoline preparation failed",
    "Project Rust: AP SIPI transport failed",
    "Project Rust: AP failed to publish a valid ARRIVED record",
    "Project Rust: AP startup resource reservation failed",
    "Project Rust: AP startup resource mapping or initialization failed",
    ELF64_PLAN_FAILED_MARKER,
    ELF64_PAGE_PLAN_FAILED_MARKER,
    EXT4_NAMESPACE_FAILED,
    ELF64_BACKING_FAILED_MARKER,
    ELF64_INITIAL_STACK_FAILED_MARKER,
    ELF64_PROCESS_MAP_FAILED_MARKER,
    ELF64_CPL3_FAILED_MARKER,
    USER_MAPPING_FAILED_MARKER,
    INIT_FAILED_MARKER,
)


@dataclass(frozen=True)
class BootTestResult:
    success: bool
    status: str
    detail: str
    serial_log: Path
    stderr_log: Path


def apic_timer_tick_count(output: str) -> int | None:
    """Parse the count immediately following the first timer marker, if valid."""
    marker_at = output.find(APIC_TIMER_MARKER)
    if marker_at < 0:
        return None
    count_start = marker_at + len(APIC_TIMER_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[count_start:])
    return int(match.group(1), 16) if match else None


def _marker_target_ids(output: str, marker: str) -> tuple[int, ...]:
    """Parse every APIC ID printed immediately after a repeated startup marker."""
    pattern = re.escape(marker) + r" ([0-9A-Fa-f]{16})\r?\n"
    return tuple(int(match.group(1), 16) for match in re.finditer(pattern, output))


def ap_init_target_ids(output: str) -> tuple[int, ...]:
    return _marker_target_ids(output, AP_INIT_MARKER)


def ap_init_target_id(output: str) -> int | None:
    ids = ap_init_target_ids(output)
    return ids[0] if ids else None


def missing_ap_init_progress(output: str) -> tuple[str, ...]:
    """Require one bounded INIT delivery for every retained AP resource set."""
    delivered = ap_init_target_ids(output)
    skipped_marker = AP_INIT_SKIPPED_MARKER in output
    if bool(delivered) == skipped_marker:
        return (AP_INIT_MARKER,)
    if skipped_marker:
        return ()
    resource_ids = ap_startup_resource_target_ids(output)
    if (len(delivered) != QEMU_VCPU_COUNT - 1 or
            len(set(delivered)) != len(delivered) or
            set(delivered) != set(resource_ids)):
        return (AP_INIT_MARKER,)
    return ()


def ap_startup_resource_target_ids(output: str) -> tuple[int, ...]:
    """Parse all APIC IDs whose stack and CPU-local extents were retained."""
    pattern = re.escape(AP_RESOURCE_RESERVED_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n"
    return tuple(int(match.group(1), 16) for match in re.finditer(pattern, output))


def ap_startup_resource_target_id(output: str) -> int | None:
    """Parse the first APIC ID whose stack and CPU-local extents were retained."""
    ids = ap_startup_resource_target_ids(output)
    return ids[0] if ids else None


def ap_startup_resource_batch_count(output: str) -> int | None:
    """Parse the number of distinct AP startup resource sets reserved."""
    marker_at = output.find(AP_RESOURCE_BATCH_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_RESOURCE_BATCH_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def missing_ap_startup_resource_progress(output: str) -> tuple[str, ...]:
    """Require a resource set for every enabled non-BSP QEMU processor."""
    resource_ids = ap_startup_resource_target_ids(output)
    skipped = AP_RESOURCE_SKIPPED_MARKER in output
    count = ap_startup_resource_batch_count(output)
    if bool(resource_ids) == skipped or count is None:
        return (AP_RESOURCE_BATCH_MARKER,)
    if skipped:
        return () if (
            AP_INIT_SKIPPED_MARKER in output and count == 0
        ) else (AP_RESOURCE_RESERVED_MARKER,)
    init_ids = ap_init_target_ids(output)
    if (len(resource_ids) != QEMU_VCPU_COUNT - 1 or
            len(set(resource_ids)) != len(resource_ids) or
            set(init_ids) != set(resource_ids) or
            count != len(resource_ids)):
        return (AP_RESOURCE_BATCH_MARKER,)
    return ()


def ap_startup_resource_mapped_target_ids(output: str) -> tuple[int, ...]:
    return _marker_target_ids(output, AP_RESOURCE_MAPPED_MARKER)


def ap_startup_resource_mapped_target_id(output: str) -> int | None:
    ids = ap_startup_resource_mapped_target_ids(output)
    return ids[0] if ids else None


def missing_ap_startup_resource_mapping_progress(output: str) -> tuple[str, ...]:
    """Require every AP's mapped/initialized resources to match its reservation."""
    mapped_ids = ap_startup_resource_mapped_target_ids(output)
    skipped = AP_RESOURCE_MAP_SKIPPED_MARKER in output
    if bool(mapped_ids) == skipped:
        return (AP_RESOURCE_MAPPED_MARKER,)
    if skipped:
        return () if (
            AP_RESOURCE_SKIPPED_MARKER in output and
            AP_INIT_SKIPPED_MARKER in output
        ) else (AP_RESOURCE_MAPPED_MARKER,)
    reserved_ids = ap_startup_resource_target_ids(output)
    init_ids = ap_init_target_ids(output)
    if (len(mapped_ids) != QEMU_VCPU_COUNT - 1 or
            len(set(mapped_ids)) != len(mapped_ids) or
            set(mapped_ids) != set(reserved_ids) or
            set(mapped_ids) != set(init_ids)):
        return (AP_RESOURCE_MAPPED_MARKER,)
    return ()



def ap_trampoline_target_id(output: str) -> int | None:
    """Parse the APIC ID bound to the READY trampoline mailbox."""
    marker_at = output.find(AP_TRAMPOLINE_READY_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_TRAMPOLINE_READY_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def ap_trampoline_arrived_target_id(output: str) -> int | None:
    """Parse the APIC ID reported by the AP's long-mode ARRIVED record."""
    marker_at = output.find(AP_TRAMPOLINE_ARRIVED_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_TRAMPOLINE_ARRIVED_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def ap_scheduler_target_id(output: str) -> int | None:
    """Parse the BSP-confirmed AP-local scheduler context APIC ID."""
    marker_at = output.find(AP_SCHEDULER_READY_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_SCHEDULER_READY_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None



def ap_scheduler_idle_target_id(output: str) -> int | None:
    """Parse the APIC ID whose AP-local idle thread actually started."""
    marker_at = output.find(AP_SCHEDULER_IDLE_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_SCHEDULER_IDLE_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def ap_online_target_id(output: str) -> int | None:
    """Parse the APIC ID admitted to the SMP online inventory."""
    marker_at = output.find(AP_ONLINE_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_ONLINE_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def ap_remote_tlb_target_id(output: str) -> int | None:
    """Parse the APIC ID whose remote global TLB invalidation was acknowledged."""
    marker_at = output.find(AP_REMOTE_TLB_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_REMOTE_TLB_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def missing_ap_remote_tlb_progress(output: str) -> tuple[str, ...]:
    """Require remote TLB acknowledgement from every admitted AP."""
    online_ids = _marker_target_ids(output, AP_ONLINE_MARKER)
    remote_ids = _marker_target_ids(output, AP_REMOTE_TLB_MARKER)
    if not online_ids:
        return () if AP_REMOTE_TLB_SKIPPED_MARKER in output else (AP_REMOTE_TLB_MARKER,)
    if (len(set(online_ids)) != len(online_ids) or
            len(set(remote_ids)) != len(remote_ids) or
            set(remote_ids) != set(online_ids) or
            len(remote_ids) != len(online_ids) or
            AP_REMOTE_TLB_SKIPPED_MARKER in output):
        return (AP_REMOTE_TLB_MARKER,)
    return ()


def ap_local_timer_target_id(output: str) -> int | None:
    """Parse the APIC ID that received the local periodic timer interrupt."""
    marker_at = output.find(AP_LOCAL_TIMER_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_LOCAL_TIMER_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def ap_local_timer_tick_count(output: str) -> int | None:
    """Parse the nonzero AP-local timer interrupt count."""
    marker_at = output.find(AP_LOCAL_TIMER_COUNT_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_LOCAL_TIMER_COUNT_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def _ap_local_timer_observations(output: str) -> dict[int, int]:
    pattern = (
        re.escape(AP_LOCAL_TIMER_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n" +
        re.escape(AP_LOCAL_TIMER_COUNT_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n"
    )
    return {
        int(match.group(1), 16): int(match.group(2), 16)
        for match in re.finditer(pattern, output)
    }


def missing_ap_local_timer_progress(output: str) -> tuple[str, ...]:
    """Require a nonzero local timer tick from every admitted AP."""
    online_ids = _marker_target_ids(output, AP_ONLINE_MARKER)
    if not online_ids:
        return () if (
            AP_ONLINE_SKIPPED_MARKER in output and
            AP_REMOTE_TLB_SKIPPED_MARKER in output and
            AP_LOCAL_TIMER_SKIPPED_MARKER in output
        ) else (AP_LOCAL_TIMER_MARKER,)
    observations = _ap_local_timer_observations(output)
    if (len(set(online_ids)) != len(online_ids) or
            len(observations) != len(online_ids) or
            set(observations) != set(online_ids) or
            any(count == 0 for count in observations.values()) or
            AP_LOCAL_TIMER_SKIPPED_MARKER in output):
        return (AP_LOCAL_TIMER_MARKER,)
    return ()



def ap_local_scheduler_target_id(output: str) -> int | None:
    marker_at = output.find(AP_LOCAL_SCHEDULER_MARKER)
    if marker_at < 0:
        return None
    value_start = marker_at + len(AP_LOCAL_SCHEDULER_MARKER)
    match = re.match(r" ([0-9A-Fa-f]{16})\r?\n", output[value_start:])
    return int(match.group(1), 16) if match else None


def _ap_local_scheduler_observations(output: str) -> dict[int, tuple[int, int, int]]:
    pattern = (
        re.escape(AP_LOCAL_SCHEDULER_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n" +
        re.escape(AP_LOCAL_SCHEDULER_A_RUNS_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n" +
        re.escape(AP_LOCAL_SCHEDULER_B_RUNS_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n" +
        re.escape(AP_LOCAL_SCHEDULER_SWITCHES_MARKER) + r" ([0-9A-Fa-f]{16})\r?\n"
    )
    return {
        int(match.group(1), 16): (
            int(match.group(2), 16),
            int(match.group(3), 16),
            int(match.group(4), 16),
        )
        for match in re.finditer(pattern, output)
    }


def missing_ap_local_scheduler_progress(output: str) -> tuple[str, ...]:
    """Require both private AP threads to run and switch on every admitted AP."""
    online_ids = _marker_target_ids(output, AP_ONLINE_MARKER)
    if not online_ids:
        return () if (
            AP_ONLINE_SKIPPED_MARKER in output and
            AP_LOCAL_TIMER_SKIPPED_MARKER in output and
            AP_LOCAL_SCHEDULER_SKIPPED_MARKER in output
        ) else (AP_LOCAL_SCHEDULER_MARKER,)
    observations = _ap_local_scheduler_observations(output)
    if (len(set(online_ids)) != len(online_ids) or
            len(observations) != len(online_ids) or
            set(observations) != set(online_ids) or
            any(a == 0 or b == 0 or switches < 2
                for a, b, switches in observations.values()) or
            AP_LOCAL_SCHEDULER_SKIPPED_MARKER in output):
        return (AP_LOCAL_SCHEDULER_MARKER,)
    return ()


def missing_ap_online_progress(output: str) -> tuple[str, ...]:
    """Require every launched AP's idle thread to publish online admission."""
    idle_ids = _marker_target_ids(output, AP_SCHEDULER_IDLE_MARKER)
    online_ids = _marker_target_ids(output, AP_ONLINE_MARKER)
    if not idle_ids:
        return () if AP_ONLINE_SKIPPED_MARKER in output else (AP_ONLINE_MARKER,)
    if (len(set(idle_ids)) != len(idle_ids) or
            len(set(online_ids)) != len(online_ids) or
            set(online_ids) != set(idle_ids) or
            len(online_ids) != len(idle_ids) or
            AP_ONLINE_SKIPPED_MARKER in output):
        return (AP_ONLINE_MARKER,)
    return ()





def missing_ap_trampoline_progress(output: str) -> tuple[str, ...]:
    """Require per-AP READY, ARRIVED, scheduler-ready, and idle events in order."""
    ready = AP_TRAMPOLINE_READY_MARKER in output
    skipped = AP_TRAMPOLINE_SKIPPED_MARKER in output
    arrived = AP_TRAMPOLINE_ARRIVED_MARKER in output
    arrival_skipped = AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER in output
    if ready == skipped:
        return (AP_TRAMPOLINE_READY_MARKER,)
    if skipped:
        if arrived or not arrival_skipped:
            return (AP_TRAMPOLINE_ARRIVED_MARKER,)
        if AP_SCHEDULER_IDLE_SKIPPED_MARKER not in output:
            return (AP_SCHEDULER_IDLE_MARKER,)
        return () if (
            AP_INIT_SKIPPED_MARKER in output and
            AP_RESOURCE_SKIPPED_MARKER in output
        ) else (AP_TRAMPOLINE_READY_MARKER,)
    if not arrived or arrival_skipped:
        return (AP_TRAMPOLINE_ARRIVED_MARKER,)

    resource_ids = ap_startup_resource_target_ids(output)
    init_ids = ap_init_target_ids(output)
    ready_ids = _marker_target_ids(output, AP_TRAMPOLINE_READY_MARKER)
    arrived_ids = _marker_target_ids(output, AP_TRAMPOLINE_ARRIVED_MARKER)
    scheduler_ids = _marker_target_ids(output, AP_SCHEDULER_READY_MARKER)
    idle_ids = _marker_target_ids(output, AP_SCHEDULER_IDLE_MARKER)
    expected = set(resource_ids)
    if (len(ready_ids) != len(resource_ids) or
            len(arrived_ids) != len(resource_ids) or
            set(ready_ids) != expected or set(arrived_ids) != expected or
            set(init_ids) != expected):
        return (AP_TRAMPOLINE_ARRIVED_MARKER,)
    if set(scheduler_ids) != expected or len(scheduler_ids) != len(resource_ids):
        return (AP_SCHEDULER_READY_MARKER,)
    if set(idle_ids) != expected or len(idle_ids) != len(resource_ids):
        return (AP_SCHEDULER_IDLE_MARKER,)

    # Every AP is launched independently. Matching sets alone are insufficient:
    # a later ARRIVED record must not be allowed to satisfy an earlier READY.
    per_cpu_markers = (
        AP_INIT_MARKER,
        AP_TRAMPOLINE_READY_MARKER,
        AP_TRAMPOLINE_ARRIVED_MARKER,
        AP_SCHEDULER_READY_MARKER,
        AP_SCHEDULER_IDLE_MARKER,
    )
    last_idle = -1
    for apic_id in resource_ids:
        value = f" {apic_id:016X}\r?\n"
        positions = []
        for marker in per_cpu_markers:
            match = re.search(re.escape(marker) + value, output)
            if match is None:
                return (marker,)
            positions.append(match.start())
        for index in range(1, len(positions)):
            if positions[index] <= positions[index - 1]:
                return (per_cpu_markers[index],)
        last_idle = max(last_idle, positions[-1])

    init_complete = output.find(AP_INIT_COMPLETE_MARKER)
    if init_complete < 0 or init_complete <= last_idle:
        return (AP_INIT_COMPLETE_MARKER,)
    return ()



def missing_boot_progress(output: str, microphone: bool = False) -> tuple[str, ...]:
    """Return required startup markers that are missing, out of order, or invalid.

    With a microphone there is one more USB device."""
    cursor = 0
    missing = []
    for marker in BOOT_PROGRESS_MARKERS:
        if microphone and marker == USB_DEVICES_MARKER:
            marker = USB_DEVICES_WITH_MICROPHONE_MARKER
        accepted = _accepted_markers(marker, output)
        matches = [
            (position, actual)
            for actual in accepted
            if (position := output.find(actual, cursor)) >= 0
        ]
        if not matches:
            missing.append(marker)
        else:
            position, actual = min(matches, key=lambda item: item[0])
            cursor = position + len(actual)
    ready_position = output.find(READY_MARKER)
    pre_ready_output = output if ready_position < 0 else output[:ready_position]
    if APIC_TIMER_MARKER not in missing and apic_timer_tick_count(pre_ready_output) in (None, 0):
        missing.append(APIC_TIMER_MARKER)
    missing.extend(missing_ap_init_progress(pre_ready_output))
    missing.extend(missing_ap_startup_resource_progress(pre_ready_output))
    missing.extend(missing_ap_startup_resource_mapping_progress(pre_ready_output))
    missing.extend(missing_ap_trampoline_progress(pre_ready_output))
    missing.extend(missing_ap_online_progress(pre_ready_output))
    missing.extend(missing_ap_remote_tlb_progress(pre_ready_output))
    missing.extend(missing_ap_local_timer_progress(pre_ready_output))
    missing.extend(missing_ap_local_scheduler_progress(pre_ready_output))
    normalized_pre_ready = pre_ready_output.replace("\r\n", "\n").replace("\r", "\n")
    scheduler_position = normalized_pre_ready.find(SCHEDULER_MARKER)
    sequence_position = normalized_pre_ready.find(SCHEDULER_OUTPUT_SEQUENCE)
    if scheduler_position >= 0 and (sequence_position < 0 or sequence_position > scheduler_position):
        missing.append(SCHEDULER_MARKER)
    return tuple(missing)




# Boot-continuity mappings are required before READY; an unavailable plan is fatal.
EXCEPTION_BOOT_PROGRESS_ALTERNATES = {
    INIT_SKIPPED_MARKER: (INIT_EXITED_MARKER,),
    AP_TRAMPOLINE_READY_MARKER: (AP_TRAMPOLINE_SKIPPED_MARKER,),
    AP_TRAMPOLINE_ARRIVED_MARKER: (AP_TRAMPOLINE_ARRIVED_SKIPPED_MARKER,),
    AP_SCHEDULER_READY_MARKER: (AP_SCHEDULER_SKIPPED_MARKER,),
    AP_SCHEDULER_IDLE_MARKER: (AP_SCHEDULER_IDLE_SKIPPED_MARKER,),
    AP_ONLINE_MARKER: (AP_ONLINE_SKIPPED_MARKER,),
    AP_REMOTE_TLB_MARKER: (AP_REMOTE_TLB_SKIPPED_MARKER,),
    AP_LOCAL_TIMER_MARKER: (AP_LOCAL_TIMER_SKIPPED_MARKER,),
    AP_LOCAL_SCHEDULER_MARKER: (AP_LOCAL_SCHEDULER_SKIPPED_MARKER,),
}

def _accepted_markers(marker: str, output: str) -> tuple[str, ...]:
    """The lines that may stand in this marker's place."""
    if marker == PROGRAM_PROCESSORS_MARKER and AP_ONLINE_SKIPPED_MARKER in output:
        # The computer has one processor, and that one must run the programs.
        return (ONE_PROGRAM_PROCESSOR_MARKER,)
    return (marker, *EXCEPTION_BOOT_PROGRESS_ALTERNATES.get(marker, ()))


def missing_exception_boot_progress(output: str) -> tuple[str, ...]:
    """Validate ordered startup and the nonzero timer count for fault-test readiness."""
    cursor = 0
    missing = []
    for marker in BOOT_PROGRESS_MARKERS:
        accepted = _accepted_markers(marker, output)
        matches = [
            (position, actual)
            for actual in accepted
            if (position := output.find(actual, cursor)) >= 0
        ]
        if not matches:
            missing.append(marker)
            continue
        position, actual = min(matches, key=lambda item: item[0])
        cursor = position + len(actual)
    ready_position = output.find(READY_MARKER)
    pre_ready_output = output if ready_position < 0 else output[:ready_position]
    if APIC_TIMER_MARKER not in missing and apic_timer_tick_count(pre_ready_output) in (None, 0):
        missing.append(APIC_TIMER_MARKER)
    missing.extend(missing_ap_init_progress(pre_ready_output))
    missing.extend(missing_ap_startup_resource_progress(pre_ready_output))
    missing.extend(missing_ap_startup_resource_mapping_progress(pre_ready_output))
    missing.extend(missing_ap_trampoline_progress(pre_ready_output))
    missing.extend(missing_ap_online_progress(pre_ready_output))
    missing.extend(missing_ap_remote_tlb_progress(pre_ready_output))
    missing.extend(missing_ap_local_timer_progress(pre_ready_output))
    missing.extend(missing_ap_local_scheduler_progress(pre_ready_output))
    # The normal boot gate proves the exact A-B-A-B output sequence. This
    # fault-injection boot only requires the ordered scheduler-ready marker.
    return tuple(missing)


def classify_serial_output(output: str, microphone: bool = False) -> str:
    """Return READY, INCOMPLETE, FATAL, or WAIT from explicit kernel markers."""
    if any(marker in output for marker in FATAL_MARKERS):
        return "FATAL"
    if READY_MARKER in output:
        return "INCOMPLETE" if missing_boot_progress(output, microphone) else "READY"
    return "WAIT"


def discover_firmware_pair(
    code_override: Path | None = None,
    vars_override: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path | None, Path | None]:
    """Resolve CODE/VARS with the same pair policy used by make doctor."""
    code, variables, _detail = resolve_ovmf_pair(
        env=env,
        code_override=code_override,
        vars_override=vars_override,
    )
    return code, variables




NVME_EXT4_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nvme-ext4.img.gz"


def nvme_image_path(directory: Path) -> Path:
    return directory / "nvme-test.img"


def prepare_nvme_image(directory: Path, source_image: Path | None = None) -> Path:
    """Prepare the NVMe image, optionally copying a caller-built ext4 image.

    The fixture uses 4-KiB ext4 blocks, so bytes 0-1023 are boot padding that
    ext4 never reads: LBA 0 carries the read signature and LBA 1 is the
    kernel's write/readback scratch block. The superblock starts at LBA 2.
    Caller images are copied before stamping, so their source remains intact.
    """
    directory.mkdir(parents=True, exist_ok=True)
    image = nvme_image_path(directory)
    if source_image is None:
        import gzip

        data = bytearray(gzip.decompress(NVME_EXT4_FIXTURE.read_bytes()))
        data[: len(NVME_IMAGE_SIGNATURE)] = NVME_IMAGE_SIGNATURE
        image.write_bytes(bytes(data))
        return image

    if source_image.is_symlink():
        raise ValueError("NVMe source image must not be a symbolic link")
    try:
        source = source_image.resolve(strict=True)
        source_stat = source.stat()
    except OSError as exc:
        raise ValueError(f"NVMe source image is unavailable: {exc}") from exc
    if not source.is_file():
        raise ValueError("NVMe source image is not a regular file")
    # The disk with BusyBox is larger, because it also has the graphics card's driver.
    if source_stat.st_size not in (16 * 1024 * 1024, 24 * 1024 * 1024):
        raise ValueError("NVMe source image must be exactly 16 or 24 MiB")
    if source == image.resolve():
        raise ValueError("NVMe source and prepared image must be different files")
    if image.exists() and os.path.samefile(source, image):
        raise ValueError("NVMe source and prepared image must be different files")

    shutil.copyfile(source, image)
    with image.open("r+b") as stream:
        stream.write(NVME_IMAGE_SIGNATURE)
    return image


def fastest_accelerator(device: Path = Path("/dev/kvm")) -> str:
    """Let the real processor run the guest if this computer allows it."""
    return "kvm" if os.access(device, os.R_OK | os.W_OK) else "tcg"


def build_qemu_command(
    qemu: str,
    esp: Path,
    ovmf_code: Path,
    ovmf_vars_copy: Path,
    serial_log: Path,
    network_card: str = "virtio-net-pci",
    accelerator: str = "tcg",
    megabytes: int = 2048,
) -> list[str]:
    """Build a headless QEMU command using only the generated ESP directory."""
    return [
        qemu,
        "-name", "project-rust-boot-test",
        "-machine", f"q35,accel={accelerator}",
        "-cpu", "max",
        "-m", str(megabytes),
        "-smp", str(QEMU_VCPU_COUNT),
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={ovmf_vars_copy}",
        "-drive", f"format=raw,file=fat:rw:{esp}",
        # Stage 5: an emulated NVMe controller (the target PC boots from NVMe).
        # An ext4 image (prepared by the runner) with an LBA 0 signature.
        "-drive", f"if=none,id=pa-nvme0,format=raw,file={nvme_image_path(serial_log.parent)}",
        "-device", "nvme,serial=PA000001,drive=pa-nvme0",
        # QEMU puts a hub into the last free socket, so there are more than needed.
        "-device", "qemu-xhci,id=usb,p2=8,p3=8",
        "-device", "usb-kbd,bus=usb.0",
        "-device", "usb-mouse,bus=usb.0",
        "-audiodev", "none,id=sound,out.frequency=48000",
        "-device", "usb-audio,bus=usb.0,audiodev=sound",
        # QEMU's own small network. Nothing can reach the guest from outside.
        "-nic", f"user,model={network_card}",
        "-display", "none",
        "-monitor", "none",
        "-serial", f"file:{serial_log}",
        "-no-reboot",
        "-no-shutdown",
    ]


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    """Stop QEMU and any helper processes it started in its private group."""
    if os.name == "posix":
        # QEMU is started in a new session. Killing the group also reaps child
        # processes spawned by wrappers and fake-QEMU regression fixtures.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        process.terminate()

    try:
        process.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            process.kill()
        process.wait(timeout=3.0)


def _read_log(path: Path) -> str:
    """Read serial bytes without universal-newline conversion.

    User-mode output assertions include CRLF bytes, so preserve the exact
    serial stream while still replacing invalid UTF-8 for diagnostics.
    """
    try:
        return path.read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def _await_fatal_line(serial_log: Path, seconds: float = 1.0) -> None:
    """Let the kernel finish the line of its fatal marker, which can end in a number."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = _read_log(serial_log)
        ends = [output.find(marker) + len(marker) for marker in FATAL_MARKERS if marker in output]
        if ends and "\n" in output[min(ends):]:
            return
        time.sleep(0.01)


def _await_picture(picture: Path, seconds: float = 5.0) -> None:
    """Let QEMU finish the picture, as it may be stopped right afterwards."""
    deadline = time.monotonic() + seconds
    size = 0
    while time.monotonic() < deadline:
        before, size = size, picture.stat().st_size if picture.exists() else 0
        if size == before != 0:
            return
        time.sleep(0.05)


def run_boot_test(
    *,
    qemu: str,
    ovmf_code: Path,
    ovmf_vars: Path,
    esp: Path,
    serial_log: Path,
    stderr_log: Path,
    timeout_seconds: float = 60.0,
    process_env: Mapping[str, str] | None = None,
    nvme_image: Path | None = None,
    required_followup_markers: tuple[str, ...] = (),
    followup_timeout_seconds: float = 10.0,
    key_press: tuple[str, str] | None = None,
    screenshot: Path | None = None,
    recording: Path | None = None,
    microphone: bool = False,
    graphics: bool = False,
) -> BootTestResult:
    """Run QEMU until kernel READY and any requested post-READY output appears.

    `key_press` names a line of output and the key to press once when it
    appears. The picture on the screen goes to `screenshot` just before that. With
    `recording`, what the guest plays goes there. With `microphone`, it also has the USB
    microphone of `usb_microphone`. With `graphics`, its
    graphics card can also draw, with the OpenGL of this computer.
    """
    serial_log = serial_log.resolve()
    stderr_log = stderr_log.resolve()
    esp = esp.resolve()
    ovmf_code = ovmf_code.resolve()
    ovmf_vars = ovmf_vars.resolve()

    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        return BootTestResult(False, "INVALID", "timeout must be greater than zero", serial_log, stderr_log)
    if required_followup_markers and (
        not math.isfinite(followup_timeout_seconds) or followup_timeout_seconds <= 0
    ):
        return BootTestResult(
            False, "INVALID", "follow-up timeout must be finite and positive",
            serial_log, stderr_log,
        )
    qemu_path = shutil.which(qemu) if os.sep not in qemu else qemu
    if not qemu_path or not Path(qemu_path).is_file() or not os.access(qemu_path, os.X_OK):
        return BootTestResult(False, "MISSING_TOOL", f"QEMU executable is unavailable: {qemu}", serial_log, stderr_log)
    if not ovmf_code.is_file() or not os.access(ovmf_code, os.R_OK):
        return BootTestResult(False, "MISSING_FIRMWARE", f"OVMF_CODE is not readable: {ovmf_code}", serial_log, stderr_log)
    if not ovmf_vars.is_file() or not os.access(ovmf_vars, os.R_OK):
        return BootTestResult(False, "MISSING_FIRMWARE", f"OVMF_VARS is not readable: {ovmf_vars}", serial_log, stderr_log)
    if ovmf_code == ovmf_vars:
        return BootTestResult(False, "INVALID", "OVMF_CODE and OVMF_VARS must be different files", serial_log, stderr_log)
    if ovmf_code.stat().st_size == 0 or ovmf_vars.stat().st_size == 0:
        return BootTestResult(False, "MISSING_FIRMWARE", "OVMF_CODE and OVMF_VARS must both be non-empty files", serial_log, stderr_log)
    if not are_distinct_files(ovmf_code, ovmf_vars):
        return BootTestResult(False, "INVALID", "OVMF_CODE and OVMF_VARS must be different files (distinct file identity could not be verified)", serial_log, stderr_log)
    loader = esp / "EFI" / "BOOT" / "BOOTX64.EFI"
    kernel = esp / "EFI" / "PROJECT" / "KERNEL.BIN"
    if not loader.is_file() or not kernel.is_file():
        return BootTestResult(False, "MISSING_BUILD", "ESP is missing BOOTX64.EFI or KERNEL.BIN; run make build first", serial_log, stderr_log)

    serial_log.parent.mkdir(parents=True, exist_ok=True)
    stderr_log.parent.mkdir(parents=True, exist_ok=True)
    try:
        # OVMF writes firmware variables during boot. Give every invocation a
        # private writable copy; never overwrite a fixed path in the log
        # directory or mutate the caller's firmware template.
        with tempfile.TemporaryDirectory(
            prefix="project-rust-ovmf-", dir=stderr_log.parent
        ) as temporary_directory:
            vars_copy = Path(temporary_directory) / "OVMF_VARS.fd"
            shutil.copyfile(ovmf_vars, vars_copy)
            serial_log.write_text("", encoding="utf-8")
            prepare_nvme_image(serial_log.parent, nvme_image)
            command = build_qemu_command(qemu_path, esp, ovmf_code, vars_copy, serial_log)
            if recording is not None:
                place = command.index("-audiodev") + 1
                command[place] = command[place].replace("none", f"wav,path={recording.resolve()}", 1)
            speaker = contextlib.nullcontext()
            if microphone:
                place = Path(temporary_directory) / "microphone"
                command += Microphone.arguments(place)
                speaker = Microphone(place)
            screen = contextlib.nullcontext()
            if graphics:
                command[command.index("-display") + 1] = "sdl,gl=on"
                command += ["-vga", "none", "-device", "virtio-vga-gl"]
                screen = VirtualScreen(stderr_log.with_suffix(".screen.log"))
            if key_press is not None:
                command[command.index("-monitor") + 1] = "stdio"
            with stderr_log.open("wb") as stderr_stream, speaker, screen:
                environment = None if process_env is None else dict(process_env)
                if graphics:
                    environment = {**(os.environ if environment is None else environment), **screen.environment}
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL if key_press is None else subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_stream,
                    env=environment,
                    start_new_session=(os.name == "posix"),
                )
                deadline = time.monotonic() + timeout_seconds
                ready_observed_at: float | None = None
                try:
                    while True:
                        output = _read_log(serial_log)
                        if key_press is not None and key_press[0] in output:
                            if screenshot is not None:
                                screenshot.unlink(missing_ok=True)
                                process.stdin.write(f"screendump {screenshot.resolve()}\n".encode())
                            process.stdin.write(f"sendkey {key_press[1]}\n".encode())
                            process.stdin.flush()
                            key_press = None
                            if screenshot is not None:
                                _await_picture(screenshot)
                        classification = classify_serial_output(output, microphone)
                        if classification == "FATAL":
                            _await_fatal_line(serial_log)
                            _stop_process(process)
                            return BootTestResult(False, "FATAL", "kernel emitted a fatal/halt marker", serial_log, stderr_log)
                        if classification == "INCOMPLETE":
                            missing = missing_boot_progress(_read_log(serial_log), microphone)
                            detail = "kernel reached idle loop but omitted or reordered startup milestones: " + "; ".join(missing)
                            _stop_process(process)
                            return BootTestResult(False, "INCOMPLETE", detail, serial_log, stderr_log)
                        if classification == "READY":
                            missing_followup = [
                                marker for marker in required_followup_markers
                                if marker not in output
                            ]
                            if not missing_followup:
                                _stop_process(process)
                                # Recheck after shutdown in case an exception was logged at the boundary.
                                final_classification = classify_serial_output(_read_log(serial_log))
                                if final_classification == "FATAL":
                                    return BootTestResult(False, "FATAL", "kernel emitted a fatal/halt marker", serial_log, stderr_log)
                                return BootTestResult(True, "READY", "kernel reached its idle loop", serial_log, stderr_log)
                            if ready_observed_at is None:
                                ready_observed_at = time.monotonic()
                            if time.monotonic() - ready_observed_at >= followup_timeout_seconds:
                                _stop_process(process)
                                final_output = _read_log(serial_log)
                                if classify_serial_output(final_output) == "FATAL":
                                    return BootTestResult(False, "FATAL", "kernel emitted a fatal/halt marker", serial_log, stderr_log)
                                missing_followup = [
                                    marker for marker in required_followup_markers
                                    if marker not in final_output
                                ]
                                detail = "kernel reached READY; missing follow-up markers: " + "; ".join(missing_followup)
                                return BootTestResult(True, "READY", detail, serial_log, stderr_log)
                        return_code = process.poll()
                        if return_code is not None:
                            if ready_observed_at is not None:
                                return BootTestResult(
                                    True, "READY",
                                    "kernel reached READY before QEMU exited without all follow-up markers",
                                    serial_log, stderr_log,
                                )
                            return BootTestResult(False, "EARLY_EXIT", f"QEMU exited before kernel readiness (code {return_code})", serial_log, stderr_log)
                        if time.monotonic() >= deadline:
                            _stop_process(process)
                            if ready_observed_at is not None:
                                final_output = _read_log(serial_log)
                                if classify_serial_output(final_output) == "FATAL":
                                    return BootTestResult(False, "FATAL", "kernel emitted a fatal/halt marker", serial_log, stderr_log)
                                missing_followup = [
                                    marker for marker in required_followup_markers
                                    if marker not in final_output
                                ]
                                detail = "kernel reached READY; missing follow-up markers: " + "; ".join(missing_followup)
                                return BootTestResult(True, "READY", detail, serial_log, stderr_log)
                            return BootTestResult(False, "TIMEOUT", f"no kernel-ready marker within {timeout_seconds:g} seconds", serial_log, stderr_log)
                        time.sleep(0.05)
                finally:
                    _stop_process(process)
                    if process.stdin is not None:
                        process.stdin.close()
    except ValueError as exc:
        return BootTestResult(False, "INVALID", str(exc), serial_log, stderr_log)
    except OSError as exc:
        return BootTestResult(False, "LAUNCH_ERROR", str(exc), serial_log, stderr_log)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=60.0, help="seconds to wait for the kernel-ready marker")
    parser.add_argument("--esp", type=Path, default=ROOT / "build" / "esp")
    parser.add_argument("--ovmf-code", type=Path, default=None)
    parser.add_argument("--ovmf-vars", type=Path, default=None)
    parser.add_argument("--serial-log", type=Path, default=ROOT / "build" / "boot-test.serial.log")
    parser.add_argument("--stderr-log", type=Path, default=ROOT / "build" / "boot-test.qemu.stderr.log")
    args = parser.parse_args()

    qemu_path = shutil.which(args.qemu) if os.sep not in args.qemu else args.qemu
    code, vars_template, firmware_detail = resolve_ovmf_pair(
        code_override=args.ovmf_code,
        vars_override=args.ovmf_vars,
    )
    missing: list[str] = []
    if not qemu_path or not Path(qemu_path).is_file() or not os.access(qemu_path, os.X_OK):
        missing.append(f"QEMU executable unavailable: {args.qemu}")
    if code is None or vars_template is None:
        missing.append(
            f"OVMF firmware pair unavailable: {firmware_detail}; configure both --ovmf-code/--ovmf-vars or OVMF_CODE/OVMF_VARS"
        )
    if missing:
        for item in missing:
            print(f"[BLOCKED] {item}")
        return 2

    result = run_boot_test(
        qemu=args.qemu,
        ovmf_code=code,
        ovmf_vars=vars_template,
        esp=args.esp,
        serial_log=args.serial_log,
        stderr_log=args.stderr_log,
        timeout_seconds=args.timeout,
    )
    print(f"Boot test: {result.status} — {result.detail}")
    print(f"Serial log: {result.serial_log}")
    print(f"QEMU stderr: {result.stderr_log}")
    return 0 if result.success else 1


if __name__ == "__main__":
    sys.exit(main())
