#!/usr/bin/env python3
"""Regression tests for PE and flat-kernel post-link validation."""
from __future__ import annotations

import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from test_relocations import _elf_fixture
from verify_artifacts import (
    CertifiedWindowRecorder,
    certificate_coverage,
    format_coverage,
    merge_ranges,
    text_symbol_regions,
    EXT4_VALIDATOR_HEX,
    EXT4_VALIDATOR_CALLER_HEX,
    BOOT_SECTION_HEX,
    BOOT_RANGE_HEX,
    BOOT_RANGE_GUARD_HEX,
    BOOT_RANGE_STACK_HEX,
    BOOT_CONTEXT_INIT_HEX,
    BOOT_OVERLAP_HEX,
    BOOT_OVERLAP_CALLS_HEX,
    BOOT_PLANNER_ENTRY_HEX,
    BOOT_PLANNER_PREFLIGHT_HEX,
    BOOT_PLANNER_OVERLAP_REST_HEX,
    BOOT_PLANNER_RAW_MAP_HEX,
    BOOT_PLANNER_RAW_OVERLAP_HEX,
    BOOT_PLANNER_DESCRIPTOR_ARRAY_HEX,
    BOOT_PLANNER_DESCRIPTOR_OVERLAP_HEX,
    BOOT_PLANNER_PAGING_VALIDATION_HEX,
    BOOT_PLANNER_CACHE_IMAGE_HEX,
    BOOT_PLANNER_OUTPUT_INIT_HEX,
    BOOT_PLANNER_SECTION_CALLS_HEX,
    BOOT_PLANNER_BOOTINFO_PAGE_HEX,
    BOOT_PLANNER_RAW_MAP_PAGE_HEX,
    BOOT_PLANNER_AP_PAGE_HEX,
    BOOT_PLANNER_ACPI_LOOP_HEX,
    BOOT_PLANNER_FRAMEBUFFER_HEX,
    BOOT_PLANNER_SEAL_HEX,
    BOOT_PLANNER_RETURN_HEX,
    BOOT_DESCRIPTOR_PREFLIGHT_HEX,
    BOOT_DESCRIPTOR_SCAN_HEX,
    BOOT_CACHE_WRAPPER_HEX,
    BOOT_CACHE_RANGE_PREFLIGHT_HEX,
    BOOT_CACHE_CR0_WIDTH_HEX,
    BOOT_CACHE_PAT_HEX,
    BOOT_CACHE_MTRR_CAPABILITY_HEX,
    BOOT_CACHE_ARRAY_STORAGE_HEX,
    BOOT_CACHE_FIXED_SCAN_HEX,
    BOOT_CACHE_VARIABLE_SCAN_HEX,
    BOOT_CACHE_SEGMENT_LOOP_HEX,
    BOOT_CACHE_RANGE_RETURN_HEX,
    BOOT_CACHE_UC_PREFLIGHT_HEX,
    BOOT_CACHE_UC_ENDPOINTS_HEX,
    BOOT_CACHE_UC_PAT_RETURN_HEX,
    BOOT_CACHE_SEGMENT_ENTRY_HEX,
    BOOT_CACHE_FIXED_SELECTION_HEX,
    BOOT_CACHE_VARIABLE_SELECTION_HEX,
    BOOT_CACHE_OVERLAP_RESOLVE_HEX,
    BOOT_CACHE_BOUNDARY_UPDATE_HEX,
    BOOT_CACHE_SEGMENT_RETURN_HEX,
    BOOT_CACHE_CAPTURE_ENTRY_HEX,
    BOOT_CACHE_CAPTURE_GUARDS_HEX,
    BOOT_CACHE_CAPTURE_EXTENTS_HEX,
    BOOT_CACHE_CAPTURE_CPU_PAGING_HEX,
    BOOT_CACHE_CAPTURE_CR0_INIT_HEX,
    BOOT_CACHE_CAPTURE_VARIABLE_READ_HEX,
    BOOT_CACHE_CAPTURE_VARIABLE_NORMALIZE_HEX,
    ELF_STACK_AT_BASE_HEX,
    ELF_DYNAMIC_AT_BASE_ZERO_HEX,
    ELF_RELATIVE_RELOCATION_STORE_HEX,
    ELF_RELATIVE_RELOCATION_COMPARE_HEX,
    ELF_INTERPRETER_BASE_PUBLISH_HEX,
    ELF_INTERPRETER_ENTRY_STORE_HEX,
    LINUX_TASK_IDENTITY_RECORD_HEX,
    LINUX_TASK_IDENTITY_BASE_HEX,
    LINUX_TASK_IDENTITY_READ_HEX,
    ELF_INTERPRETER_PATH_COPY_HEX,
    ELF_INTERPRETER_PAIR_HEX,
    ECAM_WIDTH_HEX,
    PAGING_CANONICAL_HEX,
    BUCKET_DELTA_TAIL_HEX,
    RANGES_DISJOINT_HEX,
    BUCKET_DELTA_HEX,
    AP_CANONICAL_HEX,
    PAGE_ACCESS_CANONICAL_HEX,
    EXT4_READ_USES_DISK_HEX,
    TAIL_WRAPPERS,
    TAIL_WRAPPERS_HEX,
    CHECKSUM_HEX,
    EXT4_DIRECTORY_USES_DISK_HEX,
    PROCESS_ROOT_RELEASE_HEX,
    ELF_INTERPRETER_REBASE_HEX,
    KERNEL_MAGIC,
    main as verify_main,
    validate_ap_trampoline,
    validate_boot_planner_raw_map,
    validate_boot_planner_raw_overlap,
    validate_boot_planner_descriptor_array,
    validate_boot_planner_descriptor_overlap,
    validate_boot_planner_paging_validation,
    validate_boot_planner_cache_image,
    validate_boot_planner_section_calls,
    validate_boot_planner_bootinfo_page,
    validate_boot_planner_raw_map_page,
    validate_boot_planner_ap_page,
    validate_boot_planner_acpi_loop,
    validate_boot_planner_framebuffer,
    validate_boot_planner_seal,
    validate_boot_planner_return,
    validate_boot_descriptor_preflight,
    validate_boot_descriptor_scan,
    validate_boot_cache_wrapper,
    validate_boot_cache_range_preflight,
    validate_boot_cache_cr0_width,
    validate_boot_cache_pat,
    validate_boot_cache_mtrr_capability,
    validate_boot_cache_array_storage,
    validate_boot_cache_fixed_scan,
    validate_boot_cache_variable_scan,
    validate_boot_cache_segment_loop,
    validate_boot_cache_range_return,
    validate_boot_cache_uc_preflight,
    validate_boot_cache_uc_endpoints,
    validate_boot_cache_uc_pat_return,
    validate_boot_cache_segment_entry,
    validate_boot_cache_fixed_selection,
    validate_boot_cache_variable_selection,
    validate_boot_cache_overlap_resolve,
    validate_boot_cache_boundary_update,
    validate_boot_cache_segment_return,
    validate_boot_cache_capture_entry,
    validate_boot_cache_capture_guards,
    validate_boot_cache_capture_extents,
    validate_boot_cache_capture_cpu_paging,
    validate_boot_cache_capture_cr0_init,
    validate_boot_cache_capture_variable_read,
    validate_boot_cache_capture_variable_normalize,
    validate_elf_interpreter_path_copy,
    validate_elf_relative_relocation_store,
    validate_elf_backing_reserved,
    validate_elf_interpreter_base_publish,
    validate_elf_interpreter_entry_store,
    validate_linux_task_identity,
    validate_elf_interpreter_rebase,
    validate_kernel,
    validate_pe,
)


def make_pe(entry_rva: int = 0x1000, executable: bool = True) -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, entry_rva)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, optional + 68, 10)
    section = optional + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x180, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020 if executable else 0x40000040)
    return bytes(data)


def make_ap_trampoline() -> bytes:
    image = bytearray(4096)
    struct.pack_into("<IHHIIIIII", image, 16, 0x50525441, 1, 32, 4096, 64, 80, 144, 0, 0)
    struct.pack_into("<8I6Q", image, 64, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)
    return bytes(image)


VALIDATOR_START = 0x19D10
ORIGINAL_FRAME_START = 0x1B5B7
ORIGINAL_SETUP_START = 0x1B60E
STREAM_FRAME_START = 0x19E26
STREAM_SETUP_START = 0x19F29
SCRATCH_OFFSET = 0x1EC000
BSS_END = 0x271810
ELF_STACK_AT_BASE_START = 0x48000
ELF_INTERPRETER_PATH_COPY_START = 0x48020
ELF_INTERPRETER_PAIR_START = 0x48040
ELF_INTERPRETER_REBASE_START = 0x48080
ELF_RELATIVE_RELOCATION_STORE_START = 0x480A0
ECAM_WIDTH_START = 0x48200
PAGING_CANONICAL_START = 0x48300
RANGES_DISJOINT_START = 0x48340
BOOT_BUCKET_DELTA_START = 0x48380
DIRECT_BUCKET_DELTA_START = 0x48600
AP_CANONICAL_START = 0x48440
PAGE_ACCESS_CANONICAL_START = 0x48700
EXT4_READ_USES_DISK_START = 0x484C0
ACPI_CHECKSUM_START = 0x484D0
FADT_CHECKSUM_START = 0x484E0
EXT4_DIRECTORY_USES_DISK_START = 0x48500
PROCESS_ROOT_RELEASE_START = 0x4F000
# Tail wrappers keep their object-relative distance to their jump targets.
TAIL_WRAPPER_STARTS = {
    "ext4_namespace_build_demand_metadata": 0x4A33E,
    "ext4_discover_symlink_row": 0x4A800,
    "isr_0": 0x4A000,
    "isr_1": 0x4A009,
    "isr_2": 0x4A012,
    "isr_3": 0x4A01B,
    "isr_4": 0x4A024,
    "isr_5": 0x4A02D,
    "isr_6": 0x4A036,
    "isr_7": 0x4A03F,
    "isr_8": 0x4A048,
    "isr_9": 0x4A04F,
    "isr_10": 0x4A058,
    "isr_11": 0x4A05F,
    "isr_12": 0x4A066,
    "isr_13": 0x4A06D,
    "isr_14": 0x4A074,
    "isr_15": 0x4A07B,
    "isr_16": 0x4A084,
    "isr_17": 0x4A08D,
    "isr_18": 0x4A094,
    "isr_19": 0x4A09D,
    "isr_20": 0x4A0A6,
    "isr_21": 0x4A0AF,
    "isr_22": 0x4A0B6,
    "isr_23": 0x4A0BF,
    "isr_24": 0x4A0C8,
    "isr_25": 0x4A0D1,
    "isr_26": 0x4A0DA,
    "isr_27": 0x4A0E3,
    "isr_28": 0x4A0EC,
    "isr_29": 0x4A0F5,
    "isr_30": 0x4A0FC,
    "isr_31": 0x4A103,
    "isr_tlb_ipi": 0x4A10C,
    "isr_user_syscall": 0x4A118,
    "isr_default": 0x4A124,
    "isr_timer_irq32": 0x4A19A,
    "ap_trampoline_resources_map": 0x4A2B0,
    "ap_trampoline_resources_map_recover": 0x4A2B8,
    "ap_trampoline_resources_ledger_recover": 0x4A2C0,
    "ap_trampoline_resources_map_rollback_recover": 0x4A2C8,
    "ext4_namespace_build": 0x4A310,
    "ext4_namespace_build_lazy": 0x4A314,
    "ext4_namespace_build_sparse": 0x4A31B,
    "ext4_namespace_build_lazy_directories": 0x4A322,
    "ext4_namespace_build_deferred_directories": 0x4A329,
    "ext4_namespace_build_metadata": 0x4A330,
    "ext4_namespace_build_sparse_metadata": 0x4A337,
    "ext4_discover_regular_row": 0x4A7F2,
    "ext4_discover_directory_row": 0x4A7F9,
    "ext4_reclaim_regular_rows": 0x4AA45,
    # Sits directly before the existing cache_policy_range_is_wb window, as linked.
    "cache_policy_range_is_mtrr_uc": 0x30F6F,
    "direct_map_install_preflight": 0x4AAD0,
    "direct_map_install_preflight_locked": 0x4AAD4,
    "page_allocator_mapping_resolve_direct_alias_one": 0x4AD23,
    "paging_smp_mutations_allowed": 0x4B089,
    "paging_guard_validate_registry": 0x4BC72,
}
TAIL_WRAPPER_TARGETS = {
    "isr_common": 0x4A270,
    "isr_timer_irq_common": 0x4A1A0,
    "ap_trampoline_resources_map_entry": 0x4A2D0,
    "ext4_namespace_build_impl": 0x4A343,
    "ext4_discover_row_impl": 0x4A805,
    "ext4_reclaim_metadata_rows": 0x4AA47,
    "direct_map_install_preflight_impl": 0x4AAD8,
    "page_allocator_mapping_resolve_direct_alias": 0x4AB10,
    "paging_smp_reclamation_allowed": 0x4AD70,
    "paging_guard_registry_validate_internal": 0x4B0C0,
}
BOOT_BUCKET_START = BOOT_BUCKET_DELTA_START
DIRECT_BUCKET_START = DIRECT_BUCKET_DELTA_START
ELF_INTERPRETER_BASE_PUBLISH_START = 0x1208
ELF_INTERPRETER_ENTRY_STORE_START = 0x1210
LINUX_TASK_IDENTITY_BASE_START = 0x1220
LINUX_TASK_IDENTITY_READ_START = 0x1227
LINUX_TASK_IDENTITY_RECORD_START = 0x50020
SECTION_ENTRY = 0x3DDC9
PLAN_ENTRY = 0x3E38C
EMIT_ENTRY = 0x3DC3F
EMIT_TAIL_START = EMIT_ENTRY + 0x108
EMIT_SETUP_START = SECTION_ENTRY + 0x7C
ROUND_START = SECTION_ENTRY + 0x26
DATA_SETUP_START = PLAN_ENTRY + 0x7CB
CONTEXT_SETUP_START = 0x1B9E
OVERLAP_START = 0x3DA50
DIRECT_MAP_OVERLAP_START = 0x48400
OVERLAP_CALLS_START = PLAN_ENTRY + 0x144
PLANNER_ENTRY_START = PLAN_ENTRY
PLANNER_ENTRY_LENGTH = 120
PLANNER_PREFLIGHT_START = PLAN_ENTRY + 0x78
PLANNER_PREFLIGHT_LENGTH = 204
PLANNER_OVERLAP_REST_START = PLAN_ENTRY + 0x1AD
PLANNER_OVERLAP_REST_LENGTH = 259
PLANNER_RAW_MAP_START = PLAN_ENTRY + 0x2B0
PLANNER_RAW_MAP_LENGTH = 196
PLANNER_RAW_OVERLAP_START = PLAN_ENTRY + 0x374
PLANNER_RAW_OVERLAP_LENGTH = 244
PLANNER_DESCRIPTOR_ARRAY_START = PLAN_ENTRY + 0x468
PLANNER_DESCRIPTOR_ARRAY_LENGTH = 136
PLANNER_DESCRIPTOR_OVERLAP_START = PLAN_ENTRY + 0x4F0
PLANNER_DESCRIPTOR_OVERLAP_LENGTH = 74
PLANNER_PAGING_VALIDATION_START = PLAN_ENTRY + 0x53A
PLANNER_PAGING_VALIDATION_LENGTH = 316
PLANNER_CACHE_IMAGE_START = PLAN_ENTRY + 0x676
PLANNER_CACHE_IMAGE_LENGTH = 130
PLANNER_OUTPUT_INIT_START = PLAN_ENTRY + 0x6F8
PLANNER_OUTPUT_INIT_LENGTH = 51
PLANNER_SECTION_CALLS_START = PLAN_ENTRY + 0x72B
PLANNER_SECTION_CALLS_LENGTH = 201
PLANNER_BOOTINFO_PAGE_START = PLAN_ENTRY + 0x7F4
PLANNER_BOOTINFO_PAGE_LENGTH = 117
PLANNER_RAW_MAP_PAGE_START = PLAN_ENTRY + 0x869
PLANNER_RAW_MAP_PAGE_LENGTH = 193
PLANNER_AP_PAGE_START = PLAN_ENTRY + 0x92A
PLANNER_AP_PAGE_LENGTH = 221
PLANNER_ACPI_LOOP_START = PLAN_ENTRY + 0xA07
PLANNER_ACPI_LOOP_LENGTH = 187
PLANNER_FRAMEBUFFER_START = PLAN_ENTRY + 0xAC2
PLANNER_FRAMEBUFFER_LENGTH = 209
PLANNER_SEAL_START = PLAN_ENTRY + 0xB93
PLANNER_SEAL_LENGTH = 157
PLANNER_RETURN_START = PLAN_ENTRY + 0xC30
PLANNER_RETURN_LENGTH = 106
DESCRIPTOR_PREFLIGHT_START = 0x3DA79
DESCRIPTOR_PREFLIGHT_LENGTH = 250
DESCRIPTOR_SCAN_START = DESCRIPTOR_PREFLIGHT_START + DESCRIPTOR_PREFLIGHT_LENGTH
DESCRIPTOR_SCAN_LENGTH = 164
CACHE_WRAPPER_START = DESCRIPTOR_SCAN_START + DESCRIPTOR_SCAN_LENGTH
CACHE_WRAPPER_LENGTH = 40
CACHE_RANGE_PREFLIGHT_START = 0x30f78
CACHE_RANGE_PREFLIGHT_LENGTH = 121
CACHE_CR0_WIDTH_START = CACHE_RANGE_PREFLIGHT_START + CACHE_RANGE_PREFLIGHT_LENGTH
CACHE_CR0_WIDTH_LENGTH = 101
CACHE_PAT_START = CACHE_CR0_WIDTH_START + CACHE_CR0_WIDTH_LENGTH
CACHE_PAT_LENGTH = 106
CACHE_PAT_WC = 0x3134A
CACHE_MTRR_CAPABILITY_START = CACHE_PAT_START + CACHE_PAT_LENGTH
CACHE_MTRR_CAPABILITY_LENGTH = 190
CACHE_MTRR_CAPABILITY_WC = 0x3134F
CACHE_ARRAY_STORAGE_START = CACHE_MTRR_CAPABILITY_START + CACHE_MTRR_CAPABILITY_LENGTH
CACHE_ARRAY_STORAGE_LENGTH = 107
CACHE_FIXED_SCAN_START = CACHE_ARRAY_STORAGE_START + CACHE_ARRAY_STORAGE_LENGTH
CACHE_FIXED_SCAN_LENGTH = 103
CACHE_VARIABLE_SCAN_START = CACHE_FIXED_SCAN_START + CACHE_FIXED_SCAN_LENGTH
CACHE_VARIABLE_SCAN_LENGTH = 167
CACHE_SEGMENT_LOOP_START = CACHE_VARIABLE_SCAN_START + CACHE_VARIABLE_SCAN_LENGTH
CACHE_SEGMENT_LOOP_LENGTH = 83
CACHE_RANGE_RETURN_START = CACHE_SEGMENT_LOOP_START + CACHE_SEGMENT_LOOP_LENGTH + 18
CACHE_RANGE_RETURN_LENGTH = 48
CACHE_UC_PREFLIGHT_START = CACHE_RANGE_RETURN_START + CACHE_RANGE_RETURN_LENGTH
CACHE_UC_PREFLIGHT_LENGTH = 112
CACHE_UC_ENDPOINTS_START = CACHE_UC_PREFLIGHT_START + CACHE_UC_PREFLIGHT_LENGTH
CACHE_UC_ENDPOINTS_LENGTH = 89
CACHE_UC_PAT_RETURN_START = CACHE_UC_ENDPOINTS_START + CACHE_UC_ENDPOINTS_LENGTH
CACHE_UC_PAT_RETURN_LENGTH = 95
CACHE_SEGMENT_ENTRY_START = 0x3083E
CACHE_SEGMENT_ENTRY_LENGTH = 87
CACHE_FIXED_SELECTION_START = CACHE_SEGMENT_ENTRY_START + CACHE_SEGMENT_ENTRY_LENGTH
CACHE_FIXED_SELECTION_LENGTH = 228
CACHE_VARIABLE_SELECTION_START = CACHE_FIXED_SELECTION_START + CACHE_FIXED_SELECTION_LENGTH
CACHE_VARIABLE_SELECTION_LENGTH = 61
CACHE_OVERLAP_RESOLVE_START = CACHE_VARIABLE_SELECTION_START + CACHE_VARIABLE_SELECTION_LENGTH
CACHE_OVERLAP_RESOLVE_LENGTH = 79
CACHE_BOUNDARY_UPDATE_START = CACHE_OVERLAP_RESOLVE_START + CACHE_OVERLAP_RESOLVE_LENGTH
CACHE_BOUNDARY_UPDATE_LENGTH = 47
CACHE_SEGMENT_RETURN_START = CACHE_BOUNDARY_UPDATE_START + CACHE_BOUNDARY_UPDATE_LENGTH
CACHE_SEGMENT_RETURN_LENGTH = 14
# Synthetic capture address, disjoint from the other certified windows.
CACHE_CAPTURE_ENTRY_START = 0x30000
CACHE_CAPTURE_ENTRY_LENGTH = 32
CACHE_CAPTURE_GUARDS_START = CACHE_CAPTURE_ENTRY_START + CACHE_CAPTURE_ENTRY_LENGTH
CACHE_CAPTURE_GUARDS_LENGTH = 119
CACHE_CAPTURE_INPUT = CACHE_CAPTURE_ENTRY_START + 0x400
CACHE_CAPTURE_CAPACITY = CACHE_CAPTURE_ENTRY_START + 0x410
CACHE_CAPTURE_EXTENTS_START = CACHE_CAPTURE_GUARDS_START + CACHE_CAPTURE_GUARDS_LENGTH
CACHE_CAPTURE_EXTENTS_LENGTH = 267
CACHE_CAPTURE_OVERFLOW = CACHE_CAPTURE_ENTRY_START + 0x420
CACHE_CAPTURE_CPU_PAGING_START = CACHE_CAPTURE_EXTENTS_START + CACHE_CAPTURE_EXTENTS_LENGTH
CACHE_CAPTURE_CPU_PAGING_LENGTH = 95
CACHE_CAPTURE_CR0_INIT_START = CACHE_CAPTURE_CPU_PAGING_START + CACHE_CAPTURE_CPU_PAGING_LENGTH
CACHE_CAPTURE_CR0_INIT_LENGTH = 126
CACHE_CAPTURE_VARIABLE_READ_START = CACHE_CAPTURE_ENTRY_START + 0x454
CACHE_CAPTURE_VARIABLE_READ_LENGTH = 69
CACHE_CAPTURE_VARIABLE_NORMALIZE_START = CACHE_CAPTURE_VARIABLE_READ_START + CACHE_CAPTURE_VARIABLE_READ_LENGTH
CACHE_CAPTURE_VARIABLE_NORMALIZE_LENGTH = 229
CACHE_CAPTURE_VARIABLE_TYPE_OK = CACHE_CAPTURE_VARIABLE_NORMALIZE_START + 100
CACHE_CAPTURE_VARIABLE_WC = CACHE_CAPTURE_VARIABLE_NORMALIZE_START + 353
CACHE_CAPTURE_MTRR_ERROR = CACHE_CAPTURE_VARIABLE_NORMALIZE_START + 404
CACHE_CAPTURE_SUCCESS = CACHE_CAPTURE_ENTRY_START + 0x5AD
CACHE_CAPTURE_VARIABLE_NEXT = CACHE_CAPTURE_ENTRY_START + 0x5A4
CACHE_CAPTURE_CPU = CACHE_CAPTURE_ENTRY_START + 0x430
CACHE_CAPTURE_PAGING = CACHE_CAPTURE_ENTRY_START + 0x440


def with_validator(image: bytearray, map_text: str) -> tuple[bytes, str]:
    validator = bytes.fromhex(EXT4_VALIDATOR_HEX.read_text(encoding="ascii"))
    caller = bytes.fromhex(EXT4_VALIDATOR_CALLER_HEX.read_text(encoding="ascii"))
    image[VALIDATOR_START:VALIDATOR_START + len(validator)] = validator
    lengths = (13, 73, 13, 23)
    starts = (ORIGINAL_FRAME_START, ORIGINAL_SETUP_START,
              STREAM_FRAME_START, STREAM_SETUP_START)
    cursor = 0
    for start, length in zip(starts, lengths):
        image[start:start + length] = caller[cursor:cursor + length]
        cursor += length
    boot = bytes.fromhex(BOOT_SECTION_HEX.read_text(encoding="ascii"))
    image[ROUND_START:ROUND_START + 33] = boot[:33]
    image[DATA_SETUP_START:DATA_SETUP_START + 33] = boot[33:]
    emitted = bytes.fromhex(BOOT_RANGE_HEX.read_text(encoding="ascii"))
    image[EMIT_TAIL_START:EMIT_TAIL_START + 109] = emitted[:109]
    image[EMIT_SETUP_START:EMIT_SETUP_START + 23] = emitted[109:]
    guards = bytes.fromhex(BOOT_RANGE_GUARD_HEX.read_text(encoding="ascii"))
    image[EMIT_ENTRY:EMIT_ENTRY + 264] = guards[:264]
    image[EMIT_ENTRY + 0x184:EMIT_ENTRY + 0x18a] = guards[264:]
    stack = bytes.fromhex(BOOT_RANGE_STACK_HEX.read_text(encoding="ascii"))
    image[EMIT_ENTRY + 0x16:EMIT_ENTRY + 0x24] = stack[:14]
    image[EMIT_ENTRY + 0x175:EMIT_ENTRY + 0x184] = stack[14:]
    init = bytes.fromhex(BOOT_CONTEXT_INIT_HEX.read_text(encoding="ascii"))
    image[CONTEXT_SETUP_START:CONTEXT_SETUP_START + 60] = init
    overlap = bytes.fromhex(BOOT_OVERLAP_HEX.read_text(encoding="ascii"))
    image[OVERLAP_START:OVERLAP_START + 41] = overlap
    image[DIRECT_MAP_OVERLAP_START:DIRECT_MAP_OVERLAP_START + 41] = overlap
    calls = bytes.fromhex(BOOT_OVERLAP_CALLS_HEX.read_text(encoding="ascii"))
    image[OVERLAP_CALLS_START:OVERLAP_CALLS_START + 105] = calls
    planner_entry = bytes.fromhex(BOOT_PLANNER_ENTRY_HEX.read_text(encoding="ascii"))
    image[PLANNER_ENTRY_START:PLANNER_ENTRY_START + PLANNER_ENTRY_LENGTH] = planner_entry
    planner_preflight = bytes.fromhex(BOOT_PLANNER_PREFLIGHT_HEX.read_text(encoding="ascii"))
    image[PLANNER_PREFLIGHT_START:PLANNER_PREFLIGHT_START + PLANNER_PREFLIGHT_LENGTH] = planner_preflight
    planner_overlap_rest = bytes.fromhex(BOOT_PLANNER_OVERLAP_REST_HEX.read_text(encoding="ascii"))
    image[PLANNER_OVERLAP_REST_START:PLANNER_OVERLAP_REST_START + PLANNER_OVERLAP_REST_LENGTH] = planner_overlap_rest
    planner_raw_map = bytes.fromhex(BOOT_PLANNER_RAW_MAP_HEX.read_text(encoding="ascii"))
    image[PLANNER_RAW_MAP_START:PLANNER_RAW_MAP_START + PLANNER_RAW_MAP_LENGTH] = planner_raw_map
    raw_overlap = bytes.fromhex(BOOT_PLANNER_RAW_OVERLAP_HEX.read_text(encoding="ascii"))
    image[PLANNER_RAW_OVERLAP_START:PLANNER_RAW_OVERLAP_START + PLANNER_RAW_OVERLAP_LENGTH] = raw_overlap
    descriptor_array = bytes.fromhex(BOOT_PLANNER_DESCRIPTOR_ARRAY_HEX.read_text(encoding="ascii"))
    image[PLANNER_DESCRIPTOR_ARRAY_START:PLANNER_DESCRIPTOR_ARRAY_START + PLANNER_DESCRIPTOR_ARRAY_LENGTH] = descriptor_array
    descriptor_overlap = bytes.fromhex(BOOT_PLANNER_DESCRIPTOR_OVERLAP_HEX.read_text(encoding="ascii"))
    image[PLANNER_DESCRIPTOR_OVERLAP_START:PLANNER_DESCRIPTOR_OVERLAP_START + PLANNER_DESCRIPTOR_OVERLAP_LENGTH] = descriptor_overlap
    paging_validation = bytes.fromhex(BOOT_PLANNER_PAGING_VALIDATION_HEX.read_text(encoding="ascii"))
    image[PLANNER_PAGING_VALIDATION_START:PLANNER_PAGING_VALIDATION_START + PLANNER_PAGING_VALIDATION_LENGTH] = paging_validation
    cache_image = bytes.fromhex(BOOT_PLANNER_CACHE_IMAGE_HEX.read_text(encoding="ascii"))
    image[PLANNER_CACHE_IMAGE_START:PLANNER_CACHE_IMAGE_START + PLANNER_CACHE_IMAGE_LENGTH] = cache_image
    output_init = bytes.fromhex(BOOT_PLANNER_OUTPUT_INIT_HEX.read_text(encoding="ascii"))
    image[PLANNER_OUTPUT_INIT_START:PLANNER_OUTPUT_INIT_START + PLANNER_OUTPUT_INIT_LENGTH] = output_init
    section_calls = bytes.fromhex(BOOT_PLANNER_SECTION_CALLS_HEX.read_text(encoding="ascii"))
    image[PLANNER_SECTION_CALLS_START:PLANNER_SECTION_CALLS_START + PLANNER_SECTION_CALLS_LENGTH] = section_calls
    bootinfo_page = bytes.fromhex(BOOT_PLANNER_BOOTINFO_PAGE_HEX.read_text(encoding="ascii"))
    image[PLANNER_BOOTINFO_PAGE_START:PLANNER_BOOTINFO_PAGE_START + PLANNER_BOOTINFO_PAGE_LENGTH] = bootinfo_page
    raw_map_page = bytes.fromhex(BOOT_PLANNER_RAW_MAP_PAGE_HEX.read_text(encoding="ascii"))
    image[PLANNER_RAW_MAP_PAGE_START:PLANNER_RAW_MAP_PAGE_START + PLANNER_RAW_MAP_PAGE_LENGTH] = raw_map_page
    ap_page = bytes.fromhex(BOOT_PLANNER_AP_PAGE_HEX.read_text(encoding="ascii"))
    image[PLANNER_AP_PAGE_START:PLANNER_AP_PAGE_START + PLANNER_AP_PAGE_LENGTH] = ap_page
    acpi_loop = bytes.fromhex(BOOT_PLANNER_ACPI_LOOP_HEX.read_text(encoding="ascii"))
    image[PLANNER_ACPI_LOOP_START:PLANNER_ACPI_LOOP_START + PLANNER_ACPI_LOOP_LENGTH] = acpi_loop
    framebuffer = bytes.fromhex(BOOT_PLANNER_FRAMEBUFFER_HEX.read_text(encoding="ascii"))
    image[PLANNER_FRAMEBUFFER_START:PLANNER_FRAMEBUFFER_START + PLANNER_FRAMEBUFFER_LENGTH] = framebuffer
    seal = bytes.fromhex(BOOT_PLANNER_SEAL_HEX.read_text(encoding="ascii"))
    image[PLANNER_SEAL_START:PLANNER_SEAL_START + PLANNER_SEAL_LENGTH] = seal
    planner_return = bytes.fromhex(BOOT_PLANNER_RETURN_HEX.read_text(encoding="ascii"))
    image[PLANNER_RETURN_START:PLANNER_RETURN_START + PLANNER_RETURN_LENGTH] = planner_return
    descriptor_preflight = bytes.fromhex(BOOT_DESCRIPTOR_PREFLIGHT_HEX.read_text(encoding="ascii"))
    image[DESCRIPTOR_PREFLIGHT_START:DESCRIPTOR_PREFLIGHT_START + DESCRIPTOR_PREFLIGHT_LENGTH] = descriptor_preflight
    descriptor_scan = bytes.fromhex(BOOT_DESCRIPTOR_SCAN_HEX.read_text(encoding="ascii"))
    image[DESCRIPTOR_SCAN_START:DESCRIPTOR_SCAN_START + DESCRIPTOR_SCAN_LENGTH] = descriptor_scan
    wrapper = bytes.fromhex(BOOT_CACHE_WRAPPER_HEX.read_text(encoding="ascii"))
    image[CACHE_WRAPPER_START:CACHE_WRAPPER_START + CACHE_WRAPPER_LENGTH] = wrapper
    cache_preflight = bytes.fromhex(BOOT_CACHE_RANGE_PREFLIGHT_HEX.read_text(encoding="ascii"))
    image[CACHE_RANGE_PREFLIGHT_START:CACHE_RANGE_PREFLIGHT_START + CACHE_RANGE_PREFLIGHT_LENGTH] = cache_preflight
    cache_cr0 = bytes.fromhex(BOOT_CACHE_CR0_WIDTH_HEX.read_text(encoding="ascii"))
    image[CACHE_CR0_WIDTH_START:CACHE_CR0_WIDTH_START + CACHE_CR0_WIDTH_LENGTH] = cache_cr0
    cache_pat = bytes.fromhex(BOOT_CACHE_PAT_HEX.read_text(encoding="ascii"))
    image[CACHE_PAT_START:CACHE_PAT_START + CACHE_PAT_LENGTH] = cache_pat[:106]
    image[CACHE_PAT_WC:CACHE_PAT_WC + 5] = cache_pat[106:]
    cache_mtrr = bytes.fromhex(BOOT_CACHE_MTRR_CAPABILITY_HEX.read_text(encoding="ascii"))
    image[CACHE_MTRR_CAPABILITY_START:CACHE_MTRR_CAPABILITY_START + 190] = cache_mtrr[:190]
    image[CACHE_MTRR_CAPABILITY_WC:CACHE_MTRR_CAPABILITY_WC + 13] = cache_mtrr[190:]
    cache_storage = bytes.fromhex(BOOT_CACHE_ARRAY_STORAGE_HEX.read_text(encoding="ascii"))
    image[CACHE_ARRAY_STORAGE_START:CACHE_ARRAY_STORAGE_START + CACHE_ARRAY_STORAGE_LENGTH] = cache_storage
    cache_fixed = bytes.fromhex(BOOT_CACHE_FIXED_SCAN_HEX.read_text(encoding="ascii"))
    image[CACHE_FIXED_SCAN_START:CACHE_FIXED_SCAN_START + CACHE_FIXED_SCAN_LENGTH] = cache_fixed
    cache_variable = bytes.fromhex(BOOT_CACHE_VARIABLE_SCAN_HEX.read_text(encoding="ascii"))
    image[CACHE_VARIABLE_SCAN_START:CACHE_VARIABLE_SCAN_START + CACHE_VARIABLE_SCAN_LENGTH] = cache_variable
    cache_segment = bytes.fromhex(BOOT_CACHE_SEGMENT_LOOP_HEX.read_text(encoding="ascii"))
    image[CACHE_SEGMENT_LOOP_START:CACHE_SEGMENT_LOOP_START + CACHE_SEGMENT_LOOP_LENGTH] = cache_segment
    cache_return = bytes.fromhex(BOOT_CACHE_RANGE_RETURN_HEX.read_text(encoding="ascii"))
    image[CACHE_RANGE_RETURN_START:CACHE_RANGE_RETURN_START + CACHE_RANGE_RETURN_LENGTH] = cache_return
    cache_uc = bytes.fromhex(BOOT_CACHE_UC_PREFLIGHT_HEX.read_text(encoding="ascii"))
    image[CACHE_UC_PREFLIGHT_START:CACHE_UC_PREFLIGHT_START + CACHE_UC_PREFLIGHT_LENGTH] = cache_uc
    cache_uc_end = bytes.fromhex(BOOT_CACHE_UC_ENDPOINTS_HEX.read_text(encoding="ascii"))
    image[CACHE_UC_ENDPOINTS_START:CACHE_UC_ENDPOINTS_START + CACHE_UC_ENDPOINTS_LENGTH] = cache_uc_end
    cache_uc_pat = bytes.fromhex(BOOT_CACHE_UC_PAT_RETURN_HEX.read_text(encoding="ascii"))
    image[CACHE_UC_PAT_RETURN_START:CACHE_UC_PAT_RETURN_START + CACHE_UC_PAT_RETURN_LENGTH] = cache_uc_pat
    cache_segment_entry = bytes.fromhex(BOOT_CACHE_SEGMENT_ENTRY_HEX.read_text(encoding="ascii"))
    image[CACHE_SEGMENT_ENTRY_START:CACHE_SEGMENT_ENTRY_START + CACHE_SEGMENT_ENTRY_LENGTH] = cache_segment_entry
    cache_fixed_selection = bytes.fromhex(BOOT_CACHE_FIXED_SELECTION_HEX.read_text(encoding="ascii"))
    image[CACHE_FIXED_SELECTION_START:CACHE_FIXED_SELECTION_START + CACHE_FIXED_SELECTION_LENGTH] = cache_fixed_selection
    cache_variable_selection = bytes.fromhex(BOOT_CACHE_VARIABLE_SELECTION_HEX.read_text(encoding="ascii"))
    image[CACHE_VARIABLE_SELECTION_START:CACHE_VARIABLE_SELECTION_START + CACHE_VARIABLE_SELECTION_LENGTH] = cache_variable_selection
    cache_overlap_resolve = bytes.fromhex(BOOT_CACHE_OVERLAP_RESOLVE_HEX.read_text(encoding="ascii"))
    image[CACHE_OVERLAP_RESOLVE_START:CACHE_OVERLAP_RESOLVE_START + CACHE_OVERLAP_RESOLVE_LENGTH] = cache_overlap_resolve
    cache_boundary_update = bytes.fromhex(BOOT_CACHE_BOUNDARY_UPDATE_HEX.read_text(encoding="ascii"))
    image[CACHE_BOUNDARY_UPDATE_START:CACHE_BOUNDARY_UPDATE_START + CACHE_BOUNDARY_UPDATE_LENGTH] = cache_boundary_update
    cache_segment_return = bytes.fromhex(BOOT_CACHE_SEGMENT_RETURN_HEX.read_text(encoding="ascii"))
    image[CACHE_SEGMENT_RETURN_START:CACHE_SEGMENT_RETURN_START + CACHE_SEGMENT_RETURN_LENGTH] = cache_segment_return
    cache_capture_entry = bytes.fromhex(BOOT_CACHE_CAPTURE_ENTRY_HEX.read_text(encoding="ascii"))
    image[CACHE_CAPTURE_ENTRY_START:CACHE_CAPTURE_ENTRY_START + CACHE_CAPTURE_ENTRY_LENGTH] = cache_capture_entry
    capture_guards = bytearray.fromhex(BOOT_CACHE_CAPTURE_GUARDS_HEX.read_text(encoding="ascii"))
    for pos, target in (
        (17, CACHE_CAPTURE_INPUT), (30, CACHE_CAPTURE_INPUT), (39, CACHE_CAPTURE_INPUT), (52, CACHE_CAPTURE_INPUT), (61, CACHE_CAPTURE_INPUT), (74, CACHE_CAPTURE_INPUT), (83, CACHE_CAPTURE_INPUT), (96, CACHE_CAPTURE_INPUT), (105, CACHE_CAPTURE_CAPACITY), (115, CACHE_CAPTURE_CAPACITY),
    ):
        struct.pack_into("<i", capture_guards, pos, target - CACHE_CAPTURE_GUARDS_START - pos - 4)
    image[CACHE_CAPTURE_GUARDS_START:CACHE_CAPTURE_GUARDS_START + CACHE_CAPTURE_GUARDS_LENGTH] = capture_guards
    capture_extents = bytearray.fromhex(BOOT_CACHE_CAPTURE_EXTENTS_HEX.read_text(encoding="ascii"))
    for pos, target in (
        (13, CACHE_CAPTURE_OVERFLOW), (36, CACHE_CAPTURE_OVERFLOW),
        (61, CACHE_CAPTURE_OVERFLOW), (87, CACHE_CAPTURE_OVERFLOW),
        (120, CACHE_CAPTURE_INPUT), (148, CACHE_CAPTURE_INPUT),
        (176, CACHE_CAPTURE_INPUT), (205, CACHE_CAPTURE_INPUT),
        (234, CACHE_CAPTURE_INPUT), (263, CACHE_CAPTURE_INPUT),
    ):
        struct.pack_into("<i", capture_extents, pos,
            target - CACHE_CAPTURE_EXTENTS_START - pos - 4)
    image[CACHE_CAPTURE_EXTENTS_START:CACHE_CAPTURE_EXTENTS_START + CACHE_CAPTURE_EXTENTS_LENGTH] = capture_extents
    capture_cpu_paging = bytearray.fromhex(BOOT_CACHE_CAPTURE_CPU_PAGING_HEX.read_text(encoding="ascii"))
    for pos, target in (
        (11, CACHE_CAPTURE_CPU), (26, CACHE_CAPTURE_CPU), (41, CACHE_CAPTURE_CPU),
        (55, CACHE_CAPTURE_PAGING), (71, CACHE_CAPTURE_CPU), (81, CACHE_CAPTURE_CPU),
        (91, CACHE_CAPTURE_PAGING),
    ):
        struct.pack_into("<i", capture_cpu_paging, pos, target - CACHE_CAPTURE_CPU_PAGING_START - pos - 4)
    image[CACHE_CAPTURE_CPU_PAGING_START:CACHE_CAPTURE_CPU_PAGING_START + CACHE_CAPTURE_CPU_PAGING_LENGTH] = capture_cpu_paging
    capture_cr0_init = bytearray.fromhex(BOOT_CACHE_CAPTURE_CR0_INIT_HEX.read_text(encoding="ascii"))
    for pos in (31, 42, 54):
        struct.pack_into("<i", capture_cr0_init, pos,
                         CACHE_CAPTURE_PAGING - CACHE_CAPTURE_CR0_INIT_START - pos - 4)
    image[CACHE_CAPTURE_CR0_INIT_START:CACHE_CAPTURE_CR0_INIT_START + CACHE_CAPTURE_CR0_INIT_LENGTH] = capture_cr0_init
    capture_variable_read = bytearray.fromhex(BOOT_CACHE_CAPTURE_VARIABLE_READ_HEX.read_text(encoding="ascii"))
    for pos, target in (
        (11, CACHE_CAPTURE_SUCCESS), (65, CACHE_CAPTURE_VARIABLE_NEXT),
    ):
        struct.pack_into("<i", capture_variable_read, pos,
                         target - CACHE_CAPTURE_VARIABLE_READ_START - pos - 4)
    image[CACHE_CAPTURE_VARIABLE_READ_START:CACHE_CAPTURE_VARIABLE_READ_START + CACHE_CAPTURE_VARIABLE_READ_LENGTH] = capture_variable_read

    capture_variable_normalize = bytearray.fromhex(BOOT_CACHE_CAPTURE_VARIABLE_NORMALIZE_HEX.read_text(encoding="ascii"))
    normalize_branches = (
        (25, 4, CACHE_CAPTURE_MTRR_ERROR), (54, 4, CACHE_CAPTURE_MTRR_ERROR),
        (71, 1, CACHE_CAPTURE_VARIABLE_TYPE_OK), (77, 4, CACHE_CAPTURE_VARIABLE_WC),
        (85, 1, CACHE_CAPTURE_VARIABLE_TYPE_OK), (90, 1, CACHE_CAPTURE_VARIABLE_TYPE_OK),
        (96, 4, CACHE_CAPTURE_MTRR_ERROR), (126, 4, CACHE_CAPTURE_MTRR_ERROR),
        (135, 4, CACHE_CAPTURE_MTRR_ERROR), (150, 4, CACHE_CAPTURE_MTRR_ERROR),
        (177, 4, CACHE_CAPTURE_MTRR_ERROR), (202, 4, CACHE_CAPTURE_MTRR_ERROR),
        (214, 4, CACHE_CAPTURE_MTRR_ERROR), (225, 4, CACHE_CAPTURE_MTRR_ERROR),
    )
    for pos, width, target in normalize_branches:
        struct.pack_into("<b" if width == 1 else "<i", capture_variable_normalize, pos,
                         target - CACHE_CAPTURE_VARIABLE_NORMALIZE_START - pos - width)
    image[CACHE_CAPTURE_VARIABLE_NORMALIZE_START:CACHE_CAPTURE_VARIABLE_NORMALIZE_START + CACHE_CAPTURE_VARIABLE_NORMALIZE_LENGTH] = capture_variable_normalize
    symbols = (
        (CACHE_CAPTURE_CPU, "cache_policy_capture.capture_cpu"),
        (CACHE_CAPTURE_PAGING, "cache_policy_capture.capture_paging"),
        (CACHE_CAPTURE_ENTRY_START, "cache_policy_capture"),
        (CACHE_CAPTURE_INPUT, "cache_policy_capture.capture_input"),
        (CACHE_CAPTURE_CAPACITY, "cache_policy_capture.capture_capacity"),
        (CACHE_CAPTURE_VARIABLE_READ_START, "cache_policy_capture.capture_variable_loop"),
        (CACHE_CAPTURE_SUCCESS, "cache_policy_capture.capture_success"),
        (CACHE_CAPTURE_VARIABLE_NEXT, "cache_policy_capture.capture_variable_next"),
        (CACHE_CAPTURE_VARIABLE_TYPE_OK, "cache_policy_capture.capture_variable_type_ok"),
        (CACHE_CAPTURE_VARIABLE_WC, "cache_policy_capture.capture_variable_wc"),
        (CACHE_CAPTURE_MTRR_ERROR, "cache_policy_capture.capture_mtrr_error"),
        (CACHE_CAPTURE_OVERFLOW, "cache_policy_capture.capture_overflow"),
        (OVERLAP_START, "boot_map_ranges_overlap"),
        (DIRECT_MAP_OVERLAP_START, "direct_map_install_ranges_overlap"),
        (0x1C2920, "boot_map_plan_info_record"),
        (0x1C2978, "boot_map_plan_info_record_end"),
        (0x1C29D0, "boot_map_context_record"),
        (0x1C2A48, "boot_map_context_record_end"),
        (0x1C2A50, "boot_map_ranges"),
        (0x1C5B10, "boot_map_ranges_end"),
        (0x1C67C0, "kernel_stack_bottom"),
        (0x1CA7C0, "kernel_stack_top"),
        (EMIT_ENTRY, "boot_map_emit_range"),
        (0x3DA79, "boot_map_descriptor_find"),
        (0x3dc14, "boot_map_descriptor_find.descriptor_none"),
        (0x3dc03, "boot_map_descriptor_find.descriptor_none_pop"),
        (0x2717e0, "boot_map_descriptor_diag_requested_base"),
        (0x2717e8, "boot_map_descriptor_diag_requested_length"),
        (0x2717f0, "boot_map_descriptor_diag_requested_type"),
        (0x2717f8, "boot_map_descriptor_diag_type"),
        (0x271800, "boot_map_descriptor_diag_base"),
        (0x271808, "boot_map_descriptor_diag_length"),
        (0x2717fc, "boot_map_descriptor_diag_flags"),
        (0x3db73, "boot_map_descriptor_find.descriptor_loop"),
        (0x3dbfb, "boot_map_descriptor_find.descriptor_next"),
        (0x3dc05, "boot_map_descriptor_find.descriptor_return"),
        (0x3DC17, "boot_map_require_wb"),
        (0x3dc39, "boot_map_require_wb.wb_bad"),
        (0x30f78, "cache_policy_range_is_wb"),
        (0x30f7f, "cache_policy_range_type_common"),
        (0x31378, "cache_policy_range_type_common.wb_input"),
        (0x31363, "cache_policy_range_type_common.wb_flags_error"),
        (0x3136a, "cache_policy_range_type_common.wb_ledger"),
        (0x31056, "cache_policy_range_type_common.wb_pat_validate_loop"),
        (0x3108e, "cache_policy_range_type_common.wb_pat_type_ok"),
        (CACHE_PAT_WC, "cache_policy_range_type_common.wb_pat_wc"),
        (0x3117e, "cache_policy_range_type_common.wb_default_type_ok"),
        (0x311e9, "cache_policy_range_type_common.wb_storage_disjoint"),
        (0x3124d, "cache_policy_range_type_common.wb_fixed_valid"),
        (0x31231, "cache_policy_range_type_common.wb_fixed_byte_ok"),
        (0x3123f, "cache_policy_range_type_common.wb_fixed_byte_wc"),
        (0x31202, "cache_policy_range_type_common.wb_fixed_validate_byte"),
        (0x311f4, "cache_policy_range_type_common.wb_fixed_validate_reg"),
        (0x31250, "cache_policy_range_type_common.wb_validate_loop"),
        (0x312f7, "cache_policy_range_type_common.wb_ranges_valid"),
        (0x31371, "cache_policy_range_type_common.wb_overflow"),
        (0x3083e, "cache_policy_type_at_segment"),
        (0x30979, "cache_policy_type_at_segment.type_variable"),
        (0x30a23, "cache_policy_type_at_segment.type_variable_done"),
        (0x309fc, "cache_policy_type_at_segment.type_first_match"),
        (0x309f7, "cache_policy_type_at_segment.type_same_match"),
        (0x309f1, "cache_policy_type_at_segment.type_uc_match"),
        (0x309de, "cache_policy_type_at_segment.type_overlap_check_reverse"),
        (0x30a2f, "cache_policy_type_at_segment.type_undefined"),
        (0x30a05, "cache_policy_type_at_segment.type_update_end"),
        (0x30a1b, "cache_policy_type_at_segment.type_variable_next"),
        (0x30a11, "cache_policy_type_at_segment.type_before_range"),
        (0x30985, "cache_policy_type_at_segment.type_variable_loop"),
        (0x308b6, "cache_policy_type_at_segment.type_fixed_512"),
        (0x3095a, "cache_policy_type_at_segment.type_fixed_extract"),
        (0x308eb, "cache_policy_type_at_segment.type_fixed_640"),
        (0x3091d, "cache_policy_type_at_segment.type_fixed_768"),
        (0x30a34, "cache_policy_type_at_segment.type_return"),
        (0x30a42, "cache_policy_verify_live_snapshot"),
        (0x3133b, "cache_policy_range_type_common.wb_advance"),
        (0x3130f, "cache_policy_range_type_common.wb_segment_loop"),
        (0x3137d, "cache_policy_range_type_common.wb_return"),
        (0x3138c, "cache_policy_range_is_uc"),
        (0x31488, "cache_policy_range_is_uc.uc_input"),
        (0x3148f, "cache_policy_range_is_uc.uc_flags"),
        (0x31496, "cache_policy_range_is_uc.uc_ledger"),
        (0x3149d, "cache_policy_range_is_uc.uc_overflow"),
        (0x314a4, "cache_policy_range_is_uc.uc_not_uc"),
        (0x314a9, "cache_policy_range_is_uc.uc_return"),
        (0x312ef, "cache_policy_range_type_common.wb_validate_next"),
        (0x312e5, "cache_policy_range_type_common.wb_type_ok"),
        (0x312e7, "cache_policy_range_type_common.wb_validate_wc"),
        (CACHE_MTRR_CAPABILITY_WC, "cache_policy_range_type_common.wb_default_wc"),
        (0x3135c, "cache_policy_range_type_common.wb_not_wb"),
        (SECTION_ENTRY, "boot_map_emit_kernel_section"),
        (PLAN_ENTRY + 0xC30, "boot_map_plan_build.plan_helper_error"),
        (0x2717C0, "boot_map_plan_failure_stage"),
        (0x1000, "__kernel_text_start"),
        (0x48484, "__kernel_text_end"),
        (0x49000, "__kernel_rodata_start"),
        (0x50311, "__kernel_rodata_end"),
        (PLAN_ENTRY, "boot_map_plan_build"),
        (PLAN_ENTRY + 0xC39, "boot_map_plan_build.plan_context"),
        (PLAN_ENTRY + 0x590, "boot_map_plan_build.plan_paging_flags_nonzero"),
        (PLAN_ENTRY + 0x5A9, "boot_map_plan_build.plan_paging_valid_flag"),
        (PLAN_ENTRY + 0x5BF, "boot_map_plan_build.plan_paging_flags_supported"),
        (PLAN_ENTRY + 0x5DC, "boot_map_plan_build.plan_five_level"),
        (PLAN_ENTRY + 0x5F2, "boot_map_plan_build.plan_five_width"),
        (PLAN_ENTRY + 0x60A, "boot_map_plan_build.plan_five_la57"),
        (PLAN_ENTRY + 0x614, "boot_map_plan_build.plan_four_level"),
        (PLAN_ENTRY + 0x62A, "boot_map_plan_build.plan_four_width"),
        (PLAN_ENTRY + 0x642, "boot_map_plan_build.plan_four_la57"),
        (PLAN_ENTRY + 0x64A, "boot_map_plan_build.plan_paging_valid"),
        (PLAN_ENTRY + 0x662, "boot_map_plan_build.plan_phys_width_low"),
        (PLAN_ENTRY + 0x676, "boot_map_plan_build.plan_phys_width_valid"),
        (PLAN_ENTRY + 0xC5C, "boot_map_plan_build.plan_paging"),
        (PLAN_ENTRY + 0xC63, "boot_map_plan_build.plan_cache"),
        (PLAN_ENTRY + 0xC55, "boot_map_plan_build.plan_kernel"),
        (0, "__image_start"),
        (0x2717C4, "boot_map_plan_paging_detail"),
        (0x2717C8, "boot_map_plan_helper_status"),
        (0x2717CC, "boot_map_plan_ranges_diag"),
        (0x2717D0, "boot_map_plan_pages_diag"),
        (0x2717D8, "boot_map_plan_tables_diag"),
        (PLAN_ENTRY + 0xC94, "boot_map_plan_build.plan_input_ret"),
        (PLAN_ENTRY + 0xC40, "boot_map_plan_build.plan_capacity"),
        (PLAN_ENTRY + 0xC6A, "boot_map_plan_build.plan_overflow"),
        (PLAN_ENTRY + 0xC32, "boot_map_plan_build.plan_input"),
        (PLAN_ENTRY + 0xC4E, "boot_map_plan_build.plan_descriptor"),
        (0x3ED75, "boot_map_plan_build.plan_ap_trampoline_absent"),
        (0x3ED93, "boot_map_plan_build.plan_ap_trampoline_done"),
        (0x3ee4e, "boot_map_plan_build.plan_framebuffer"),
        (0x3eee0, "boot_map_plan_build.plan_framebuffer_descriptor_valid"),
        (0x3de8d, "boot_map_normalize_ranges"),
        (0x3ef4b, "boot_map_plan_build.plan_normalize_ok"),
        (0x3e1dc, "boot_map_estimate_tables"),
        (0x3ef6d, "boot_map_plan_build.plan_estimate_ok"),
        (0x3ef9f, "boot_map_plan_build.plan_nonempty"),
        (0x3effd, "boot_map_plan_build.plan_plan_error"),
        (0x3efb1, "boot_map_plan_build.plan_framebuffer_provenance_done"),
        (0x3f011, "boot_map_plan_build.plan_return"),
        (0x3f002, "boot_map_plan_build.plan_fail"),
        (0x2717f4, "boot_map_descriptor_diag_overlap_count"),
        (0x3ee46, "boot_map_plan_build.plan_acpi_next"),
        (0x3edd5, "boot_map_plan_build.plan_acpi_type"),
        (0x3edac, "boot_map_plan_build.plan_acpi_loop"),
        (PLAN_ENTRY + 0xC47, "boot_map_plan_build.plan_memory_map"),
        (VALIDATOR_START, "ext4_validate_directory"),
        (VALIDATOR_START, "ext4_validate_directory_impl"),
        (STREAM_FRAME_START, "ext4_directory_stream_lookup"),
        (ORIGINAL_FRAME_START, "ext4_original_directory_lookup"),
        (SCRATCH_OFFSET, "ext4_range_scratch"),
        (SCRATCH_OFFSET + 4096, "ext4_range_scratch_end"),
        (ELF_STACK_AT_BASE_START, "kernel_elf64_prepare_linux_stack.at_base_load_store"),
        (ELF_INTERPRETER_BASE_PUBLISH_START, "kernel_run_init.dynamic_interp_base_publish_instruction"),
        (ELF_INTERPRETER_ENTRY_STORE_START, "kernel_run_init.dynamic_interp_entry_store_instruction"),
        (0x52000, "kernel_elf64_process_state"),
        (LINUX_TASK_IDENTITY_BASE_START, "kernel_user_exit_handler.task_identity_base_instruction"),
        (LINUX_TASK_IDENTITY_READ_START, "kernel_user_exit_handler.task_identity_read_instruction"),
        (LINUX_TASK_IDENTITY_RECORD_START, "kernel_user_init_task_identity"),
        (ELF_INTERPRETER_PATH_COPY_START, "kernel_elf64_copy_interpreter_path.interpreter_path_copy_instruction"),
        (ELF_INTERPRETER_PAIR_START, "kernel_elf64_interpreter_plan_is_acceptable"),
        (ELF_INTERPRETER_REBASE_START, "kernel_elf64_place_interpreter_plan.interpreter_rebase_entry_add_instruction"),
        (0x48100, "kernel_elf64_apply_relative_relocations.resolve_fail"),
        (0x480B0, "kernel_elf64_apply_relative_relocations.backing_reserved_instruction"),
        (ELF_RELATIVE_RELOCATION_STORE_START, "kernel_elf64_apply_relative_relocations.relative_relocation_store_instruction"),
        (ECAM_WIDTH_START, "pcie_ecam_validate_physical_address"),
        (BOOT_BUCKET_START + 55, "boot_map_bucket_delta.bucket_first"),
        (DIRECT_BUCKET_START + 55, "direct_map_install_bucket_delta.bucket_clamp_done"),
        (PAGING_CANONICAL_START, "paging_smp_is_canonical"),
        (RANGES_DISJOINT_START, "paging_space_ranges_disjoint"),
        (BOOT_BUCKET_DELTA_START, "boot_map_bucket_delta"),
        (DIRECT_BUCKET_DELTA_START, "direct_map_install_bucket_delta"),
        (AP_CANONICAL_START, "ap_trampoline_validate_canonical"),
        (PAGE_ACCESS_CANONICAL_START, "page_access_is_canonical"),
        (EXT4_READ_USES_DISK_START, "ext4_read_uses_disk"),
        (ACPI_CHECKSUM_START, "acpi_checksum"),
        (FADT_CHECKSUM_START, "fadt_checksum"),
        (EXT4_DIRECTORY_USES_DISK_START, "ext4_directory_uses_disk"),
        (PROCESS_ROOT_RELEASE_START, "page_allocator_process_root_release"),
        (PROCESS_ROOT_RELEASE_START + 29 - 0x1C28, "page_allocator_release"),
        *((address, name) for name, address in TAIL_WRAPPER_STARTS.items()),
        *((address, name) for name, address in TAIL_WRAPPER_TARGETS.items()),
    )
    at_base_store = bytes.fromhex(ELF_STACK_AT_BASE_HEX.read_text(encoding="ascii"))
    image[ELF_STACK_AT_BASE_START:ELF_STACK_AT_BASE_START + len(at_base_store)] = at_base_store
    interpreter_path_copy = bytes.fromhex(ELF_INTERPRETER_PATH_COPY_HEX.read_text(encoding="ascii"))
    image[ELF_INTERPRETER_PATH_COPY_START:ELF_INTERPRETER_PATH_COPY_START + len(interpreter_path_copy)] = interpreter_path_copy
    ecam_width = bytes.fromhex(ECAM_WIDTH_HEX.read_text(encoding="ascii"))
    image[ECAM_WIDTH_START:ECAM_WIDTH_START + len(ecam_width)] = ecam_width
    paging_canonical = bytes.fromhex(PAGING_CANONICAL_HEX.read_text(encoding="ascii"))
    image[PAGING_CANONICAL_START:PAGING_CANONICAL_START + len(paging_canonical)] = paging_canonical
    ranges_disjoint = bytes.fromhex(RANGES_DISJOINT_HEX.read_text(encoding="ascii"))
    image[RANGES_DISJOINT_START:RANGES_DISJOINT_START + len(ranges_disjoint)] = ranges_disjoint
    bucket_delta = bytes.fromhex(BUCKET_DELTA_HEX.read_text(encoding="ascii"))
    image[BOOT_BUCKET_DELTA_START:BOOT_BUCKET_DELTA_START + len(bucket_delta)] = bucket_delta
    image[DIRECT_BUCKET_DELTA_START:DIRECT_BUCKET_DELTA_START + len(bucket_delta)] = bucket_delta
    ap_canonical = bytes.fromhex(AP_CANONICAL_HEX.read_text(encoding="ascii"))
    image[AP_CANONICAL_START:AP_CANONICAL_START + len(ap_canonical)] = ap_canonical
    page_access_canonical = bytes.fromhex(PAGE_ACCESS_CANONICAL_HEX.read_text(encoding="ascii"))
    image[PAGE_ACCESS_CANONICAL_START:PAGE_ACCESS_CANONICAL_START + 46] = page_access_canonical
    image[EXT4_READ_USES_DISK_START:EXT4_READ_USES_DISK_START + 8] = bytes.fromhex(
        EXT4_READ_USES_DISK_HEX.read_text(encoding="ascii"))
    checksum = bytes.fromhex(CHECKSUM_HEX.read_text(encoding="ascii"))
    image[ACPI_CHECKSUM_START:ACPI_CHECKSUM_START + 12] = checksum
    image[FADT_CHECKSUM_START:FADT_CHECKSUM_START + 12] = checksum
    image[EXT4_DIRECTORY_USES_DISK_START:EXT4_DIRECTORY_USES_DISK_START + 32] = bytes.fromhex(
        EXT4_DIRECTORY_USES_DISK_HEX.read_text(encoding="ascii"))
    image[PROCESS_ROOT_RELEASE_START:PROCESS_ROOT_RELEASE_START + 32] = bytes.fromhex(
        PROCESS_ROOT_RELEASE_HEX.read_text(encoding="ascii"))
    for (name, _target, _kind), line in zip(TAIL_WRAPPERS, TAIL_WRAPPERS_HEX.read_text(encoding="ascii").split()):
        wrapper = bytes.fromhex(line)
        image[TAIL_WRAPPER_STARTS[name]:TAIL_WRAPPER_STARTS[name] + len(wrapper)] = wrapper
    bucket_tail = bytes.fromhex(BUCKET_DELTA_TAIL_HEX.read_text(encoding="ascii"))
    for start in (BOOT_BUCKET_START, DIRECT_BUCKET_START):
        image[start + 37:start + 37 + len(bucket_tail)] = bucket_tail
    interpreter_pair = bytes.fromhex(ELF_INTERPRETER_PAIR_HEX.read_text(encoding="ascii"))
    image[ELF_INTERPRETER_PAIR_START:ELF_INTERPRETER_PAIR_START + len(interpreter_pair)] = interpreter_pair
    interpreter_rebase = bytes.fromhex(ELF_INTERPRETER_REBASE_HEX.read_text(encoding="ascii"))
    image[ELF_INTERPRETER_REBASE_START:ELF_INTERPRETER_REBASE_START + len(interpreter_rebase)] = interpreter_rebase
    image[0x480B0:0x480BA] = bytes.fromhex("83 7f 1c 00 0f 85 46 00 00 00")
    image[0x48100:0x48107] = bytes.fromhex("31 c0 48 83 c4 08 c3")
    relative_store = bytes.fromhex(ELF_RELATIVE_RELOCATION_STORE_HEX.read_text(encoding="ascii"))
    compare = bytes.fromhex(ELF_RELATIVE_RELOCATION_COMPARE_HEX.read_text(encoding="ascii"))
    image[ELF_RELATIVE_RELOCATION_STORE_START + 3:ELF_RELATIVE_RELOCATION_STORE_START + 6] = compare
    image[ELF_RELATIVE_RELOCATION_STORE_START:ELF_RELATIVE_RELOCATION_STORE_START + len(relative_store)] = relative_store
    return bytes(image), map_text + "".join(
        f"{address:x} {address:x} 0 1 {name}\n" for address, name in symbols
    )


def make_kernel_and_map(*, empty_data: bool = False, entry: int = 0x1000) -> tuple[bytes, str]:
    file_end = 0x51000 if empty_data else 0x52000
    bss_start = file_end
    memory_end = BSS_END
    image = bytearray(file_end)
    struct.pack_into("<QIIQQ", image, 0, KERNEL_MAGIC, 1, 32, entry, memory_end)
    data_size = 0 if empty_data else 0x1000
    map_lines = [
        "               0                0       20     1 .kernel_header",
        "               0                0        0     1         __kernel_header_start = .",
        "              20               20        0     1         __kernel_header_end = .",
        "            1000             1000    4f000  4096 .text",
        "            1000             1000        0     1                 kernel_entry",
        "            1200             1200        0     1                 kernel_run_init.dynamic_interp_base_zero_instruction",
        "           50000            50000     1000  4096 .rodata",
        "           51000            51000        0     1         __kernel_data_start = .",
        f"           51000            51000 {data_size:5x}  4096 .data",
        f"           {file_end:5x}            {file_end:5x}        0     1 __image_file_end = .",
        f"           {bss_start:5x}            {bss_start:5x} {memory_end - bss_start:6x}  4096 .bss",
        f"           {bss_start:5x}            {bss_start:5x}        0     1         __bss_start = .",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1         __bss_end = .",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1 __kernel_memory_end = __bss_end",
        f"           {BSS_END:5x}            {BSS_END:5x}        0     1 __kernel_memory_size = __kernel_memory_end - __image_start",
    ]
    image[0x1200:0x1208] = bytes.fromhex(ELF_DYNAMIC_AT_BASE_ZERO_HEX.read_text(encoding="ascii"))
    image[ELF_INTERPRETER_BASE_PUBLISH_START:ELF_INTERPRETER_BASE_PUBLISH_START + 4] = bytes.fromhex(
        ELF_INTERPRETER_BASE_PUBLISH_HEX.read_text(encoding="ascii")
    )
    entry_store = bytearray.fromhex(ELF_INTERPRETER_ENTRY_STORE_HEX.read_text(encoding="ascii"))
    struct.pack_into("<i", entry_store, 3, 0x52018 - (ELF_INTERPRETER_ENTRY_STORE_START + 7))
    image[ELF_INTERPRETER_ENTRY_STORE_START:ELF_INTERPRETER_ENTRY_STORE_START + 7] = entry_store
    identity_base = bytearray.fromhex(LINUX_TASK_IDENTITY_BASE_HEX.read_text(encoding="ascii"))
    struct.pack_into("<i", identity_base, 3, LINUX_TASK_IDENTITY_RECORD_START - (LINUX_TASK_IDENTITY_BASE_START + 7))
    image[LINUX_TASK_IDENTITY_BASE_START:LINUX_TASK_IDENTITY_BASE_START + 7] = identity_base
    image[LINUX_TASK_IDENTITY_READ_START:LINUX_TASK_IDENTITY_READ_START + 3] = bytes.fromhex(
        LINUX_TASK_IDENTITY_READ_HEX.read_text(encoding="ascii")
    )
    identity_record = bytes.fromhex(LINUX_TASK_IDENTITY_RECORD_HEX.read_text(encoding="ascii"))
    image[LINUX_TASK_IDENTITY_RECORD_START:LINUX_TASK_IDENTITY_RECORD_START + len(identity_record)] = identity_record
    return with_validator(image, "\n".join(map_lines) + "\n")


class ArtifactVerifierTests(unittest.TestCase):
    def test_valid_ap_trampoline_page_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(make_ap_trampoline())
            info = validate_ap_trampoline(path)
        self.assertEqual(info["size"], 4096)
        self.assertEqual(info["mailbox_offset"], 64)
        self.assertEqual(info["entry_offset"], 144)

    def test_ap_trampoline_rejects_wrong_size(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(make_ap_trampoline()[:-1])
            with self.assertRaisesRegex(ValueError, "exactly 4096"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_nonempty_template_mailbox(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 64, 1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "empty state"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_noncanonical_entry_offset(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 16 + 20, 145)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "fixed mailbox ABI"):
                validate_ap_trampoline(path)

    def test_ap_trampoline_rejects_invalid_header(self) -> None:
        image = bytearray(make_ap_trampoline())
        struct.pack_into("<I", image, 16, 0)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "APTRAMP.BIN"
            path.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "magic/version"):
                validate_ap_trampoline(path)

    def test_valid_amd64_efi_pe_passes(self) -> None:
        info = validate_pe(make_pe())
        self.assertEqual(info["entry_rva"], 0x1000)
        self.assertEqual(info["section_count"], 1)

    def test_pe_entry_must_be_in_executable_section(self) -> None:
        with self.assertRaisesRegex(ValueError, "entry point"):
            validate_pe(make_pe(executable=False))

    def test_pe_entry_outside_sections_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "entry point"):
            validate_pe(make_pe(entry_rva=0x3000))

    def test_kernel_header_matches_linker_map(self) -> None:
        kernel, map_text = make_kernel_and_map()
        info = validate_kernel(kernel, map_text)
        self.assertEqual(info["entry_offset"], 0x1000)
        self.assertEqual(info["memory_size"], BSS_END)
        self.assertEqual(info["bss_offset"], 0x52000)

    def test_linked_elf_at_base_store_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)

    def test_linked_elf_at_base_store_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_STACK_AT_BASE_START + 7] ^= 1
        with self.assertRaisesRegex(ValueError, "ELF AT_BASE store"):
            validate_kernel(bytes(changed), map_text)

    def test_linked_dynamic_init_at_base_zero_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)

    def test_linked_dynamic_init_at_base_zero_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[0x1207] ^= 1
        with self.assertRaisesRegex(ValueError, "ELF dynamic-init AT_BASE zero"):
            validate_kernel(bytes(changed), map_text)

    def test_linked_interpreter_base_publish_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_elf_interpreter_base_publish(kernel, map_text, 0x1000, 0x50000)

    def test_linked_interpreter_base_publish_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_BASE_PUBLISH_START + 1] ^= 1
        with self.assertRaisesRegex(ValueError, "interpreter AT_BASE publication"):
            validate_elf_interpreter_base_publish(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_interpreter_entry_store_matches_its_certificate_and_target(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_elf_interpreter_entry_store(kernel, map_text, 0x1000, 0x50000)

    def test_linked_interpreter_entry_store_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_ENTRY_STORE_START] ^= 1
        with self.assertRaisesRegex(ValueError, "interpreter entry store"):
            validate_elf_interpreter_entry_store(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_interpreter_entry_store_rejects_wrong_target(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_ENTRY_STORE_START + 3] ^= 1
        with self.assertRaisesRegex(ValueError, "does not target process_state.entry_point"):
            validate_elf_interpreter_entry_store(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_linux_task_identity_matches_record_and_instruction_certificates(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_linux_task_identity(kernel, map_text, 0x1000, 0x50000)

    def test_linked_linux_task_identity_rejects_modified_record(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[LINUX_TASK_IDENTITY_RECORD_START] ^= 1
        with self.assertRaisesRegex(ValueError, "identity record differs"):
            validate_linux_task_identity(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_linux_task_identity_rejects_wrong_record_target(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[LINUX_TASK_IDENTITY_BASE_START + 3] ^= 1
        with self.assertRaisesRegex(ValueError, "does not target the identity record"):
            validate_linux_task_identity(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_linux_task_identity_rejects_modified_read_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[LINUX_TASK_IDENTITY_READ_START] ^= 1
        with self.assertRaisesRegex(ValueError, "DWORD read differs"):
            validate_linux_task_identity(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_relative_relocation_store_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_elf_relative_relocation_store(kernel, map_text, 0x1000, 0x50000)

    def test_linked_relative_relocation_store_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_RELATIVE_RELOCATION_STORE_START + 1] ^= 1
        with self.assertRaisesRegex(ValueError, "relative-relocation store"):
            validate_elf_relative_relocation_store(bytes(changed), map_text, 0x1000, 0x50000)

    def test_backing_reserved_operand_width_and_offset(self) -> None:
        map_text = "0 0 0 1 kernel_elf64_apply_relative_relocations.backing_reserved_instruction"
        map_text += "\n10 0 0 1 kernel_elf64_apply_relative_relocations.resolve_fail"
        window = bytes.fromhex("83 7f 1c 00 0f 85 06 00 00 00") + bytes(6) + bytes.fromhex("31 c0 48 83 c4 08 c3")
        validate_elf_backing_reserved(window, map_text, 0, len(window))
        for index in (*range(4, 10), *range(16, 23)):
            changed = bytearray(window)
            changed[index] ^= 1
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "backing failure"):
                validate_elf_backing_reserved(bytes(changed), map_text, 0, len(changed))
        for encoding in ("48 83 7f 1c 00", "66 83 7f 1c 00", "83 7f 18 00", "83 7f 1c 01"):
            data = bytes.fromhex(encoding)
            with self.subTest(encoding=encoding), self.assertRaisesRegex(ValueError, "backing reserved"):
                validate_elf_backing_reserved(data, map_text, 0, len(data))

    def test_relative_store_compare_mutations_and_text_bounds(self) -> None:
        symbol = "kernel_elf64_apply_relative_relocations.relative_relocation_store_instruction"
        map_text = f"0 0 0 1 {symbol}"
        window = bytes.fromhex("48 89 07 48 39 07")
        validate_elf_relative_relocation_store(window, map_text, 0, len(window))
        for bit in range(48):
            changed = bytearray(window)
            changed[bit // 8] ^= 1 << (bit % 8)
            instruction = "store" if bit < 24 else "compare"
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, f"relative-relocation {instruction}"):
                validate_elf_relative_relocation_store(bytes(changed), map_text, 0, len(window))
        for end in range(6):
            with self.subTest(end=end), self.assertRaisesRegex(ValueError, "certificate window"):
                validate_elf_relative_relocation_store(window, map_text, 0, end)

    def test_linked_interpreter_path_copy_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_elf_interpreter_path_copy(kernel, map_text, 0x1000, 0x50000)

    def test_linked_interpreter_path_copy_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_PATH_COPY_START + 1] ^= 1
        with self.assertRaisesRegex(ValueError, "ELF interpreter path copy"):
            validate_elf_interpreter_path_copy(bytes(changed), map_text, 0x1000, 0x50000)

    def test_linked_elf_interpreter_pair_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)

    def test_linked_elf_interpreter_pair_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_PAIR_START + 8] ^= 1
        with self.assertRaisesRegex(ValueError, "ELF interpreter pair"):
            validate_kernel(bytes(changed), map_text)


    def test_linked_interpreter_rebase_add_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_elf_interpreter_rebase(kernel, map_text, 0x1000, 0x50000)

    def test_linked_interpreter_rebase_add_rejects_modified_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ELF_INTERPRETER_REBASE_START + 1] ^= 1
        with self.assertRaisesRegex(ValueError, "ELF interpreter rebase"):
            validate_elf_interpreter_rebase(bytes(changed), map_text, 0x1000, 0x50000)

    def test_validator_rejects_changes_anywhere_in_linked_code(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for i in range(len(bytes.fromhex(EXT4_VALIDATOR_HEX.read_text(encoding="ascii")))):
            changed = bytearray(kernel)
            changed[VALIDATOR_START + i] ^= 1
            with self.subTest(offset=i), self.assertRaisesRegex(ValueError, "certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_validator_requires_unique_consistent_text_symbols(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for bad in (
            map_text.replace("ext4_validate_directory_impl", "missing"),
            map_text + "19d10 19d10 0 1 ext4_validate_directory\n",
            map_text.replace("19d10 19d10 0 1 ext4_validate_directory_impl",
                             "19d11 19d11 0 1 ext4_validate_directory_impl"),
            map_text.replace("4f000  4096 .text", "00100  4096 .text"),
        ):
            with self.assertRaisesRegex(ValueError, "symbol"):
                validate_kernel(kernel, bad)

    def test_empty_aligned_data_uses_final_elf_file_end_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map(empty_data=True)
        info = validate_kernel(
            kernel, map_text, _elf_fixture(
                file_end=0x51000, memory_size=BSS_END,
                text_address=0x1000, text_size=0x4f000,
                rodata_address=0x50000, rodata_size=0x1000,
                data_address=0x51000, data_size=0,
                bss_address=0x51000, bss_size=BSS_END - 0x51000,
            )
        )
        self.assertEqual(info["file_size"], 0x51000)
        self.assertEqual(info["file_end"], 0x51000)
        self.assertEqual(info["bss_offset"], 0x51000)

    def test_caller_rejects_modified_scratch_setup_instruction(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[ORIGINAL_SETUP_START + 44] ^= 1
        with self.assertRaisesRegex(ValueError, "caller.*certificate"):
            validate_kernel(bytes(changed), map_text)

    def test_caller_requires_scratch_page_inside_bss(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace(
            "1ec000 1ec000 0 1 ext4_range_scratch",
            "271000 271000 0 1 ext4_range_scratch",
        )
        with self.assertRaisesRegex(ValueError, "scratch page"):
            validate_kernel(kernel, bad)

    def test_caller_scratch_must_occupy_exactly_one_page(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace(
            "1ed000 1ed000 0 1 ext4_range_scratch_end",
            "1ecfff 1ecfff 0 1 ext4_range_scratch_end",
        )
        with self.assertRaisesRegex(ValueError, "exactly one page"):
            validate_kernel(kernel, bad)

    def test_caller_accepts_relocated_scratch_lea_when_symbol_target_matches(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        lea = ORIGINAL_SETUP_START + 44
        relocated_scratch = SCRATCH_OFFSET + 0x2000
        struct.pack_into("<i", changed, lea + 3, relocated_scratch - (lea + 7))
        relocated_map = map_text.replace(
            f"{SCRATCH_OFFSET:x} {SCRATCH_OFFSET:x} 0 1 ext4_range_scratch",
            f"{relocated_scratch:x} {relocated_scratch:x} 0 1 ext4_range_scratch",
        ).replace(
            f"{SCRATCH_OFFSET + 4096:x} {SCRATCH_OFFSET + 4096:x} 0 1 ext4_range_scratch_end",
            f"{relocated_scratch + 4096:x} {relocated_scratch + 4096:x} 0 1 ext4_range_scratch_end",
        )
        validate_kernel(bytes(changed), relocated_map)

    def test_caller_scratch_lea_must_resolve_to_linked_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace(
            "1ec000 1ec000 0 1 ext4_range_scratch",
            "1ed000 1ed000 0 1 ext4_range_scratch",
        ).replace(
            "1ed000 1ed000 0 1 ext4_range_scratch_end",
            "1ee000 1ee000 0 1 ext4_range_scratch_end",
        )
        with self.assertRaisesRegex(ValueError, "LEA"):
            validate_kernel(kernel, bad)

    def test_caller_calls_the_certified_validator_and_stream_routine(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)

    def test_boot_section_rejects_every_changed_certificate_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for start in (ROUND_START, DATA_SETUP_START):
            for offset in range(33):
                changed = bytearray(kernel)
                changed[start + offset] ^= 1
                with self.subTest(start=start, offset=offset), self.assertRaisesRegex(ValueError, "boot-section.*certificate"):
                    validate_kernel(bytes(changed), map_text)

    def test_boot_section_rejects_changed_data_destination(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace(
            "51000            51000        0     1         __kernel_data_start",
            "50000            50000        0     1         __kernel_data_start",
        )
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-section.*destination"):
            validate_kernel(kernel, bad)

    def test_boot_range_rejects_every_changed_certificate_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for start, length in ((EMIT_TAIL_START, 109), (EMIT_SETUP_START, 23)):
            for offset in range(length):
                changed = bytearray(kernel)
                changed[start + offset] ^= 1
                with self.subTest(start=start, offset=offset), self.assertRaisesRegex(ValueError, "boot-range.*certificate"):
                    validate_kernel(bytes(changed), map_text)

    def test_boot_range_guard_rejects_every_changed_certificate_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for start, length in ((EMIT_ENTRY, 264), (EMIT_ENTRY + 0x184, 6)):
            for offset in range(length):
                changed = bytearray(kernel)
                changed[start + offset] ^= 1
                with self.subTest(start=start, offset=offset), self.assertRaisesRegex(ValueError, "boot-range guard.*certificate"):
                    validate_kernel(bytes(changed), map_text)

    def test_boot_range_stack_rejects_every_changed_return_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        # Save bytes are already covered by the M532 guard mutation test.
        for offset in range(15):
            changed = bytearray(kernel)
            changed[EMIT_ENTRY + 0x175 + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-range stack.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_allocation_rejects_incorrect_extent(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for old, new, symbol in (
            ("1c2978", "1c2977", "boot_map_plan_info_record_end"),
            ("1c2a48", "1c2a49", "boot_map_context_record_end"),
            ("1c5b10", "1c5b28", "boot_map_ranges_end"),
            ("1ca7c0", "1ca7d0", "kernel_stack_top"),
        ):
            bad = map_text.replace(f"{old} {old} 0 1 {symbol}\n",
                                   f"{new} {new} 0 1 {symbol}\n")
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "boot allocation.*extent"):
                validate_kernel(kernel, bad)

    def test_boot_allocation_rejects_overlapping_array(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace("1c2a50 1c2a50 0 1 boot_map_ranges\n",
                               "1c29e0 1c29e0 0 1 boot_map_ranges\n")
        bad = bad.replace("1c5b10 1c5b10 0 1 boot_map_ranges_end\n",
                          "1c5aa0 1c5aa0 0 1 boot_map_ranges_end\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot allocation.*overlaps"):
            validate_kernel(kernel, bad)

    def test_boot_allocation_rejects_stack_outside_bss(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace("1c67c0 1c67c0 0 1 kernel_stack_bottom\n",
                               "270000 270000 0 1 kernel_stack_bottom\n")
        bad = bad.replace("1ca7c0 1ca7c0 0 1 kernel_stack_top\n",
                          "274000 274000 0 1 kernel_stack_top\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot allocation.*outside BSS"):
            validate_kernel(kernel, bad)

    def test_boot_context_init_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(60):
            changed = bytearray(kernel)
            changed[CONTEXT_SETUP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-context initialization.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_context_init_rejects_relocated_plan_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map()
        bad = map_text.replace("1c2920 1c2920 0 1 boot_map_plan_info_record\n",
                               "1c2910 1c2910 0 1 boot_map_plan_info_record\n")
        bad = bad.replace("1c2978 1c2978 0 1 boot_map_plan_info_record_end\n",
                          "1c2968 1c2968 0 1 boot_map_plan_info_record_end\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-context initialization.*destination"):
            validate_kernel(kernel, bad)

    def test_boot_overlap_rejects_every_changed_instruction_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(41):
            changed = bytearray(kernel)
            changed[OVERLAP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-overlap.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_overlap_calls_reject_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(105):
            changed = bytearray(kernel)
            changed[OVERLAP_CALLS_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-overlap calls.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_overlap_calls_reject_relocated_helper(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[OVERLAP_START + 0x40:OVERLAP_START + 0x40 + 41] = kernel[OVERLAP_START:OVERLAP_START + 41]
        bad = map_text.replace("3da50 3da50 0 1 boot_map_ranges_overlap\n",
                               "3da90 3da90 0 1 boot_map_ranges_overlap\n")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-overlap calls.*destination"):
            validate_kernel(bytes(changed), bad)

    def test_boot_planner_entry_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_ENTRY_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_ENTRY_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-planner entry.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_planner_entry_rejects_misdirected_early_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC94:x} {PLAN_ENTRY + 0xC94:x} 0 1 boot_map_plan_build.plan_input_ret\n"
        new = f"{PLAN_ENTRY + 0xC95:x} {PLAN_ENTRY + 0xC95:x} 0 1 boot_map_plan_build.plan_input_ret\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-planner entry branch target"):
            validate_kernel(kernel, bad)

    def test_boot_planner_entry_rejects_misdirected_context_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC39:x} {PLAN_ENTRY + 0xC39:x} 0 1 boot_map_plan_build.plan_context\n"
        new = f"{PLAN_ENTRY + 0xC3A:x} {PLAN_ENTRY + 0xC3A:x} 0 1 boot_map_plan_build.plan_context\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-planner entry branch target"):
            validate_kernel(kernel, bad)

    def test_boot_planner_preflight_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_PREFLIGHT_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_PREFLIGHT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "boot-planner preflight.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_planner_preflight_rejects_misdirected_capacity_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC40:x} {PLAN_ENTRY + 0xC40:x} 0 1 boot_map_plan_build.plan_capacity\n"
        new = f"{PLAN_ENTRY + 0xC41:x} {PLAN_ENTRY + 0xC41:x} 0 1 boot_map_plan_build.plan_capacity\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-planner preflight branch target"):
            validate_kernel(kernel, bad)

    def test_boot_planner_preflight_rejects_misdirected_overflow_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC6A:x} {PLAN_ENTRY + 0xC6A:x} 0 1 boot_map_plan_build.plan_overflow\n"
        new = f"{PLAN_ENTRY + 0xC6B:x} {PLAN_ENTRY + 0xC6B:x} 0 1 boot_map_plan_build.plan_overflow\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "boot-planner preflight branch target"):
            validate_kernel(kernel, bad)

    def test_boot_planner_overlap_rest_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_OVERLAP_REST_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_OVERLAP_REST_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "remaining planner overlap.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_planner_raw_map_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_RAW_MAP_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_RAW_MAP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "raw-map validation.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_boot_planner_raw_map_rejects_misdirected_input_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC32:x} {PLAN_ENTRY + 0xC32:x} 0 1 boot_map_plan_build.plan_input\n"
        new = f"{PLAN_ENTRY + 0xC33:x} {PLAN_ENTRY + 0xC33:x} 0 1 boot_map_plan_build.plan_input\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "raw-map validation branch target"):
            validate_boot_planner_raw_map(kernel, bad, 0x1000, 0x50000)

    def test_boot_planner_raw_map_rejects_misdirected_descriptor_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC4E:x} {PLAN_ENTRY + 0xC4E:x} 0 1 boot_map_plan_build.plan_descriptor\n"
        new = f"{PLAN_ENTRY + 0xC4F:x} {PLAN_ENTRY + 0xC4F:x} 0 1 boot_map_plan_build.plan_descriptor\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "raw-map validation branch target"):
            validate_boot_planner_raw_map(kernel, bad, 0x1000, 0x50000)

    def test_boot_planner_raw_map_rejects_misdirected_overflow_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC6A:x} {PLAN_ENTRY + 0xC6A:x} 0 1 boot_map_plan_build.plan_overflow\n"
        new = f"{PLAN_ENTRY + 0xC6B:x} {PLAN_ENTRY + 0xC6B:x} 0 1 boot_map_plan_build.plan_overflow\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "raw-map validation branch target"):
            validate_boot_planner_raw_map(kernel, bad, 0x1000, 0x50000)

    def test_boot_planner_raw_map_rejects_misdirected_memory_map_branch(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{PLAN_ENTRY + 0xC47:x} {PLAN_ENTRY + 0xC47:x} 0 1 boot_map_plan_build.plan_memory_map\n"
        new = f"{PLAN_ENTRY + 0xC48:x} {PLAN_ENTRY + 0xC48:x} 0 1 boot_map_plan_build.plan_memory_map\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "raw-map validation branch target"):
            validate_boot_planner_raw_map(kernel, bad, 0x1000, 0x50000)

    def test_raw_map_overlap_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_RAW_OVERLAP_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_RAW_OVERLAP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "raw-map overlap.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_raw_map_overlap_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol, kind in (
            (OVERLAP_START, "boot_map_ranges_overlap", "CALL"),
            (PLAN_ENTRY + 0xC39, "boot_map_plan_build.plan_context", "branch"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, f"raw-map overlap {kind} target"):
                validate_boot_planner_raw_overlap(kernel, bad, 0x1000, 0x50000)

    def test_descriptor_array_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_DESCRIPTOR_ARRAY_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_DESCRIPTOR_ARRAY_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "descriptor-array.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_descriptor_array_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (PLAN_ENTRY + 0xC47, "boot_map_plan_build.plan_memory_map"),
            (PLAN_ENTRY + 0xC6A, "boot_map_plan_build.plan_overflow"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "descriptor-array branch target"):
                validate_boot_planner_descriptor_array(kernel, bad, 0x1000, 0x50000)

    def test_descriptor_overlap_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_DESCRIPTOR_OVERLAP_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_DESCRIPTOR_OVERLAP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "descriptor-array overlap.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_descriptor_overlap_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol, kind in (
            (OVERLAP_START, "boot_map_ranges_overlap", "CALL"),
            (PLAN_ENTRY + 0xC39, "boot_map_plan_build.plan_context", "branch"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, f"descriptor-array overlap {kind} target"):
                validate_boot_planner_descriptor_overlap(kernel, bad, 0x1000, 0x50000)

    def test_paging_validation_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_PAGING_VALIDATION_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_PAGING_VALIDATION_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "linked paging validation.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_paging_validation_rejects_misdirected_branches_and_stores(self) -> None:
        kernel, map_text = make_kernel_and_map()
        targets = (
            (PLAN_ENTRY + 0x590, "boot_map_plan_build.plan_paging_flags_nonzero"),
            (PLAN_ENTRY + 0x5A9, "boot_map_plan_build.plan_paging_valid_flag"),
            (PLAN_ENTRY + 0x5BF, "boot_map_plan_build.plan_paging_flags_supported"),
            (PLAN_ENTRY + 0x614, "boot_map_plan_build.plan_four_level"),
            (PLAN_ENTRY + 0x5DC, "boot_map_plan_build.plan_five_level"),
            (PLAN_ENTRY + 0x5F2, "boot_map_plan_build.plan_five_width"),
            (PLAN_ENTRY + 0x60A, "boot_map_plan_build.plan_five_la57"),
            (PLAN_ENTRY + 0x62A, "boot_map_plan_build.plan_four_width"),
            (PLAN_ENTRY + 0x642, "boot_map_plan_build.plan_four_la57"),
            (PLAN_ENTRY + 0x64A, "boot_map_plan_build.plan_paging_valid"),
            (PLAN_ENTRY + 0x662, "boot_map_plan_build.plan_phys_width_low"),
            (PLAN_ENTRY + 0x676, "boot_map_plan_build.plan_phys_width_valid"),
            (PLAN_ENTRY + 0xC5C, "boot_map_plan_build.plan_paging"),
            (0x2717C4, "boot_map_plan_paging_detail"),
            (0x2717C8, "boot_map_plan_helper_status"),
            (0x2717CC, "boot_map_plan_ranges_diag"),
            (0x2717D0, "boot_map_plan_pages_diag"),
            (0x2717D8, "boot_map_plan_tables_diag"),
        )
        for address, symbol in targets:
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "paging validation .* target"):
                validate_boot_planner_paging_validation(kernel, bad, 0x1000, 0x50000)

    def test_cache_image_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_CACHE_IMAGE_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_CACHE_IMAGE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache/image.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_cache_image_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol, kind in (
            (PLAN_ENTRY + 0xC63, "boot_map_plan_build.plan_cache", "branch"),
            (PLAN_ENTRY + 0xC55, "boot_map_plan_build.plan_kernel", "branch"),
            (0, "__image_start", "LEA"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, f"cache/image {kind} target"):
                validate_boot_planner_cache_image(kernel, bad, 0x1000, 0x50000)
        bad = map_text.replace(f"{BSS_END:5x}            {BSS_END:5x}        0     1 __kernel_memory_end =",
                               f"{BSS_END + 1:5x}            {BSS_END + 1:5x}        0     1 __kernel_memory_end =")
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "cache/image LEA target"):
            validate_boot_planner_cache_image(kernel, bad, 0x1000, 0x50000)

    def test_output_init_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_OUTPUT_INIT_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_OUTPUT_INIT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner output initialization.*certificate"):
                validate_kernel(bytes(changed), map_text)

    def test_section_calls_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_SECTION_CALLS_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_SECTION_CALLS_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner section calls.*certificate"):
                validate_boot_planner_section_calls(bytes(changed), map_text, 0x1000, 0x50000)

    def test_section_calls_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for symbol in (
            "__kernel_header_start", "__kernel_header_end",
            "__kernel_text_start", "__kernel_text_end",
            "__kernel_rodata_start", "__kernel_rodata_end",
            "__kernel_data_start", "__kernel_memory_end",
            "boot_map_plan_failure_stage", "boot_map_emit_kernel_section",
            "boot_map_plan_build.plan_helper_error",
        ):
            changed = []
            for line in map_text.splitlines():
                fields = line.split()
                if len(fields) >= 5 and fields[4] == symbol:
                    fields[0] = fields[1] = f"{int(fields[0], 16) + 1:x}"
                    line = " ".join(fields)
                changed.append(line)
            bad = "\n".join(changed) + "\n"
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner section calls relative target"):
                validate_boot_planner_section_calls(kernel, bad, 0x1000, 0x50000)

    def test_bootinfo_page_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_BOOTINFO_PAGE_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_BOOTINFO_PAGE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner BootInfo page.*certificate"):
                validate_boot_planner_bootinfo_page(bytes(changed), map_text, 0x1000, 0x50000)

    def test_bootinfo_page_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717C0, "boot_map_plan_failure_stage"),
            (PLAN_ENTRY + 0xC4E, "boot_map_plan_build.plan_descriptor"),
            (0x3DA79, "boot_map_descriptor_find"),
            (0x3DC17, "boot_map_require_wb"),
            (PLAN_ENTRY + 0xC63, "boot_map_plan_build.plan_cache"),
            (EMIT_ENTRY, "boot_map_emit_range"),
            (PLAN_ENTRY + 0xC30, "boot_map_plan_build.plan_helper_error"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner BootInfo page relative target"):
                validate_boot_planner_bootinfo_page(kernel, bad, 0x1000, 0x50000)

    def test_raw_map_page_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_RAW_MAP_PAGE_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_RAW_MAP_PAGE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner raw-map page.*certificate"):
                validate_boot_planner_raw_map_page(bytes(changed), map_text, 0x1000, 0x50000)

    def test_raw_map_page_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717C0, "boot_map_plan_failure_stage"),
            (PLAN_ENTRY + 0xC4E, "boot_map_plan_build.plan_descriptor"),
            (PLAN_ENTRY + 0xC6A, "boot_map_plan_build.plan_overflow"),
            (0x3DA79, "boot_map_descriptor_find"),
            (0x3DC17, "boot_map_require_wb"),
            (PLAN_ENTRY + 0xC63, "boot_map_plan_build.plan_cache"),
            (EMIT_ENTRY, "boot_map_emit_range"),
            (PLAN_ENTRY + 0xC30, "boot_map_plan_build.plan_helper_error"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner raw-map page relative target"):
                validate_boot_planner_raw_map_page(kernel, bad, 0x1000, 0x50000)

    def test_ap_page_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_AP_PAGE_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_AP_PAGE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner AP page.*certificate"):
                validate_boot_planner_ap_page(bytes(changed), map_text, 0x1000, 0x50000)

    def test_ap_page_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717c0, "boot_map_plan_failure_stage"),
            (0x3ed75, "boot_map_plan_build.plan_ap_trampoline_absent"),
            (0x3efda, "boot_map_plan_build.plan_descriptor"),
            (0x3da79, "boot_map_descriptor_find"),
            (0x3dc17, "boot_map_require_wb"),
            (0x3efef, "boot_map_plan_build.plan_cache"),
            (0x3dc3f, "boot_map_emit_range"),
            (0x3efbc, "boot_map_plan_build.plan_helper_error"),
            (0x3ed93, "boot_map_plan_build.plan_ap_trampoline_done"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner AP page relative target"):
                validate_boot_planner_ap_page(kernel, bad, 0x1000, 0x50000)

    def test_acpi_loop_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_ACPI_LOOP_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_ACPI_LOOP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner ACPI loop.*certificate"):
                validate_boot_planner_acpi_loop(bytes(changed), map_text, 0x1000, 0x50000)

    def test_acpi_loop_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717c0, "boot_map_plan_failure_stage"),
            (0x3ee4e, "boot_map_plan_build.plan_framebuffer"),
            (0x3ee46, "boot_map_plan_build.plan_acpi_next"),
            (0x3edd5, "boot_map_plan_build.plan_acpi_type"),
            (0x3efda, "boot_map_plan_build.plan_descriptor"),
            (0x3dc17, "boot_map_require_wb"),
            (0x3efef, "boot_map_plan_build.plan_cache"),
            (0x3dc3f, "boot_map_emit_range"),
            (0x3efbc, "boot_map_plan_build.plan_helper_error"),
            (0x3edac, "boot_map_plan_build.plan_acpi_loop"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner ACPI loop relative target"):
                validate_boot_planner_acpi_loop(kernel, bad, 0x1000, 0x50000)

    def test_framebuffer_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_FRAMEBUFFER_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_FRAMEBUFFER_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner framebuffer.*certificate"):
                validate_boot_planner_framebuffer(bytes(changed), map_text, 0x1000, 0x50000)

    def test_framebuffer_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717c0, "boot_map_plan_failure_stage"),
            (0x3efda, "boot_map_plan_build.plan_descriptor"),
            (0x3eff6, "boot_map_plan_build.plan_overflow"),
            (0x3da79, "boot_map_descriptor_find"),
            (0x3eee0, "boot_map_plan_build.plan_framebuffer_descriptor_valid"),
            (0x2717f4, "boot_map_descriptor_diag_overlap_count"),
            (0x3efef, "boot_map_plan_build.plan_cache"),
            (0x3dc3f, "boot_map_emit_range"),
            (0x3efbc, "boot_map_plan_build.plan_helper_error"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner framebuffer relative target"):
                validate_boot_planner_framebuffer(kernel, bad, 0x1000, 0x50000)

    def test_planner_seal_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_SEAL_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_SEAL_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner sealing.*certificate"):
                validate_boot_planner_seal(bytes(changed), map_text, 0x1000, 0x50000)

    def test_planner_seal_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x2717c0, "boot_map_plan_failure_stage"),
            (0x3de8d, "boot_map_normalize_ranges"),
            (0x3ef4b, "boot_map_plan_build.plan_normalize_ok"),
            (0x2717c8, "boot_map_plan_helper_status"),
            (0x3efbc, "boot_map_plan_build.plan_helper_error"),
            (0x3e1dc, "boot_map_estimate_tables"),
            (0x3ef6d, "boot_map_plan_build.plan_estimate_ok"),
            (0x2717d0, "boot_map_plan_pages_diag"),
            (0x2717cc, "boot_map_plan_ranges_diag"),
            (0x2717d8, "boot_map_plan_tables_diag"),
            (0x3ef9f, "boot_map_plan_build.plan_nonempty"),
            (0x3effd, "boot_map_plan_build.plan_plan_error"),
            (0x3efb1, "boot_map_plan_build.plan_framebuffer_provenance_done"),
            (0x3f011, "boot_map_plan_build.plan_return"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner sealing relative target"):
                validate_boot_planner_seal(kernel, bad, 0x1000, 0x50000)

    def test_planner_return_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(PLANNER_RETURN_LENGTH):
            changed = bytearray(kernel)
            changed[PLANNER_RETURN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "planner return.*certificate"):
                validate_boot_planner_return(bytes(changed), map_text, 0x1000, 0x50000)

    def test_planner_return_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3f002, "boot_map_plan_build.plan_fail"),
            (0x3f011, "boot_map_plan_build.plan_return"),
            (PLAN_ENTRY + 0xc30, "boot_map_plan_build.plan_helper_error"),
            (PLAN_ENTRY + 0xc32, "boot_map_plan_build.plan_input"),
            (PLAN_ENTRY + 0xc39, "boot_map_plan_build.plan_context"),
            (PLAN_ENTRY + 0xc40, "boot_map_plan_build.plan_capacity"),
            (PLAN_ENTRY + 0xc47, "boot_map_plan_build.plan_memory_map"),
            (PLAN_ENTRY + 0xc4e, "boot_map_plan_build.plan_descriptor"),
            (PLAN_ENTRY + 0xc55, "boot_map_plan_build.plan_kernel"),
            (PLAN_ENTRY + 0xc5c, "boot_map_plan_build.plan_paging"),
            (PLAN_ENTRY + 0xc63, "boot_map_plan_build.plan_cache"),
            (PLAN_ENTRY + 0xc6a, "boot_map_plan_build.plan_overflow"),
            (PLAN_ENTRY + 0xc71, "boot_map_plan_build.plan_plan_error"),
            (PLAN_ENTRY + 0xc94, "boot_map_plan_build.plan_input_ret"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "planner return.*disagrees"):
                validate_boot_planner_return(kernel, bad, 0x1000, 0x50000)

    def test_descriptor_preflight_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(DESCRIPTOR_PREFLIGHT_LENGTH):
            changed = bytearray(kernel)
            changed[DESCRIPTOR_PREFLIGHT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "descriptor preflight.*certificate"):
                validate_boot_descriptor_preflight(bytes(changed), map_text, 0x1000, 0x50000)

    def test_descriptor_preflight_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3dc14, "boot_map_descriptor_find.descriptor_none"),
            (0x3dc03, "boot_map_descriptor_find.descriptor_none_pop"),
            (0x2717e0, "boot_map_descriptor_diag_requested_base"),
            (0x2717e8, "boot_map_descriptor_diag_requested_length"),
            (0x2717f0, "boot_map_descriptor_diag_requested_type"),
            (0x2717f4, "boot_map_descriptor_diag_overlap_count"),
            (0x2717f8, "boot_map_descriptor_diag_type"),
            (0x271800, "boot_map_descriptor_diag_base"),
            (0x271808, "boot_map_descriptor_diag_length"),
            (0x2717fc, "boot_map_descriptor_diag_flags"),
            (0x3db73, "boot_map_descriptor_find.descriptor_loop"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "descriptor preflight.*disagrees"):
                validate_boot_descriptor_preflight(kernel, bad, 0x1000, 0x50000)

    def test_descriptor_scan_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(DESCRIPTOR_SCAN_LENGTH):
            changed = bytearray(kernel)
            changed[DESCRIPTOR_SCAN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "descriptor scan.*certificate"):
                validate_boot_descriptor_scan(bytes(changed), map_text, 0x1000, 0x50000)

    def test_descriptor_scan_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3dc03, "boot_map_descriptor_find.descriptor_none_pop"),
            (0x3dbfb, "boot_map_descriptor_find.descriptor_next"),
            (0x2717f4, "boot_map_descriptor_diag_overlap_count"),
            (0x2717f8, "boot_map_descriptor_diag_type"),
            (0x271800, "boot_map_descriptor_diag_base"),
            (0x271808, "boot_map_descriptor_diag_length"),
            (0x2717fc, "boot_map_descriptor_diag_flags"),
            (0x3dc05, "boot_map_descriptor_find.descriptor_return"),
            (0x3db73, "boot_map_descriptor_find.descriptor_loop"),
            (0x3dc14, "boot_map_descriptor_find.descriptor_none"),
            (0x3dc17, "boot_map_require_wb"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "descriptor scan.*disagrees"):
                validate_boot_descriptor_scan(kernel, bad, 0x1000, 0x50000)

    def test_cache_wrapper_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_WRAPPER_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_WRAPPER_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache wrapper.*certificate"):
                validate_boot_cache_wrapper(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_wrapper_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3dc39, "boot_map_require_wb.wb_bad"),
            (0x30f78, "cache_policy_range_is_wb"),
            (EMIT_ENTRY, "boot_map_emit_range"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache wrapper.*disagrees"):
                validate_boot_cache_wrapper(kernel, bad, 0x1000, 0x50000)

    def test_cache_range_preflight_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_RANGE_PREFLIGHT_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_RANGE_PREFLIGHT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache range preflight.*certificate"):
                validate_boot_cache_range_preflight(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_range_preflight_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x30f7f, "cache_policy_range_type_common"),
            (0x31378, "cache_policy_range_type_common.wb_input"),
            (0x31363, "cache_policy_range_type_common.wb_flags_error"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache range preflight.*disagrees"):
                validate_boot_cache_range_preflight(kernel, bad, 0x1000, 0x50000)

    def test_cache_cr0_width_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_CR0_WIDTH_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CR0_WIDTH_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache CR0 width.*certificate"):
                validate_boot_cache_cr0_width(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_cr0_width_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
            (0x31056, "cache_policy_range_type_common.wb_pat_validate_loop"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache CR0 width.*disagrees"):
                validate_boot_cache_cr0_width(kernel, bad, 0x1000, 0x50000)

    def test_cache_pat_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address in list(range(CACHE_PAT_START, CACHE_PAT_START + CACHE_PAT_LENGTH)) + list(range(CACHE_PAT_WC, CACHE_PAT_WC + 5)):
            changed = bytearray(kernel)
            changed[address] ^= 1
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "WB cache PAT.*certificate"):
                validate_boot_cache_pat(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_pat_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x31056, "cache_policy_range_type_common.wb_pat_validate_loop"),
            (0x3108e, "cache_policy_range_type_common.wb_pat_type_ok"),
            (CACHE_PAT_WC, "cache_policy_range_type_common.wb_pat_wc"),
            (0x3135c, "cache_policy_range_type_common.wb_not_wb"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache PAT"):
                validate_boot_cache_pat(kernel, bad, 0x1000, 0x50000)

    def test_cache_mtrr_capability_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        addresses = list(range(CACHE_MTRR_CAPABILITY_START, CACHE_MTRR_CAPABILITY_START + 190))
        addresses += list(range(CACHE_MTRR_CAPABILITY_WC, CACHE_MTRR_CAPABILITY_WC + 13))
        for address in addresses:
            changed = bytearray(kernel)
            changed[address] ^= 1
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "WB cache MTRR capability.*certificate"):
                validate_boot_cache_mtrr_capability(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_mtrr_capability_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3117e, "cache_policy_range_type_common.wb_default_type_ok"),
            (CACHE_MTRR_CAPABILITY_WC, "cache_policy_range_type_common.wb_default_wc"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache MTRR capability"):
                validate_boot_cache_mtrr_capability(kernel, bad, 0x1000, 0x50000)

    def test_cache_array_storage_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_ARRAY_STORAGE_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_ARRAY_STORAGE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache array storage.*certificate"):
                validate_boot_cache_array_storage(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_array_storage_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x311e9, "cache_policy_range_type_common.wb_storage_disjoint"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache array storage"):
                validate_boot_cache_array_storage(kernel, bad, 0x1000, 0x50000)

    def test_cache_fixed_scan_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_FIXED_SCAN_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_FIXED_SCAN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache fixed scan.*certificate"):
                validate_boot_cache_fixed_scan(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_fixed_scan_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3124d, "cache_policy_range_type_common.wb_fixed_valid"),
            (0x31231, "cache_policy_range_type_common.wb_fixed_byte_ok"),
            (0x3123f, "cache_policy_range_type_common.wb_fixed_byte_wc"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
            (0x31202, "cache_policy_range_type_common.wb_fixed_validate_byte"),
            (0x311f4, "cache_policy_range_type_common.wb_fixed_validate_reg"),
            (0x31250, "cache_policy_range_type_common.wb_validate_loop"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache fixed scan"):
                validate_boot_cache_fixed_scan(kernel, bad, 0x1000, 0x50000)

    def test_cache_variable_scan_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_VARIABLE_SCAN_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_VARIABLE_SCAN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache variable scan.*certificate"):
                validate_boot_cache_variable_scan(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_variable_scan_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x312f7, "cache_policy_range_type_common.wb_ranges_valid"),
            (0x312ef, "cache_policy_range_type_common.wb_validate_next"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
            (0x312e5, "cache_policy_range_type_common.wb_type_ok"),
            (0x312e7, "cache_policy_range_type_common.wb_validate_wc"),
            (0x31250, "cache_policy_range_type_common.wb_validate_loop"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache variable scan"):
                validate_boot_cache_variable_scan(kernel, bad, 0x1000, 0x50000)

    def test_cache_segment_loop_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_SEGMENT_LOOP_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_SEGMENT_LOOP_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache segment loop.*certificate"):
                validate_boot_cache_segment_loop(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_segment_loop_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x31371, "cache_policy_range_type_common.wb_overflow"),
            (0x3083e, "cache_policy_type_at_segment"),
            (0x3135c, "cache_policy_range_type_common.wb_not_wb"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
            (0x3133b, "cache_policy_range_type_common.wb_advance"),
            (0x3130f, "cache_policy_range_type_common.wb_segment_loop"),
            (0x3137d, "cache_policy_range_type_common.wb_return"),
            (0x312f7, "cache_policy_range_type_common.wb_ranges_valid"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache segment loop"):
                validate_boot_cache_segment_loop(kernel, bad, 0x1000, 0x50000)

    def test_cache_range_return_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_RANGE_RETURN_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_RANGE_RETURN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "WB cache range return.*certificate"):
                validate_boot_cache_range_return(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_range_return_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3135c, "cache_policy_range_type_common.wb_not_wb"),
            (0x31363, "cache_policy_range_type_common.wb_flags_error"),
            (0x3136a, "cache_policy_range_type_common.wb_ledger"),
            (0x31371, "cache_policy_range_type_common.wb_overflow"),
            (0x31378, "cache_policy_range_type_common.wb_input"),
            (0x3137d, "cache_policy_range_type_common.wb_return"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "WB cache range return"):
                validate_boot_cache_range_return(kernel, bad, 0x1000, 0x50000)

    def test_cache_uc_preflight_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_UC_PREFLIGHT_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_UC_PREFLIGHT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "UC cache preflight.*certificate"):
                validate_boot_cache_uc_preflight(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_uc_preflight_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3138c, "cache_policy_range_is_uc"),
            (0x31488, "cache_policy_range_is_uc.uc_input"),
            (0x3148f, "cache_policy_range_is_uc.uc_flags"),
            (0x31496, "cache_policy_range_is_uc.uc_ledger"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "UC cache preflight"):
                validate_boot_cache_uc_preflight(kernel, bad, 0x1000, 0x50000)

    def test_cache_uc_endpoints_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_UC_ENDPOINTS_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_UC_ENDPOINTS_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "UC cache endpoints.*certificate"):
                validate_boot_cache_uc_endpoints(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_uc_endpoints_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x31496, "cache_policy_range_is_uc.uc_ledger"),
            (0x3149d, "cache_policy_range_is_uc.uc_overflow"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "UC cache endpoints"):
                validate_boot_cache_uc_endpoints(kernel, bad, 0x1000, 0x50000)

    def test_cache_uc_pat_return_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_UC_PAT_RETURN_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_UC_PAT_RETURN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "UC cache PAT return.*certificate"):
                validate_boot_cache_uc_pat_return(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_uc_pat_return_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x31488, "cache_policy_range_is_uc.uc_input"),
            (0x3148f, "cache_policy_range_is_uc.uc_flags"),
            (0x31496, "cache_policy_range_is_uc.uc_ledger"),
            (0x3149d, "cache_policy_range_is_uc.uc_overflow"),
            (0x314a4, "cache_policy_range_is_uc.uc_not_uc"),
            (0x314a9, "cache_policy_range_is_uc.uc_return"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "UC cache PAT return"):
                validate_boot_cache_uc_pat_return(kernel, bad, 0x1000, 0x50000)

    def test_cache_segment_entry_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_SEGMENT_ENTRY_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_SEGMENT_ENTRY_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache segment entry.*certificate"):
                validate_boot_cache_segment_entry(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_segment_entry_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3083e, "cache_policy_type_at_segment"),
            (0x30979, "cache_policy_type_at_segment.type_variable"),
            (0x308b6, "cache_policy_type_at_segment.type_fixed_512"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache segment entry"):
                validate_boot_cache_segment_entry(kernel, bad, 0x1000, 0x50000)

    def test_cache_fixed_selection_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_FIXED_SELECTION_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_FIXED_SELECTION_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache fixed selection.*certificate"):
                validate_boot_cache_fixed_selection(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_fixed_selection_rejects_old_low_slot_shift(self) -> None:
        kernel, map_text = make_kernel_and_map()
        changed = bytearray(kernel)
        changed[CACHE_FIXED_SELECTION_START + 13:CACHE_FIXED_SELECTION_START + 17] = bytes.fromhex("41c1e310")
        with self.assertRaisesRegex(ValueError, "cache fixed selection.*certificate"):
            validate_boot_cache_fixed_selection(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_fixed_selection_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x3095a, "cache_policy_type_at_segment.type_fixed_extract"),
            (0x308eb, "cache_policy_type_at_segment.type_fixed_640"),
            (0x3091d, "cache_policy_type_at_segment.type_fixed_768"),
            (0x30a34, "cache_policy_type_at_segment.type_return"),
            (0x308b6, "cache_policy_type_at_segment.type_fixed_512"),
            (0x30979, "cache_policy_type_at_segment.type_variable"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache fixed selection"):
                validate_boot_cache_fixed_selection(kernel, bad, 0x1000, 0x50000)

    def test_cache_variable_selection_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_VARIABLE_SELECTION_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_VARIABLE_SELECTION_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache variable selection.*certificate"):
                validate_boot_cache_variable_selection(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_variable_selection_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x30a23, "cache_policy_type_at_segment.type_variable_done"),
            (0x30a1b, "cache_policy_type_at_segment.type_variable_next"),
            (0x30a11, "cache_policy_type_at_segment.type_before_range"),
            (0x30985, "cache_policy_type_at_segment.type_variable_loop"),
            (0x30979, "cache_policy_type_at_segment.type_variable"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache variable selection"):
                validate_boot_cache_variable_selection(kernel, bad, 0x1000, 0x50000)

    def test_cache_overlap_resolve_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_OVERLAP_RESOLVE_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_OVERLAP_RESOLVE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache overlap resolve.*certificate"):
                validate_boot_cache_overlap_resolve(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_overlap_resolve_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x309fc, "cache_policy_type_at_segment.type_first_match"),
            (0x309f7, "cache_policy_type_at_segment.type_same_match"),
            (0x309f1, "cache_policy_type_at_segment.type_uc_match"),
            (0x309de, "cache_policy_type_at_segment.type_overlap_check_reverse"),
            (0x30a2f, "cache_policy_type_at_segment.type_undefined"),
            (0x30a05, "cache_policy_type_at_segment.type_update_end"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache overlap resolve"):
                validate_boot_cache_overlap_resolve(kernel, bad, 0x1000, 0x50000)

    def test_cache_boundary_update_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_BOUNDARY_UPDATE_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_BOUNDARY_UPDATE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache boundary update.*certificate"):
                validate_boot_cache_boundary_update(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_boundary_update_rejects_misdirected_targets(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x30a05, "cache_policy_type_at_segment.type_update_end"),
            (0x30a11, "cache_policy_type_at_segment.type_before_range"),
            (0x30a1b, "cache_policy_type_at_segment.type_variable_next"),
            (0x30985, "cache_policy_type_at_segment.type_variable_loop"),
            (0x30a23, "cache_policy_type_at_segment.type_variable_done"),
            (0x30a2f, "cache_policy_type_at_segment.type_undefined"),
            (0x30a34, "cache_policy_type_at_segment.type_return"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache boundary update"):
                validate_boot_cache_boundary_update(kernel, bad, 0x1000, 0x50000)

    def test_cache_segment_return_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in range(CACHE_SEGMENT_RETURN_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_SEGMENT_RETURN_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache segment return.*certificate"):
                validate_boot_cache_segment_return(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_segment_return_rejects_misdirected_boundaries(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for address, symbol in (
            (0x30a34, "cache_policy_type_at_segment.type_return"),
            (0x30a42, "cache_policy_verify_live_snapshot"),
        ):
            old = f"{address:x} {address:x} 0 1 {symbol}\n"
            new = f"{address + 1:x} {address + 1:x} 0 1 {symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache segment return"):
                validate_boot_cache_segment_return(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_entry_accepts_fixture_and_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_entry(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_ENTRY_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_ENTRY_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache-policy capture entry.*certificate"):
                validate_boot_cache_capture_entry(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_entry_rejects_misdirected_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{CACHE_CAPTURE_ENTRY_START:x} {CACHE_CAPTURE_ENTRY_START:x} 0 1 cache_policy_capture\n"
        new = f"{CACHE_CAPTURE_ENTRY_START + 1:x} {CACHE_CAPTURE_ENTRY_START + 1:x} 0 1 cache_policy_capture\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "cache-policy capture entry.*certificate"):
            validate_boot_cache_capture_entry(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_guards_reject_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_guards(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_GUARDS_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_GUARDS_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache capture guards.*certificate"):
                validate_boot_cache_capture_guards(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_guards_reject_misdirected_labels(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for target, symbol in ((CACHE_CAPTURE_INPUT, "capture_input"), (CACHE_CAPTURE_CAPACITY, "capture_capacity")):
            old = f"{target:x} {target:x} 0 1 cache_policy_capture.{symbol}\n"
            new = f"{target + 1:x} {target + 1:x} 0 1 cache_policy_capture.{symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache capture guards.*certificate"):
                validate_boot_cache_capture_guards(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_extents_reject_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_extents(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_EXTENTS_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_EXTENTS_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache capture extents.*certificate"):
                validate_boot_cache_capture_extents(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_extents_reject_misdirected_labels(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for target, symbol in (
            (CACHE_CAPTURE_OVERFLOW, "capture_overflow"),
            (CACHE_CAPTURE_INPUT, "capture_input"),
        ):
            old = f"{target:x} {target:x} 0 1 cache_policy_capture.{symbol}\n"
            new = f"{target + 1:x} {target + 1:x} 0 1 cache_policy_capture.{symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache capture extents.*certificate"):
                validate_boot_cache_capture_extents(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_cpu_paging_reject_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_cpu_paging(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_CPU_PAGING_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_CPU_PAGING_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache capture CPU paging.*certificate"):
                validate_boot_cache_capture_cpu_paging(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_cpu_paging_reject_misdirected_labels(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for target, symbol in (
            (CACHE_CAPTURE_CPU, "capture_cpu"),
            (CACHE_CAPTURE_PAGING, "capture_paging"),
        ):
            old = f"{target:x} {target:x} 0 1 cache_policy_capture.{symbol}\n"
            new = f"{target + 1:x} {target + 1:x} 0 1 cache_policy_capture.{symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "cache capture CPU paging.*certificate"):
                validate_boot_cache_capture_cpu_paging(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_cr0_init_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_cr0_init(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_CR0_INIT_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_CR0_INIT_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "cache capture CR0 initialization.*certificate"):
                validate_boot_cache_capture_cr0_init(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_cr0_init_rejects_misdirected_paging_label(self) -> None:
        kernel, map_text = make_kernel_and_map()
        old = f"{CACHE_CAPTURE_PAGING:x} {CACHE_CAPTURE_PAGING:x} 0 1 cache_policy_capture.capture_paging\n"
        new = f"{CACHE_CAPTURE_PAGING + 1:x} {CACHE_CAPTURE_PAGING + 1:x} 0 1 cache_policy_capture.capture_paging\n"
        bad = map_text.replace(old, new)
        self.assertNotEqual(bad, map_text)
        with self.assertRaisesRegex(ValueError, "cache capture CR0 initialization.*certificate"):
            validate_boot_cache_capture_cr0_init(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_cr0_init_rejects_truncation_and_out_of_text_edges(self) -> None:
        kernel, map_text = make_kernel_and_map()
        end = CACHE_CAPTURE_CR0_INIT_START + CACHE_CAPTURE_CR0_INIT_LENGTH
        with self.assertRaisesRegex(ValueError, "certificate window is truncated"):
            validate_boot_cache_capture_cr0_init(kernel[:end - 1], map_text, 0x1000, 0x50000)
        with self.assertRaisesRegex(ValueError, "certificate window is invalid"):
            validate_boot_cache_capture_cr0_init(kernel, map_text, 0x1000, end - 1)
        # All displacements still match the map, but .text ends before the label.
        with self.assertRaisesRegex(ValueError, "certificate target is outside"):
            validate_boot_cache_capture_cr0_init(kernel, map_text, 0x1000, CACHE_CAPTURE_PAGING)

    def test_cache_capture_variable_read_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_variable_read(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_VARIABLE_READ_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_VARIABLE_READ_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate_boot_cache_capture_variable_read(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_variable_read_rejects_misdirected_labels(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for target, symbol in (
            (CACHE_CAPTURE_SUCCESS, "capture_success"),
            (CACHE_CAPTURE_VARIABLE_NEXT, "capture_variable_next"),
        ):
            old = f"{target:x} {target:x} 0 1 cache_policy_capture.{symbol}\n"
            new = f"{target + 1:x} {target + 1:x} 0 1 cache_policy_capture.{symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "branch target"):
                validate_boot_cache_capture_variable_read(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_variable_normalize_rejects_each_changed_byte(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_boot_cache_capture_variable_normalize(kernel, map_text, 0x1000, 0x50000)
        for offset in range(CACHE_CAPTURE_VARIABLE_NORMALIZE_LENGTH):
            changed = bytearray(kernel)
            changed[CACHE_CAPTURE_VARIABLE_NORMALIZE_START + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate_boot_cache_capture_variable_normalize(bytes(changed), map_text, 0x1000, 0x50000)

    def test_cache_capture_variable_normalize_rejects_misdirected_labels(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for target, symbol in (
            (CACHE_CAPTURE_VARIABLE_TYPE_OK, "capture_variable_type_ok"),
            (CACHE_CAPTURE_VARIABLE_WC, "capture_variable_wc"),
            (CACHE_CAPTURE_MTRR_ERROR, "capture_mtrr_error"),
        ):
            old = f"{target:x} {target:x} 0 1 cache_policy_capture.{symbol}\n"
            new = f"{target + 1:x} {target + 1:x} 0 1 cache_policy_capture.{symbol}\n"
            bad = map_text.replace(old, new)
            self.assertNotEqual(bad, map_text)
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "branch target"):
                validate_boot_cache_capture_variable_normalize(kernel, bad, 0x1000, 0x50000)

    def test_cache_capture_variable_normalize_rejects_truncation_and_text_overrun(self) -> None:
        kernel, map_text = make_kernel_and_map()
        end = CACHE_CAPTURE_VARIABLE_NORMALIZE_START + CACHE_CAPTURE_VARIABLE_NORMALIZE_LENGTH
        with self.assertRaisesRegex(ValueError, "certificate window is truncated"):
            validate_boot_cache_capture_variable_normalize(kernel[:end - 1], map_text, 0x1000, 0x50000)
        with self.assertRaisesRegex(ValueError, "certificate window is invalid"):
            validate_boot_cache_capture_variable_normalize(kernel, map_text, 0x1000, end - 1)
        with self.assertRaisesRegex(ValueError, "branch target"):
            validate_boot_cache_capture_variable_normalize(kernel, map_text, 0x1000, CACHE_CAPTURE_MTRR_ERROR)

    def test_cache_capture_variable_normalize_requires_type_ok_at_fallthrough(self) -> None:
        kernel, map_text = make_kernel_and_map()
        # The three short jumps must join the WB fallthrough at byte 100.
        # Keep the linker symbol and all three displacements in agreement.
        target = CACHE_CAPTURE_VARIABLE_TYPE_OK
        symbol = "cache_policy_capture.capture_variable_type_ok"
        bad_map = map_text.replace(
            f"{target:x} {target:x} 0 1 {symbol}\n",
            f"{target + 5:x} {target + 5:x} 0 1 {symbol}\n",
        )
        self.assertNotEqual(map_text, bad_map)
        changed = bytearray(kernel)
        for pos in (71, 85, 90):
            changed[CACHE_CAPTURE_VARIABLE_NORMALIZE_START + pos] += 5
        with self.assertRaisesRegex(ValueError, "branch target"):
            validate_boot_cache_capture_variable_normalize(bytes(changed), bad_map, 0x1000, 0x50000)

    def test_kernel_entry_must_match_linker_symbol(self) -> None:
        kernel, map_text = make_kernel_and_map(entry=0x2000)
        with self.assertRaisesRegex(ValueError, "disagrees with linker map"):
            validate_kernel(kernel, map_text)

    def test_kernel_file_size_must_match_linker_end(self) -> None:
        kernel, map_text = make_kernel_and_map()
        map_text = map_text.replace("52000            52000        0     1 __image_file_end", "51000            51000        0     1 __image_file_end")
        with self.assertRaisesRegex(ValueError, "file end"):
            validate_kernel(kernel, map_text)

    def test_kernel_header_must_occupy_exactly_32_bytes_in_map(self) -> None:
        kernel, map_text = make_kernel_and_map()
        map_text = map_text.replace("              20               20", "              18               18")
        with self.assertRaisesRegex(ValueError, "exact 32-byte header"):
            validate_kernel(kernel, map_text)

    def test_kernel_requires_page_aligned_entry_offset(self) -> None:
        kernel, map_text = make_kernel_and_map(entry=0x1008)
        with self.assertRaisesRegex(ValueError, "page-aligned"):
            validate_kernel(kernel, map_text)

    def test_verifier_accepts_an_explicit_staging_build_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            build_dir = Path(temporary)
            efi = build_dir / "esp/EFI/BOOT/BOOTX64.EFI"
            kernel = build_dir / "esp/EFI/PROJECT/KERNEL.BIN"
            map_file = build_dir / "kernel.map"
            relocation_elf = build_dir / "kernel-reloc.elf"
            trampoline = build_dir / "esp/EFI/PROJECT/APTRAMP.BIN"
            for path in (efi, kernel, map_file, relocation_elf, trampoline):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            output = StringIO()
            with (
                patch("verify_artifacts.validate_pe", return_value={"size": 7, "entry_rva": 1, "section_count": 1, "size_of_image": 1}),
                patch("verify_artifacts.validate_kernel", return_value={"file_size": 7, "memory_size": 8, "entry_offset": 1, "file_end": 7, "bss_offset": 7, "coverage": {"text_bytes": 16, "certified_bytes": 4, "regions": [{"symbol": "kernel_entry", "start": 0, "size": 16, "certified": 4}]}}),
                patch("verify_artifacts.validate_ap_trampoline", return_value={"size": 4096, "entry_offset": 144, "mailbox_offset": 64, "mailbox_size": 80}),
                redirect_stdout(output),
            ):
                verify_main(["--build-dir", str(build_dir)])
            self.assertIn("Generated artifact checks passed", output.getvalue())
            self.assertIn("4 of 16 (25.00%)", output.getvalue())
            report = (build_dir / "certificate-coverage.txt").read_text(encoding="utf-8")
            self.assertIn("kernel_entry", report)


class CertificateCoverageTests(unittest.TestCase):
    def test_recorder_tracks_slices_and_single_bytes(self) -> None:
        view = CertifiedWindowRecorder(bytes(range(32)))
        self.assertEqual(view[4:8], bytes([4, 5, 6, 7]))
        self.assertEqual(view[10], 10)
        self.assertEqual(view[-1], 31)
        _ = view[20:20]
        self.assertEqual(view.read_ranges, [(4, 8), (10, 11), (31, 32)])
        self.assertEqual(bytes(view), bytes(range(32)))

    def test_ranges_merge_overlaps_and_neighbours(self) -> None:
        self.assertEqual(
            merge_ranges([(8, 12), (0, 4), (3, 6), (6, 7), (20, 20)]),
            [(0, 7), (8, 12)],
        )

    def test_coverage_splits_text_at_top_level_symbols_only(self) -> None:
        map_text = "\n".join([
            "            1000             1000      100  4096 .text",
            "            1000             1000        0     1                 alpha",
            "            1010             1010        0     1                 alpha.local_label",
            "            1040             1040        0     1                 beta",
            "            1080             1080        0     1         __marker = .",
        ])
        report = certificate_coverage([(0x1000, 0x1008), (0x1004, 0x1010), (0x1040, 0x1080), (0x2000, 0x2010)], map_text, 0x1000, 0x1100)
        self.assertEqual(report["text_bytes"], 0x100)
        self.assertEqual(report["certified_bytes"], 0x10 + 0x40)
        self.assertEqual(
            [(r["symbol"], r["start"], r["size"], r["certified"]) for r in report["regions"]],
            [("alpha", 0x1000, 0x40, 0x10), ("beta", 0x1040, 0xC0, 0x40)],
        )
        text = format_coverage(report)
        self.assertIn("80 of 256 (31.25%)", text)
        self.assertIn("Symbols with any certified bytes: 2 of 2; fully certified: 0.", text)

    def test_text_before_first_symbol_is_reported(self) -> None:
        map_text = "            1020             1020        0     1                 gamma\n"
        regions = text_symbol_regions(map_text, 0x1000, 0x1040)
        self.assertEqual(regions, [("<.text start>", 0x1000, 0x1020), ("gamma", 0x1020, 0x1040)])

    def test_valid_kernel_reports_its_certified_windows(self) -> None:
        kernel, map_text = make_kernel_and_map()
        info = validate_kernel(kernel, map_text)
        coverage = info["coverage"]
        self.assertGreater(coverage["certified_bytes"], 0)
        self.assertLessEqual(coverage["certified_bytes"], coverage["text_bytes"])
        self.assertEqual(sum(r["size"] for r in coverage["regions"]), coverage["text_bytes"])


class DirectMapOverlapCertificateTests(unittest.TestCase):
    def test_direct_map_overlap_reuses_the_boot_overlap_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["direct_map_install_ranges_overlap"]["certified"], 41)

    def test_changed_direct_map_overlap_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in (0, 16, 40):
            changed = bytearray(kernel)
            changed[DIRECT_MAP_OVERLAP_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "direct-map overlap helper differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_sources_assemble_to_identical_bytes(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        outputs = []
        with tempfile.TemporaryDirectory() as temporary:
            for source in ("kernel/mm/boot_map.asm", "kernel/mm/direct_map_install.asm"):
                obj = Path(temporary) / (Path(source).stem + ".o")
                subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj), str(root / source)], check=True)
                outputs.append(obj.read_bytes())
        certificate = bytes.fromhex(BOOT_OVERLAP_HEX.read_text(encoding="ascii"))
        for data in outputs:
            self.assertIn(certificate, data)


class EcamWidthCertificateTests(unittest.TestCase):
    def test_linked_ecam_width_matches_its_certificate(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)

    def test_any_changed_ecam_width_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for offset in (0, 9, 23, 35, 51):
            changed = bytearray(kernel)
            changed[ECAM_WIDTH_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "ECAM physical-width check differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_ecam_width_window_counts_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["pcie_ecam_validate_physical_address"]["certified"], 52)

    def test_certificate_matches_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "width.bin"
            source = (root / "kernel/bus/pcie_ecam_width.asm").read_text(encoding="utf-8")
            flat = Path(temporary) / "width.asm"
            flat.write_text(source.replace("GLOBAL pcie_ecam_validate_physical_address", ""), encoding="utf-8")
            subprocess.run([nasm, "-f", "bin", "-I", str(root) + "/", "-o", str(output), str(flat)], check=True)
            self.assertEqual(output.read_bytes(), bytes.fromhex(ECAM_WIDTH_HEX.read_text(encoding="ascii")))


class PagingCanonicalCertificateTests(unittest.TestCase):
    def test_any_changed_canonical_check_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 7, 18, 24, 39):
            changed = bytearray(kernel)
            changed[PAGING_CANONICAL_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "canonical-address check differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_canonical_window_counts_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["paging_smp_is_canonical"]["certified"], 40)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "paging_smp.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/mm/paging_smp.asm")], check=True)
            self.assertIn(bytes.fromhex(PAGING_CANONICAL_HEX.read_text(encoding="ascii")), obj.read_bytes())


class BucketDeltaTailCertificateTests(unittest.TestCase):
    def test_both_tails_count_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        for name in ("boot_map_bucket_delta", "direct_map_install_bucket_delta"):
            self.assertGreaterEqual(regions[name]["certified"], 36)

    def test_every_changed_tail_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for start in (BOOT_BUCKET_START, DIRECT_BUCKET_START):
            for offset in range(36):
                with self.subTest(start=start, offset=offset):
                    changed = bytearray(kernel)
                    changed[start + 37 + offset] ^= 1
                    with self.assertRaisesRegex(ValueError, "bucket-delta tail differs"):
                        validate_kernel(bytes(changed), map_text)


class RangesDisjointCertificateTests(unittest.TestCase):
    def test_any_changed_disjointness_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 13, 26, 36, 44):
            changed = bytearray(kernel)
            changed[RANGES_DISJOINT_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "range-disjointness check differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_disjointness_window_counts_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["paging_space_ranges_disjoint"]["certified"], 45)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "paging_space.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/mm/paging_space.asm")], check=True)
            self.assertIn(bytes.fromhex(RANGES_DISJOINT_HEX.read_text(encoding="ascii")), obj.read_bytes())


class BucketDeltaCertificateTests(unittest.TestCase):
    def test_changed_bucket_delta_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for start, symbol in ((BOOT_BUCKET_DELTA_START, "boot_map_bucket_delta"),
                              (DIRECT_BUCKET_DELTA_START, "direct_map_install_bucket_delta")):
            for offset in (0, 45, 82):
                changed = bytearray(kernel)
                changed[start + offset] ^= 0x01
                with self.subTest(symbol=symbol, offset=offset):
                    with self.assertRaisesRegex(ValueError, f"linked {symbol}.* differs"):
                        validate_kernel(bytes(changed), map_text)

    def test_both_helpers_count_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        for symbol in ("boot_map_bucket_delta", "direct_map_install_bucket_delta"):
            self.assertGreaterEqual(regions[symbol]["certified"], 83)

    def test_certificate_occurs_in_both_assembled_sources(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        certificate = bytes.fromhex(BUCKET_DELTA_HEX.read_text(encoding="ascii"))
        with tempfile.TemporaryDirectory() as temporary:
            for source in ("kernel/mm/boot_map.asm", "kernel/mm/direct_map_install.asm"):
                obj = Path(temporary) / (Path(source).stem + ".o")
                subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                                str(root / source)], check=True)
                self.assertIn(certificate, obj.read_bytes())


class ApCanonicalCertificateTests(unittest.TestCase):
    def test_changed_ap_canonical_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 17, 30, 49):
            changed = bytearray(kernel)
            changed[AP_CANONICAL_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "AP canonical-address check differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_ap_canonical_counts_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["ap_trampoline_validate_canonical"]["certified"], 50)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "ap.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/cpu/ap_trampoline_validate.asm")], check=True)
            self.assertIn(bytes.fromhex(AP_CANONICAL_HEX.read_text(encoding="ascii")), obj.read_bytes())


class PageAccessCanonicalCertificateTests(unittest.TestCase):
    def test_changed_page_access_canonical_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 11, 28, 40, 45):
            changed = bytearray(kernel)
            changed[PAGE_ACCESS_CANONICAL_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "page-access canonical check differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_page_access_canonical_counts_as_certified(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        self.assertGreaterEqual(regions["page_access_is_canonical"]["certified"], 46)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "page_access.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/mm/page_access.asm")], check=True)
            self.assertIn(bytes.fromhex(PAGE_ACCESS_CANONICAL_HEX.read_text(encoding="ascii")), obj.read_bytes())


class Ext4ReadUsesDiskCertificateTests(unittest.TestCase):
    def test_changed_read_source_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in range(8):
            changed = bytearray(kernel)
            changed[EXT4_READ_USES_DISK_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "ext4 read-source predicate differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "ns.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/fs/ext4_namespace.asm")], check=True)
            self.assertIn(bytes.fromhex(EXT4_READ_USES_DISK_HEX.read_text(encoding="ascii")), obj.read_bytes())


class TailWrapperCertificateTests(unittest.TestCase):
    def test_every_wrapper_is_bound_and_counted(self) -> None:
        kernel, map_text = make_kernel_and_map()
        regions = {r["symbol"]: r for r in validate_kernel(kernel, map_text)["coverage"]["regions"]}
        lines = TAIL_WRAPPERS_HEX.read_text(encoding="ascii").split()
        for (name, _target, _kind), line in zip(TAIL_WRAPPERS, lines):
            self.assertGreaterEqual(regions[name]["certified"], len(line) // 2)

    def test_changed_wrapper_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        for name in ("isr_8", "isr_default", "ext4_namespace_build_lazy", "paging_smp_mutations_allowed"):
            changed = bytearray(kernel)
            changed[TAIL_WRAPPER_STARTS[name]] ^= 0x01
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, f"linked tail wrapper {name} differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_moved_target_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        target = TAIL_WRAPPER_TARGETS["isr_common"]
        moved = map_text.replace(f"{target:x} {target:x} 0 1 isr_common", f"{target + 16:x} {target + 16:x} 0 1 isr_common")
        self.assertNotEqual(moved, map_text)
        with self.assertRaisesRegex(ValueError, "does not jump to isr_common"):
            validate_kernel(kernel, moved)

    def test_certificates_occur_in_the_assembled_sources(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        sources = ("kernel/arch/x86_64/descriptors.asm", "kernel/fs/ext4_namespace.asm",
                   "kernel/cpu/ap_trampoline_resources.asm", "kernel/mm/cache_policy.asm",
                   "kernel/mm/direct_map_install.asm", "kernel/mm/page_allocator.asm",
                   "kernel/mm/paging_smp.asm", "kernel/mm/paging_space.asm")
        objects = []
        with tempfile.TemporaryDirectory() as temporary:
            for index, source in enumerate(sources):
                obj = Path(temporary) / f"{index}.o"
                subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                                str(root / source)], check=True)
                objects.append(obj.read_bytes())
        for (name, _target, _kind), line in zip(TAIL_WRAPPERS, TAIL_WRAPPERS_HEX.read_text(encoding="ascii").split()):
            with self.subTest(name=name):
                self.assertTrue(any(bytes.fromhex(line) in data for data in objects))


class ChecksumCertificateTests(unittest.TestCase):
    def test_changed_checksum_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for start, symbol in ((ACPI_CHECKSUM_START, "acpi_checksum"), (FADT_CHECKSUM_START, "fadt_checksum")):
            for offset in (0, 2, 9, 11):
                changed = bytearray(kernel)
                changed[start + offset] ^= 0x01
                with self.subTest(symbol=symbol, offset=offset):
                    with self.assertRaisesRegex(ValueError, f"linked {symbol}.* differs"):
                        validate_kernel(bytes(changed), map_text)

    def test_certificate_occurs_in_both_assembled_sources(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            for source in ("kernel/firmware/acpi.asm", "kernel/firmware/fadt.asm"):
                obj = Path(temporary) / (Path(source).stem + ".o")
                subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                                str(root / source)], check=True)
                self.assertIn(bytes.fromhex(CHECKSUM_HEX.read_text(encoding="ascii")), obj.read_bytes())


class ProcessRootReleaseCertificateTests(unittest.TestCase):
    def test_changed_release_wrapper_byte_is_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 5, 24, 31):
            changed = bytearray(kernel)
            changed[PROCESS_ROOT_RELEASE_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "process-root release"):
                    validate_kernel(bytes(changed), map_text)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "pa.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/mm/page_allocator.asm")], check=True)
            self.assertIn(bytes.fromhex(PROCESS_ROOT_RELEASE_HEX.read_text(encoding="ascii")), obj.read_bytes())


class Ext4DirectoryUsesDiskCertificateTests(unittest.TestCase):
    def test_changed_directory_predicate_bytes_are_rejected(self) -> None:
        kernel, map_text = make_kernel_and_map()
        validate_kernel(kernel, map_text)
        for offset in (0, 9, 16, 22, 31):
            changed = bytearray(kernel)
            changed[EXT4_DIRECTORY_USES_DISK_START + offset] ^= 0x01
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "directory read-source predicate differs"):
                    validate_kernel(bytes(changed), map_text)

    def test_certificate_occurs_in_the_assembled_source(self) -> None:
        import shutil
        import subprocess
        nasm = shutil.which("nasm")
        if nasm is None:
            self.skipTest("nasm is not installed")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "ns.o"
            subprocess.run([nasm, "-f", "elf64", "-I", str(root) + "/", "-o", str(obj),
                            str(root / "kernel/fs/ext4_namespace.asm")], check=True)
            self.assertIn(bytes.fromhex(EXT4_DIRECTORY_USES_DISK_HEX.read_text(encoding="ascii")), obj.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
