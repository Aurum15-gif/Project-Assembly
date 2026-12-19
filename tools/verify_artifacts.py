#!/usr/bin/env python3
"""Validate generated UEFI PE and flat-kernel artifacts after a native build."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import struct

from check_relocations import RelocationAuditError, audit_elf

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"
EXT4_VALIDATOR_HEX = ROOT / "formal" / "ProjectAssembly" / "Ext4Validator.hex"
EXT4_VALIDATOR_CALLER_HEX = ROOT / "formal" / "ProjectAssembly" / "Ext4ValidatorCaller.hex"
BOOT_SECTION_HEX = ROOT / "formal" / "ProjectAssembly" / "BootSection.hex"
BOOT_RANGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootRange.hex"
BOOT_RANGE_GUARD_HEX = ROOT / "formal" / "ProjectAssembly" / "BootRangeGuard.hex"
BOOT_RANGE_STACK_HEX = ROOT / "formal" / "ProjectAssembly" / "BootRangeStack.hex"
BOOT_CONTEXT_INIT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootContextInit.hex"
BOOT_OVERLAP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootOverlap.hex"
BOOT_OVERLAP_CALLS_HEX = ROOT / "formal" / "ProjectAssembly" / "BootOverlapCalls.hex"
BOOT_PLANNER_ENTRY_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerEntry.hex"
BOOT_PLANNER_PREFLIGHT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerPreflight.hex"
BOOT_PLANNER_OVERLAP_REST_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerOverlapRest.hex"
BOOT_PLANNER_RAW_MAP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerRawMap.hex"
BOOT_PLANNER_RAW_OVERLAP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerRawOverlap.hex"
BOOT_PLANNER_DESCRIPTOR_ARRAY_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerDescriptorArray.hex"
BOOT_PLANNER_DESCRIPTOR_OVERLAP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerDescriptorOverlap.hex"
BOOT_PLANNER_PAGING_VALIDATION_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerPagingValidation.hex"
BOOT_PLANNER_CACHE_IMAGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerCacheImage.hex"
BOOT_PLANNER_OUTPUT_INIT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerOutputInit.hex"
BOOT_PLANNER_SECTION_CALLS_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerSectionCalls.hex"
BOOT_PLANNER_BOOTINFO_PAGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerBootInfoPage.hex"
BOOT_PLANNER_RAW_MAP_PAGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerRawMapPage.hex"
BOOT_PLANNER_AP_PAGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerApPage.hex"
BOOT_PLANNER_ACPI_LOOP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerAcpiLoop.hex"
BOOT_PLANNER_FRAMEBUFFER_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerFramebuffer.hex"
BOOT_PLANNER_SEAL_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerSeal.hex"
BOOT_PLANNER_RETURN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootPlannerReturn.hex"
BOOT_DESCRIPTOR_PREFLIGHT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootDescriptorPreflight.hex"
BOOT_DESCRIPTOR_SCAN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootDescriptorScan.hex"
BOOT_CACHE_WRAPPER_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheWrapper.hex"
BOOT_CACHE_RANGE_PREFLIGHT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheRangePreflight.hex"
BOOT_CACHE_CR0_WIDTH_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCr0Width.hex"
BOOT_CACHE_PAT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCachePat.hex"
BOOT_CACHE_MTRR_CAPABILITY_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheMtrrCapability.hex"
BOOT_CACHE_ARRAY_STORAGE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheArrayStorage.hex"
BOOT_CACHE_FIXED_SCAN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheFixedScan.hex"
BOOT_CACHE_VARIABLE_SCAN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheVariableScan.hex"
BOOT_CACHE_SEGMENT_LOOP_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheSegmentLoop.hex"
BOOT_CACHE_RANGE_RETURN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheRangeReturn.hex"
BOOT_CACHE_UC_PREFLIGHT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheUcPreflight.hex"
BOOT_CACHE_UC_ENDPOINTS_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheUcEndpoints.hex"
BOOT_CACHE_UC_PAT_RETURN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheUcPatReturn.hex"
BOOT_CACHE_SEGMENT_ENTRY_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheSegmentEntry.hex"
BOOT_CACHE_FIXED_SELECTION_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheFixedSelection.hex"
BOOT_CACHE_VARIABLE_SELECTION_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheVariableSelection.hex"
BOOT_CACHE_OVERLAP_RESOLVE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheOverlapResolve.hex"
BOOT_CACHE_BOUNDARY_UPDATE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheBoundaryUpdate.hex"
BOOT_CACHE_SEGMENT_RETURN_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheSegmentReturn.hex"
BOOT_CACHE_CAPTURE_ENTRY_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureEntry.hex"
BOOT_CACHE_CAPTURE_GUARDS_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureGuards.hex"
BOOT_CACHE_CAPTURE_EXTENTS_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureExtents.hex"
BOOT_CACHE_CAPTURE_CPU_PAGING_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureCpuPaging.hex"
BOOT_CACHE_CAPTURE_CR0_INIT_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureCr0Init.hex"
BOOT_CACHE_CAPTURE_VARIABLE_READ_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureVariableRead.hex"
BOOT_CACHE_CAPTURE_VARIABLE_NORMALIZE_HEX = ROOT / "formal" / "ProjectAssembly" / "BootCacheCaptureVariableNormalize.hex"
ELF_STACK_AT_BASE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfStackAtBase.hex"
ELF_DYNAMIC_AT_BASE_ZERO_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfDynamicAtBaseZero.hex"
ELF_BACKING_FAILURE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfBackingFailure.hex"
ELF_BACKING_RESERVED_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfBackingReserved.hex"
ELF_RELATIVE_RELOCATION_COMPARE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfRelativeRelocationCompare.hex"
ELF_RELATIVE_RELOCATION_STORE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfRelativeRelocationStore.hex"
ELF_INTERPRETER_BASE_PUBLISH_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfInterpreterBasePublish.hex"
ELF_INTERPRETER_ENTRY_STORE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfInterpreterEntryStore.hex"
LINUX_TASK_IDENTITY_RECORD_HEX = ROOT / "formal" / "ProjectAssembly" / "LinuxTaskIdentityRecord.hex"
LINUX_TASK_IDENTITY_BASE_HEX = ROOT / "formal" / "ProjectAssembly" / "LinuxTaskIdentityBase.hex"
LINUX_TASK_IDENTITY_READ_HEX = ROOT / "formal" / "ProjectAssembly" / "LinuxTaskIdentityRead.hex"
ELF_INTERPRETER_PATH_COPY_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfInterpreterPathCopy.hex"
ELF_INTERPRETER_PAIR_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfInterpreterPair.hex"
ECAM_WIDTH_HEX = ROOT / "formal" / "ProjectAssembly" / "EcamWidth.hex"
BUCKET_DELTA_TAIL_HEX = ROOT / "formal" / "ProjectAssembly" / "BucketDeltaTail.hex"
PAGING_CANONICAL_HEX = ROOT / "formal" / "ProjectAssembly" / "PagingCanonical.hex"
RANGES_DISJOINT_HEX = ROOT / "formal" / "ProjectAssembly" / "RangesDisjoint.hex"
BUCKET_DELTA_HEX = ROOT / "formal" / "ProjectAssembly" / "BucketDelta.hex"
AP_CANONICAL_HEX = ROOT / "formal" / "ProjectAssembly" / "ApCanonical.hex"
PAGE_ACCESS_CANONICAL_HEX = ROOT / "formal" / "ProjectAssembly" / "PageAccessCanonical.hex"
EXT4_READ_USES_DISK_HEX = ROOT / "formal" / "ProjectAssembly" / "Ext4ReadUsesDisk.hex"
TAIL_WRAPPERS_HEX = ROOT / "formal" / "ProjectAssembly" / "TailWrappers.hex"
CHECKSUM_HEX = ROOT / "formal" / "ProjectAssembly" / "Checksum.hex"
EXT4_DIRECTORY_USES_DISK_HEX = ROOT / "formal" / "ProjectAssembly" / "Ext4DirectoryUsesDisk.hex"
PROCESS_ROOT_RELEASE_HEX = ROOT / "formal" / "ProjectAssembly" / "ProcessRootRelease.hex"
# Wrapper symbol, jump-target symbol and jump form, in TailWrappers.lean order.
TAIL_WRAPPERS = (
    ("isr_0", "isr_common", "rel32"),
    ("isr_1", "isr_common", "rel32"),
    ("isr_2", "isr_common", "rel32"),
    ("isr_3", "isr_common", "rel32"),
    ("isr_4", "isr_common", "rel32"),
    ("isr_5", "isr_common", "rel32"),
    ("isr_6", "isr_common", "rel32"),
    ("isr_7", "isr_common", "rel32"),
    ("isr_8", "isr_common", "rel32"),
    ("isr_9", "isr_common", "rel32"),
    ("isr_10", "isr_common", "rel32"),
    ("isr_11", "isr_common", "rel32"),
    ("isr_12", "isr_common", "rel32"),
    ("isr_13", "isr_common", "rel32"),
    ("isr_14", "isr_common", "rel32"),
    ("isr_15", "isr_common", "rel32"),
    ("isr_16", "isr_common", "rel32"),
    ("isr_17", "isr_common", "rel32"),
    ("isr_18", "isr_common", "rel32"),
    ("isr_19", "isr_common", "rel32"),
    ("isr_20", "isr_common", "rel32"),
    ("isr_21", "isr_common", "rel32"),
    ("isr_22", "isr_common", "rel32"),
    ("isr_23", "isr_common", "rel32"),
    ("isr_24", "isr_common", "rel32"),
    ("isr_25", "isr_common", "rel32"),
    ("isr_26", "isr_common", "rel32"),
    ("isr_27", "isr_common", "rel32"),
    ("isr_28", "isr_common", "rel32"),
    ("isr_29", "isr_common", "rel32"),
    ("isr_30", "isr_common", "rel32"),
    ("isr_31", "isr_common", "rel32"),
    ("isr_tlb_ipi", "isr_common", "rel32"),
    ("isr_user_syscall", "isr_common", "rel32"),
    ("isr_default", "isr_common", "rel32"),
    ("isr_timer_irq32", "isr_timer_irq_common", "rel8"),
    ("ap_trampoline_resources_map", "ap_trampoline_resources_map_entry", "rel8"),
    ("ap_trampoline_resources_map_recover", "ap_trampoline_resources_map_entry", "rel8"),
    ("ap_trampoline_resources_ledger_recover", "ap_trampoline_resources_map_entry", "rel8"),
    ("ap_trampoline_resources_map_rollback_recover", "ap_trampoline_resources_map_entry", "rel8"),
    ("ext4_namespace_build", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_lazy", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_sparse", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_lazy_directories", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_deferred_directories", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_metadata", "ext4_namespace_build_impl", "rel8"),
    ("ext4_namespace_build_sparse_metadata", "ext4_namespace_build_impl", "rel8"),
    ("ext4_discover_regular_row", "ext4_discover_row_impl", "rel8"),
    ("ext4_discover_directory_row", "ext4_discover_row_impl", "rel8"),
    ("ext4_reclaim_regular_rows", "ext4_reclaim_metadata_rows", "rel8"),
    ("cache_policy_range_is_mtrr_uc", "cache_policy_range_type_common", "rel8"),
    ("direct_map_install_preflight", "direct_map_install_preflight_impl", "rel8"),
    ("direct_map_install_preflight_locked", "direct_map_install_preflight_impl", "rel8"),
    ("page_allocator_mapping_resolve_direct_alias_one", "page_allocator_mapping_resolve_direct_alias", "rel32"),
    ("paging_smp_mutations_allowed", "paging_smp_reclamation_allowed", "rel32"),
    ("paging_guard_validate_registry", "paging_guard_registry_validate_internal", "rel32"),
    ("ext4_namespace_build_demand_metadata", "ext4_namespace_build_impl", "fall"),
    ("ext4_discover_symlink_row", "ext4_discover_row_impl", "fall"),
)
ELF_INTERPRETER_REBASE_HEX = ROOT / "formal" / "ProjectAssembly" / "ElfInterpreterPlacement.hex"
MAX_KERNEL_BYTES = 4 * 1024 * 1024
PAGE_SIZE = 4096
KERNEL_MAGIC = 0x314E52454B534150


def fail(message: str) -> None:
    raise ValueError(message)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def validate_pe(pe: bytes) -> dict[str, int]:
    """Check AMD64 PE32+ EFI metadata, section bounds, and executable entry."""
    if len(pe) < 0x100 or pe[:2] != b"MZ":
        fail("bootloader is not a valid DOS/PE image")
    pe_offset = _u32(pe, 0x3C)
    if pe_offset < 0x40 or pe_offset + 24 > len(pe) or pe[pe_offset:pe_offset + 4] != b"PE\0\0":
        fail("PE signature or COFF header is missing")

    machine = _u16(pe, pe_offset + 4)
    section_count = _u16(pe, pe_offset + 6)
    optional_size = _u16(pe, pe_offset + 20)
    optional_offset = pe_offset + 24
    section_table = optional_offset + optional_size
    if machine != 0x8664:
        fail(f"unexpected PE machine type 0x{machine:04X}; expected AMD64")
    if section_count == 0:
        fail("PE image has no sections")
    if optional_size < 112 or section_table + section_count * 40 > len(pe):
        fail("PE optional header or section table is truncated")
    if _u16(pe, optional_offset) != 0x20B:
        fail("unexpected optional-header magic; expected PE32+")

    entry_rva = _u32(pe, optional_offset + 16)
    section_alignment = _u32(pe, optional_offset + 32)
    file_alignment = _u32(pe, optional_offset + 36)
    size_of_image = _u32(pe, optional_offset + 56)
    size_of_headers = _u32(pe, optional_offset + 60)
    subsystem = _u16(pe, optional_offset + 68)
    if subsystem != 10:
        fail(f"unexpected PE subsystem {subsystem}; expected EFI application (10)")
    for value, label in ((section_alignment, "section"), (file_alignment, "file")):
        if value == 0 or value & (value - 1):
            fail(f"PE {label} alignment is not a nonzero power of two")
    if size_of_headers < section_table + section_count * 40 or size_of_headers > len(pe):
        fail("PE SizeOfHeaders does not contain the complete header/section table")
    if entry_rva == 0:
        fail("PE entry point RVA is zero")

    virtual_ranges: list[tuple[int, int, str]] = []
    raw_ranges: list[tuple[int, int, str]] = []
    entry_is_executable = False
    max_virtual_end = size_of_headers
    for index in range(section_count):
        offset = section_table + index * 40
        name = pe[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", pe, offset + 8)
        characteristics = _u32(pe, offset + 36)
        if virtual_address % section_alignment:
            fail(f"PE section {name!r} has a misaligned virtual address")
        if raw_size:
            if raw_pointer % file_alignment or raw_size % file_alignment:
                fail(f"PE section {name!r} has misaligned raw data")
            if raw_pointer < size_of_headers or raw_pointer + raw_size > len(pe):
                fail(f"PE section {name!r} raw data extends outside the file")
            raw_ranges.append((raw_pointer, raw_pointer + raw_size, name))
        extent = max(virtual_size, raw_size)
        if extent:
            virtual_ranges.append((virtual_address, virtual_address + extent, name))
            max_virtual_end = max(max_virtual_end, virtual_address + extent)
        if virtual_address <= entry_rva < virtual_address + max(virtual_size, raw_size):
            entry_is_executable = bool(characteristics & 0x20000000)

    for ranges, label in ((virtual_ranges, "virtual"), (raw_ranges, "raw")):
        ordered = sorted(ranges)
        for previous, current in zip(ordered, ordered[1:]):
            if current[0] < previous[1]:
                fail(f"PE {label} sections overlap: {previous[2]} and {current[2]}")
    if not entry_is_executable:
        fail("PE entry point is not inside an executable section")
    if size_of_image < _align_up(max_virtual_end, section_alignment):
        fail("PE SizeOfImage is smaller than its section layout")

    return {
        "size": len(pe),
        "entry_rva": entry_rva,
        "section_count": section_count,
        "size_of_image": size_of_image,
    }


def _map_value(map_text: str, symbol: str) -> int:
    pattern = re.compile(
        rf"(?m)^\s*([0-9A-Fa-f]+)\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+\d+\s+{re.escape(symbol)}(?=\s|$)"
    )
    matches = pattern.findall(map_text)
    if not matches:
        fail(f"linker map is missing symbol {symbol}")
    if len(matches) != 1:
        fail(f"linker map has ambiguous symbol {symbol}")
    return int(matches[0], 16)


def _compare_linked_window(
    kernel: bytes, start: int, expected: bytes,
    relocations: tuple[tuple[int, int], ...] | list[tuple[int, int]],
    label: str,
) -> None:
    """Compare certified opcodes/operands while resolving linker relocations separately.

    Every masked field must have an independent symbol-target check in the
    caller. This keeps instruction bytes exact without baking link-layout
    dependent RIP-relative displacements into the Lean encoding certificate.
    """
    actual = bytearray(kernel[start:start + len(expected)])
    if len(actual) != len(expected):
        fail(f"{label} certificate window is truncated")
    normalized = bytearray(expected)
    for offset, width in relocations:
        if offset < 0 or width <= 0 or offset + width > len(expected):
            fail(f"{label} has an invalid relocation mask")
        actual[offset:offset + width] = normalized[offset:offset + width]
    if actual != normalized:
        fail(f"{label} differs from its Lean instruction certificate")


class CertifiedWindowRecorder(bytes):
    """Kernel bytes that remember every offset a certificate check reads.

    Only the linked-certificate validators receive this view, so the recorded
    offsets are exactly the kernel bytes compared against Lean certificates
    (including masked relocation fields that callers check separately).
    """

    def __new__(cls, data: bytes):
        view = super().__new__(cls, data)
        view.read_ranges = []
        return view

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(len(self))
            if step == 1 and stop > start:
                self.read_ranges.append((start, stop))
        elif isinstance(key, int):
            index = key + len(self) if key < 0 else key
            if 0 <= index < len(self):
                self.read_ranges.append((index, index + 1))
        return super().__getitem__(key)


def merge_ranges(ranges) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for start, end in sorted(ranges):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


_SYMBOL_LINE = re.compile(
    r"(?m)^\s*([0-9A-Fa-f]+)\s+[0-9A-Fa-f]+\s+0\s+\d+\s+([A-Za-z_][A-Za-z0-9_]*)\s*$"
)


def text_symbol_regions(map_text: str, text_start: int, text_end: int) -> list[tuple[str, int, int]]:
    """Split .text at top-level symbols; NASM local labels (parent.local) stay inside."""
    starts: dict[int, str] = {}
    for address, name in _SYMBOL_LINE.findall(map_text):
        value = int(address, 16)
        if text_start <= value < text_end:
            starts.setdefault(value, name)
    ordered = sorted(starts.items())
    if not ordered or ordered[0][0] != text_start:
        ordered.insert(0, (text_start, "<.text start>"))
    regions = []
    for index, (start, name) in enumerate(ordered):
        end = ordered[index + 1][0] if index + 1 < len(ordered) else text_end
        regions.append((name, start, end))
    return regions


def certificate_coverage(
    ranges, map_text: str, text_start: int, text_end: int,
) -> dict:
    covered = [
        (max(start, text_start), min(end, text_end))
        for start, end in merge_ranges(ranges)
        if end > text_start and start < text_end
    ]
    regions = []
    for name, start, end in text_symbol_regions(map_text, text_start, text_end):
        certified = sum(
            max(0, min(end, high) - max(start, low)) for low, high in covered
        )
        regions.append({"symbol": name, "start": start, "size": end - start, "certified": certified})
    total = text_end - text_start
    certified_total = sum(high - low for low, high in covered)
    return {
        "text_bytes": total,
        "certified_bytes": certified_total,
        "regions": regions,
    }


def format_coverage(report: dict) -> str:
    regions = report["regions"]
    touched = sum(1 for region in regions if region["certified"])
    complete = sum(1 for region in regions if region["size"] and region["certified"] == region["size"])
    total = report["text_bytes"]
    lines = [
        "Kernel .text bytes bound to Lean certificates: "
        f"{report['certified_bytes']} of {total} "
        f"({100.0 * report['certified_bytes'] / total if total else 0.0:.2f}%).",
        f"Symbols with any certified bytes: {touched} of {len(regions)}; fully certified: {complete}.",
        "This is an upper bound on verified code: a certified window has an",
        "encoding certificate, not necessarily a complete refinement proof.",
        "",
        f"{'symbol':<56} {'start':>8} {'size':>7} {'cert':>7}",
    ]
    for region in regions:
        lines.append(
            f"{region['symbol']:<56} {region['start']:8X} {region['size']:7d} {region['certified']:7d}"
        )
    return "\n".join(lines) + "\n"


def validate_ext4_validator(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the validator actually shipped in the ESP to Lean's encoding certificate."""
    start = _map_value(map_text, "ext4_validate_directory")
    impl = _map_value(map_text, "ext4_validate_directory_impl")
    end = _map_value(map_text, "ext4_directory_stream_lookup")
    if not text_start <= start == impl < end <= text_end:
        fail("invalid ext4 validator symbol range in .text")
    expected = bytes.fromhex(EXT4_VALIDATOR_HEX.read_text(encoding="ascii"))
    if end - start != len(expected) or kernel[start:end] != expected:
        fail("linked ext4 validator differs from its Lean encoding certificate")



def validate_ext4_validator_caller(
    kernel: bytes, map_text: str, text_start: int, text_end: int,
) -> None:
    """Bind both production caller frames and call sites to Lean's certificate."""
    # The starts are fixed instruction offsets within the containing function.
    # Avoid NASM non-local labels in the middle of functions: they would change
    # the scope of existing local labels.
    original_frame = _map_value(map_text, "ext4_original_directory_lookup")
    original_setup = original_frame + 0x57
    stream_frame = _map_value(map_text, "ext4_directory_stream_lookup")
    stream_setup = stream_frame + 0x103
    windows = (
        ("original lookup frame", original_frame, 13),
        ("original lookup stream setup", original_setup, 73),
        ("stream lookup frame", stream_frame, 13),
        ("stream lookup validator setup", stream_setup, 23),
    )
    expected = bytes.fromhex(EXT4_VALIDATOR_CALLER_HEX.read_text(encoding="ascii"))
    if len(expected) != sum(length for _, _, length in windows):
        fail("Lean validator-caller certificate has an unexpected length")
    cursor = 0
    resolved: list[tuple[str, int, int]] = []
    for label, start, length in windows:
        end = start + length
        if not text_start <= start < end <= text_end:
            fail(f"invalid linked validator-caller range: {label}")
        actual_window = kernel[start:end]
        expected_window = expected[cursor:cursor + length]
        if label == "original lookup stream setup":
            # The RIP-relative LEA displacement is a link-layout relocation.
            # Its opcode remains certified byte-for-byte and the resolved
            # effective address is checked against ext4_range_scratch below.
            actual_compare = bytearray(actual_window)
            expected_compare = bytearray(expected_window)
            actual_compare[47:51] = expected_compare[47:51]
            if actual_compare != expected_compare:
                fail(f"linked validator caller {label} differs from its Lean certificate")
        elif actual_window != expected_window:
            fail(f"linked validator caller {label} differs from its Lean certificate")
        resolved.append((label, start, end))
        cursor += length

    original_setup = resolved[1]
    stream_setup = resolved[3]
    stream_entry = stream_frame
    validator_entry = _map_value(map_text, "ext4_validate_directory_impl")

    def require_call_target(end: int, target: int, label: str) -> None:
        call = end - 5
        if kernel[call] != 0xE8:
            fail(f"{label} does not end in a near CALL")
        displacement = struct.unpack_from("<i", kernel, call + 1)[0]
        if call + 5 + displacement != target:
            fail(f"{label} CALL target disagrees with the linked symbol")

    require_call_target(original_setup[2], stream_entry, "original-directory caller")
    require_call_target(stream_setup[2], validator_entry, "stream validator caller")

    bss_start = _map_value(map_text, "__bss_start")
    bss_end = _map_value(map_text, "__bss_end")
    data_start = _map_value(map_text, "__kernel_data_start")
    memory_end = _map_value(map_text, "__kernel_memory_end")
    scratch = _map_value(map_text, "ext4_range_scratch")
    scratch_end = _map_value(map_text, "ext4_range_scratch_end")
    if not data_start <= bss_start <= scratch or scratch % PAGE_SIZE:
        fail("ext4 validator scratch is not page aligned inside kernel BSS")
    if scratch_end - scratch != PAGE_SIZE:
        fail("ext4 validator scratch page is not exactly one page")
    if scratch_end > bss_end or bss_end > memory_end:
        fail("ext4 validator scratch page extends outside kernel BSS/image")

    # The LEA in the original caller must resolve to that exact BSS page.
    lea = original_setup[1] + 44
    if kernel[lea:lea + 3] != b"\x48\x8d\x05":
        fail("original-directory caller lost the RIP-relative scratch LEA")
    displacement = struct.unpack_from("<i", kernel, lea + 3)[0]
    if lea + 7 + displacement != scratch:
        fail("original-directory caller scratch LEA disagrees with ext4_range_scratch")

def validate_boot_section(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Check the linked kernel-data call and section-rounding proof windows."""
    section = _map_value(map_text, "boot_map_emit_kernel_section")
    plan = _map_value(map_text, "boot_map_plan_build")
    rounded = section + 0x26
    setup = plan + 0x7cb
    expected = bytes.fromhex(BOOT_SECTION_HEX.read_text(encoding="ascii"))
    if len(expected) != 66:
        fail("boot-section certificate must contain 66 bytes")
    if not text_start <= rounded < rounded + 33 <= text_end:
        fail("boot-section certificate window lies outside .text")
    if kernel[rounded:rounded + 33] != expected[:33]:
        fail("linked boot-section instructions differ from their Lean certificate")
    if not text_start <= setup < setup + 33 <= text_end:
        fail("boot-section certificate window lies outside .text")
    _compare_linked_window(
        kernel, setup, expected[33:], ((3, 4), (10, 4), (29, 4)),
        "linked boot-section setup",
    )

    # Decode signed RIP-relative displacements from the certified CALL setup.
    data = _map_value(map_text, "__kernel_data_start")
    memory_end = _map_value(map_text, "__kernel_memory_end")
    for pos, end, target in ((setup + 3, setup + 7, data),
                             (setup + 10, setup + 14, memory_end),
                             (setup + 29, setup + 33, section)):
        if end + struct.unpack_from("<i", kernel, pos)[0] != target:
            fail("boot-section certificate destination disagrees with linker symbol")
    if not data < memory_end:
        fail("boot-section data range is empty or reversed")


def validate_boot_range(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the section's final CALL and range-publication tail to Lean."""
    emit = _map_value(map_text, "boot_map_emit_range")
    section = _map_value(map_text, "boot_map_emit_kernel_section")
    tail = emit + 0x108
    setup = section + 0x7c
    expected = bytes.fromhex(BOOT_RANGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 132:
        fail("boot-range certificate must contain 132 bytes")
    for start, encoded in ((tail, expected[:109]), (setup, expected[109:])):
        end = start + len(encoded)
        if not text_start <= start < end <= text_end:
            fail("boot-range certificate window lies outside .text")
        if kernel[start:end] != encoded:
            fail("linked boot-range instructions differ from their Lean certificate")
    if setup + 23 + struct.unpack_from("<i", kernel, setup + 19)[0] != emit:
        fail("boot-range CALL destination disagrees with linker symbol")



def validate_boot_range_guard(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Check the entry-to-cache-valid range guards and early rejection."""
    emit = _map_value(map_text, "boot_map_emit_range")
    expected = bytes.fromhex(BOOT_RANGE_GUARD_HEX.read_text(encoding="ascii"))
    if len(expected) != 270:
        fail("boot-range guard certificate must contain 270 bytes")
    for start, encoded in ((emit, expected[:264]), (emit + 0x184, expected[264:])):
        end = start + len(encoded)
        if not text_start <= start < end <= text_end:
            fail("boot-range guard certificate window lies outside .text")
        if kernel[start:end] != encoded:
            fail("linked boot-range guard instructions differ from their Lean certificate")



def validate_boot_range_stack(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Check the exact six-register frame and shared return instructions."""
    emit = _map_value(map_text, "boot_map_emit_range")
    expected = bytes.fromhex(BOOT_RANGE_STACK_HEX.read_text(encoding="ascii"))
    if len(expected) != 29:
        fail("boot-range stack certificate must contain 29 bytes")
    for start, encoded in ((emit + 0x16, expected[:14]), (emit + 0x175, expected[14:])):
        end = start + len(encoded)
        if not text_start <= start < end <= text_end:
            fail("boot-range stack certificate window lies outside .text")
        if kernel[start:end] != encoded:
            fail("linked boot-range stack instructions differ from their Lean certificate")



def validate_boot_allocations(map_text: str, bss_start: int, bss_end: int) -> None:
    """Check the linked allocation facts used by BootAllocation.Layout."""
    if (not 0 < bss_start < bss_end
            or _map_value(map_text, "__bss_start") != bss_start
            or _map_value(map_text, "__bss_end") != bss_end):
        fail("boot allocation BSS bounds disagree with the linked section")
    allocations = (
        ("boot_map_plan_info_record", "boot_map_plan_info_record_end", 88),
        ("boot_map_context_record", "boot_map_context_record_end", 120),
        ("boot_map_ranges", "boot_map_ranges_end", 520 * 24),
        ("kernel_stack_bottom", "kernel_stack_top", 16384),
    )
    previous_end = bss_start
    for start_name, end_name, size in allocations:
        start = _map_value(map_text, start_name)
        end = _map_value(map_text, end_name)
        if start % 16 or end - start != size:
            fail(f"boot allocation {start_name} has incorrect alignment or extent")
        if not bss_start <= start < end <= bss_end:
            fail(f"boot allocation {start_name} lies outside BSS")
        if start < previous_end:
            fail(f"boot allocation {start_name} overlaps or precedes the previous allocation")
        previous_end = end



def validate_boot_context_init(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the startup output pointers, capacity, flags and planner CALL."""
    start = _map_value(map_text, "kernel_entry") + 0xB9E
    expected = bytes.fromhex(BOOT_CONTEXT_INIT_HEX.read_text(encoding="ascii"))
    if len(expected) != 60 or not text_start <= start < start + 60 <= text_end:
        fail("boot-context initialization certificate window is invalid")
    _compare_linked_window(
        kernel, start, expected,
        ((3, 4), (10, 4), (17, 4), (24, 4), (30, 4), (40, 4), (51, 4), (56, 4)),
        "linked boot-context initialization",
    )
    context = _map_value(map_text, "boot_map_context_record")
    plan = _map_value(map_text, "boot_map_plan_info_record")
    array = _map_value(map_text, "boot_map_ranges")
    planner = _map_value(map_text, "boot_map_plan_build")
    # Each tuple contains the displacement position, next RIP and target.
    for offset, end, target in (
        (3, 7, plan), (10, 14, context + 72),
        (17, 21, array), (24, 28, context + 96),
        (30, 38, context + 104), (40, 48, context + 108),
        (51, 55, context), (56, 60, planner),
    ):
        if start + end + struct.unpack_from("<i", kernel, start + offset)[0] != target:
            fail("boot-context initialization destination disagrees with linker symbol (certificate relocation)")



def validate_boot_overlap(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the complete planner range-overlap helper."""
    start = _map_value(map_text, "boot_map_ranges_overlap")
    expected = bytes.fromhex(BOOT_OVERLAP_HEX.read_text(encoding="ascii"))
    if len(expected) != 41 or not text_start <= start < start + 41 <= text_end:
        fail("boot-overlap certificate window is invalid")
    if kernel[start:start + 41] != expected:
        fail("linked boot-overlap helper differs from its Lean certificate")


def validate_direct_map_overlap(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """direct_map_install_ranges_overlap is byte-identical to the certified
    boot_map_ranges_overlap; BootOverlap.Linked holds at either entry."""
    start = _map_value(map_text, "direct_map_install_ranges_overlap")
    expected = bytes.fromhex(BOOT_OVERLAP_HEX.read_text(encoding="ascii"))
    if len(expected) != 41 or not text_start <= start < start + 41 <= text_end:
        fail("direct-map overlap certificate window is invalid")
    if kernel[start:start + 41] != expected:
        fail("linked direct-map overlap helper differs from its Lean certificate")



def validate_boot_planner_entry(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify planner entry guards, frame setup, context loads and local store."""
    planner = _map_value(map_text, "boot_map_plan_build")
    context_reject = _map_value(map_text, "boot_map_plan_build.plan_context")
    early_reject = _map_value(map_text, "boot_map_plan_build.plan_input_ret")
    start = planner
    expected = bytes.fromhex(BOOT_PLANNER_ENTRY_HEX.read_text(encoding="ascii"))
    if len(expected) != 120 or not text_start <= start < start + 120 <= text_end:
        fail("boot-planner entry certificate window is invalid")
    if kernel[start:start + 120] != expected:
        fail("linked boot-planner entry differs from its certificate")

    branches = (
        (3, b"\x0f\x84", early_reject),
        (16, b"\x0f\x85", early_reject),
        (45, b"\x0f\x85", context_reject),
        (56, b"\x0f\x85", context_reject),
        (84, b"\x0f\x84", context_reject),
        (96, b"\x0f\x85", context_reject),
        (109, b"\x0f\x82", context_reject),
    )
    for offset, opcode, target in branches:
        if kernel[start + offset:start + offset + 2] != opcode:
            fail("boot-planner entry branch opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if start + offset + 6 + displacement != target:
            fail("boot-planner entry branch target disagrees with linker map")
        if not text_start <= target < text_end:
            fail("boot-planner entry rejection target is outside .text")


def validate_boot_planner_preflight(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the planner's input-pointer and output-range preflight."""
    planner = _map_value(map_text, "boot_map_plan_build")
    context_reject = _map_value(map_text, "boot_map_plan_build.plan_context")
    capacity_reject = _map_value(map_text, "boot_map_plan_build.plan_capacity")
    overflow_reject = _map_value(map_text, "boot_map_plan_build.plan_overflow")
    start = planner + 0x78
    expected = bytes.fromhex(BOOT_PLANNER_PREFLIGHT_HEX.read_text(encoding="ascii"))
    if len(expected) != 204 or not text_start <= start < start + 204 <= text_end:
        fail("boot-planner preflight certificate window is invalid")
    if kernel[start:start + 204] != expected:
        fail("linked boot-planner preflight differs from its certificate")

    branches = (
        (3, b"\x0f\x84", context_reject),
        (12, b"\x0f\x84", context_reject),
        (21, b"\x0f\x84", context_reject),
        (30, b"\x0f\x84", context_reject),
        (43, b"\x0f\x85", context_reject),
        (56, b"\x0f\x85", context_reject),
        (69, b"\x0f\x85", context_reject),
        (82, b"\x0f\x85", context_reject),
        (97, b"\x0f\x82", context_reject),
        (110, b"\x0f\x82", context_reject),
        (125, b"\x0f\x82", context_reject),
        (138, b"\x0f\x82", context_reject),
        (151, b"\x0f\x84", context_reject),
        (163, b"\x0f\x85", context_reject),
        (176, b"\x0f\x82", capacity_reject),
        (189, b"\x0f\x80", overflow_reject),
        (198, b"\x0f\x82", overflow_reject),
    )
    for offset, opcode, target in branches:
        if kernel[start + offset:start + offset + 2] != opcode:
            fail("boot-planner preflight branch opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if start + offset + 6 + displacement != target:
            fail("boot-planner preflight branch target disagrees with linker map")
        if not text_start <= target < text_end:
            fail("boot-planner preflight rejection target is outside .text")



def validate_boot_planner_overlap_rest(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the planner's remaining eight calls to the overlap helper."""
    planner = _map_value(map_text, "boot_map_plan_build")
    helper = _map_value(map_text, "boot_map_ranges_overlap")
    reject = _map_value(map_text, "boot_map_plan_build.plan_context")
    start = planner + 0x1AD
    expected = bytes.fromhex(BOOT_PLANNER_OVERLAP_REST_HEX.read_text(encoding="ascii"))
    if len(expected) != 259 or not text_start <= start < start + 259 <= text_end:
        fail("remaining planner overlap certificate window is invalid")
    if kernel[start:start + 259] != expected:
        fail("linked remaining planner overlap calls differ from their certificate")

    calls = (18, 49, 80, 111, 147, 180, 213, 246)
    for offset in calls:
        if kernel[start + offset] != 0xE8:
            fail("remaining planner overlap CALL opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + 1)[0]
        target = start + offset + 5 + displacement
        if target != helper:
            fail("remaining planner overlap CALL target disagrees with linker map")
        if not text_start <= target < text_end:
            fail("remaining planner overlap helper target is outside .text")

    branches = (25, 56, 87, 118, 154, 187, 220, 253)
    for offset in branches:
        if kernel[start + offset:start + offset + 2] != b"\x0f\x85":
            fail("remaining planner overlap rejection branch opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + 2)[0]
        target = start + offset + 6 + displacement
        if target != reject:
            fail("remaining planner overlap branch target disagrees with linker map")
        if not text_start <= target < text_end:
            fail("remaining planner overlap rejection target is outside .text")



def validate_boot_planner_raw_map(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the BootInfo and raw UEFI map descriptor validation slice."""
    planner = _map_value(map_text, "boot_map_plan_build")
    input_reject = _map_value(map_text, "boot_map_plan_build.plan_input")
    descriptor_reject = _map_value(map_text, "boot_map_plan_build.plan_descriptor")
    overflow_reject = _map_value(map_text, "boot_map_plan_build.plan_overflow")
    memory_map_reject = _map_value(map_text, "boot_map_plan_build.plan_memory_map")
    start = planner + 0x2B0
    expected = bytes.fromhex(BOOT_PLANNER_RAW_MAP_HEX.read_text(encoding="ascii"))
    if len(expected) != 196 or not text_start <= start < start + 196 <= text_end:
        fail("raw-map validation certificate window is invalid")
    if kernel[start:start + 196] != expected:
        fail("linked raw-map validation differs from its certificate")

    branches = (
        (17, b"\x0f\x85", input_reject),
        (29, b"\x0f\x85", input_reject),
        (44, b"\x0f\x85", input_reject),
        (59, b"\x0f\x85", input_reject),
        (71, b"\x0f\x85", descriptor_reject),
        (86, b"\x0f\x82", descriptor_reject),
        (98, b"\x0f\x87", descriptor_reject),
        (112, b"\x0f\x84", descriptor_reject),
        (126, b"\x0f\x84", descriptor_reject),
        (139, b"\x0f\x87", descriptor_reject),
        (151, b"\x0f\x82", overflow_reject),
        (180, b"\x0f\x85", descriptor_reject),
        (190, b"\x0f\x85", memory_map_reject),
    )
    for offset, opcode, target in branches:
        if kernel[start + offset:start + offset + 2] != opcode:
            fail("raw-map validation branch opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if start + offset + 6 + displacement != target:
            fail("raw-map validation branch target disagrees with linker map")
        if not text_start <= target < text_end:
            fail("raw-map validation rejection target is outside .text")


def validate_boot_planner_raw_overlap(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the seven raw-map overlap calls and rejection branches."""
    planner = _map_value(map_text, "boot_map_plan_build")
    helper = _map_value(map_text, "boot_map_ranges_overlap")
    reject = _map_value(map_text, "boot_map_plan_build.plan_context")
    start = planner + 0x374
    expected = bytes.fromhex(BOOT_PLANNER_RAW_OVERLAP_HEX.read_text(encoding="ascii"))
    if len(expected) != 244 or not text_start <= start < start + 244 <= text_end:
        fail("raw-map overlap certificate window is invalid")
    if kernel[start:start + 244] != expected:
        fail("linked raw-map overlap differs from its certificate")
    for offset in (23, 61, 95, 129, 163, 197, 231):
        if kernel[start + offset] != 0xE8:
            fail("raw-map overlap CALL opcode is inconsistent")
        target = start + offset + 5 + struct.unpack_from("<i", kernel, start + offset + 1)[0]
        if target != helper or not text_start <= target < text_end:
            fail("raw-map overlap CALL target disagrees with linker map")
    for offset in (30, 68, 102, 136, 170, 204, 238):
        if kernel[start + offset:start + offset + 2] != b"\x0f\x85":
            fail("raw-map overlap branch opcode is inconsistent")
        target = start + offset + 6 + struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if target != reject or not text_start <= target < text_end:
            fail("raw-map overlap branch target disagrees with linker map")


def validate_boot_planner_descriptor_array(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the descriptor-array preflight and checked local stores."""
    planner = _map_value(map_text, "boot_map_plan_build")
    memory_reject = _map_value(map_text, "boot_map_plan_build.plan_memory_map")
    overflow_reject = _map_value(map_text, "boot_map_plan_build.plan_overflow")
    start = planner + 0x468
    expected = bytes.fromhex(BOOT_PLANNER_DESCRIPTOR_ARRAY_HEX.read_text(encoding="ascii"))
    if len(expected) != 136 or not text_start <= start < start + 136 <= text_end:
        fail("descriptor-array certificate window is invalid")
    if kernel[start:start + 136] != expected:
        fail("linked descriptor-array preflight differs from its certificate")
    branches = (
        (5, b"\x0f\x84", memory_reject),
        (19, b"\x0f\x84", memory_reject),
        (33, b"\x0f\x85", memory_reject),
        (47, b"\x0f\x85", memory_reject),
        (57, b"\x0f\x87", memory_reject),
        (68, b"\x0f\x87", memory_reject),
        (81, b"\x0f\x84", memory_reject),
        (93, b"\x0f\x85", memory_reject),
        (107, b"\x0f\x87", memory_reject),
        (120, b"\x0f\x82", overflow_reject),
    )
    for offset, opcode, reject in branches:
        if kernel[start + offset:start + offset + 2] != opcode:
            fail("descriptor-array branch opcode is inconsistent")
        target = start + offset + 6 + struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if target != reject or not text_start <= target < text_end:
            fail("descriptor-array branch target disagrees with linker map")


def validate_boot_planner_descriptor_overlap(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the two descriptor-array overlap CALLs and rejection branches."""
    planner = _map_value(map_text, "boot_map_plan_build")
    helper = _map_value(map_text, "boot_map_ranges_overlap")
    reject = _map_value(map_text, "boot_map_plan_build.plan_context")
    start = planner + 0x4F0
    expected = bytes.fromhex(BOOT_PLANNER_DESCRIPTOR_OVERLAP_HEX.read_text(encoding="ascii"))
    if len(expected) != 74 or not text_start <= start < start + 74 <= text_end:
        fail("descriptor-array overlap certificate window is invalid")
    if kernel[start:start + 74] != expected:
        fail("linked descriptor-array overlap calls differ from certificate")
    for offset in (23, 61):
        if kernel[start + offset] != 0xE8:
            fail("descriptor-array overlap CALL opcode is inconsistent")
        target = start + offset + 5 + struct.unpack_from("<i", kernel, start + offset + 1)[0]
        if target != helper or not text_start <= target < text_end:
            fail("descriptor-array overlap CALL target disagrees with linker map")
    for offset in (30, 68):
        if kernel[start + offset:start + offset + 2] != b"\x0f\x85":
            fail("descriptor-array overlap branch opcode is inconsistent")
        target = start + offset + 6 + struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if target != reject or not text_start <= target < text_end:
            fail("descriptor-array overlap branch target disagrees with linker map")


def validate_boot_planner_paging_validation(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify paging metadata validation, all branch targets and diagnostic stores."""
    planner = _map_value(map_text, "boot_map_plan_build")
    reject = _map_value(map_text, "boot_map_plan_build.plan_paging")
    start = planner + 0x53A
    expected = bytes.fromhex(BOOT_PLANNER_PAGING_VALIDATION_HEX.read_text(encoding="ascii"))
    if len(expected) != 316 or not text_start <= start < start + 316 <= text_end:
        fail("paging validation certificate window is invalid")
    branches = (
        (0x45, 2, "boot_map_plan_build.plan_paging_flags_nonzero"),
        (0x51, 5, "boot_map_plan_build.plan_paging"),
        (0x5E, 2, "boot_map_plan_build.plan_paging_valid_flag"),
        (0x6A, 5, "boot_map_plan_build.plan_paging"),
        (0x74, 2, "boot_map_plan_build.plan_paging_flags_supported"),
        (0x80, 5, "boot_map_plan_build.plan_paging"),
        (0x8C, 2, "boot_map_plan_build.plan_four_level"),
        (0x91, 2, "boot_map_plan_build.plan_five_level"),
        (0x9D, 5, "boot_map_plan_build.plan_paging"),
        (0xA7, 2, "boot_map_plan_build.plan_five_width"),
        (0xB3, 5, "boot_map_plan_build.plan_paging"),
        (0xBF, 2, "boot_map_plan_build.plan_five_la57"),
        (0xCB, 5, "boot_map_plan_build.plan_paging"),
        (0xD8, 2, "boot_map_plan_build.plan_paging_valid"),
        (0xDF, 2, "boot_map_plan_build.plan_four_width"),
        (0xEB, 5, "boot_map_plan_build.plan_paging"),
        (0xF7, 2, "boot_map_plan_build.plan_four_la57"),
        (0x103, 5, "boot_map_plan_build.plan_paging"),
        (0x117, 2, "boot_map_plan_build.plan_phys_width_low"),
        (0x123, 5, "boot_map_plan_build.plan_paging"),
        (0x12B, 2, "boot_map_plan_build.plan_phys_width_valid"),
        (0x137, 5, "boot_map_plan_build.plan_paging"),
    )
    relocation_fields = [
        (offset + (1 if length == 2 else 1), 1 if length == 2 else 4)
        for offset, length, _symbol in branches
    ]
    for offset, length, symbol in branches:
        if length == 2:
            displacement = struct.unpack_from("<b", kernel, start + offset + 1)[0]
        else:
            displacement = struct.unpack_from("<i", kernel, start + offset + 1)[0]
        target = start + offset + length + displacement
        expected_target = reject if symbol == "boot_map_plan_build.plan_paging" else _map_value(map_text, symbol)
        if target != expected_target or not text_start <= target < text_end:
            fail("linked paging validation certificate branch target disagrees with linker map")

    stores = (
        (0x0D, 10, 2, "boot_map_plan_helper_status"),
        (0x17, 11, 3, "boot_map_plan_pages_diag"),
        (0x22, 10, 2, "boot_map_plan_ranges_diag"),
        (0x2C, 11, 3, "boot_map_plan_tables_diag"),
        (0x37, 10, 2, "boot_map_plan_paging_detail"),
        (0x47, 10, 2, "boot_map_plan_paging_detail"),
        (0x60, 10, 2, "boot_map_plan_paging_detail"),
        (0x76, 10, 2, "boot_map_plan_paging_detail"),
        (0x93, 10, 2, "boot_map_plan_paging_detail"),
        (0xA9, 10, 2, "boot_map_plan_paging_detail"),
        (0xC1, 10, 2, "boot_map_plan_paging_detail"),
        (0xE1, 10, 2, "boot_map_plan_paging_detail"),
        (0xF9, 10, 2, "boot_map_plan_paging_detail"),
        (0x119, 10, 2, "boot_map_plan_paging_detail"),
        (0x12D, 10, 2, "boot_map_plan_paging_detail"),
    )
    relocation_fields.extend(
        (offset + displacement_offset, 4)
        for offset, _length, displacement_offset, _symbol in stores
    )
    _compare_linked_window(kernel, start, expected, relocation_fields,
                            "linked paging validation")
    for offset, length, displacement_offset, symbol in stores:
        if displacement_offset == 3:
            if kernel[start + offset:start + offset + 3] != b"\x48\xc7\x05":
                fail("linked paging validation certificate QWORD diagnostic store opcode is inconsistent")
        elif kernel[start + offset:start + offset + 2] != b"\xc7\x05":
            fail("linked paging validation certificate DWORD diagnostic store opcode is inconsistent")
        displacement = struct.unpack_from("<i", kernel, start + offset + displacement_offset)[0]
        target = start + offset + length + displacement
        if target != _map_value(map_text, symbol):
            fail("linked paging validation certificate diagnostic store target disagrees with linker map")



def validate_boot_planner_cache_image(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify cache/PAT and kernel-image checks and their linked destinations."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x676
    expected = bytes.fromhex(BOOT_PLANNER_CACHE_IMAGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 130 or not text_start <= start < start + 130 <= text_end:
        fail("cache/image certificate window is invalid")
    branch_relocations = (
        (0x04, 0x84, "boot_map_plan_build.plan_cache"),
        (0x13, 0x85, "boot_map_plan_build.plan_cache"),
        (0x29, 0x85, "boot_map_plan_build.plan_cache"),
        (0x39, 0x85, "boot_map_plan_build.plan_cache"),
        (0x45, 0x85, "boot_map_plan_build.plan_cache"),
        (0x57, 0x85, "boot_map_plan_build.plan_kernel"),
        (0x67, 0x82, "boot_map_plan_build.plan_kernel"),
        (0x77, 0x85, "boot_map_plan_build.plan_kernel"),
    )
    lea_relocations = (
        (0x4B, 0x05, "__image_start"),
        (0x6D, 0x15, "__kernel_memory_end"),
    )
    _compare_linked_window(
        kernel, start, expected,
        tuple((offset + 2, 4) for offset, _opcode, _symbol in branch_relocations)
        + tuple((offset + 3, 4) for offset, _modrm, _symbol in lea_relocations),
        "linked cache/image preflight",
    )
    for offset, opcode, symbol in branch_relocations:
        if kernel[start + offset:start + offset + 2] != bytes((0x0F, opcode)):
            fail("cache/image branch opcode is inconsistent")
        target = start + offset + 6 + struct.unpack_from("<i", kernel, start + offset + 2)[0]
        if target != _map_value(map_text, symbol) or not text_start <= target < text_end:
            fail("cache/image branch target disagrees with linker map (certificate relocation)")
    for offset, modrm, symbol in lea_relocations:
        if kernel[start + offset:start + offset + 3] != bytes((0x48, 0x8D, modrm)):
            fail("cache/image LEA opcode is inconsistent")
        target = start + offset + 7 + struct.unpack_from("<i", kernel, start + offset + 3)[0]
        if target != _map_value(map_text, symbol):
            fail("cache/image LEA target disagrees with linker map (certificate relocation)")
    if _map_value(map_text, "__image_start") != 0:
        fail("cache/image base symbol must be image offset zero")
def validate_boot_planner_output_init(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the contiguous plan and output-range initialization instructions."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x6F8
    expected = bytes.fromhex(BOOT_PLANNER_OUTPUT_INIT_HEX.read_text(encoding="ascii"))
    if len(expected) != 51 or not text_start <= start < start + 51 <= text_end:
        fail("planner output initialization certificate window is invalid")
    if kernel[start:start + 51] != expected:
        fail("linked planner output initialization differs from certificate")



def validate_boot_planner_section_calls(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind four linked section-call setups, stage stores and rejection branches."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x72B
    expected = bytes.fromhex(BOOT_PLANNER_SECTION_CALLS_HEX.read_text(encoding="ascii"))
    if len(expected) != 201 or not text_start <= start < start + 201 <= text_end:
        fail("planner section calls certificate window is invalid")
    relocations = []
    sections = (
        (0, 38, "__kernel_header_start", "__kernel_header_end"),
        (51, 35, "__kernel_text_start", "__kernel_text_end"),
        (99, 38, "__kernel_rodata_start", "__kernel_rodata_end"),
        (150, 38, "__kernel_data_start", "__kernel_memory_end"),
    )
    for offset, call_offset, first_symbol, limit_symbol in sections:
        site = start + offset
        for pos, next_pc, symbol, is_text in (
            (2, 10, "boot_map_plan_failure_stage", False),
            (13, 17, first_symbol, False),
            (20, 24, limit_symbol, False),
            (call_offset + 1, call_offset + 5, "boot_map_emit_kernel_section", True),
            (call_offset + 9, call_offset + 13, "boot_map_plan_build.plan_helper_error", True),
        ):
            relocations.append((offset + pos, 4))
            target = site + next_pc + struct.unpack_from("<i", kernel, site + pos)[0]
            if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
                fail("planner section calls relative target disagrees with linker map (certificate relocation)")
    _compare_linked_window(kernel, start, expected, relocations,
                            "linked planner section calls")

def validate_boot_planner_bootinfo_page(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the BootInfo-page emission stage, helper calls and rejection targets."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x7F4
    expected = bytes.fromhex(BOOT_PLANNER_BOOTINFO_PAGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 117 or not text_start <= start < start + 117 <= text_end:
        fail("planner BootInfo page certificate window is invalid")
    targets = (
        (2, 10, "boot_map_plan_failure_stage", False),
        (0x16, 0x1A, "boot_map_plan_build.plan_descriptor", True),
        (0x2C, 0x30, "boot_map_descriptor_find", True),
        (0x35, 0x39, "boot_map_plan_build.plan_descriptor", True),
        (0x46, 0x4A, "boot_map_require_wb", True),
        (0x4E, 0x52, "boot_map_plan_build.plan_cache", True),
        (0x69, 0x6D, "boot_map_emit_range", True),
        (0x71, 0x75, "boot_map_plan_build.plan_helper_error", True),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, 4) for pos, _next, _sym, _text in targets),
                            "linked planner BootInfo page")
    for pos, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("planner BootInfo page relative target disagrees with linker map (certificate relocation)")

def validate_boot_planner_raw_map_page(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind raw-map rounding and emission stage, helper calls and rejection targets."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x869
    expected = bytes.fromhex(BOOT_PLANNER_RAW_MAP_PAGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 193 or not text_start <= start < start + 193 <= text_end:
        fail("planner raw-map page certificate window is invalid")
    targets = (
        (2, 10, "boot_map_plan_failure_stage", False),
        (0x1C, 0x20, "boot_map_plan_build.plan_descriptor", True),
        (0x25, 0x29, "boot_map_plan_build.plan_descriptor", True),
        (0x3C, 0x40, "boot_map_plan_build.plan_overflow", True),
        (0x49, 0x4D, "boot_map_plan_build.plan_overflow", True),
        (0x74, 0x78, "boot_map_descriptor_find", True),
        (0x7D, 0x81, "boot_map_plan_build.plan_descriptor", True),
        (0x90, 0x94, "boot_map_require_wb", True),
        (0x98, 0x9C, "boot_map_plan_build.plan_cache", True),
        (0xB5, 0xB9, "boot_map_emit_range", True),
        (0xBD, 0xC1, "boot_map_plan_build.plan_helper_error", True),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, 4) for pos, _next, _sym, _text in targets),
                            "linked planner raw-map page")
    for pos, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("planner raw-map page relative target disagrees with linker map (certificate relocation)")

def validate_boot_planner_ap_page(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind optional AP trampoline page guards and callback destinations."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0x92A
    expected = bytes.fromhex(BOOT_PLANNER_AP_PAGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 221 or not text_start <= start < start + 221 <= text_end:
        fail("planner AP page certificate window is invalid")
    targets = (
        (2, 4, 10, "boot_map_plan_failure_stage"),
        (24, 4, 28, "boot_map_plan_build.plan_ap_trampoline_absent"),
        (53, 4, 57, "boot_map_plan_build.plan_descriptor"),
        (66, 4, 70, "boot_map_plan_build.plan_descriptor"),
        (79, 4, 83, "boot_map_plan_build.plan_descriptor"),
        (92, 4, 96, "boot_map_plan_build.plan_descriptor"),
        (106, 4, 110, "boot_map_descriptor_find"),
        (115, 4, 119, "boot_map_plan_build.plan_descriptor"),
        (137, 4, 141, "boot_map_require_wb"),
        (145, 4, 149, "boot_map_plan_build.plan_cache"),
        (177, 4, 181, "boot_map_emit_range"),
        (185, 4, 189, "boot_map_plan_build.plan_helper_error"),
        (190, 1, 191, "boot_map_plan_build.plan_ap_trampoline_done"),
        (202, 4, 206, "boot_map_plan_build.plan_descriptor"),
        (217, 4, 221, "boot_map_plan_build.plan_descriptor"),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, width) for pos, width, _next, _sym in targets),
                            "linked planner AP page")
    for pos, width, next_pc, symbol in targets:
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (symbol != "boot_map_plan_failure_stage" and not text_start <= target < text_end):
            fail("planner AP page relative target disagrees with linker map (certificate relocation)")

def validate_boot_planner_acpi_loop(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the ACPI descriptor enumeration, back edge and callback destinations."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0xA07
    expected = bytes.fromhex(BOOT_PLANNER_ACPI_LOOP_HEX.read_text(encoding="ascii"))
    if len(expected) != 187 or not text_start <= start < start + 187 <= text_end:
        fail("planner ACPI loop certificate window is invalid")
    targets = (
        (2, 4, 10, "boot_map_plan_failure_stage"),
        (30, 4, 34, "boot_map_plan_build.plan_framebuffer"),
        (53, 1, 54, "boot_map_plan_build.plan_acpi_next"),
        (60, 1, 61, "boot_map_plan_build.plan_acpi_type"),
        (65, 1, 66, "boot_map_plan_build.plan_acpi_next"),
        (83, 4, 87, "boot_map_plan_build.plan_descriptor"),
        (96, 4, 100, "boot_map_plan_build.plan_descriptor"),
        (105, 4, 109, "boot_map_plan_build.plan_descriptor"),
        (130, 4, 134, "boot_map_require_wb"),
        (138, 4, 142, "boot_map_plan_build.plan_cache"),
        (167, 4, 171, "boot_map_emit_range"),
        (175, 4, 179, "boot_map_plan_build.plan_helper_error"),
        (183, 4, 187, "boot_map_plan_build.plan_acpi_loop"),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, width) for pos, width, _next, _sym in targets),
                            "linked planner ACPI loop")
    for pos, width, next_pc, symbol in targets:
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (symbol != "boot_map_plan_failure_stage" and not text_start <= target < text_end):
            fail("planner ACPI loop relative target disagrees with linker map (certificate relocation)")

def validate_boot_planner_framebuffer(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind framebuffer rounding, overlap diagnostic, guards and callback destinations."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0xAC2
    expected = bytes.fromhex(BOOT_PLANNER_FRAMEBUFFER_HEX.read_text(encoding="ascii"))
    if len(expected) != 209 or not text_start <= start < start + 209 <= text_end:
        fail("planner framebuffer certificate window is invalid")
    targets = (
        (2, 4, 10, "boot_map_plan_failure_stage", False),
        (28, 4, 32, "boot_map_plan_build.plan_descriptor", True),
        (37, 4, 41, "boot_map_plan_build.plan_descriptor", True),
        (60, 4, 64, "boot_map_plan_build.plan_overflow", True),
        (73, 4, 77, "boot_map_plan_build.plan_overflow", True),
        (116, 4, 120, "boot_map_descriptor_find", True),
        (124, 1, 125, "boot_map_plan_build.plan_framebuffer_descriptor_valid", True),
        (127, 4, 132, "boot_map_descriptor_diag_overlap_count", False),
        (134, 4, 138, "boot_map_plan_build.plan_descriptor", True),
        (168, 4, 172, "boot_map_plan_build.plan_cache", True),
        (197, 4, 201, "boot_map_emit_range", True),
        (205, 4, 209, "boot_map_plan_build.plan_helper_error", True),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, width) for pos, width, _next, _sym, _text in targets),
                            "linked planner framebuffer")
    for pos, width, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("planner framebuffer relative target disagrees with linker map (certificate relocation)")

def validate_boot_planner_seal(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind planner normalization, estimation and final sealing destinations."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0xB93
    expected = bytes.fromhex(BOOT_PLANNER_SEAL_HEX.read_text(encoding="ascii"))
    if len(expected) != 157 or not text_start <= start < start + 157 <= text_end:
        fail("planner sealing certificate window is invalid")
    targets = (
        (2, 4, 10, "boot_map_plan_failure_stage", False),
        (12, 4, 20, "boot_map_plan_failure_stage", False),
        (28, 4, 32, "boot_map_normalize_ranges", True),
        (35, 1, 36, "boot_map_plan_build.plan_normalize_ok", True),
        (38, 4, 42, "boot_map_plan_helper_status", False),
        (43, 1, 44, "boot_map_plan_build.plan_helper_error", True),
        (46, 4, 54, "boot_map_plan_failure_stage", False),
        (62, 4, 66, "boot_map_estimate_tables", True),
        (69, 1, 70, "boot_map_plan_build.plan_estimate_ok", True),
        (72, 4, 76, "boot_map_plan_helper_status", False),
        (77, 1, 78, "boot_map_plan_build.plan_helper_error", True),
        (85, 4, 89, "boot_map_plan_pages_diag", False),
        (94, 4, 98, "boot_map_plan_ranges_diag", False),
        (105, 4, 109, "boot_map_plan_tables_diag", False),
        (115, 1, 116, "boot_map_plan_build.plan_nonempty", True),
        (118, 4, 126, "boot_map_plan_failure_stage", False),
        (127, 1, 128, "boot_map_plan_build.plan_plan_error", True),
        (141, 1, 142, "boot_map_plan_build.plan_framebuffer_provenance_done", True),
        (156, 1, 157, "boot_map_plan_build.plan_return", True),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, width) for pos, width, _next, _sym, _text in targets),
                            "linked planner sealing")
    for pos, width, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("planner sealing relative target disagrees with linker map (certificate relocation)")
def validate_boot_planner_return(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind planner error dispatcher and framed/frameless return."""
    planner = _map_value(map_text, "boot_map_plan_build")
    start = planner + 0xC30
    expected = bytes.fromhex(BOOT_PLANNER_RETURN_HEX.read_text(encoding="ascii"))
    if len(expected) != 106 or not text_start <= start < start + 106 <= text_end:
        fail("planner return certificate window is invalid")
    if kernel[start:start + 106] != expected:
        fail("linked planner return differs from certificate")
    for pos, next_pc, symbol in (
        (1, 2, "boot_map_plan_build.plan_fail"),
        (8, 9, "boot_map_plan_build.plan_fail"),
        (15, 16, "boot_map_plan_build.plan_fail"),
        (22, 23, "boot_map_plan_build.plan_fail"),
        (29, 30, "boot_map_plan_build.plan_fail"),
        (36, 37, "boot_map_plan_build.plan_fail"),
        (43, 44, "boot_map_plan_build.plan_fail"),
        (50, 51, "boot_map_plan_build.plan_fail"),
        (57, 58, "boot_map_plan_build.plan_fail"),
        (64, 65, "boot_map_plan_build.plan_fail"),
        (74, 75, "boot_map_plan_build.plan_return"),
    ):
        target = start + next_pc + struct.unpack_from("<b", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or not text_start <= target < text_end:
            fail("planner return relative target disagrees with linker map")
    for offset, symbol in (
        (0xc30, "boot_map_plan_build.plan_helper_error"),
        (0xc32, "boot_map_plan_build.plan_input"),
        (0xc39, "boot_map_plan_build.plan_context"),
        (0xc40, "boot_map_plan_build.plan_capacity"),
        (0xc47, "boot_map_plan_build.plan_memory_map"),
        (0xc4e, "boot_map_plan_build.plan_descriptor"),
        (0xc55, "boot_map_plan_build.plan_kernel"),
        (0xc5c, "boot_map_plan_build.plan_paging"),
        (0xc63, "boot_map_plan_build.plan_cache"),
        (0xc6a, "boot_map_plan_build.plan_overflow"),
        (0xc71, "boot_map_plan_build.plan_plan_error"),
        (0xc94, "boot_map_plan_build.plan_input_ret"),
    ):
        if planner + offset != _map_value(map_text, symbol):
            fail("planner return entry disagrees with linker map")


def validate_boot_descriptor_preflight(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind descriptor lookup entry, guards and diagnostic initialization."""
    start = _map_value(map_text, "boot_map_descriptor_find")
    expected = bytes.fromhex(BOOT_DESCRIPTOR_PREFLIGHT_HEX.read_text(encoding="ascii"))
    if len(expected) != 250 or not text_start <= start < start + 250 <= text_end:
        fail("descriptor preflight certificate window is invalid")
    targets = (
        (5, 4, 9, "boot_map_descriptor_find.descriptor_none", True),
        (18, 4, 22, "boot_map_descriptor_find.descriptor_none", True),
        (31, 4, 35, "boot_map_descriptor_find.descriptor_none", True),
        (40, 4, 44, "boot_map_descriptor_find.descriptor_none", True),
        (151, 4, 155, "boot_map_descriptor_find.descriptor_none_pop", True),
        (160, 4, 164, "boot_map_descriptor_find.descriptor_none_pop", True),
        (172, 4, 176, "boot_map_descriptor_find.descriptor_none_pop", True),
        (184, 4, 188, "boot_map_descriptor_find.descriptor_none_pop", True),
        (196, 4, 200, "boot_map_descriptor_find.descriptor_none_pop", True),
        (205, 4, 209, "boot_map_descriptor_find.descriptor_none_pop", True),
        (217, 4, 221, "boot_map_descriptor_find.descriptor_none_pop", True),
        (230, 4, 234, "boot_map_descriptor_find.descriptor_none_pop", True),
        (243, 4, 247, "boot_map_descriptor_find.descriptor_none_pop", True),
        (73, 4, 77, "boot_map_descriptor_diag_requested_base", False),
        (80, 4, 84, "boot_map_descriptor_diag_requested_length", False),
        (87, 4, 91, "boot_map_descriptor_diag_requested_type", False),
        (93, 8, 101, "boot_map_descriptor_diag_overlap_count", False),
        (103, 8, 111, "boot_map_descriptor_diag_type", False),
        (114, 8, 122, "boot_map_descriptor_diag_base", False),
        (125, 8, 133, "boot_map_descriptor_diag_length", False),
        (135, 8, 143, "boot_map_descriptor_diag_flags", False),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, 4) for pos, _width, _next, _sym, _text in targets),
                            "linked descriptor preflight")
    for pos, width, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("descriptor preflight relative target disagrees with linker map (certificate relocation)")
    if start + 250 != _map_value(map_text, "boot_map_descriptor_find.descriptor_loop"):
        fail("descriptor preflight loop boundary disagrees with linker map")


def validate_boot_descriptor_scan(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind descriptor scan, diagnostic writes, loop and return."""
    start = _map_value(map_text, "boot_map_descriptor_find") + 250
    expected = bytes.fromhex(BOOT_DESCRIPTOR_SCAN_HEX.read_text(encoding="ascii"))
    if len(expected) != 164 or not text_start <= start < start + 164 <= text_end:
        fail("descriptor scan certificate window is invalid")
    targets = (
        (5, 4, 9, "boot_map_descriptor_find.descriptor_none_pop", True),
        (27, 1, 28, "boot_map_descriptor_find.descriptor_next", True),
        (40, 1, 41, "boot_map_descriptor_find.descriptor_next", True),
        (48, 1, 49, "boot_map_descriptor_find.descriptor_next", True),
        (53, 1, 54, "boot_map_descriptor_find.descriptor_next", True),
        (58, 1, 59, "boot_map_descriptor_find.descriptor_next", True),
        (61, 4, 65, "boot_map_descriptor_diag_overlap_count", False),
        (71, 4, 75, "boot_map_descriptor_diag_type", False),
        (78, 4, 82, "boot_map_descriptor_diag_base", False),
        (85, 4, 89, "boot_map_descriptor_diag_length", False),
        (96, 4, 100, "boot_map_descriptor_diag_flags", False),
        (104, 1, 105, "boot_map_descriptor_find.descriptor_next", True),
        (113, 1, 114, "boot_map_descriptor_find.descriptor_next", True),
        (118, 1, 119, "boot_map_descriptor_find.descriptor_next", True),
        (123, 1, 124, "boot_map_descriptor_find.descriptor_next", True),
        (135, 1, 136, "boot_map_descriptor_find.descriptor_return", True),
        (140, 4, 144, "boot_map_descriptor_find.descriptor_loop", True),
    )
    _compare_linked_window(kernel, start, expected, tuple((pos, width) for pos, width, _next, _sym, _text in targets),
                            "linked descriptor scan")
    for pos, width, next_pc, symbol, is_text in targets:
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or (is_text and not text_start <= target < text_end):
            fail("descriptor scan relative target disagrees with linker map (certificate relocation)")
    for offset, symbol in (
        (0, "boot_map_descriptor_find.descriptor_loop"),
        (136, "boot_map_descriptor_find.descriptor_next"),
        (144, "boot_map_descriptor_find.descriptor_none_pop"),
        (146, "boot_map_descriptor_find.descriptor_return"),
        (161, "boot_map_descriptor_find.descriptor_none"),
        (164, "boot_map_require_wb"),
    ):
        if start + offset != _map_value(map_text, symbol):
            fail("descriptor scan entry disagrees with linker map")


def validate_boot_cache_wrapper(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the WB guard wrapper, rejection return and tail JMP."""
    start = _map_value(map_text, "boot_map_require_wb")
    expected = bytes.fromhex(BOOT_CACHE_WRAPPER_HEX.read_text(encoding="ascii"))
    if len(expected) != 40 or not text_start <= start < start + 40 <= text_end:
        fail("WB cache wrapper certificate window is invalid")
    if kernel[start:start + 40] != expected:
        fail("linked WB cache wrapper differs from certificate")
    for pos, width, next_pc, symbol in (
        (4, 1, 5, "boot_map_require_wb.wb_bad"),
        (13, 1, 14, "boot_map_require_wb.wb_bad"),
        (18, 1, 19, "boot_map_require_wb.wb_bad"),
        (28, 1, 29, "boot_map_require_wb.wb_bad"),
        (30, 4, 34, "cache_policy_range_is_wb"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or not text_start <= target < text_end:
            fail("WB cache wrapper relative target disagrees with linker map")
    for offset, symbol in ((34, "boot_map_require_wb.wb_bad"), (40, "boot_map_emit_range")):
        if start + offset != _map_value(map_text, symbol):
            fail("WB cache wrapper entry disagrees with linker map")


def validate_boot_cache_range_preflight(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the WB range entry frame and initial input/metadata guards."""
    start = _map_value(map_text, "cache_policy_range_is_wb")
    expected = bytes.fromhex(BOOT_CACHE_RANGE_PREFLIGHT_HEX.read_text(encoding="ascii"))
    if len(expected) != 121 or not text_start <= start < start + 121 <= text_end:
        fail("WB cache range preflight certificate window is invalid")
    if kernel[start:start + 121] != expected:
        fail("linked WB cache range preflight differs from certificate")
    for pos, next_pc, suffix in (
        (33, 37, "wb_input"), (46, 50, "wb_input"), (55, 59, "wb_input"),
        (68, 72, "wb_input"), (81, 85, "wb_input"),
        (95, 99, "wb_flags_error"), (107, 111, "wb_ledger"), (117, 121, "wb_ledger"),
    ):
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, "cache_policy_range_type_common." + suffix) or not text_start <= target < text_end:
            fail("WB cache range preflight relative target disagrees with linker map")
    if start + 7 != _map_value(map_text, "cache_policy_range_type_common"):
        fail("WB cache range preflight common entry disagrees with linker map")


def validate_boot_cache_cr0_width(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind CR0 snapshot/mode and physical-width checks through PAT setup."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 121
    expected = bytes.fromhex(BOOT_CACHE_CR0_WIDTH_HEX.read_text(encoding="ascii"))
    if len(expected) != 101 or not text_start <= start < start + 101 <= text_end:
        fail("WB cache CR0 width certificate window is invalid")
    if kernel[start:start + 101] != expected:
        fail("linked WB cache CR0 width differs from certificate")
    for pos, next_pc in ((26, 30), (38, 42), (51, 55), (63, 67), (72, 76)):
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, "cache_policy_range_type_common.wb_ledger") or not text_start <= target < text_end:
            fail("WB cache CR0 width relative target disagrees with linker map")
    if start + 101 != _map_value(map_text, "cache_policy_range_type_common.wb_pat_validate_loop"):
        fail("WB cache CR0 width PAT entry disagrees with linker map")


def validate_boot_cache_pat(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the PAT loop, live PAT read and out-of-line WC jump."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 222
    prefix = "cache_policy_range_type_common."
    wc = _map_value(map_text, prefix + "wb_pat_wc")
    expected = bytes.fromhex(BOOT_CACHE_PAT_HEX.read_text(encoding="ascii"))
    if len(expected) != 111 or not (text_start <= start < start + 106 <= text_end
                                     and text_start <= wc < wc + 5 <= text_end):
        fail("WB cache PAT certificate window is invalid")
    if kernel[start:start + 106] != expected[:106] or kernel[wc:wc + 5] != expected[106:]:
        fail("linked WB cache PAT differs from certificate")
    for pos, width, next_pc, symbol in (
        (22, 1, 23, "wb_pat_type_ok"), (28, 4, 32, "wb_pat_wc"),
        (36, 1, 37, "wb_pat_type_ok"), (41, 1, 42, "wb_pat_type_ok"),
        (46, 1, 47, "wb_pat_type_ok"), (52, 4, 56, "wb_ledger"),
        (64, 1, 65, "wb_pat_validate_loop"), (78, 4, 82, "wb_not_wb"),
        (102, 4, 106, "wb_ledger"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache PAT relative target disagrees with linker map")
    if wc + 5 + struct.unpack_from("<i", kernel, wc + 1)[0] != start + 56:
        fail("WB cache PAT WC trampoline disagrees with type-ok entry")
    if start + 56 != _map_value(map_text, prefix + "wb_pat_type_ok"):
        fail("WB cache PAT type-ok entry disagrees with linker map")


def validate_boot_cache_mtrr_capability(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind default-type/capability guards and out-of-line default-WC checks."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 328
    prefix = "cache_policy_range_type_common."
    wc = _map_value(map_text, prefix + "wb_default_wc")
    expected = bytes.fromhex(BOOT_CACHE_MTRR_CAPABILITY_HEX.read_text(encoding="ascii"))
    if len(expected) != 203 or not (text_start <= start < start + 190 <= text_end
                                     and text_start <= wc < wc + 13 <= text_end):
        fail("WB cache MTRR capability certificate window is invalid")
    if kernel[start:start + 190] != expected[:190] or kernel[wc:wc + 13] != expected[190:]:
        fail("linked WB cache MTRR capability differs from certificate")
    for pos, width, next_pc, symbol in (
        (19, 4, 23, "wb_ledger"),
        (31, 4, 35, "wb_ledger"),
        (62, 4, 66, "wb_ledger"),
        (83, 4, 87, "wb_ledger"),
        (114, 4, 118, "wb_ledger"),
        (145, 4, 149, "wb_ledger"),
        (161, 1, 162, "wb_default_type_ok"),
        (167, 4, 171, "wb_default_wc"),
        (175, 1, 176, "wb_default_type_ok"),
        (180, 1, 181, "wb_default_type_ok"),
        (186, 4, 190, "wb_ledger"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache MTRR capability relative target disagrees with linker map")
    for pos, width, next_pc, symbol in ((7, 1, 8, "wb_ledger"), (9, 4, 13, "wb_default_type_ok")):
        target = wc + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, wc + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache MTRR capability WC target disagrees with linker map")
    if start + 190 != _map_value(map_text, prefix + "wb_default_type_ok"):
        fail("WB cache MTRR capability fallthrough disagrees with linker map")


def validate_boot_cache_array_storage(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind WB range array storage and disjointness guards."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 518
    prefix = "cache_policy_range_type_common."
    expected = bytes.fromhex(BOOT_CACHE_ARRAY_STORAGE_HEX.read_text(encoding="ascii"))
    if len(expected) != 107 or not text_start <= start < start + 107 <= text_end:
        fail("WB cache array storage certificate window is invalid")
    if kernel[start:start + 107] != expected:
        fail("linked WB cache array storage differs from certificate")
    for pos, width, next_pc, symbol in (
        (8, 4, 12, "wb_ledger"),
        (17, 4, 21, "wb_ledger"),
        (30, 4, 34, "wb_ledger"),
        (43, 4, 47, "wb_ledger"),
        (59, 4, 63, "wb_ledger"),
        (86, 4, 90, "wb_ledger"),
        (96, 1, 97, "wb_storage_disjoint"),
        (101, 1, 102, "wb_storage_disjoint"),
        (103, 4, 107, "wb_ledger"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache array storage relative target disagrees with linker map")
    if start + 107 != _map_value(map_text, prefix + "wb_storage_disjoint"):
        fail("WB cache array storage fallthrough disagrees with linker map")


def validate_boot_cache_fixed_scan(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind both fixed-MTRR counters, their type checks and the WC branch."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 625
    prefix = "cache_policy_range_type_common."
    expected = bytes.fromhex(BOOT_CACHE_FIXED_SCAN_HEX.read_text(encoding="ascii"))
    if len(expected) != 103 or not text_start <= start < start + 103 <= text_end:
        fail("WB cache fixed scan certificate window is invalid")
    if kernel[start:start + 103] != expected:
        fail("linked WB cache fixed scan differs from certificate")
    for pos, width, next_pc, symbol in (
        (7, 1, 8, "wb_fixed_valid"),
        (16, 1, 17, "wb_fixed_valid"),
        (47, 1, 48, "wb_fixed_byte_ok"),
        (52, 1, 53, "wb_fixed_byte_wc"),
        (57, 1, 58, "wb_fixed_byte_ok"),
        (62, 1, 63, "wb_fixed_byte_ok"),
        (68, 4, 72, "wb_ledger"),
        (80, 1, 81, "wb_fixed_validate_byte"),
        (85, 1, 86, "wb_fixed_validate_reg"),
        (94, 4, 98, "wb_ledger"),
        (99, 1, 100, "wb_fixed_byte_ok"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache fixed scan relative target disagrees with linker map")
    if start + 103 != _map_value(map_text, prefix + "wb_validate_loop"):
        fail("WB cache fixed scan fallthrough disagrees with linker map")


def validate_boot_cache_variable_scan(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind normalized variable-MTRR guards and the loop backedge."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 728
    prefix = "cache_policy_range_type_common."
    expected = bytes.fromhex(BOOT_CACHE_VARIABLE_SCAN_HEX.read_text(encoding="ascii"))
    if len(expected) != 167 or not text_start <= start < start + 167 <= text_end:
        fail("WB cache variable scan certificate window is invalid")
    if kernel[start:start + 167] != expected:
        fail("linked WB cache variable scan differs from certificate")
    for pos, width, next_pc, symbol in (
        (6, 4, 10, "wb_ranges_valid"),
        (28, 4, 32, "wb_validate_next"),
        (37, 4, 41, "wb_ledger"),
        (57, 4, 61, "wb_ledger"),
        (66, 4, 70, "wb_ledger"),
        (77, 4, 81, "wb_ledger"),
        (98, 4, 102, "wb_ledger"),
        (113, 4, 117, "wb_ledger"),
        (124, 1, 125, "wb_type_ok"),
        (129, 1, 130, "wb_validate_wc"),
        (134, 1, 135, "wb_type_ok"),
        (139, 1, 140, "wb_type_ok"),
        (145, 4, 149, "wb_ledger"),
        (150, 1, 151, "wb_validate_next"),
        (158, 1, 159, "wb_ledger"),
        (163, 4, 167, "wb_validate_loop"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("WB cache variable scan relative target disagrees with linker map")
    if start + 167 != _map_value(map_text, prefix + "wb_ranges_valid"):
        fail("WB cache variable scan exit disagrees with linker map")


def validate_boot_cache_segment_loop(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind requested-end guards, actual segment CALL and loop backedge."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 895
    expected = bytes.fromhex(BOOT_CACHE_SEGMENT_LOOP_HEX.read_text(encoding="ascii"))
    if len(expected) != 83 or not text_start <= start < start + 83 <= text_end:
        fail("WB cache segment loop certificate window is invalid")
    if kernel[start:start + 83] != expected:
        fail("linked WB cache segment loop differs from certificate")
    for pos, width, next_pc, symbol in (
        (7, 1, 8, "cache_policy_range_type_common.wb_overflow"),
        (14, 1, 15, "cache_policy_range_type_common.wb_overflow"),
        (38, 4, 42, "cache_policy_type_at_segment"),
        (45, 1, 46, "cache_policy_range_type_common.wb_not_wb"),
        (57, 1, 58, "cache_policy_range_type_common.wb_ledger"),
        (63, 1, 64, "cache_policy_range_type_common.wb_advance"),
        (78, 1, 79, "cache_policy_range_type_common.wb_segment_loop"),
        (82, 1, 83, "cache_policy_range_type_common.wb_return"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, symbol) or not text_start <= target < text_end:
            fail("WB cache segment loop relative target disagrees with linker map")
    if start != _map_value(map_text, "cache_policy_range_type_common.wb_ranges_valid"):
        fail("WB cache segment loop entry disagrees with linker map")


def validate_boot_cache_range_return(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the WB error dispatcher and six-POP/RET sequence."""
    start = _map_value(map_text, "cache_policy_range_is_wb") + 996
    prefix = "cache_policy_range_type_common."
    expected = bytes.fromhex(BOOT_CACHE_RANGE_RETURN_HEX.read_text(encoding="ascii"))
    if len(expected) != 48 or not text_start <= start < start + 48 <= text_end:
        fail("WB cache range return certificate window is invalid")
    if kernel[start:start + 48] != expected:
        fail("linked WB cache range return differs from certificate")
    for offset, symbol in (
        (0, "wb_not_wb"),
        (7, "wb_flags_error"),
        (14, "wb_ledger"),
        (21, "wb_overflow"),
        (28, "wb_input"),
        (33, "wb_return"),
    ):
        if start + offset != _map_value(map_text, prefix + symbol):
            fail("WB cache range return entry disagrees with linker map")
    for pos, next_pc in ((6, 7), (13, 14), (20, 21), (27, 28)):
        target = start + next_pc + struct.unpack_from("<b", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + "wb_return") or not text_start <= target < text_end:
            fail("WB cache range return relative target disagrees with linker map")


def validate_boot_cache_uc_preflight(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the separate UC range entry and metadata guards."""
    start = _map_value(map_text, "cache_policy_range_is_uc")
    prefix = "cache_policy_range_is_uc."
    expected = bytes.fromhex(BOOT_CACHE_UC_PREFLIGHT_HEX.read_text(encoding="ascii"))
    if len(expected) != 112 or not text_start <= start < start + 112 <= text_end:
        fail("UC cache preflight certificate window is invalid")
    if kernel[start:start + 112] != expected:
        fail("linked UC cache preflight differs from certificate")
    for pos, next_pc, symbol in (
        (24, 28, "uc_input"),
        (37, 41, "uc_input"),
        (46, 50, "uc_input"),
        (59, 63, "uc_input"),
        (72, 76, "uc_input"),
        (86, 90, "uc_flags"),
        (98, 102, "uc_ledger"),
        (108, 112, "uc_ledger"),
    ):
        target = start + next_pc + struct.unpack_from("<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("UC cache preflight relative target disagrees with linker map")


def validate_boot_cache_uc_endpoints(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind UC CR0, width and endpoint guards."""
    start = _map_value(map_text, "cache_policy_range_is_uc") + 112
    prefix = "cache_policy_range_is_uc."
    expected = bytes.fromhex(BOOT_CACHE_UC_ENDPOINTS_HEX.read_text(encoding="ascii"))
    if len(expected) != 89 or not text_start <= start < start + 89 <= text_end:
        fail("UC cache endpoints certificate window is invalid")
    if kernel[start:start + 89] != expected:
        fail("linked UC cache endpoints differs from certificate")
    for pos, width, next_pc, symbol in (
        (26, 4, 30, "uc_ledger"),
        (37, 1, 38, "uc_ledger"),
        (46, 1, 47, "uc_ledger"),
        (54, 1, 55, "uc_ledger"),
        (59, 1, 60, "uc_ledger"),
        (78, 1, 79, "uc_overflow"),
        (83, 1, 84, "uc_overflow"),
        (88, 1, 89, "uc_overflow"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("UC cache endpoints relative target disagrees with linker map")


def validate_boot_cache_uc_pat_return(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind UC PAT checks, error dispatch and return."""
    start = _map_value(map_text, "cache_policy_range_is_uc") + 201
    prefix = "cache_policy_range_is_uc."
    expected = bytes.fromhex(BOOT_CACHE_UC_PAT_RETURN_HEX.read_text(encoding="ascii"))
    if len(expected) != 95 or not text_start <= start < start + 95 <= text_end:
        fail("UC cache PAT return certificate window is invalid")
    if kernel[start:start + 95] != expected:
        fail("linked UC cache PAT return differs from certificate")
    for offset, symbol in (
        (51, "uc_input"),
        (58, "uc_flags"),
        (65, "uc_ledger"),
        (72, "uc_overflow"),
        (79, "uc_not_uc"),
        (84, "uc_return"),
    ):
        if start + offset != _map_value(map_text, prefix + symbol):
            fail("UC cache PAT return entry disagrees with linker map")
    for pos, next_pc, symbol in (
        (19, 20, "uc_ledger"),
        (32, 33, "uc_ledger"),
        (46, 47, "uc_not_uc"),
        (50, 51, "uc_return"),
        (57, 58, "uc_return"),
        (64, 65, "uc_return"),
        (71, 72, "uc_return"),
        (78, 79, "uc_return"),
    ):
        target = start + next_pc + struct.unpack_from("<b", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("UC cache PAT return relative target disagrees with linker map")


def validate_boot_cache_segment_entry(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind segment-helper entry and fixed/variable routing."""
    start = _map_value(map_text, "cache_policy_type_at_segment")
    prefix = "cache_policy_type_at_segment."
    expected = bytes.fromhex(BOOT_CACHE_SEGMENT_ENTRY_HEX.read_text(encoding="ascii"))
    if len(expected) != 87 or not text_start <= start < start + 87 <= text_end:
        fail("cache segment entry certificate window is invalid")
    if kernel[start:start + 87] != expected:
        fail("linked cache segment entry differs from certificate")
    for pos, width, next_pc, symbol in (
        (61, 4, 65, "type_variable"),
        (74, 4, 78, "type_variable"),
        (86, 1, 87, "type_fixed_512"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("cache segment entry relative target disagrees with linker map")


def validate_boot_cache_fixed_selection(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind all fixed MTRR selection branches, extraction, and output store."""
    start = _map_value(map_text, "cache_policy_type_at_segment") + 87
    prefix = "cache_policy_type_at_segment."
    expected = bytes.fromhex(BOOT_CACHE_FIXED_SELECTION_HEX.read_text(encoding="ascii"))
    if len(expected) != 228 or not text_start <= start < start + 228 <= text_end:
        fail("cache fixed selection certificate window is invalid")
    if kernel[start:start + 228] != expected:
        fail("linked cache fixed selection differs from certificate")
    for offset, symbol in (
        (197, "type_fixed_extract"),
        (86, "type_fixed_640"),
        (136, "type_fixed_768"),
        (33, "type_fixed_512"),
        (228, "type_variable"),
    ):
        if start + offset != _map_value(map_text, prefix + symbol):
            fail("cache fixed selection entry disagrees with linker map")
    for pos, width, next_pc, symbol in (
        (29, 4, 33, "type_fixed_extract"),
        (41, 1, 42, "type_fixed_640"),
        (85, 1, 86, "type_fixed_extract"),
        (94, 1, 95, "type_fixed_768"),
        (135, 1, 136, "type_fixed_extract"),
        (224, 4, 228, "type_return"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("cache fixed selection relative target disagrees with linker map")


def validate_boot_cache_variable_selection(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind variable segment loop initialization and membership branches."""
    start = _map_value(map_text, "cache_policy_type_at_segment") + 315
    prefix = "cache_policy_type_at_segment."
    expected = bytes.fromhex(BOOT_CACHE_VARIABLE_SELECTION_HEX.read_text(encoding="ascii"))
    if len(expected) != 61 or not text_start <= start < start + 61 <= text_end:
        fail("cache variable selection certificate window is invalid")
    if kernel[start:start + 61] != expected:
        fail("linked cache variable selection differs from certificate")
    if start != _map_value(map_text, prefix + "type_variable") or start + 12 != _map_value(map_text, prefix + "type_variable_loop"):
        fail("cache variable selection entry disagrees with linker map")
    for pos, width, next_pc, symbol in (
        (19, 4, 23, "type_variable_done"),
        (40, 1, 41, "type_variable_next"),
        (55, 1, 56, "type_before_range"),
        (60, 1, 61, "type_variable_next"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("cache variable selection relative target disagrees with linker map")


def validate_boot_cache_overlap_resolve(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind matching MTRR overlap decisions and match counter."""
    start = _map_value(map_text, "cache_policy_type_at_segment") + 376
    prefix = "cache_policy_type_at_segment."
    expected = bytes.fromhex(BOOT_CACHE_OVERLAP_RESOLVE_HEX.read_text(encoding="ascii"))
    if len(expected) != 79 or not text_start <= start < start + 79 <= text_end:
        fail("cache overlap resolve certificate window is invalid")
    if kernel[start:start + 79] != expected:
        fail("linked cache overlap resolve differs from certificate")
    if start + 79 != _map_value(map_text, prefix + "type_update_end"):
        fail("cache overlap resolve fallthrough disagrees with linker map")
    for pos, next_pc, symbol in (
        (4, 5, "type_first_match"),
        (9, 10, "type_same_match"),
        (15, 16, "type_uc_match"),
        (20, 21, "type_uc_match"),
        (26, 27, "type_overlap_check_reverse"),
        (31, 32, "type_undefined"),
        (39, 40, "type_same_match"),
        (45, 46, "type_undefined"),
        (50, 51, "type_undefined"),
        (58, 59, "type_same_match"),
        (69, 70, "type_update_end"),
    ):
        target = start + next_pc + struct.unpack_from("<b", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("cache overlap resolve relative target disagrees with linker map")


def validate_boot_cache_boundary_update(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind boundary updates, index backedge and variable exits."""
    start = _map_value(map_text, "cache_policy_type_at_segment") + 455
    prefix = "cache_policy_type_at_segment."
    expected = bytes.fromhex(BOOT_CACHE_BOUNDARY_UPDATE_HEX.read_text(encoding="ascii"))
    if len(expected) != 47 or not text_start <= start < start + 47 <= text_end:
        fail("cache boundary update certificate window is invalid")
    if kernel[start:start + 47] != expected:
        fail("linked cache boundary update differs from certificate")
    for offset, symbol in (
        (0, "type_update_end"),
        (12, "type_before_range"),
        (22, "type_variable_next"),
        (30, "type_variable_done"),
        (42, "type_undefined"),
        (47, "type_return"),
    ):
        if start + offset != _map_value(map_text, prefix + symbol):
            fail("cache boundary update entry disagrees with linker map")
    for pos, width, next_pc, symbol in (
        (5, 1, 6, "type_variable_next"),
        (11, 1, 12, "type_variable_next"),
        (17, 1, 18, "type_variable_next"),
        (26, 4, 30, "type_variable_loop"),
        (41, 1, 42, "type_return"),
    ):
        target = start + next_pc + struct.unpack_from("<b" if width == 1 else "<i", kernel, start + pos)[0]
        if target != _map_value(map_text, prefix + symbol) or not text_start <= target < text_end:
            fail("cache boundary update relative target disagrees with linker map")


def validate_boot_cache_segment_return(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the segment helper's five-register return."""
    start = _map_value(map_text, "cache_policy_type_at_segment") + 502
    expected = bytes.fromhex(BOOT_CACHE_SEGMENT_RETURN_HEX.read_text(encoding="ascii"))
    if len(expected) != 14 or not text_start <= start < start + 14 <= text_end:
        fail("cache segment return certificate window is invalid")
    if kernel[start:start + 14] != expected:
        fail("linked cache segment return differs from certificate")
    if start != _map_value(map_text, "cache_policy_type_at_segment.type_return"):
        fail("cache segment return entry disagrees with linker map")
    if start + 14 != _map_value(map_text, "cache_policy_verify_live_snapshot"):
        fail("cache segment return end disagrees with linker map")

def validate_boot_cache_capture_entry(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the cache-policy capture prologue and argument-register setup."""
    start = _map_value(map_text, "cache_policy_capture")
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_ENTRY_HEX.read_text(encoding="ascii"))
    if len(expected) != 32 or not text_start <= start < start + 32 <= text_end:
        fail("cache-policy capture entry certificate window is invalid")
    if kernel[start:start + 32] != expected:
        fail("linked cache-policy capture entry differs from certificate")


def validate_boot_cache_capture_guards(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the capture pointer/capacity guard bytes and all rel32 targets."""
    start = _map_value(map_text, "cache_policy_capture") + 32
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_GUARDS_HEX.read_text(encoding="ascii"))
    if len(expected) != 119 or not text_start <= start < start + 119 <= text_end:
        fail("cache capture guards certificate window is invalid")
    raw = bytearray(kernel[start:start + 119])
    if len(raw) != 119:
        fail("cache capture guards certificate window is truncated")
    for pos, symbol in (
        (17, "capture_input"), (30, "capture_input"),
        (39, "capture_input"), (52, "capture_input"),
        (61, "capture_input"), (74, "capture_input"),
        (83, "capture_input"), (96, "capture_input"),
        (105, "capture_capacity"), (115, "capture_capacity"),
    ):
        target = start + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
        if target != _map_value(map_text, "cache_policy_capture." + symbol) or not text_start <= target < text_end:
            fail("cache capture guards certificate branch target disagrees with linker map")
        raw[pos:pos + 4] = b"\0" * 4
    if raw != expected:
        fail("linked cache capture guards differ from certificate")


def validate_boot_cache_capture_extents(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind linked extent arithmetic and all six half-open disjointness checks."""
    start = _map_value(map_text, "cache_policy_capture") + 151
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_EXTENTS_HEX.read_text(encoding="ascii"))
    if len(expected) != 267 or not text_start <= start < start + 267 <= text_end:
        fail("cache capture extents certificate window is invalid")
    raw = bytearray(kernel[start:start + 267])
    if len(raw) != 267:
        fail("cache capture extents certificate window is truncated")
    for pos, symbol in (
        (13, "capture_overflow"), (36, "capture_overflow"),
        (61, "capture_overflow"), (87, "capture_overflow"),
        (120, "capture_input"), (148, "capture_input"),
        (176, "capture_input"), (205, "capture_input"),
        (234, "capture_input"), (263, "capture_input"),
    ):
        target = start + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
        if target != _map_value(map_text, "cache_policy_capture." + symbol) or not text_start <= target < text_end:
            fail("cache capture extents certificate branch target disagrees with linker map")
        raw[pos:pos + 4] = b"\0" * 4
    for pos, target_offset in (
        (105, 124), (117, 124), (133, 152), (145, 152),
        (161, 180), (173, 180), (190, 209), (202, 209),
        (219, 238), (231, 238), (248, 267), (260, 267),
    ):
        target = start + pos + 2 + struct.unpack_from("<b", raw, pos + 1)[0]
        if target != start + target_offset:
            fail("cache capture extents certificate local branch target is invalid")
    if raw != expected:
        fail("linked cache capture extents differ from certificate")


def validate_boot_cache_capture_cpu_paging(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the capture feature, paging-valid and physical-width checks."""
    start = _map_value(map_text, "cache_policy_capture") + 418
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_CPU_PAGING_HEX.read_text(encoding="ascii"))
    if len(expected) != 95 or not text_start <= start < start + 95 <= text_end:
        fail("cache capture CPU paging certificate window is invalid")
    raw = bytearray(kernel[start:start + 95])
    if len(raw) != 95:
        fail("cache capture CPU paging certificate window is truncated")
    for pos, symbol in (
        (11, "capture_cpu"), (26, "capture_cpu"), (41, "capture_cpu"),
        (55, "capture_paging"), (71, "capture_cpu"), (81, "capture_cpu"),
        (91, "capture_paging"),
    ):
        target = start + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
        if target != _map_value(map_text, "cache_policy_capture." + symbol) or not text_start <= target < text_end:
            fail("cache capture CPU paging certificate branch target disagrees with linker map")
        raw[pos:pos + 4] = b"\0" * 4
    if raw != expected:
        fail("linked cache capture CPU paging differs from certificate")


def validate_boot_cache_capture_cr0_init(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the live CR0 guard and cache-info/range initialization slice."""
    start = _map_value(map_text, "cache_policy_capture") + 513
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_CR0_INIT_HEX.read_text(encoding="ascii"))
    if len(expected) != 126 or not text_start <= start < start + 126 <= text_end:
        fail("cache capture CR0 initialization certificate window is invalid")
    raw = bytearray(kernel[start:start + 126])
    if len(raw) != 126:
        fail("cache capture CR0 initialization certificate window is truncated")
    paging_error = _map_value(map_text, "cache_policy_capture.capture_paging")
    if not text_start <= paging_error < text_end:
        fail("cache capture CR0 initialization certificate target is outside .text")
    for pos in (31, 42, 54):
        target = start + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
        if target != paging_error:
            fail("cache capture CR0 initialization certificate branch target disagrees with linker map")
        raw[pos:pos + 4] = b"\0" * 4
    if raw != expected:
        fail("linked cache capture CR0 initialization differs from certificate")



def validate_boot_cache_capture_variable_read(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind variable-MTRR raw pair reads and the PHYSMASK.V branch."""
    start = _map_value(map_text, "cache_policy_capture.capture_variable_loop")
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_VARIABLE_READ_HEX.read_text(encoding="ascii"))
    if len(expected) != 69 or not text_start <= start < start + 69 <= text_end:
        fail("cache capture variable-read certificate window is invalid")
    raw = bytearray(kernel[start:start + 69])
    if len(raw) != 69:
        fail("cache capture variable-read certificate window is truncated")
    for pos, symbol in ((11, "capture_success"), (65, "capture_variable_next")):
        target = start + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
        expected_target = _map_value(map_text, "cache_policy_capture." + symbol)
        if target != expected_target or not text_start <= target < text_end:
            fail("cache capture variable-read branch target disagrees with linker map")
        raw[pos:pos + 4] = b"\0" * 4
    if raw != expected:
        fail("linked cache capture variable-read slice differs from certificate")


def validate_boot_cache_capture_variable_normalize(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind variable-MTRR reserved-bit, mask, size, alignment and limit checks."""
    start = _map_value(map_text, "cache_policy_capture.capture_variable_loop") + 69
    expected = bytes.fromhex(BOOT_CACHE_CAPTURE_VARIABLE_NORMALIZE_HEX.read_text(encoding="ascii"))
    if len(expected) != 229 or not text_start <= start < start + 229 <= text_end:
        fail("cache capture variable-normalize certificate window is invalid")
    raw = bytearray(kernel[start:start + 229])
    if len(raw) != 229:
        fail("cache capture variable-normalize certificate window is truncated")
    error = _map_value(map_text, "cache_policy_capture.capture_mtrr_error")
    wc = _map_value(map_text, "cache_policy_capture.capture_variable_wc")
    type_ok = _map_value(map_text, "cache_policy_capture.capture_variable_type_ok")
    # UC, WT and WP must enter the same code as the WB fallthrough, even
    # when the linker symbol and all three branch displacements move together.
    if type_ok != start + 100:
        fail("cache capture variable-normalize branch target misses the WB fallthrough")
    branches = (
        (25, 4, error), (54, 4, error), (71, 1, type_ok), (77, 4, wc),
        (85, 1, type_ok), (90, 1, type_ok), (96, 4, error), (126, 4, error),
        (135, 4, error), (150, 4, error), (177, 4, error), (202, 4, error),
        (214, 4, error), (225, 4, error),
    )
    for pos, width, expected_target in branches:
        displacement = struct.unpack_from("<b" if width == 1 else "<i", raw, pos)[0]
        target = start + pos + width + displacement
        if target != expected_target or not text_start <= target < text_end:
            fail("cache capture variable-normalize branch target disagrees with linker map")
        raw[pos:pos + width] = b"\0" * width
    if raw != expected:
        fail("linked cache capture variable-normalize slice differs from certificate")


def validate_boot_overlap_calls(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Certify the first three planner overlap CALL and TEST/JNE sites."""
    planner = _map_value(map_text, "boot_map_plan_build")
    helper = _map_value(map_text, "boot_map_ranges_overlap")
    start = planner + 0x144
    expected = bytes.fromhex(BOOT_OVERLAP_CALLS_HEX.read_text(encoding="ascii"))
    if len(expected) != 105 or not text_start <= start < start + 105 <= text_end:
        fail("boot-overlap calls certificate window is invalid")
    if kernel[start:start + 105] != expected:
        fail("linked boot-overlap calls differ from their Lean certificate")
    for end in (31, 66, 97):
        if start + end + struct.unpack_from("<i", kernel, start + end - 4)[0] != helper:
            fail("boot-overlap calls destination disagrees with linker symbol")
    branches = [start + end + struct.unpack_from("<i", kernel, start + end - 4)[0]
                for end in (39, 74, 105)]
    if len(set(branches)) != 1 or not text_start <= branches[0] < text_end:
        fail("boot-overlap calls rejection destination is inconsistent")



def validate_elf_stack_at_base_store(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the Linux AT_BASE value store to its linked instruction certificate."""
    start = _map_value(map_text, "kernel_elf64_prepare_linux_stack.at_base_load_store")
    expected = bytes.fromhex(ELF_STACK_AT_BASE_HEX.read_text(encoding="ascii"))
    if len(expected) != 8 or not text_start <= start < start + 8 <= text_end:
        fail("ELF AT_BASE store certificate window is invalid")
    if kernel[start:start + 8] != expected:
        fail("linked ELF AT_BASE store differs from its certificate")


def validate_elf_dynamic_at_base_zero(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the dynamic-init caller's zero AT_BASE argument to its certificate."""
    start = _map_value(map_text, "kernel_run_init.dynamic_interp_base_zero_instruction")
    expected = bytes.fromhex(ELF_DYNAMIC_AT_BASE_ZERO_HEX.read_text(encoding="ascii"))
    if len(expected) != 8 or not text_start <= start < start + 8 <= text_end:
        fail("ELF dynamic-init AT_BASE zero certificate window is invalid")
    if kernel[start:start + 8] != expected:
        fail("linked ELF dynamic-init AT_BASE zero differs from its certificate")


def validate_elf_interpreter_base_publish(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the validated interpreter load-bias publication to its argument field."""
    start = _map_value(map_text, "kernel_run_init.dynamic_interp_base_publish_instruction")
    expected = bytes.fromhex(ELF_INTERPRETER_BASE_PUBLISH_HEX.read_text(encoding="ascii"))
    if len(expected) != 4 or not text_start <= start < start + 4 <= text_end:
        fail("ELF interpreter AT_BASE publication certificate window is invalid")
    if kernel[start:start + 4] != expected:
        fail("ELF interpreter AT_BASE publication differs from its Lean certificate")


def validate_elf_interpreter_entry_store(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the interpreter-entry publication store and its RIP-relative target."""
    start = _map_value(map_text, "kernel_run_init.dynamic_interp_entry_store_instruction")
    expected = bytes.fromhex(ELF_INTERPRETER_ENTRY_STORE_HEX.read_text(encoding="ascii"))
    if len(expected) != 7 or not text_start <= start < start + 7 <= text_end:
        fail("ELF interpreter entry store certificate window is invalid")
    process_state = _map_value(map_text, "kernel_elf64_process_state")
    target = process_state + 24  # ELF64_PROCESS_STATE.entry_point
    _compare_linked_window(kernel, start, expected, [(3, 4)], "ELF interpreter entry store")
    displacement = struct.unpack_from("<i", kernel, start + 3)[0]
    if start + 7 + displacement != target:
        fail("ELF interpreter entry store does not target process_state.entry_point")


def validate_linux_task_identity(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the init-task identity bytes and the linked field-read sequence."""
    record = _map_value(map_text, "kernel_user_init_task_identity")
    record_expected = bytes.fromhex(LINUX_TASK_IDENTITY_RECORD_HEX.read_text(encoding="ascii"))
    if len(record_expected) != 20 or not 0 <= record <= len(kernel) - len(record_expected):
        fail("Linux task identity record range is invalid")
    if kernel[record:record + len(record_expected)] != record_expected:
        fail("Linux task identity record differs from its Lean certificate")

    base_start = _map_value(map_text, "kernel_user_exit_handler.task_identity_base_instruction")
    base_expected = bytes.fromhex(LINUX_TASK_IDENTITY_BASE_HEX.read_text(encoding="ascii"))
    if len(base_expected) != 7 or not text_start <= base_start < base_start + 7 <= text_end:
        fail("Linux task identity base certificate window is invalid")
    _compare_linked_window(kernel, base_start, base_expected, [(3, 4)], "Linux task identity base")
    displacement = struct.unpack_from("<i", kernel, base_start + 3)[0]
    if base_start + 7 + displacement != record:
        fail("Linux task identity base does not target the identity record")

    read_start = _map_value(map_text, "kernel_user_exit_handler.task_identity_read_instruction")
    read_expected = bytes.fromhex(LINUX_TASK_IDENTITY_READ_HEX.read_text(encoding="ascii"))
    if len(read_expected) != 3 or not text_start <= read_start < read_start + 3 <= text_end:
        fail("Linux task identity read certificate window is invalid")
    if kernel[read_start:read_start + 3] != read_expected:
        fail("Linux task identity DWORD read differs from its Lean certificate")


def validate_elf_backing_reserved(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Reject a widened read into the following backing descriptor."""
    start = _map_value(map_text, "kernel_elf64_apply_relative_relocations.backing_reserved_instruction")
    expected = bytes.fromhex(ELF_BACKING_RESERVED_HEX.read_text(encoding="ascii"))
    if len(expected) != 4 or not text_start <= start < start + 4 <= text_end:
        fail("ELF backing reserved certificate window is invalid")
    if kernel[start:start + 4] != expected:
        fail("linked ELF backing reserved comparison differs from its Lean certificate")
    failure = _map_value(map_text, "kernel_elf64_apply_relative_relocations.resolve_fail")
    certificate = bytes.fromhex(ELF_BACKING_FAILURE_HEX.read_text(encoding="ascii"))
    if len(certificate) != 9 or not start + 10 < failure < failure + 7 <= text_end:
        fail("ELF backing failure certificate window is invalid")
    if kernel[start + 4:start + 6] != certificate[:2] or len(kernel) < start + 10:
        fail("ELF backing failure branch opcode differs from its certificate")
    displacement, = struct.unpack_from("<i", kernel, start + 6)
    if start + 10 + displacement != failure:
        fail("ELF backing failure branch target disagrees with linker map")
    if kernel[failure:failure + 7] != certificate[2:]:
        fail("ELF backing failure return differs from its certificate")


def validate_elf_relative_relocation_store(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the RELATIVE relocation's eight-byte publication store to Lean."""
    start = _map_value(
        map_text,
        "kernel_elf64_apply_relative_relocations.relative_relocation_store_instruction",
    )
    expected = bytes.fromhex(ELF_RELATIVE_RELOCATION_STORE_HEX.read_text(encoding="ascii"))
    if len(expected) != 3 or not text_start <= start < start + 3 <= text_end:
        fail("ELF relative-relocation store certificate window is invalid")
    if kernel[start:start + 3] != expected:
        fail("linked ELF relative-relocation store differs from its Lean certificate")
    compare = bytes.fromhex(ELF_RELATIVE_RELOCATION_COMPARE_HEX.read_text(encoding="ascii"))
    if len(compare) != 3 or start + 6 > text_end:
        fail("ELF relative-relocation compare certificate window is invalid")
    if kernel[start + 3:start + 6] != compare:
        fail("linked ELF relative-relocation compare differs from its Lean certificate")


def validate_elf_interpreter_path_copy(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind CLD/REP MOVSB used by the validated PT_INTERP path-copy helper."""
    start = _map_value(map_text, "kernel_elf64_copy_interpreter_path.interpreter_path_copy_instruction")
    expected = bytes.fromhex(ELF_INTERPRETER_PATH_COPY_HEX.read_text(encoding="ascii"))
    if len(expected) != 3 or not text_start <= start < start + 3 <= text_end:
        fail("ELF interpreter path copy certificate window is invalid")
    if kernel[start:start + 3] != expected:
        fail("linked ELF interpreter path copy differs from its certificate")


def validate_elf_interpreter_pair(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the linked ET_DYN/non-nested/capacity predicate to its Lean certificate."""
    start = _map_value(map_text, "kernel_elf64_interpreter_plan_is_acceptable")
    expected = bytes.fromhex(ELF_INTERPRETER_PAIR_HEX.read_text(encoding="ascii"))
    if len(expected) != 35 or not text_start <= start < start + 35 <= text_end:
        fail("ELF interpreter pair certificate window is invalid")
    if kernel[start:start + 35] != expected:
        fail("linked ELF interpreter pair guard differs from its certificate")



def validate_bucket_delta_tails(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the shared bucket-delta clamp/count tail at both production entries."""
    expected = bytes.fromhex(BUCKET_DELTA_TAIL_HEX.read_text(encoding="ascii"))
    for function, clamp in (
        ("boot_map_bucket_delta", "bucket_first"),
        ("direct_map_install_bucket_delta", "bucket_clamp_done"),
    ):
        start = _map_value(map_text, function) + 37
        join = _map_value(map_text, f"{function}.{clamp}")
        if len(expected) != 36 or join != start + 18 or not text_start <= start < start + 36 <= text_end:
            fail(f"{function} bucket-delta tail certificate window is invalid")
        if kernel[start:start + 36] != expected:
            fail(f"linked {function} bucket-delta tail differs from its Lean certificate")


def validate_paging_canonical(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete linked canonical-address check to PagingCanonical.lean."""
    start = _map_value(map_text, "paging_smp_is_canonical")
    expected = bytes.fromhex(PAGING_CANONICAL_HEX.read_text(encoding="ascii"))
    if len(expected) != 40 or not text_start <= start < start + 40 <= text_end:
        fail("paging canonical-address certificate window is invalid")
    if kernel[start:start + 40] != expected:
        fail("linked paging canonical-address check differs from its Lean certificate")


def validate_ecam_width(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete linked ECAM physical-width check to EcamWidth.lean."""
    start = _map_value(map_text, "pcie_ecam_validate_physical_address")
    expected = bytes.fromhex(ECAM_WIDTH_HEX.read_text(encoding="ascii"))
    if len(expected) != 52 or not text_start <= start < start + 52 <= text_end:
        fail("ECAM physical-width certificate window is invalid")
    if kernel[start:start + 52] != expected:
        fail("linked ECAM physical-width check differs from its Lean certificate")

def validate_ranges_disjoint(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete linked range-disjointness check to RangesDisjoint.lean."""
    start = _map_value(map_text, "paging_space_ranges_disjoint")
    expected = bytes.fromhex(RANGES_DISJOINT_HEX.read_text(encoding="ascii"))
    if len(expected) != 45 or not text_start <= start < start + 45 <= text_end:
        fail("range-disjointness certificate window is invalid")
    if kernel[start:start + 45] != expected:
        fail("linked range-disjointness check differs from its Lean certificate")


def validate_bucket_delta(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind both byte-identical bucket-delta helpers to BucketDelta.lean."""
    expected = bytes.fromhex(BUCKET_DELTA_HEX.read_text(encoding="ascii"))
    for symbol in ("boot_map_bucket_delta", "direct_map_install_bucket_delta"):
        start = _map_value(map_text, symbol)
        if len(expected) != 83 or not text_start <= start < start + 83 <= text_end:
            fail(f"{symbol} certificate window is invalid")
        if kernel[start:start + 83] != expected:
            fail(f"linked {symbol} differs from its Lean certificate")


def validate_ap_canonical(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete AP-trampoline canonical-address check to ApCanonical.lean."""
    start = _map_value(map_text, "ap_trampoline_validate_canonical")
    expected = bytes.fromhex(AP_CANONICAL_HEX.read_text(encoding="ascii"))
    if len(expected) != 50 or not text_start <= start < start + 50 <= text_end:
        fail("AP canonical-address certificate window is invalid")
    if kernel[start:start + 50] != expected:
        fail("linked AP canonical-address check differs from its Lean certificate")


def validate_page_access_canonical(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete page-access canonical-address check to PageAccessCanonical.lean."""
    start = _map_value(map_text, "page_access_is_canonical")
    expected = bytes.fromhex(PAGE_ACCESS_CANONICAL_HEX.read_text(encoding="ascii"))
    if len(expected) != 46 or not text_start <= start < start + 46 <= text_end:
        fail("page-access canonical certificate window is invalid")
    if kernel[start:start + 46] != expected:
        fail("linked page-access canonical check differs from its Lean certificate")


def validate_ext4_read_uses_disk(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete ext4 read-source predicate to Ext4ReadUsesDisk.lean."""
    start = _map_value(map_text, "ext4_read_uses_disk")
    expected = bytes.fromhex(EXT4_READ_USES_DISK_HEX.read_text(encoding="ascii"))
    if len(expected) != 8 or not text_start <= start < start + 8 <= text_end:
        fail("ext4 read-source certificate window is invalid")
    if kernel[start:start + 8] != expected:
        fail("linked ext4 read-source predicate differs from its Lean certificate")


def validate_tail_wrappers(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind each tail-call wrapper to its TailWrappers.lean listing and target."""
    lines = TAIL_WRAPPERS_HEX.read_text(encoding="ascii").split()
    if len(lines) != len(TAIL_WRAPPERS):
        fail("tail-wrapper certificate and table disagree")
    for (name, target, kind), line in zip(TAIL_WRAPPERS, lines):
        expected = bytes.fromhex(line)
        start = _map_value(map_text, name)
        end = start + len(expected)
        if not text_start <= start < end <= text_end:
            fail(f"tail wrapper {name} certificate window is invalid")
        if kernel[start:end] != expected:
            fail(f"linked tail wrapper {name} differs from its Lean certificate")
        if kind == "fall":
            rel = 0
        elif kind == "rel32":
            if expected[-5] != 0xE9:
                fail(f"tail wrapper {name} does not end in JMP rel32")
            rel = struct.unpack_from("<i", expected, len(expected) - 4)[0]
        else:
            if expected[-2] != 0xEB:
                fail(f"tail wrapper {name} does not end in JMP rel8")
            rel = struct.unpack_from("<b", expected, len(expected) - 1)[0]
        if end + rel != _map_value(map_text, target):
            fail(f"tail wrapper {name} does not jump to {target}")


def validate_checksums(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind both byte-identical table-checksum loops to Checksum.lean."""
    expected = bytes.fromhex(CHECKSUM_HEX.read_text(encoding="ascii"))
    for symbol in ("acpi_checksum", "fadt_checksum"):
        start = _map_value(map_text, symbol)
        if len(expected) != 12 or not text_start <= start < start + 12 <= text_end:
            fail(f"{symbol} certificate window is invalid")
        if kernel[start:start + 12] != expected:
            fail(f"linked {symbol} differs from its Lean certificate")


def validate_process_root_release(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the process-root release wrapper and its tail-call target."""
    start = _map_value(map_text, "page_allocator_process_root_release")
    expected = bytes.fromhex(PROCESS_ROOT_RELEASE_HEX.read_text(encoding="ascii"))
    if len(expected) != 32 or not text_start <= start < start + 32 <= text_end:
        fail("process-root release certificate window is invalid")
    if kernel[start:start + 32] != expected:
        fail("linked process-root release differs from its Lean certificate")
    rel = struct.unpack_from("<i", expected, 25)[0]
    if start + 29 + rel != _map_value(map_text, "page_allocator_release"):
        fail("process-root release does not jump to page_allocator_release")


def validate_ext4_directory_uses_disk(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the complete ext4 directory read-source predicate to its Lean proof."""
    start = _map_value(map_text, "ext4_directory_uses_disk")
    expected = bytes.fromhex(EXT4_DIRECTORY_USES_DISK_HEX.read_text(encoding="ascii"))
    if len(expected) != 32 or not text_start <= start < start + 32 <= text_end:
        fail("ext4 directory read-source certificate window is invalid")
    if kernel[start:start + 32] != expected:
        fail("linked ext4 directory read-source predicate differs from its Lean certificate")


def validate_elf_interpreter_rebase(kernel: bytes, map_text: str, text_start: int, text_end: int) -> None:
    """Bind the linked interpreter-address addition to its Lean certificate."""
    start = _map_value(
        map_text,
        "kernel_elf64_place_interpreter_plan.interpreter_rebase_entry_add_instruction",
    )
    expected = bytes.fromhex(ELF_INTERPRETER_REBASE_HEX.read_text(encoding="ascii"))
    if len(expected) != 3 or not text_start <= start < start + 3 <= text_end:
        fail("ELF interpreter rebase certificate window is invalid")
    if kernel[start:start + 3] != expected:
        fail("linked ELF interpreter rebase instruction differs from its certificate")



def validate_kernel(kernel: bytes, map_text: str, relocation_elf: bytes | None = None) -> dict[str, int]:
    """Check the flat image against linker map data and, when available, ELF symbols."""
    if len(kernel) < 32 or len(kernel) >= MAX_KERNEL_BYTES:
        fail(f"kernel file size {len(kernel)} is outside the accepted range")
    magic, version, header_size, entry_offset, memory_size = struct.unpack_from("<QIIQQ", kernel, 0)
    if magic != KERNEL_MAGIC:
        fail("kernel image magic does not match")
    if version != 1 or header_size != 32:
        fail("unsupported kernel image header version or size")
    if entry_offset < PAGE_SIZE or entry_offset % PAGE_SIZE or entry_offset >= len(kernel):
        fail("kernel entry offset is not in the page-aligned executable payload")
    if not (len(kernel) <= memory_size <= MAX_KERNEL_BYTES):
        fail("kernel in-memory footprint is smaller than the file or exceeds 4 MiB")

    map_entry = _map_value(map_text, "kernel_entry")
    map_header_start = _map_value(map_text, "__kernel_header_start")
    map_header_end = _map_value(map_text, "__kernel_header_end")
    # LLD's map prints the current location counter for expression assignments,
    # which is not necessarily the symbol's value when trailing output sections
    # are empty. The retained ELF symbol table is authoritative in native builds.
    map_file_end = _map_value(map_text, "__image_file_end")
    map_memory_size = _map_value(map_text, "__kernel_memory_size")
    if relocation_elf is not None:
        try:
            relocation_info = audit_elf(relocation_elf)
        except RelocationAuditError as exc:
            fail(f"kernel relocation ELF failed validation: {exc}")
        map_file_end = relocation_info.file_end
        if relocation_info.kernel_entry != map_entry:
            fail("relocation ELF kernel_entry disagrees with linker map")
        if relocation_info.memory_size != map_memory_size:
            fail("relocation ELF runtime size disagrees with linker map")
    if map_header_start != 0 or map_header_end - map_header_start != 32:
        fail("linker map does not place an exact 32-byte header at image offset zero")
    if map_entry != entry_offset:
        fail(f"kernel header entry offset 0x{entry_offset:X} disagrees with linker map 0x{map_entry:X}")
    if map_file_end != len(kernel):
        fail(f"linker file end 0x{map_file_end:X} disagrees with kernel size 0x{len(kernel):X}")
    if map_memory_size != memory_size:
        fail(f"kernel memory size 0x{memory_size:X} disagrees with linker map 0x{map_memory_size:X}")

    section_pattern = re.compile(
        r"(?m)^\s*([0-9A-Fa-f]+)\s+[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+\d+\s+(\.kernel_header|\.text|\.rodata|\.data|\.bss)\s*$"
    )
    sections = [
        (name, int(address, 16), int(size, 16))
        for address, size, name in section_pattern.findall(map_text)
    ]
    expected_names = [".kernel_header", ".text", ".rodata", ".data", ".bss"]
    if [name for name, _, _ in sections] != expected_names:
        fail("linker map does not contain exactly ordered header/text/rodata/data/bss output sections")
    addresses = [address for _, address, _ in sections]
    if addresses[0] != 0 or any(address % PAGE_SIZE for address in addresses):
        fail("linker output sections do not begin at zero on page boundaries")
    if any(left > right for left, right in zip(addresses, addresses[1:])):
        fail("linker output section addresses are out of order")
    for index, (name, address, size) in enumerate(sections[:-1]):
        next_address = sections[index + 1][1]
        if size and address + size > next_address:
            fail(f"linker output section {name} overlaps the following section")
    text_address, text_size = addresses[1], sections[1][2]
    if text_size == 0 or not text_address <= entry_offset < text_address + text_size:
        fail("kernel entry offset is not inside the executable text output section")
    if addresses[-1] >= memory_size:
        fail("BSS starts outside the declared runtime image footprint")
    if map_file_end > addresses[-1]:
        fail("file-backed kernel bytes extend into the BSS output section")
    plain_kernel = kernel
    kernel = CertifiedWindowRecorder(plain_kernel)
    validate_ext4_validator(kernel, map_text, text_address, text_address + text_size)
    validate_ext4_validator_caller(kernel, map_text, text_address, text_address + text_size)
    validate_boot_section(kernel, map_text, text_address, text_address + text_size)
    validate_boot_range(kernel, map_text, text_address, text_address + text_size)
    validate_boot_range_guard(kernel, map_text, text_address, text_address + text_size)
    validate_boot_range_stack(kernel, map_text, text_address, text_address + text_size)
    if addresses[-1] + sections[-1][2] != memory_size:
        fail("linked BSS extent disagrees with the kernel runtime image size")
    validate_boot_allocations(map_text, addresses[-1], memory_size)
    validate_boot_context_init(kernel, map_text, text_address, text_address + text_size)
    validate_boot_overlap(kernel, map_text, text_address, text_address + text_size)
    validate_direct_map_overlap(kernel, map_text, text_address, text_address + text_size)
    validate_boot_overlap_calls(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_entry(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_preflight(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_overlap_rest(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_raw_map(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_raw_overlap(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_descriptor_array(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_descriptor_overlap(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_paging_validation(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_cache_image(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_output_init(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_section_calls(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_bootinfo_page(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_raw_map_page(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_ap_page(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_acpi_loop(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_framebuffer(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_seal(kernel, map_text, text_address, text_address + text_size)
    validate_boot_planner_return(kernel, map_text, text_address, text_address + text_size)
    validate_boot_descriptor_preflight(kernel, map_text, text_address, text_address + text_size)
    validate_boot_descriptor_scan(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_wrapper(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_range_preflight(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_cr0_width(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_pat(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_mtrr_capability(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_array_storage(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_fixed_scan(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_variable_scan(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_segment_loop(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_range_return(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_uc_preflight(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_uc_endpoints(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_uc_pat_return(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_segment_entry(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_fixed_selection(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_variable_selection(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_overlap_resolve(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_boundary_update(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_segment_return(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_entry(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_guards(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_extents(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_cpu_paging(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_cr0_init(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_variable_read(kernel, map_text, text_address, text_address + text_size)
    validate_boot_cache_capture_variable_normalize(kernel, map_text, text_address, text_address + text_size)
    validate_elf_stack_at_base_store(kernel, map_text, text_address, text_address + text_size)
    validate_elf_dynamic_at_base_zero(kernel, map_text, text_address, text_address + text_size)
    validate_elf_backing_reserved(kernel, map_text, text_address, text_address + text_size)
    validate_elf_relative_relocation_store(kernel, map_text, text_address, text_address + text_size)
    validate_elf_interpreter_base_publish(kernel, map_text, text_address, text_address + text_size)
    validate_elf_interpreter_entry_store(kernel, map_text, text_address, text_address + text_size)
    validate_linux_task_identity(kernel, map_text, text_address, text_address + text_size)
    validate_elf_interpreter_path_copy(kernel, map_text, text_address, text_address + text_size)
    validate_elf_interpreter_pair(kernel, map_text, text_address, text_address + text_size)
    validate_elf_interpreter_rebase(kernel, map_text, text_address, text_address + text_size)
    validate_ecam_width(kernel, map_text, text_address, text_address + text_size)
    validate_paging_canonical(kernel, map_text, text_address, text_address + text_size)
    validate_bucket_delta_tails(kernel, map_text, text_address, text_address + text_size)
    validate_ranges_disjoint(kernel, map_text, text_address, text_address + text_size)
    validate_bucket_delta(kernel, map_text, text_address, text_address + text_size)
    validate_ap_canonical(kernel, map_text, text_address, text_address + text_size)
    validate_page_access_canonical(kernel, map_text, text_address, text_address + text_size)
    validate_ext4_read_uses_disk(kernel, map_text, text_address, text_address + text_size)
    validate_tail_wrappers(kernel, map_text, text_address, text_address + text_size)
    validate_checksums(kernel, map_text, text_address, text_address + text_size)
    validate_ext4_directory_uses_disk(kernel, map_text, text_address, text_address + text_size)
    validate_process_root_release(kernel, map_text, text_address, text_address + text_size)
    coverage = certificate_coverage(kernel.read_ranges, map_text, text_address, text_address + text_size)
    kernel = plain_kernel

    return {
        "coverage": coverage,
        "file_size": len(kernel),
        "memory_size": memory_size,
        "entry_offset": entry_offset,
        "file_end": map_file_end,
        "bss_offset": addresses[-1],
    }



def validate_ap_trampoline(path: Path) -> dict[str, int]:
    """Validate the standalone SIPI image header and fixed mailbox ABI."""
    image = path.read_bytes()
    if len(image) != 4096:
        fail(f"AP trampoline must be exactly 4096 bytes, got {len(image)}")
    header_offset = 16
    header_format = "<IHHIIIIII"
    header_size = struct.calcsize(header_format)
    if header_size != 32:
        fail("internal AP trampoline header parser size mismatch")
    if len(image) < header_offset + header_size:
        fail("AP trampoline header is truncated")
    (magic, version, declared_header_size, image_size, mailbox_offset,
     mailbox_size, entry_offset, flags, reserved) = struct.unpack_from(
        header_format, image, header_offset
    )
    if magic != 0x50525441 or version != 1 or declared_header_size != 32:
        fail("AP trampoline magic/version/header size is invalid")
    if image_size != 4096 or mailbox_offset != 64 or mailbox_size != 80:
        fail("AP trampoline image or mailbox layout does not match ABI v1")
    if entry_offset != mailbox_offset + mailbox_size or entry_offset >= image_size:
        fail("AP trampoline entry offset does not match the fixed mailbox ABI")
    if flags != 0 or reserved != 0:
        fail("AP trampoline immutable header has nonzero reserved fields")
    # The image is single-flight: an unprepared artifact must have an empty
    # mailbox and zeroed launch payload apart from the fixed NXE policy bit.
    state = struct.unpack_from("<I", image, mailbox_offset)[0]
    mailbox_flags = struct.unpack_from("<I", image, mailbox_offset + 24)[0]
    if state != 0 or mailbox_flags != 1:
        fail("AP trampoline template mailbox is not in its canonical empty state")
    if any(image[mailbox_offset + 4:mailbox_offset + 24]):
        fail("AP trampoline template mailbox scalar fields are not zero")
    if any(image[mailbox_offset + 28:mailbox_offset + mailbox_size]):
        fail("AP trampoline template mailbox payload/reserved fields are not zero")
    return {
        "size": len(image),
        "entry_offset": entry_offset,
        "mailbox_offset": mailbox_offset,
        "mailbox_size": mailbox_size,
    }

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=DEFAULT_BUILD_DIR,
        help="build output directory to validate (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    build_dir = args.build_dir.expanduser().resolve()
    efi_path = build_dir / "esp" / "EFI" / "BOOT" / "BOOTX64.EFI"
    kernel_path = build_dir / "esp" / "EFI" / "PROJECT" / "KERNEL.BIN"
    map_path = build_dir / "kernel.map"
    relocation_elf_path = build_dir / "kernel-reloc.elf"
    trampoline_path = build_dir / "esp" / "EFI" / "PROJECT" / "APTRAMP.BIN"

    if not efi_path.is_file() or not kernel_path.is_file():
        fail("expected EFI and kernel outputs are missing")
    if not map_path.is_file():
        fail("kernel linker map is missing")
    if not relocation_elf_path.is_file():
        fail("relocation-preserving kernel ELF is missing")
    if not trampoline_path.is_file():
        fail("standalone AP trampoline image is missing from the ESP")

    pe_info = validate_pe(efi_path.read_bytes())
    trampoline_info = validate_ap_trampoline(trampoline_path)
    kernel_info = validate_kernel(
        kernel_path.read_bytes(),
        map_path.read_text(encoding="utf-8", errors="replace"),
        relocation_elf_path.read_bytes(),
    )
    print("Generated artifact checks passed.")
    coverage_text = format_coverage(kernel_info["coverage"])
    (build_dir / "certificate-coverage.txt").write_text(coverage_text, encoding="utf-8")
    print("\n".join(coverage_text.splitlines()[:2]))
    print(f"Per-symbol certificate coverage: {build_dir / 'certificate-coverage.txt'}")
    print(
        f"UEFI application: {pe_info['size']} bytes, AMD64 PE32+, "
        f"EFI subsystem, {pe_info['section_count']} sections, entry RVA 0x{pe_info['entry_rva']:X}"
    )
    print(
        f"AP trampoline: {trampoline_info['size']} bytes, entry offset "
        f"0x{trampoline_info['entry_offset']:X}, mailbox offset "
        f"0x{trampoline_info['mailbox_offset']:X} ({trampoline_info['mailbox_size']} bytes)"
    )
    print(
        f"Kernel image: {kernel_info['file_size']} file bytes, "
        f"{kernel_info['memory_size']} runtime bytes, entry offset "
        f"0x{kernel_info['entry_offset']:X}, file end 0x{kernel_info['file_end']:X}, "
        f"BSS offset 0x{kernel_info['bss_offset']:X}"
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, struct.error, ValueError) as exc:
        raise SystemExit(f"Artifact validation failed: {exc}") from exc
