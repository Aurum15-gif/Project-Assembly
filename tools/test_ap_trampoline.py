#!/usr/bin/env python3
"""Reference and source-contract tests for the single-flight AP trampoline."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMAGE = (ROOT / "boot/ap_trampoline.asm").read_text()
ABI = (ROOT / "include/ap_trampoline.inc").read_text()
PREPARE = (ROOT / "kernel/cpu/ap_trampoline_prepare.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
MANIFEST = (ROOT / "tools/check_build_manifest.py").read_text()
VERIFY = (ROOT / "tools/verify_artifacts.py").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
MAKE = (ROOT / "Makefile").read_text()

MAGIC = 0x50525441
IMAGE_SIZE = 4096
HEADER_OFFSET = 16
MAILBOX_OFFSET = 64
MAILBOX_SIZE = 80
APIC_MODE_XAPIC = 1
APIC_MODE_X2APIC = 2
ICR_INIT_ASSERT = 0xC500
ICR_INIT_DEASSERT = 0x8500
ICR_STARTUP = 0x600
READY = 1


class Reject(ValueError):
    pass


@dataclass(frozen=True)
class MadtCpu:
    apic_id: int
    flags: int = 1
    record_type: int = 0


@dataclass(frozen=True)
class Request:
    image_physical: int = 0x8000
    image_virtual: int = 0xFFFF800000100000
    image_size: int = IMAGE_SIZE
    image_magic: int = MAGIC
    image_version: int = 1
    image_header_size: int = 32
    image_mailbox_offset: int = MAILBOX_OFFSET
    image_mailbox_size: int = MAILBOX_SIZE
    image_entry_offset: int = 144
    image_flags: int = 0
    image_reserved: int = 0
    mailbox_state: int = 0
    apic_mode: int = APIC_MODE_XAPIC
    bsp_id: int = 0
    target_id: int = 1
    destination_high: int = 1 << 24
    init_assert_low: int = ICR_INIT_ASSERT
    init_deassert_low: int = ICR_INIT_DEASSERT
    startup_low_base: int = ICR_STARTUP
    root_physical: int = 0x200000
    stack_top: int = 0xFFFF800000010000
    entry: int = 0xFFFF800000020000
    cpu_local: int = 0xFFFF800000030000
    launch_generation: int = 1
    root_generation: int = 1
    virtual_bits: int = 48
    local_apic_base: int = 0xFEE00000
    apic_info_valid: bool = True
    apic_info_mode: int = APIC_MODE_XAPIC
    apic_info_bsp_id: int = 0
    apic_info_local_base: int = 0xFEE00000
    madt_processors: tuple[MadtCpu, ...] = (MadtCpu(0), MadtCpu(1))
    page_callback_ok: bool = True
    root_callback_ok: bool = True
    mutation_lock_owned: bool = True


def is_canonical(value: int, bits: int) -> bool:
    if bits not in (48, 57):
        return False
    shift = 64 - bits
    signed = (value << shift) & ((1 << 64) - 1)
    if signed & (1 << 63):
        signed -= 1 << 64
    return (signed >> shift) & ((1 << 64) - 1) == value


def prepare(request: Request) -> int:
    """Model the validation transaction and return the SIPI low dword."""
    if not request.mutation_lock_owned:
        raise Reject("mutation-lock-owner")
    if request.image_size != IMAGE_SIZE or request.image_physical % IMAGE_SIZE:
        raise Reject("image-alignment")
    if not 0x1000 <= request.image_physical <= 0xFF000:
        raise Reject("image-range")
    if (request.image_magic, request.image_version, request.image_header_size) != (MAGIC, 1, 32):
        raise Reject("image-header")
    if (request.image_mailbox_offset, request.image_mailbox_size) != (MAILBOX_OFFSET, MAILBOX_SIZE):
        raise Reject("image-mailbox")
    if request.image_entry_offset != MAILBOX_OFFSET + MAILBOX_SIZE:
        raise Reject("image-entry")
    if request.image_flags or request.image_reserved:
        raise Reject("image-reserved")
    if request.mailbox_state != 0:
        raise Reject("mailbox-busy")
    if not request.apic_info_valid or request.apic_info_mode != request.apic_mode:
        raise Reject("apic-info")
    if request.apic_info_bsp_id != request.bsp_id or request.target_id == request.bsp_id:
        raise Reject("bsp-target")
    if not request.local_apic_base or request.local_apic_base % 4096:
        raise Reject("local-apic-base")
    if request.local_apic_base >= (1 << 36):
        raise Reject("local-apic-width")
    if request.local_apic_base != request.apic_info_local_base:
        raise Reject("local-apic-mismatch")
    if request.init_assert_low != ICR_INIT_ASSERT or request.init_deassert_low != ICR_INIT_DEASSERT:
        raise Reject("init-template")
    if request.startup_low_base != ICR_STARTUP:
        raise Reject("sipi-already-armed")
    if request.apic_mode == APIC_MODE_XAPIC:
        if request.target_id > 0xFF or request.destination_high != request.target_id << 24:
            raise Reject("xapic-destination")
    elif request.apic_mode == APIC_MODE_X2APIC:
        if request.destination_high != request.target_id:
            raise Reject("x2apic-destination")
    else:
        raise Reject("apic-mode")
    if not request.madt_processors or len(request.madt_processors) > 64:
        raise Reject("madt-count")
    ids: set[int] = set()
    bsp_matches = 0
    target_matches = 0
    for processor in request.madt_processors:
        if processor.flags & ~3 or processor.record_type not in (0, 9):
            raise Reject("madt-record")
        if not processor.flags & 3:
            continue
        if processor.apic_id in ids:
            raise Reject("madt-duplicate")
        ids.add(processor.apic_id)
        if request.apic_mode == APIC_MODE_XAPIC and processor.apic_id > 0xFF:
            raise Reject("xapic-id-width")
        if processor.apic_id == request.bsp_id:
            if not processor.flags & 1:
                raise Reject("bsp-not-enabled")
            bsp_matches += 1
        if processor.apic_id == request.target_id:
            if not processor.flags & 1:
                raise Reject("target-not-enabled")
            target_matches += 1
    if bsp_matches != 1 or target_matches != 1:
        raise Reject("madt-target")
    if request.root_physical == 0 or request.root_physical % 4096 or request.root_physical > 0xFFFFF000:
        raise Reject("cr3-range")
    if request.root_physical == request.image_physical:
        raise Reject("root-image-alias")
    if request.virtual_bits not in (48, 57):
        raise Reject("virtual-bits")
    if request.stack_top % 16 or not is_canonical(request.stack_top, request.virtual_bits):
        raise Reject("stack")
    if not is_canonical(request.entry, request.virtual_bits) or not request.entry:
        raise Reject("entry")
    if not is_canonical(request.cpu_local, request.virtual_bits) or not request.cpu_local:
        raise Reject("cpu-local")
    if request.launch_generation <= 0 or request.root_generation <= 0:
        raise Reject("generation")
    if not request.page_callback_ok or not request.root_callback_ok:
        raise Reject("callback")
    return ICR_STARTUP | (request.image_physical >> 12)


class ReferenceTests(unittest.TestCase):
    def test_rejects_without_global_mutation_lock_owner(self):
        with self.assertRaisesRegex(Reject, "mutation-lock-owner"):
            prepare(replace(Request(), mutation_lock_owned=False))

    def test_valid_xapic(self):
        self.assertEqual(prepare(Request()), 0x608)

    def test_valid_x2apic_full_id(self):
        request = Request(
            apic_mode=APIC_MODE_X2APIC,
            apic_info_mode=APIC_MODE_X2APIC,
            target_id=0x1234,
            destination_high=0x1234,
            madt_processors=(MadtCpu(0), MadtCpu(0x1234, 1, 9)),
        )
        self.assertEqual(prepare(request), 0x608)

    def test_lowest_usable_sipi_page(self):
        self.assertEqual(prepare(Request(image_physical=0x1000)), 0x601)

    def test_highest_sipi_page(self):
        self.assertEqual(prepare(Request(image_physical=0xFF000)), 0x6FF)

    def test_rejects_zero_page(self):
        with self.assertRaisesRegex(Reject, "image-range"):
            prepare(Request(image_physical=0))

    def test_rejects_page_at_or_above_one_megabyte(self):
        with self.assertRaisesRegex(Reject, "image-range"):
            prepare(Request(image_physical=0x100000))

    def test_rejects_unaligned_image(self):
        with self.assertRaisesRegex(Reject, "image-alignment"):
            prepare(Request(image_physical=0x8001))

    def test_rejects_wrong_image_size(self):
        with self.assertRaisesRegex(Reject, "image-alignment"):
            prepare(Request(image_size=2048))

    def test_rejects_wrong_magic(self):
        with self.assertRaisesRegex(Reject, "image-header"):
            prepare(Request(image_magic=0))

    def test_rejects_wrong_version(self):
        with self.assertRaisesRegex(Reject, "image-header"):
            prepare(Request(image_version=2))

    def test_rejects_wrong_header_size(self):
        with self.assertRaisesRegex(Reject, "image-header"):
            prepare(Request(image_header_size=16))

    def test_rejects_wrong_mailbox_offset(self):
        with self.assertRaisesRegex(Reject, "image-mailbox"):
            prepare(Request(image_mailbox_offset=128))

    def test_rejects_wrong_mailbox_size(self):
        with self.assertRaisesRegex(Reject, "image-mailbox"):
            prepare(Request(image_mailbox_size=64))

    def test_rejects_entry_outside_image(self):
        with self.assertRaisesRegex(Reject, "image-entry"):
            prepare(Request(image_entry_offset=4096))

    def test_rejects_nonzero_reserved_header(self):
        with self.assertRaisesRegex(Reject, "image-reserved"):
            prepare(Request(image_reserved=1))

    def test_rejects_reused_mailbox(self):
        with self.assertRaisesRegex(Reject, "mailbox-busy"):
            prepare(Request(mailbox_state=READY))

    def test_rejects_invalid_apic_info(self):
        with self.assertRaisesRegex(Reject, "apic-info"):
            prepare(Request(apic_info_valid=False))

    def test_rejects_apic_mode_disagreement(self):
        with self.assertRaisesRegex(Reject, "apic-info"):
            prepare(Request(apic_info_mode=APIC_MODE_X2APIC))

    def test_rejects_bsp_as_target(self):
        with self.assertRaisesRegex(Reject, "bsp-target"):
            prepare(Request(target_id=0, destination_high=0))

    def test_rejects_nonzero_sequence_vector(self):
        with self.assertRaisesRegex(Reject, "sipi-already-armed"):
            prepare(Request(startup_low_base=0x601))

    def test_rejects_wrong_init_assert(self):
        with self.assertRaisesRegex(Reject, "init-template"):
            prepare(Request(init_assert_low=0))

    def test_rejects_wrong_init_deassert(self):
        with self.assertRaisesRegex(Reject, "init-template"):
            prepare(Request(init_deassert_low=0))

    def test_rejects_bad_xapic_destination_high(self):
        with self.assertRaisesRegex(Reject, "xapic-destination"):
            prepare(Request(destination_high=0))

    def test_rejects_xapic_id_over_255(self):
        with self.assertRaisesRegex(Reject, "xapic-destination"):
            prepare(Request(target_id=0x100, destination_high=0))

    def test_rejects_bad_x2apic_destination_high(self):
        request = Request(apic_mode=APIC_MODE_X2APIC, apic_info_mode=APIC_MODE_X2APIC,
                          target_id=0x1234, destination_high=0x34,
                          madt_processors=(MadtCpu(0), MadtCpu(0x1234)))
        with self.assertRaisesRegex(Reject, "x2apic-destination"):
            prepare(request)

    def test_rejects_invalid_apic_mode(self):
        with self.assertRaisesRegex(Reject, "apic-mode"):
            prepare(Request(apic_mode=3, apic_info_mode=3))

    def test_rejects_empty_madt(self):
        with self.assertRaisesRegex(Reject, "madt-count"):
            prepare(Request(madt_processors=()))

    def test_rejects_madt_capacity_overflow(self):
        processors = tuple(MadtCpu(i) for i in range(65))
        with self.assertRaisesRegex(Reject, "madt-count"):
            prepare(Request(madt_processors=processors))

    def test_rejects_madt_reserved_flags(self):
        with self.assertRaisesRegex(Reject, "madt-record"):
            prepare(Request(madt_processors=(MadtCpu(0), MadtCpu(1, 4))))

    def test_rejects_unknown_madt_record_type(self):
        with self.assertRaisesRegex(Reject, "madt-record"):
            prepare(Request(madt_processors=(MadtCpu(0), MadtCpu(1, 1, 7))))

    def test_rejects_duplicate_eligible_apic_ids(self):
        with self.assertRaisesRegex(Reject, "madt-duplicate"):
            prepare(Request(madt_processors=(MadtCpu(0), MadtCpu(1), MadtCpu(1, 1, 9))))

    def test_rejects_bsp_online_capable_only(self):
        with self.assertRaisesRegex(Reject, "bsp-not-enabled"):
            prepare(Request(madt_processors=(MadtCpu(0, 2), MadtCpu(1))))

    def test_rejects_target_online_capable_only(self):
        with self.assertRaisesRegex(Reject, "target-not-enabled"):
            prepare(Request(madt_processors=(MadtCpu(0), MadtCpu(1, 2))))

    def test_rejects_missing_target(self):
        with self.assertRaisesRegex(Reject, "madt-target"):
            prepare(Request(madt_processors=(MadtCpu(0), MadtCpu(2))))

    def test_rejects_bad_local_apic_base(self):
        with self.assertRaisesRegex(Reject, "local-apic-base"):
            prepare(Request(local_apic_base=0))

    def test_rejects_local_apic_base_outside_36_bit_bridge(self):
        high_base = (1 << 36) + 0xFEE00000
        with self.assertRaisesRegex(Reject, "local-apic-width"):
            prepare(Request(local_apic_base=high_base, apic_info_local_base=high_base))

    def test_rejects_apic_base_mismatch(self):
        with self.assertRaisesRegex(Reject, "local-apic-mismatch"):
            prepare(Request(apic_info_local_base=0xFEC00000))

    def test_rejects_zero_cr3(self):
        with self.assertRaisesRegex(Reject, "cr3-range"):
            prepare(Request(root_physical=0))

    def test_rejects_cr3_root_aliasing_trampoline_image(self):
        with self.assertRaisesRegex(Reject, "root-image-alias"):
            prepare(Request(root_physical=0x8000))

    def test_rejects_unaligned_cr3(self):
        with self.assertRaisesRegex(Reject, "cr3-range"):
            prepare(Request(root_physical=0x200001))

    def test_rejects_cr3_above_32_bit_bridge(self):
        with self.assertRaisesRegex(Reject, "cr3-range"):
            prepare(Request(root_physical=0x1_0000_0000))

    def test_accepts_highest_32_bit_cr3(self):
        self.assertEqual(prepare(Request(root_physical=0xFFFFF000)), 0x608)

    def test_rejects_unsupported_virtual_bits(self):
        with self.assertRaisesRegex(Reject, "virtual-bits"):
            prepare(Request(virtual_bits=39))

    def test_accepts_57_bit_canonical_addresses(self):
        request = Request(virtual_bits=57, stack_top=0xFF00000000010000,
                          entry=0xFF00000000020000, cpu_local=0xFF00000000030000)
        self.assertEqual(prepare(request), 0x608)

    def test_rejects_noncanonical_stack(self):
        with self.assertRaisesRegex(Reject, "stack"):
            prepare(Request(stack_top=0x0000800000000000))

    def test_rejects_unaligned_stack(self):
        with self.assertRaisesRegex(Reject, "stack"):
            prepare(Request(stack_top=0xFFFF800000010008))

    def test_rejects_noncanonical_entry(self):
        with self.assertRaisesRegex(Reject, "entry"):
            prepare(Request(entry=0x0000800000000000))

    def test_rejects_null_cpu_local(self):
        with self.assertRaisesRegex(Reject, "cpu-local"):
            prepare(Request(cpu_local=0))

    def test_rejects_zero_launch_generation(self):
        with self.assertRaisesRegex(Reject, "generation"):
            prepare(Request(launch_generation=0))

    def test_rejects_zero_root_generation(self):
        with self.assertRaisesRegex(Reject, "generation"):
            prepare(Request(root_generation=0))

    def test_rejects_page_callback_failure(self):
        with self.assertRaisesRegex(Reject, "callback"):
            prepare(Request(page_callback_ok=False))

    def test_rejects_root_callback_failure(self):
        with self.assertRaisesRegex(Reject, "callback"):
            prepare(Request(root_callback_ok=False))


class SourceContractTests(unittest.TestCase):
    def test_gdt_code_and_data_descriptors_predeclare_accessed_bits(self):
        self.assertIn("dq 0x00AF9B000000FFFF", IMAGE)
        self.assertIn("dq 0x00CF93000000FFFF", IMAGE)

    def test_image_is_assembled_as_one_page(self):
        self.assertIn("CPU X64", IMAGE)
        self.assertIn("BITS 16", IMAGE)
        self.assertIn("BITS 32", IMAGE)
        self.assertIn("BITS 64", IMAGE)
        self.assertIn("times AP_TRAMPOLINE_IMAGE_SIZE - ($ - $$) db 0", IMAGE)
        self.assertIn("%error \"AP trampoline exceeds one SIPI page\"", IMAGE)

    def test_image_is_position_independent_from_sipi_cs(self):
        self.assertIn("movzx ebp, ax", IMAGE)
        self.assertIn("shl ebp, 4", IMAGE)
        self.assertIn("mov eax, ebp", IMAGE)
        self.assertIn("jmp near ap_trampoline_entry", IMAGE)

    def test_mailbox_is_single_flight_and_atomic(self):
        self.assertIn("AP_TRAMPOLINE_STATE_READY", IMAGE)
        self.assertIn("AP_TRAMPOLINE_STATE_CLAIMED", IMAGE)
        self.assertIn("lock cmpxchg", IMAGE)

    def test_trampoline_resolves_full_x2apic_id(self):
        self.assertIn("mov eax, 0x0B", IMAGE)
        self.assertIn("mov edi, edx", IMAGE)
        self.assertIn("APIC_MODE_X2APIC", IMAGE)

    def test_trampoline_checks_ap_local_apic_state(self):
        self.assertIn("APIC_MSR_BASE", IMAGE)
        self.assertIn("rdmsr", IMAGE.lower())
        self.assertIn("AP_TRAMPOLINE_ERROR_APIC_STATE", IMAGE)
        self.assertIn("bt edx, 9", IMAGE)
        self.assertIn("bt edx, 5", IMAGE)
        self.assertIn("bt ecx, 21", IMAGE)
        self.assertIn("bt eax, 11", IMAGE)
        self.assertIn("bt eax, 8", IMAGE)

    def test_trampoline_supports_la57_before_cr3_load(self):
        self.assertIn("CPUID.07H:ECX.LA57", IMAGE)
        self.assertIn("cmp eax, 7", IMAGE)
        self.assertIn("or eax, (1 << 5) | (1 << 12)", IMAGE)
        self.assertLess(IMAGE.index("mov cr4, eax"), IMAGE.index("mov cr3, eax"))

    def test_trampoline_sets_lme_and_nxe(self):
        self.assertIn("IA32_EFER", IMAGE)
        self.assertIn("(1 << 8) | (1 << 11)", IMAGE)

    def test_trampoline_does_not_write_apic_registers_or_send_ipis(self):
        self.assertEqual(IMAGE.lower().count("wrmsr"), 1)
        self.assertIn("IA32_EFER", IMAGE)
        self.assertNotIn("APIC_ICR", IMAGE)
        self.assertNotIn("0xFEE000", IMAGE)

    def test_trampoline_hands_off_four_arguments(self):
        for field in ("cpu_local", "apic_id", "launch_generation", "root_generation"):
            self.assertIn(f"AP_TRAMPOLINE_MAILBOX.{field}", IMAGE)
        self.assertIn("jmp rax", IMAGE)

    def test_preparer_requires_owner_verified_global_mutation_lock(self):
        self.assertIn("EXTERN paging_global_lock_is_owned", PREPARE)
        self.assertIn("call paging_global_lock_is_owned", PREPARE)
        self.assertIn("; this serializes the single mailbox", PREPARE)

    def test_preparer_checks_canonical_input_ranges(self):
        self.assertGreaterEqual(PREPARE.count("call .check_canonical"), 10)
        self.assertIn("AP_TRAMPOLINE_REQUEST.virtual_address_bits", PREPARE)
        self.assertIn("APIC_INFO_size", PREPARE)
        self.assertIn("MADT_INFO_size", PREPARE)

    def test_preparer_requires_both_provenance_callbacks(self):
        self.assertIn("AP_TRAMPOLINE_REQUEST.validate_page", PREPARE)
        self.assertIn("AP_TRAMPOLINE_REQUEST.validate_root", PREPARE)
        self.assertIn("cmp eax, 1", PREPARE)

    def test_preparer_uses_unsigned_32_bit_cr3_ceiling(self):
        self.assertIn("mov r11d, 0xFFFFF000\n    cmp rax, r11", PREPARE)
        self.assertNotIn("cmp rax, 0xFFFFF000", PREPARE)

    def test_preparer_revalidates_madt_and_target_uniqueness(self):
        self.assertIn("MADT_INFO_PROCESSORS_OFFSET", PREPARE)
        self.assertIn(".prepare_duplicate_loop", PREPARE)
        self.assertIn(".prepare_madt_done", PREPARE)

    def test_preparer_requires_fixed_entry_offset_and_36_bit_apic_base(self):
        self.assertIn("AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX_size", PREPARE)
        self.assertIn("shr rdx, 36", PREPARE)

    def test_preparer_publishes_ready_before_setting_sipi_vector(self):
        ready = PREPARE.index("AP_TRAMPOLINE_STATE_READY", PREPARE.index("; Recheck the single-flight state"))
        vector = PREPARE.index("APIC_ICR_STARTUP_BASE", ready)
        self.assertLess(ready, vector)
        self.assertIn("mfence", PREPARE.lower())

    def test_preparer_never_sends_ipi_or_changes_control_registers(self):
        self.assertNotIn("wrmsr", PREPARE.lower())
        self.assertNotIn("mov cr", PREPARE.lower())
        self.assertNotIn("out ", PREPARE.lower())
        self.assertNotIn("0xfee000", PREPARE.lower())
        self.assertNotIn("IA32_APIC_BASE", PREPARE)
        # The helper may stage the SIPI command template but may not send it.
        self.assertIn("APIC_ICR_STARTUP_BASE", PREPARE)

    def test_startup_sends_sipi_only_after_ready_and_waits_for_ap_arrival(self):
        init = ENTRY.index("call apic_send_init_sequence")
        bind = ENTRY.index("call ap_trampoline_resources_bind")
        prepare = ENTRY.index("call ap_trampoline_prepare")
        ready = ENTRY.index("lea rdi, [rel serial_ap_trampoline_ready]")
        sipi = ENTRY.index("call apic_send_startup_sequence")
        arrived = ENTRY.index("lea rdi, [rel serial_ap_trampoline_arrived]")
        tlb = ENTRY.index("call apic_send_fixed_ipi")
        self.assertLess(init, bind)
        self.assertLess(bind, prepare)
        self.assertLess(prepare, ready)
        self.assertLess(ready, sipi)
        self.assertLess(sipi, arrived)
        self.assertLess(arrived, tlb)
        self.assertIn("extern ap_trampoline_prepare", ENTRY)
        self.assertIn("extern apic_send_startup_sequence", ENTRY)
        self.assertIn("AP_TRAMPOLINE_STATE_READY", ENTRY[ready - 3000:ready])
        self.assertIn("AP_TRAMPOLINE_STATE_LONG_MODE", ENTRY[sipi:arrived])
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED", ENTRY[sipi:arrived])
        self.assertIn("PAGING_SMP_INFO.online_count], 1", ENTRY[sipi:arrived])

    def test_ap_installs_private_gdt_tss_and_loads_shared_idt_before_arrival(self):
        descriptors = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text()
        self.assertIn("%include \"include/ap_trampoline.inc\"", descriptors)
        self.assertIn("global arch_init_ap_descriptors", descriptors)
        helper = descriptors[descriptors.index("arch_init_ap_descriptors:"):descriptors.index("; Capture the caller's continuation state")]
        for token in ("BSP_GDT_CODE_DESCRIPTOR", "BSP_GDT_DATA_DESCRIPTOR",
                      "BSP_GDT_USER_DATA_DESCRIPTOR", "BSP_GDT_USER_CODE_DESCRIPTOR",
                      "BSP_GDT_TSS_DESCRIPTOR_OFFSET", "AP_TRAMPOLINE_CPU_LOCAL.gdt",
                      "AP_TRAMPOLINE_CPU_LOCAL.tss", "BSP_TSS_IST1", "BSP_TSS_IST2",
                      "BSP_TSS_IST3", "ltr ax", "str ax", "BSP_GDT_TSS_ACCESS_BUSY",
                      "lidt [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr]",
                      "sidt [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr]"):
            self.assertIn(token, helper)
        self.assertLess(helper.index("lgdt"), helper.index("ltr ax"))
        self.assertLess(helper.index("ltr ax"), helper.index("lidt"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_size != 336", ABI)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_GDT_BYTES               56", ABI)

    def test_ap_entry_publishes_arrival_only_after_descriptor_installation(self):
        entry = ENTRY[ENTRY.index("ap_entry:"):ENTRY.index("ap_entry_end:")]
        self.assertIn("call arch_init_ap_descriptors", entry)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY", entry)
        self.assertLess(entry.index("call arch_init_ap_descriptors"),
                        entry.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY", ENTRY[ENTRY.index(".ap_trampoline_arrival_observed:"):ENTRY.index(".ap_trampoline_sipi_lock_release_failed:")])
        self.assertIn("cpu_local_bytes], 336", ENTRY)
        self.assertIn("AP_TRAMPOLINE_SCHEDULER_STACK_BYTES                0x6000", ABI)
        self.assertIn("stack_bytes], AP_TRAMPOLINE_SCHEDULER_STACK_BYTES", ENTRY)
        self.assertIn("stack_page_count], 6", ENTRY)
        self.assertIn("PAGE_OWNER_RANGE.page_count], 6", ENTRY)
        self.assertIn(
            "add rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]",
            ENTRY,
        )
        for token in ("scheduler_thread_a_frame", "scheduler_thread_b_frame",
                      "scheduler_switch_count", "scheduler_dispatch_enabled"):
            self.assertIn(token, ABI)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL.stack_top", ENTRY)

    def test_build_packages_binary_separately_from_kernel_objects(self):
        self.assertIn('nasm -f bin', BUILD)
        self.assertIn('boot/ap_trampoline.asm', BUILD)
        self.assertIn('APTRAMP.BIN', BUILD)
        self.assertIn('TRAMPOLINE_BYTES != 4096', BUILD)
        self.assertIn('produced_binaries', MANIFEST)

    def test_artifact_verifier_checks_trampoline_header(self):
        self.assertIn("validate_ap_trampoline", VERIFY)
        self.assertIn("APTRAMP.BIN", VERIFY)
        self.assertIn("0x50525441", VERIFY)

    def test_test_is_in_validation_schedule(self):
        self.assertIn("tools/test_ap_trampoline.py", MAKE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
