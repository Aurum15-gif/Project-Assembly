#!/usr/bin/env python3
"""Reference and source-contract tests for BSP Local APIC preflight."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/cpu/apic.asm").read_text()
ABI = (ROOT / "include/apic_info.inc").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()

OK, INVALID, UNSUPPORTED, STATE, ID_MISMATCH, BASE_MISMATCH, DUPLICATE, CAPACITY = range(8)
LOCK, TIMEOUT = 8, 9
APIC_FEATURE = 1 << 4
MSR_FEATURE = 1 << 2
X2APIC_FEATURE = 1 << 7
MADT_VALID = 1 << 0
MADT_TRUNCATED = 1 << 3
APIC_BASE_MASK = 0x0000000FFFFFF000
APIC_BASE_ALLOWED = APIC_BASE_MASK | 0xD00
APIC_ENABLED = 1 << 11
APIC_BSP = 1 << 8
APIC_X2 = 1 << 10
ICR_INIT_ASSERT = 0xC500
ICR_INIT_DEASSERT = 0x8500
ICR_STARTUP_BASE = 0x600
INFO_VALID_FLAGS = 0x17
INFO_X2_FLAGS = 0x1F


@dataclass(frozen=True)
class Processor:
    uid: int
    apic_id: int
    flags: int = 1
    entry_type: int = 0


@dataclass(frozen=True)
class Probe:
    status: int
    mode: int = 0
    base: int = 0
    bsp_id: int = 0
    processor_count: int = 0
    eligible_count: int = 0
    ap_count: int = 0
    madt: tuple[Processor, ...] = ()


def probe_bsp(*, features: int = APIC_FEATURE | MSR_FEATURE,
              physical_bits: int = 48, madt_flags: int = MADT_VALID,
              madt_base: int = 0xFEE00000,
              apic_base_msr: int = APIC_ENABLED | APIC_BSP | 0xFEE00000,
              processors: tuple[Processor, ...] = (
                  Processor(0, 0, 1, 0), Processor(1, 1, 1, 0)),
              leaf1_bsp_id: int = 0, x2apic_id: int | None = None,
              reserved: int = 0) -> Probe:
    if not (features & APIC_FEATURE) or not (features & MSR_FEATURE):
        return Probe(UNSUPPORTED)
    if not 36 <= physical_bits <= 52:
        return Probe(INVALID)
    if madt_flags & MADT_VALID == 0 or madt_flags & MADT_TRUNCATED:
        return Probe(CAPACITY if madt_flags & MADT_TRUNCATED else STATE)
    if reserved:
        return Probe(INVALID)
    if not processors:
        return Probe(STATE)
    if len(processors) > 64:
        return Probe(CAPACITY)
    if not madt_base or madt_base & 0xFFF:
        return Probe(INVALID)
    if apic_base_msr & ~APIC_BASE_ALLOWED:
        return Probe(INVALID)
    if not apic_base_msr & APIC_ENABLED or not apic_base_msr & APIC_BSP:
        return Probe(STATE)
    base = apic_base_msr & APIC_BASE_MASK
    if base != madt_base:
        return Probe(BASE_MISMATCH)
    if base > (1 << physical_bits) - 4096:
        return Probe(INVALID)

    if apic_base_msr & APIC_X2:
        if not features & X2APIC_FEATURE:
            return Probe(UNSUPPORTED)
        if x2apic_id is None or not 0 <= x2apic_id <= 0xFFFFFFFF:
            return Probe(INVALID)
        mode, bsp_id = 2, x2apic_id
    else:
        if not 0 <= leaf1_bsp_id <= 0xFF:
            return Probe(INVALID)
        mode, bsp_id = 1, leaf1_bsp_id

    included: list[Processor] = []
    for cpu in processors:
        if cpu.flags & ~3 or cpu.entry_type not in (0, 9):
            return Probe(INVALID)
        if not (cpu.flags & 3):
            continue
        if mode == 1 and cpu.apic_id > 0xFF:
            return Probe(UNSUPPORTED)
        if cpu.apic_id in {p.apic_id for p in included}:
            return Probe(DUPLICATE)
        included.append(cpu)

    matches = [p for p in included if p.apic_id == bsp_id]
    if len(matches) != 1 or not matches[0].flags & 1:
        return Probe(ID_MISMATCH)
    if not included:
        return Probe(STATE)
    return Probe(OK, mode, base, bsp_id, len(processors), len(included),
                 len(included) - 1, tuple(processors))


def prepare_sequence(probe: Probe, destination: int) -> tuple[int, dict[str, int] | None]:
    if probe.status != OK or probe.mode not in (1, 2):
        return STATE, None
    if len(probe.madt) != probe.processor_count or sum(bool(p.flags & 3) for p in probe.madt) != probe.eligible_count:
        return STATE, None
    eligible = [p for p in probe.madt if p.flags & 3]
    if any(p.flags & ~3 or p.entry_type not in (0, 9) for p in probe.madt):
        return STATE, None
    ids = [p.apic_id for p in eligible]
    if len(ids) != len(set(ids)):
        return DUPLICATE, None
    bsp = [p for p in eligible if p.apic_id == probe.bsp_id]
    if len(bsp) != 1 or not bsp[0].flags & 1:
        return ID_MISMATCH, None
    if len(eligible) - 1 != probe.ap_count:
        return STATE, None
    if not 0 <= destination <= 0xFFFFFFFF or destination == probe.bsp_id:
        return INVALID, None
    if probe.mode == 1 and destination >= 0xFF:
        return UNSUPPORTED, None
    # INIT/SIPI is only planned for MADT-enabled CPUs. Online-capable-only
    # entries need the distinct ACPI processor-hotplug enable procedure first.
    matches = [p for p in probe.madt if p.apic_id == destination and (p.flags & 1)]
    if len(matches) != 1:
        return INVALID, None
    destination_high = destination if probe.mode == 2 else destination << 24
    return OK, {
        "mode": probe.mode,
        "destination_id": destination,
        "destination_high": destination_high,
        "init_assert_low": ICR_INIT_ASSERT,
        "init_deassert_low": ICR_INIT_DEASSERT,
        "startup_low_base": ICR_STARTUP_BASE,
    }


def send_init_sequence(probe: Probe, sequence: dict[str, int] | None, *,
                       lock_owned: bool = True, interrupts_disabled: bool = True,
                       delivery_complete: bool = True, delay_ok: bool = True) -> int:
    if probe.status != OK or sequence is None:
        return STATE
    if not lock_owned or not interrupts_disabled:
        return LOCK
    destination = sequence.get("destination_id", -1)
    status, expected = prepare_sequence(probe, destination)
    if status != OK or expected is None or sequence != expected:
        return INVALID if status == OK else status
    if not delivery_complete or not delay_ok:
        return TIMEOUT
    return OK

def send_startup_sequence(
    probe: Probe,
    sequence: dict[str, int] | None,
    *,
    image_physical: int,
    mailbox: dict[str, int],
    root_physical: int = 0x200000,
    launch_generation: int = 7,
    root_generation: int = 9,
    lock_owned: bool = True,
    interrupts_disabled: bool = True,
    online_count: int = 1,
    delivery_complete: bool = True,
    delay_ok: bool = True,
) -> int:
    """Model the hardware sender's fail-closed READY-mailbox contract."""
    if probe.status != OK or sequence is None:
        return STATE
    if not lock_owned or not interrupts_disabled:
        return LOCK
    if online_count != 1:
        return STATE
    destination = sequence.get("destination_id", -1)
    status, expected = prepare_sequence(probe, destination)
    if status != OK or expected is None:
        return status
    if any(sequence.get(key) != value for key, value in expected.items()
           if key != "startup_low_base"):
        return INVALID
    if not 0x1000 <= image_physical <= 0xFF000 or image_physical % 4096:
        return INVALID
    vector_command = ICR_STARTUP_BASE | (image_physical >> 12)
    if not 1 <= (vector_command & 0xFF) <= 0xFF:
        return INVALID
    if sequence.get("startup_low_base") != vector_command:
        return INVALID
    required = {
        "state": 1, "error": 0, "apic_id": destination,
        "mode": probe.mode, "cr3_low": root_physical,
        "launch_generation": launch_generation,
        "root_generation": root_generation,
        "local_apic_base": probe.base,
    }
    if any(mailbox.get(key) != value for key, value in required.items()):
        return STATE
    if not root_physical or not launch_generation or not root_generation:
        return INVALID
    if not delivery_complete or not delay_ok:
        return TIMEOUT
    return OK


class ApicDiscoveryModelTests(unittest.TestCase):
    def test_sipi_sender_requires_ready_mailbox_and_exact_low_page_vector(self) -> None:
        p = probe_bsp()
        status, seq = prepare_sequence(p, 1)
        self.assertEqual(status, OK)
        assert seq is not None
        mailbox = {
            "state": 1, "error": 0, "apic_id": 1, "mode": 1,
            "cr3_low": 0x200000, "launch_generation": 7,
            "root_generation": 9, "local_apic_base": 0xFEE00000,
        }
        prepared = {**seq, "startup_low_base": ICR_STARTUP_BASE | 0x80}
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox
        ), OK)
        self.assertEqual(send_startup_sequence(
            p, {**prepared, "startup_low_base": 0x600},
            image_physical=0x80000, mailbox=mailbox
        ), INVALID)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x100000, mailbox=mailbox
        ), INVALID)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000,
            mailbox={**mailbox, "state": 0}
        ), STATE)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000,
            mailbox={**mailbox, "apic_id": 0}
        ), STATE)

    def test_sipi_sender_preserves_full_x2apic_destination(self) -> None:
        p = probe_bsp(
            features=APIC_FEATURE | MSR_FEATURE | X2APIC_FEATURE,
            apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000,
            processors=(Processor(0, 0x123, 1, 9), Processor(1, 0xFEDCBA98, 1, 9)),
            x2apic_id=0x123,
        )
        status, seq = prepare_sequence(p, 0xFEDCBA98)
        self.assertEqual(status, OK)
        assert seq is not None
        mailbox = {
            "state": 1, "error": 0, "apic_id": 0xFEDCBA98, "mode": 2,
            "cr3_low": 0x200000, "launch_generation": 7,
            "root_generation": 9, "local_apic_base": p.base,
        }
        prepared = {**seq, "startup_low_base": ICR_STARTUP_BASE | 0x80}
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox
        ), OK)

    def test_sipi_sender_requires_bsp_only_lock_and_bounded_delivery(self) -> None:
        p = probe_bsp()
        status, seq = prepare_sequence(p, 1)
        self.assertEqual(status, OK)
        assert seq is not None
        mailbox = {
            "state": 1, "error": 0, "apic_id": 1, "mode": 1,
            "cr3_low": 0x200000, "launch_generation": 7,
            "root_generation": 9, "local_apic_base": p.base,
        }
        prepared = {**seq, "startup_low_base": ICR_STARTUP_BASE | 0x80}
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox,
            lock_owned=False
        ), LOCK)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox,
            online_count=2
        ), STATE)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox,
            delivery_complete=False
        ), TIMEOUT)
        self.assertEqual(send_startup_sequence(
            p, prepared, image_physical=0x80000, mailbox=mailbox,
            delay_ok=False
        ), TIMEOUT)


    def test_valid_xapic_probe(self) -> None:
        p = probe_bsp()
        self.assertEqual((p.status, p.mode, p.base, p.bsp_id, p.ap_count),
                         (OK, 1, 0xFEE00000, 0, 1))

    def test_valid_x2apic_probe_uses_full_id(self) -> None:
        p = probe_bsp(features=APIC_FEATURE | MSR_FEATURE | X2APIC_FEATURE,
                      apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000,
                      processors=(Processor(0, 0x123, 1, 9), Processor(1, 0x124, 1, 9)),
                      x2apic_id=0x123)
        self.assertEqual((p.status, p.mode, p.bsp_id, p.ap_count), (OK, 2, 0x123, 1))

    def test_rejects_missing_apic_feature(self) -> None:
        self.assertEqual(probe_bsp(features=MSR_FEATURE).status, UNSUPPORTED)

    def test_rejects_missing_msr_feature(self) -> None:
        self.assertEqual(probe_bsp(features=APIC_FEATURE).status, UNSUPPORTED)

    def test_rejects_implausible_physical_address_width(self) -> None:
        self.assertEqual(probe_bsp(physical_bits=35).status, INVALID)
        self.assertEqual(probe_bsp(physical_bits=53).status, INVALID)

    def test_rejects_invalid_or_truncated_madt(self) -> None:
        self.assertEqual(probe_bsp(madt_flags=0).status, STATE)
        self.assertEqual(probe_bsp(madt_flags=MADT_VALID | MADT_TRUNCATED).status, CAPACITY)

    def test_rejects_madt_reserved_field(self) -> None:
        self.assertEqual(probe_bsp(reserved=1).status, INVALID)

    def test_rejects_empty_or_oversized_processor_list(self) -> None:
        self.assertEqual(probe_bsp(processors=()).status, STATE)
        too_many = tuple(Processor(i, i) for i in range(65))
        self.assertEqual(probe_bsp(processors=too_many).status, CAPACITY)

    def test_rejects_unaligned_or_zero_madt_apic_base(self) -> None:
        self.assertEqual(probe_bsp(madt_base=0).status, INVALID)
        self.assertEqual(probe_bsp(madt_base=0xFEE00001).status, INVALID)

    def test_rejects_reserved_apic_base_msr_bits(self) -> None:
        self.assertEqual(probe_bsp(apic_base_msr=(APIC_ENABLED | APIC_BSP | 0xFEE00000 | (1 << 9))).status, INVALID)

    def test_requires_apic_global_enable(self) -> None:
        self.assertEqual(probe_bsp(apic_base_msr=APIC_BSP | 0xFEE00000).status, STATE)

    def test_requires_bsp_bit(self) -> None:
        self.assertEqual(probe_bsp(apic_base_msr=APIC_ENABLED | 0xFEE00000).status, STATE)

    def test_requires_madt_and_msr_base_agreement(self) -> None:
        self.assertEqual(probe_bsp(madt_base=0xFEC00000).status, BASE_MISMATCH)

    def test_rejects_base_outside_physical_address_width(self) -> None:
        self.assertEqual(probe_bsp(madt_base=0xFFFFFFFFF000,
                                   apic_base_msr=APIC_ENABLED | APIC_BSP | 0xFFFFFFFFF000,
                                   physical_bits=36).status, INVALID)

    def test_x2apic_requires_cpuid_support(self) -> None:
        self.assertEqual(probe_bsp(apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000,
                                   x2apic_id=0).status, UNSUPPORTED)

    def test_x2apic_requires_full_bsp_id(self) -> None:
        self.assertEqual(probe_bsp(features=APIC_FEATURE | MSR_FEATURE | X2APIC_FEATURE,
                                   apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000).status,
                         INVALID)

    def test_xapic_rejects_ids_outside_eight_bit_destination_range(self) -> None:
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 0x100, 1))).status,
                         UNSUPPORTED)

    def test_rejects_unknown_processor_flags_or_record_types(self) -> None:
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 4))).status,
                         INVALID)
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 1, 7))).status,
                         INVALID)

    def test_disabled_processors_are_not_eligible_or_duplicate_targets(self) -> None:
        p = probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 0), Processor(2, 1, 1)))
        self.assertEqual((p.status, p.processor_count, p.eligible_count, p.ap_count), (OK, 3, 2, 1))

    def test_duplicate_eligible_apic_ids_rejected(self) -> None:
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 1),
                                               Processor(2, 1, 2))).status, DUPLICATE)

    def test_bsp_must_be_present_exactly_once_and_enabled(self) -> None:
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 1)),
                                   leaf1_bsp_id=2).status, ID_MISMATCH)
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 2), Processor(1, 1, 1)),
                                   leaf1_bsp_id=0).status, ID_MISMATCH)
        self.assertEqual(probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 0, 1)),
                                   leaf1_bsp_id=0).status, DUPLICATE)

    def test_xapic_startup_sequence_encodes_destination_and_commands(self) -> None:
        p = probe_bsp()
        status, seq = prepare_sequence(p, 1)
        self.assertEqual(status, OK)
        assert seq is not None
        self.assertEqual(seq["destination_high"], 1 << 24)
        self.assertEqual(seq["init_assert_low"], ICR_INIT_ASSERT)
        self.assertEqual(seq["init_deassert_low"], ICR_INIT_DEASSERT)
        self.assertEqual(seq["startup_low_base"], ICR_STARTUP_BASE)

    def test_x2apic_startup_sequence_preserves_full_destination(self) -> None:
        p = probe_bsp(features=APIC_FEATURE | MSR_FEATURE | X2APIC_FEATURE,
                      apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000,
                      processors=(Processor(0, 0x123, 1, 9), Processor(1, 0x124, 1, 9)),
                      x2apic_id=0x123)
        status, seq = prepare_sequence(p, 0x124)
        self.assertEqual(status, OK)
        assert seq is not None
        self.assertEqual(seq["destination_high"], 0x124)

    def test_startup_sequence_revalidates_duplicate_ids(self) -> None:
        p = probe_bsp()
        corrupted = replace(p, madt=(Processor(0, 0, 1), Processor(1, 1, 1),
                                    Processor(2, 1, 2)),
                            processor_count=3, eligible_count=3, ap_count=2)
        self.assertEqual(prepare_sequence(corrupted, 1)[0], DUPLICATE)

    def test_startup_sequence_revalidates_record_type_and_flags(self) -> None:
        p = probe_bsp()
        bad_type = replace(p, madt=(Processor(0, 0, 1), Processor(1, 1, 1, 7)))
        bad_flags = replace(p, madt=(Processor(0, 0, 1), Processor(1, 1, 5)))
        self.assertEqual(prepare_sequence(bad_type, 1)[0], STATE)
        self.assertEqual(prepare_sequence(bad_flags, 1)[0], STATE)

    def test_startup_sequence_requires_exactly_one_enabled_bsp(self) -> None:
        p = probe_bsp()
        missing = replace(p, madt=(Processor(0, 0, 2), Processor(1, 1, 1)))
        duplicate = replace(p, madt=(Processor(0, 0, 1), Processor(1, 0, 1),
                                     Processor(2, 1, 1)),
                            processor_count=3, eligible_count=3, ap_count=2)
        self.assertEqual(prepare_sequence(missing, 1)[0], ID_MISMATCH)
        self.assertEqual(prepare_sequence(duplicate, 1)[0], DUPLICATE)

    def test_online_capable_only_processor_is_not_given_init_sipi(self) -> None:
        p = probe_bsp(processors=(Processor(0, 0, 1), Processor(1, 1, 2)))
        self.assertEqual(p.status, OK)
        self.assertEqual(prepare_sequence(p, 1)[0], INVALID)

    def test_startup_sequence_rejects_stale_candidate_count(self) -> None:
        p = replace(probe_bsp(), ap_count=7)
        self.assertEqual(prepare_sequence(p, 1)[0], STATE)

    def test_startup_sequence_rejects_bsp_and_unknown_targets(self) -> None:
        p = probe_bsp()
        self.assertEqual(prepare_sequence(p, 0)[0], INVALID)
        self.assertEqual(prepare_sequence(p, 99)[0], INVALID)

    def test_startup_sequence_rejects_xapic_destination_overflow(self) -> None:
        p = probe_bsp()
        self.assertEqual(prepare_sequence(p, 0xFF)[0], UNSUPPORTED)
        self.assertEqual(prepare_sequence(p, 0x100)[0], UNSUPPORTED)

    def test_startup_sequence_refuses_invalid_probe(self) -> None:
        p = probe_bsp(apic_base_msr=0)
        self.assertEqual(prepare_sequence(p, 1)[0], STATE)

    def test_startup_template_has_zero_sipi_vector(self) -> None:
        status, seq = prepare_sequence(probe_bsp(), 1)
        self.assertEqual(status, OK)
        assert seq is not None
        self.assertEqual(seq["startup_low_base"] & 0xFF, 0)

    def test_bounded_xapic_init_transport_requires_lock_and_delays(self) -> None:
        p = probe_bsp()
        status, seq = prepare_sequence(p, 1)
        self.assertEqual(status, OK)
        self.assertEqual(send_init_sequence(p, seq), OK)
        self.assertEqual(send_init_sequence(p, seq, lock_owned=False), LOCK)
        self.assertEqual(send_init_sequence(p, seq, interrupts_disabled=False), LOCK)
        self.assertEqual(send_init_sequence(p, seq, delivery_complete=False), TIMEOUT)
        self.assertEqual(send_init_sequence(p, seq, delay_ok=False), TIMEOUT)

    def test_bounded_x2apic_init_transport_preserves_full_destination(self) -> None:
        p = probe_bsp(features=APIC_FEATURE | MSR_FEATURE | X2APIC_FEATURE,
                      apic_base_msr=APIC_ENABLED | APIC_BSP | APIC_X2 | 0xFEE00000,
                      processors=(Processor(0, 0x123, 1, 9), Processor(1, 0x124, 1, 9)),
                      x2apic_id=0x123)
        status, seq = prepare_sequence(p, 0x124)
        self.assertEqual(status, OK)
        assert seq is not None
        self.assertEqual(send_init_sequence(p, seq), OK)
        self.assertEqual(seq["destination_high"], 0x124)

    def test_init_transport_rejects_malformed_or_sipi_modified_template(self) -> None:
        p = probe_bsp()
        status, seq = prepare_sequence(p, 1)
        self.assertEqual(status, OK)
        assert seq is not None
        self.assertEqual(send_init_sequence(p, {**seq, "init_assert_low": 0}), INVALID)
        self.assertEqual(send_init_sequence(p, {**seq, "startup_low_base": 0x601}), INVALID)
        self.assertEqual(send_init_sequence(p, {**seq, "destination_id": p.bsp_id}), INVALID)


class ApicSourceContractTests(unittest.TestCase):
    def test_probe_is_exported_and_uses_expected_msr_reads(self) -> None:
        self.assertIn("GLOBAL apic_probe_bsp", ASM)
        self.assertIn("mov ecx, APIC_MSR_BASE", ASM)
        self.assertIn("mov ecx, APIC_MSR_X2APIC_ID", ASM)
        self.assertGreaterEqual(ASM.lower().count("rdmsr"), 2)

    def test_discovery_and_startup_planning_remain_read_only(self) -> None:
        probe = ASM.split("apic_probe_bsp:", 1)[1].split("apic_prepare_startup_sequence:", 1)[0]
        sequence = ASM.split("apic_prepare_startup_sequence:", 1)[1].split("apic_send_fixed_ipi:", 1)[0]
        for function in (probe, sequence):
            self.assertNotRegex(function.lower(), r"(?m)^\s*wrmsr\b")
            self.assertNotRegex(function.lower(), r"(?m)^\s*out\b")
            self.assertNotRegex(function.lower(), r"(?m)^\s*invlpg\b")
            self.assertNotRegex(function.lower(), r"(?m)^\s*mov\s+cr[034]\s*,")
        self.assertIn("%define APIC_MSR_X2APIC_ICR              0x830", ABI)
        self.assertIn("%define APIC_MSR_X2APIC_EOI              0x80B", ABI)

    def test_init_sender_is_bounded_and_sends_only_init_assert_deassert(self) -> None:
        sender = ASM.split("apic_send_init_sequence:", 1)[1].split(
            "apic_send_startup_sequence:", 1
        )[0]
        for token in (
            "paging_global_lock_is_owned", "test rax, 0x200",
            "APIC_ICR_INIT_ASSERT", "APIC_ICR_INIT_DEASSERT",
            "APIC_MSR_X2APIC_ICR", "APIC_XAPIC_ICR_LOW_OFFSET",
            "APIC_XAPIC_ICR_HIGH_OFFSET", "APIC_ICR_DELIVERY_STATUS",
            "APIC_ICR_POLL_BUDGET", "APIC_INIT_DELAY_PIT_TICKS",
            "APIC_INIT_DELAY_POLL_BUDGET", "APIC_STATUS_TIMEOUT",
            "PAGING_SMP_INFO.online_count", "mov r11d, eax", "mov eax, r11d",
            "pause", "wrmsr",
        ):
            self.assertIn(token, sender)
        self.assertIn("call .delay_10ms", sender)
        self.assertNotIn("mov eax, [r13 + APIC_IPI_SEQUENCE.startup_low_base]", sender)
        self.assertIn("APIC_INIT_DELAY_POLL_BUDGET", sender)

    def test_sipi_transport_validates_prepared_mailbox_and_sends_twice(self) -> None:
        self.assertIn("GLOBAL apic_send_startup_sequence", ASM)
        sender = ASM.split("apic_send_startup_sequence:", 1)[1].split(
            "apic_tlb_ipi_eoi:", 1
        )[0]
        for token in (
            "AP_TRAMPOLINE_STATE_READY", "AP_TRAMPOLINE_MAILBOX.apic_id",
            "AP_TRAMPOLINE_MAILBOX.launch_generation",
            "AP_TRAMPOLINE_MAILBOX.root_generation",
            "AP_TRAMPOLINE_MAILBOX.stack_top", "AP_TRAMPOLINE_MAILBOX.entry",
            "AP_TRAMPOLINE_MAILBOX.cpu_local",
            "APIC_ICR_STARTUP_BASE", "APIC_ICR_POLL_BUDGET",
            "APIC_SIPI_DELAY_PIT_TICKS", "APIC_SIPI_DELAY_POLL_BUDGET",
            "PAGING_SMP_INFO.online_count", "paging_global_lock_is_owned",
            "APIC_MSR_X2APIC_ICR", "APIC_XAPIC_ICR_LOW_OFFSET",
            "APIC_XAPIC_ICR_HIGH_OFFSET", "APIC_STATUS_TIMEOUT",
        ):
            self.assertIn(token, sender)
        self.assertEqual(sender.count("call .sipi_send_command"), 2)

    def test_fixed_ipi_sender_is_bounded_and_lock_owned(self) -> None:
        sender = ASM.split("apic_send_fixed_ipi:", 1)[1].split("apic_send_init_sequence:", 1)[0]
        for token in (
            "paging_global_lock_is_owned", "test rax, 0x200",
            "apic_info_record", "cmp r12, rax", "lapic_mapping_status",
            "PAGING_SMP_VECTOR_TLB", "APIC_MSR_X2APIC_ICR",
            "APIC_XAPIC_ICR_LOW_OFFSET", "APIC_XAPIC_ICR_HIGH_OFFSET",
            "APIC_ICR_DELIVERY_STATUS", "APIC_ICR_POLL_BUDGET", "pause", "wrmsr",
        ):
            self.assertIn(token, sender)
        self.assertNotIn("APIC_ICR_INIT_ASSERT", sender)
        self.assertNotIn("APIC_ICR_INIT_DEASSERT", sender)
        self.assertNotIn("APIC_ICR_STARTUP_BASE", sender)

    def test_smp_callback_binds_destination_generation_and_online_cpu(self) -> None:
        callback = ASM.split("apic_send_tlb_ipi:", 1)[1]
        for token in (
            "PAGING_SMP_VECTOR_TLB", "apic_info_record", "cmp rbx, rax",
            "PAGING_SMP_CPU.apic_id", "PAGING_SMP_CPU.request_generation",
            "PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE",
            "call apic_send_fixed_ipi", "mov eax, 1",
        ):
            self.assertIn(token, callback)

    def test_ap_local_apic_software_enable_is_verified_before_admission(self) -> None:
        self.assertIn("GLOBAL apic_enable_local", ASM)
        helper = ASM.split("apic_enable_local:", 1)[1].split(
            "apic_probe_bsp:", 1
        )[0]
        for token in (
            "APIC_MSR_BASE",
            "APIC_INFO.mode",
            "APIC_MODE_XAPIC",
            "APIC_MODE_X2APIC",
            "APIC_BASE_PHYSICAL_MASK",
            "cpuid",
            "21",
            "(1 << 10)",
            "APIC_STATUS_UNSUPPORTED",
            "0x080",
            "0x0F0",
            "0x808",
            "0x80F",
            "0x1FF",
            ".local_apic_state",
        ):
            self.assertIn(token, helper)
        scheduler = (ROOT / "kernel" / "scheduler.asm").read_text()
        idle = scheduler.split("kernel_scheduler_ap_idle:", 1)[1].split(
            ".ap_scheduler_admission_wait:", 1
        )[0]
        self.assertLess(idle.index("call apic_enable_local"),
                        idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING"))

    def test_probe_requires_apic_msr_x2apic_and_madt_state(self) -> None:
        for token in ("CPU_FEAT_APIC", "CPU_FEAT_MSR", "CPU_FEAT_X2APIC",
                      "MADT_FLAG_VALID", "MADT_FLAG_TRUNCATED", "APIC_BASE_PHYSICAL_MASK",
                      "APIC_STATUS_DUPLICATE", "APIC_STATUS_BASE_MISMATCH",
                      "bt rbx, 11", "bt rbx, 8"):
            with self.subTest(token=token):
                self.assertIn(token, ASM)

    def test_sequence_builder_revalidates_topology_and_duplicate_ids(self) -> None:
        self.assertIn(".sequence_duplicate_loop:", ASM)
        self.assertIn(".sequence_id_mismatch:", ASM)
        self.assertIn("APIC_INFO.ap_candidate_count", ASM)
        self.assertIn(".sequence_record_type_ok:", ASM)
        self.assertIn("APIC_INFO.reserved1", ASM)

    def test_startup_sequence_builder_remains_hardware_read_only(self) -> None:
        self.assertIn("GLOBAL apic_prepare_startup_sequence", ASM)
        self.assertIn("APIC_ICR_INIT_ASSERT", ASM)
        self.assertIn("APIC_ICR_INIT_DEASSERT", ASM)
        self.assertIn("APIC_ICR_STARTUP_BASE", ASM)
        self.assertIn("SIPI vector bits remain zero", ASM)
        builder = ASM.split("apic_prepare_startup_sequence:", 1)[1].split(
            "apic_send_fixed_ipi:", 1
        )[0]
        self.assertNotIn("wrmsr", builder.lower())
        self.assertNotIn("out ", builder.lower())

    def test_init_transport_is_bounded_and_requires_owned_lock(self) -> None:
        self.assertIn("GLOBAL apic_send_init_sequence", ASM)
        sender = ASM.split("apic_send_init_sequence:", 1)[1].split(
            "apic_send_startup_sequence:", 1
        )[0]
        for token in (
            "pushfq", "test rax, 0x200", "call paging_global_lock_is_owned",
            "APIC_ICR_INIT_ASSERT", "APIC_ICR_INIT_DEASSERT",
            "APIC_ICR_POLL_BUDGET", "APIC_INIT_DELAY_POLL_BUDGET",
            "APIC_INIT_DELAY_PIT_TICKS", "mov r11d, eax", "mov eax, r11d",
            "APIC_XAPIC_ICR_HIGH_OFFSET",
            "APIC_XAPIC_ICR_LOW_OFFSET", "APIC_MSR_X2APIC_ICR",
            "APIC_STATUS_TIMEOUT",
        ):
            self.assertIn(token, sender)
        self.assertIn("call apic_send_init_sequence", ENTRY)
        self.assertIn("call apic_prepare_startup_sequence", ENTRY)
        self.assertIn("serial_ap_init_ready", ENTRY)

    def test_acpi_and_madt_discovery_precede_smp_initialization(self) -> None:
        self.assertLess(ENTRY.index("call acpi_discover"), ENTRY.index("call madt_parse"))
        self.assertLess(ENTRY.index("call madt_parse"), ENTRY.index("call paging_smp_init"))
        self.assertLess(ENTRY.index("call paging_smp_init"), ENTRY.index("call apic_probe_bsp"))
        self.assertEqual(ENTRY.count("call acpi_discover"), 1)
        self.assertEqual(ENTRY.count("call madt_parse"), 1)

    def test_startup_launches_ap_after_kernel_root_and_validated_mailbox(self) -> None:
        # APIC transport remains forbidden before the BSP root switch.
        import re
        activation = ENTRY.index("call paging_root_set_activate_kernel_root")
        before = ENTRY[:activation]
        for forbidden in (r"(?m)^\s*wrmsr\b", r"(?m)^\s*sti\b"):
            self.assertIsNone(re.search(forbidden, before, flags=re.IGNORECASE))
        self.assertIsNone(re.search(r"(?m)^\s*invlpg\b", ENTRY, flags=re.IGNORECASE))
        prepare = ENTRY.index("call apic_prepare_startup_sequence")
        init = ENTRY.index("call apic_send_init_sequence")
        bind = ENTRY.index("call ap_trampoline_resources_bind")
        trampoline = ENTRY.index("call ap_trampoline_prepare")
        ready = ENTRY.index("lea rdi, [rel serial_ap_trampoline_ready]")
        sipi = ENTRY.index("call apic_send_startup_sequence")
        arrived = ENTRY.index("lea rdi, [rel serial_ap_trampoline_arrived]")
        callback = ENTRY.index("call paging_smp_set_ipi_sender")
        self.assertLess(activation, prepare)
        self.assertLess(prepare, init)
        self.assertLess(init, bind)
        self.assertLess(bind, trampoline)
        self.assertLess(trampoline, ready)
        self.assertLess(ready, sipi)
        self.assertLess(sipi, arrived)
        self.assertLess(arrived, callback)
        self.assertIn("AP_TRAMPOLINE_STATE_LONG_MODE", ENTRY[sipi:arrived])
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED", ENTRY[sipi:arrived])
        self.assertIn("PAGING_SMP_INFO.online_count], 1", ENTRY[sipi:arrived])

    def test_startup_apic_probe_is_nonfatal_and_after_smp_initialization(self) -> None:
        self.assertIn("call apic_probe_bsp", ENTRY)
        self.assertIn(".apic_probe_unavailable:", ENTRY)
        self.assertLess(ENTRY.index("call paging_smp_init"), ENTRY.index("call apic_probe_bsp"))
        self.assertLess(ENTRY.index("call apic_probe_bsp"), ENTRY.index("call lapic_validate_resource_ownership"))
        self.assertLess(ENTRY.index("call lapic_validate_resource_ownership"), ENTRY.index("call mmio_registry_init"))
        self.assertLess(ENTRY.index("call mmio_registry_init"), ENTRY.index("call mmio_registry_claim"))
        self.assertLess(ENTRY.index("mov edi, 1", ENTRY.index("call mmio_registry_init")), ENTRY.index("call mmio_registry_claim"))
        self.assertLess(ENTRY.index("call mmio_registry_claim"), ENTRY.index("mov edi, 2", ENTRY.index("call mmio_registry_claim")))
        self.assertIn("serial_lapic_ownership_ready", ENTRY)
        self.assertIn("serial_lapic_ownership_unavailable", ENTRY)
        self.assertIn("serial_lapic_claim_ready", ENTRY)
        self.assertIn("serial_lapic_claim_unavailable", ENTRY)
        self.assertIn("lapic_claim_transaction_fatal", ENTRY)
        self.assertLess(ENTRY.index("call mmio_registry_claim"), ENTRY.index("call mmio_registry_authorize_mapping"))
        self.assertLess(ENTRY.index("call mmio_registry_authorize_mapping"), ENTRY.index("call cache_policy_range_is_uc"))
        self.assertLess(ENTRY.index("call cache_policy_range_is_uc"), ENTRY.index("mov edi, 2", ENTRY.index("call mmio_registry_claim")))
        self.assertIn("PAGING_MAP_FLAG_WRITE", ENTRY)
        self.assertIn("PAGING_MAP_FLAG_NX", ENTRY)
        self.assertIn("PAGING_MAP_FLAG_PWT", ENTRY)
        self.assertIn("PAGING_MAP_FLAG_PCD", ENTRY)
        self.assertIn("serial_lapic_mapping_policy_ready", ENTRY)
        self.assertIn("no page-table entry installed", ENTRY)

    def test_apic_module_is_in_both_kernel_link_outputs(self) -> None:
        self.assertIn('"$ROOT/kernel/cpu/apic.asm"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-apic.o"'), 3)

    def test_tests_are_compiled_and_scheduled(self) -> None:
        self.assertIn("tools/test_apic_discovery.py", MAKE)
        self.assertIn("python3 tools/test_apic_discovery.py", MAKE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
