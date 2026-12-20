#!/usr/bin/env python3
"""Reference and source-contract tests for transactional AP resource allocation."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ABI = (ROOT / "include/ap_trampoline.inc").read_text()
ALLOC = (ROOT / "kernel/cpu/ap_trampoline_resources.asm").read_text()
ALLOC_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_allocate.rs").read_text()
INIT_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_initialize.rs").read_text()
LIFECYCLE_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_lifecycle_begin.rs").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()

PAGE = 4096
OWNER_KERNEL = 1
OWNER_AP_STACK = 6
OWNER_AP_CPU_LOCAL = 7
STATE_EMPTY = 0
STATE_CLAIMING = 1
STATE_READY = 2
STATE_ROLLBACK_REQUIRED = 3

STATUS_OK = 0
STATUS_INVALID = 1
STATUS_STATE = 2
STATUS_LOCK = 3
STATUS_CAPACITY = 4
STATUS_NO_SPACE = 5
STATUS_ROLLBACK = 6
STATUS_GENERATION = 7
STATUS_ALLOCATOR = 8


@dataclass
class Allocator:
    free: list[tuple[int, int]]  # (physical base, page count)
    owner_capacity: int = 16
    generation: int = 1
    owners: list[tuple[int, int, int]] = field(default_factory=list)
    release_fails: bool = False
    fail_claim_at: int | None = None
    claim_attempts: int = 0

    @property
    def free_pages(self) -> int:
        return sum(count for _, count in self.free)

    @property
    def owned_pages(self) -> int:
        return sum(count for _, count, _ in self.owners)

    def claim_first_fit(self, page_count: int, owner: int) -> int | None:
        self.claim_attempts += 1
        if self.fail_claim_at == self.claim_attempts:
            return -1  # allocator API failure, distinct from genuine no-space
        if len(self.owners) >= self.owner_capacity:
            return None
        for i, (base, count) in enumerate(self.free):
            if count < page_count:
                continue
            self.free.pop(i)
            if count > page_count:
                self.free.insert(i, (base + page_count * PAGE, count - page_count))
            self.owners.append((base, page_count, owner))
            self.generation += 1
            return base
        return None

    def release(self, base: int, page_count: int, owner: int) -> bool:
        if self.release_fails:
            return False
        match = [i for i, row in enumerate(self.owners) if row == (base, page_count, owner)]
        if len(match) != 1:
            return False
        self.owners.pop(match[0])
        self.free.append((base, page_count))
        self.free.sort()
        merged: list[tuple[int, int]] = []
        for item_base, item_count in self.free:
            if merged and merged[-1][0] + merged[-1][1] * PAGE == item_base:
                prev_base, prev_count = merged[-1]
                merged[-1] = (prev_base, prev_count + item_count)
            else:
                merged.append((item_base, item_count))
        self.free = merged
        self.generation += 1
        return True


@dataclass
class ResourceRecord:
    apic_id: int
    launch_generation: int
    stack_bytes: int
    cpu_local_bytes: int
    state: int = STATE_EMPTY
    last_error: int = 0
    allocator_generation: int = 0
    stack_base: int = 0
    stack_pages: int = 0
    cpu_local_base: int = 0
    cpu_local_pages: int = 0
    rollback_error: int = 0


def is_canonical(address: int, virtual_bits: int) -> bool:
    if virtual_bits not in (48, 57) or not 0 <= address < (1 << 64):
        return False
    sign_bit = 1 << (virtual_bits - 1)
    upper_mask = ((1 << 64) - 1) ^ ((1 << virtual_bits) - 1)
    expected_upper = upper_mask if address & sign_bit else 0
    return (address & upper_mask) == expected_upper


def allocate_resources(record: ResourceRecord, allocator: Allocator, *,
                       cpu_local_virtual: int = 0xFFFF800000020000,
                       virtual_address_bits: int = 48,
                       lock_owned: bool = True, interrupts_disabled: bool = True) -> int:
    if record.state != STATE_EMPTY:
        return STATUS_STATE
    if record.launch_generation == 0 or record.stack_bytes < PAGE or record.stack_bytes > 16 * PAGE:
        return STATUS_INVALID
    if record.stack_bytes % PAGE or not 1 <= record.cpu_local_bytes <= 4 * PAGE:
        return STATUS_INVALID
    if any((record.allocator_generation, record.stack_base, record.stack_pages,
            record.cpu_local_base, record.cpu_local_pages, record.rollback_error,
            record.last_error)):
        return STATUS_INVALID
    if not lock_owned or not interrupts_disabled:
        record.last_error = STATUS_LOCK
        return STATUS_LOCK
    if cpu_local_virtual == 0 or not is_canonical(cpu_local_virtual, virtual_address_bits):
        record.last_error = STATUS_INVALID
        return STATUS_INVALID
    cpu_local_end = cpu_local_virtual + record.cpu_local_bytes
    if cpu_local_end >= (1 << 64) or not is_canonical(cpu_local_end - 1, virtual_address_bits):
        record.last_error = STATUS_INVALID
        return STATUS_INVALID
    stack_pages = record.stack_bytes // PAGE
    cpu_pages = ((cpu_local_virtual & (PAGE - 1)) + record.cpu_local_bytes + PAGE - 1) // PAGE
    if allocator.generation <= 0 or allocator.generation >= (1 << 64) - 3:
        record.last_error = STATUS_GENERATION
        return STATUS_GENERATION
    if len(allocator.owners) + 2 > allocator.owner_capacity:
        record.last_error = STATUS_CAPACITY
        return STATUS_CAPACITY
    initial_generation = allocator.generation
    record.state = STATE_CLAIMING
    stack_base = allocator.claim_first_fit(stack_pages, OWNER_AP_STACK)
    if stack_base is None:
        record.state = STATE_EMPTY
        record.last_error = STATUS_NO_SPACE
        return STATUS_NO_SPACE
    if stack_base == -1:
        record.state = STATE_EMPTY
        record.last_error = STATUS_ALLOCATOR
        return STATUS_ALLOCATOR
    record.stack_base = stack_base
    record.stack_pages = stack_pages
    if allocator.generation != initial_generation + 1:
        record.allocator_generation = allocator.generation
        record.last_error = STATUS_GENERATION
        record.state = STATE_ROLLBACK_REQUIRED
        return STATUS_ROLLBACK

    cpu_base = allocator.claim_first_fit(cpu_pages, OWNER_AP_CPU_LOCAL)
    if cpu_base is None or cpu_base == -1:
        original_error = STATUS_NO_SPACE if cpu_base is None else STATUS_ALLOCATOR
        if allocator.release(stack_base, stack_pages, OWNER_AP_STACK):
            record.stack_base = record.stack_pages = 0
            record.allocator_generation = allocator.generation
            record.last_error = original_error
            record.state = STATE_EMPTY
            return original_error
        record.rollback_error = 1
        record.last_error = STATUS_ROLLBACK
        record.state = STATE_ROLLBACK_REQUIRED
        return STATUS_ROLLBACK
    record.cpu_local_base = cpu_base
    record.cpu_local_pages = cpu_pages
    if allocator.generation != initial_generation + 2:
        record.allocator_generation = allocator.generation
        record.last_error = STATUS_GENERATION
        record.state = STATE_ROLLBACK_REQUIRED
        return STATUS_ROLLBACK
    record.allocator_generation = allocator.generation
    record.state = STATE_READY
    record.last_error = 0
    return STATUS_OK


def bind_resources(record: ResourceRecord, allocator: Allocator,
                   mappings: dict[int, int], *, stack_top: int,
                   cpu_local: int, stack_code_base: int,
                   context: dict[str, int], generation: int | None = None) -> bool:
    """Reference model: require exact allocated PA extents before updating ctx."""
    if record.state != STATE_READY or record.launch_generation == 0:
        return False
    current_generation = allocator.generation if generation is None else generation
    if current_generation != allocator.generation or current_generation < record.allocator_generation:
        return False
    if stack_top % PAGE or stack_top < record.stack_bytes:
        return False
    if not 1 <= record.cpu_local_bytes <= 4 * PAGE or cpu_local == 0:
        return False
    cpu_pages_required = ((cpu_local & (PAGE - 1)) + record.cpu_local_bytes + PAGE - 1) // PAGE
    if cpu_pages_required != record.cpu_local_pages:
        return False
    stack_va = stack_top - record.stack_bytes
    cpu_first_va = cpu_local & -PAGE
    expected = {
        **{stack_va + i * PAGE: record.stack_base + i * PAGE for i in range(record.stack_pages)},
        **{cpu_first_va + i * PAGE: record.cpu_local_base + i * PAGE for i in range(record.cpu_local_pages)},
    }
    if any(mappings.get(va) != pa for va, pa in expected.items()):
        return False
    if (record.stack_base, record.stack_pages, OWNER_AP_STACK) not in allocator.owners:
        return False
    if (record.cpu_local_base, record.cpu_local_pages, OWNER_AP_CPU_LOCAL) not in allocator.owners:
        return False
    updated = dict(context)
    updated.update({
        "allocator_generation": current_generation,
        "stack_bytes": record.stack_bytes,
        "cpu_local_bytes": record.cpu_local_bytes,
        "stack_physical_base": record.stack_base,
        "cpu_local_physical_base": record.cpu_local_base,
    })
    context.clear()
    context.update(updated)
    return True


class APResourceAllocationTests(unittest.TestCase):
    def test_allocates_disjoint_first_fit_extents_with_dedicated_owners(self) -> None:
        allocator = Allocator(free=[(0x200000, 12)])
        record = ResourceRecord(7, 11, 3 * PAGE, PAGE + 8)
        self.assertEqual(allocate_resources(record, allocator), STATUS_OK)
        self.assertEqual(record.state, STATE_READY)
        self.assertEqual((record.stack_base, record.stack_pages), (0x200000, 3))
        self.assertEqual((record.cpu_local_base, record.cpu_local_pages), (0x203000, 2))
        self.assertIn((0x200000, 3, OWNER_AP_STACK), allocator.owners)
        self.assertIn((0x203000, 2, OWNER_AP_CPU_LOCAL), allocator.owners)
        self.assertEqual(record.allocator_generation, 3)

    def test_first_fit_failure_leaves_allocator_unchanged(self) -> None:
        allocator = Allocator(free=[(0x200000, 1)])
        before = (list(allocator.free), list(allocator.owners), allocator.generation)
        record = ResourceRecord(9, 1, 2 * PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_NO_SPACE)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual((allocator.free, allocator.owners, allocator.generation), before)

    def test_second_claim_failure_rolls_back_first_claim(self) -> None:
        allocator = Allocator(free=[(0x200000, 2), (0x300000, 1)])
        before_free_pages = allocator.free_pages
        record = ResourceRecord(9, 2, 2 * PAGE, 2 * PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_NO_SPACE)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual(record.stack_base, 0)
        self.assertEqual(record.stack_pages, 0)
        self.assertEqual(allocator.owners, [])
        self.assertEqual(allocator.free_pages, before_free_pages)
        self.assertEqual(allocator.generation, 3)  # claim + release

    def test_failed_rollback_preserves_owned_extent_for_recovery(self) -> None:
        allocator = Allocator(free=[(0x200000, 2), (0x300000, 1)], release_fails=True)
        record = ResourceRecord(9, 3, 2 * PAGE, 2 * PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_ROLLBACK)
        self.assertEqual(record.state, STATE_ROLLBACK_REQUIRED)
        self.assertEqual((record.stack_base, record.stack_pages), (0x200000, 2))
        self.assertIn((0x200000, 2, OWNER_AP_STACK), allocator.owners)
        self.assertEqual(record.rollback_error, 1)

    def test_owner_capacity_is_preflighted_before_claim(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)], owner_capacity=1)
        record = ResourceRecord(9, 4, PAGE, PAGE)
        before = list(allocator.free)
        self.assertEqual(allocate_resources(record, allocator), STATUS_CAPACITY)
        self.assertEqual(allocator.free, before)
        self.assertEqual(allocator.owners, [])

    def test_lock_and_interrupt_requirements_are_fail_closed(self) -> None:
        for kwargs in ({"lock_owned": False}, {"interrupts_disabled": False}):
            allocator = Allocator(free=[(0x200000, 8)])
            record = ResourceRecord(2, 5, PAGE, PAGE)
            self.assertEqual(allocate_resources(record, allocator, **kwargs), STATUS_LOCK)
            self.assertEqual(record.state, STATE_EMPTY)
            self.assertEqual(allocator.owners, [])

    def test_rejects_invalid_size_alignment_and_generation(self) -> None:
        cases = [
            ResourceRecord(1, 1, PAGE + 1, PAGE),
            ResourceRecord(1, 1, 0, PAGE),
            ResourceRecord(1, 1, PAGE, 0),
            ResourceRecord(1, 1, PAGE, 4 * PAGE + 1),
            ResourceRecord(1, 0, PAGE, PAGE),
        ]
        for record in cases:
            allocator = Allocator(free=[(0x200000, 8)])
            self.assertEqual(allocate_resources(record, allocator), STATUS_INVALID)
            self.assertEqual(allocator.owners, [])
        allocator = Allocator(free=[(0x200000, 8)], generation=(1 << 64) - 2)
        record = ResourceRecord(1, 1, PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_GENERATION)
        self.assertEqual(allocator.owners, [])


    def test_allocator_api_failure_is_not_misreported_as_no_space(self) -> None:
        # The second claim API can reject a transaction for a ledger/lock/error
        # condition even though the free-list scan found enough pages.
        allocator = Allocator(free=[(0x200000, 8)], fail_claim_at=2)
        record = ResourceRecord(12, 10, 2 * PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_ALLOCATOR)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual(record.last_error, STATUS_ALLOCATOR)
        self.assertEqual(allocator.owners, [])
        self.assertEqual(allocator.free_pages, 8)

    def test_first_claim_api_failure_is_reported_and_does_not_publish_ownership(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)], fail_claim_at=1)
        record = ResourceRecord(12, 11, PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_ALLOCATOR)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual(allocator.owners, [])

    def test_ready_record_cannot_be_allocated_twice(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(1, 6, PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator), STATUS_OK)
        before = list(allocator.owners)
        self.assertEqual(allocate_resources(record, allocator), STATUS_STATE)
        self.assertEqual(allocator.owners, before)

    def test_bind_records_physical_bases_after_exact_mapping_proof(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(3, 7, 2 * PAGE, PAGE + 32)
        stack_top = 0xFFFF800000010000
        cpu_local = 0xFFFF800000020020
        self.assertEqual(allocate_resources(record, allocator, cpu_local_virtual=cpu_local), STATUS_OK)
        mappings = {
            stack_top - 2 * PAGE: record.stack_base,
            stack_top - PAGE: record.stack_base + PAGE,
            cpu_local & -PAGE: record.cpu_local_base,
            (cpu_local & -PAGE) + PAGE: record.cpu_local_base + PAGE,
        }
        context = {"unrelated": 99, "stack_physical_base": 0, "cpu_local_physical_base": 0}
        self.assertTrue(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                        cpu_local=cpu_local, stack_code_base=0, context=context))
        self.assertEqual(context["stack_physical_base"], record.stack_base)
        self.assertEqual(context["cpu_local_physical_base"], record.cpu_local_base)
        self.assertEqual(context["unrelated"], 99)


    def test_allocator_rejects_noncanonical_cpu_local_address_before_claim(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(14, 15, PAGE, PAGE)
        before = (list(allocator.free), list(allocator.owners), allocator.generation)
        self.assertEqual(allocate_resources(record, allocator,
                                            cpu_local_virtual=0x0000800000000020),
                         STATUS_INVALID)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual((allocator.free, allocator.owners, allocator.generation), before)

    def test_allocator_rejects_cpu_local_extent_crossing_canonical_boundary(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(14, 17, PAGE, PAGE + 1)
        before = (list(allocator.free), list(allocator.owners), allocator.generation)
        self.assertEqual(allocate_resources(record, allocator,
                                            cpu_local_virtual=0x00007FFFFFFFF000),
                         STATUS_INVALID)
        self.assertEqual(record.state, STATE_EMPTY)
        self.assertEqual((allocator.free, allocator.owners, allocator.generation), before)

    def test_allocator_accepts_57_bit_canonical_cpu_local_address(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(14, 16, PAGE, PAGE)
        cpu_local = 0xFF00000000002020
        self.assertTrue(is_canonical(cpu_local, 57))
        self.assertEqual(allocate_resources(record, allocator,
                                            cpu_local_virtual=cpu_local,
                                            virtual_address_bits=57), STATUS_OK)
        self.assertEqual(record.cpu_local_pages, 2)

    def test_cpu_local_page_count_includes_nonzero_virtual_start_offset(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        cpu_local = 0xFFFF800000020020
        record = ResourceRecord(14, 12, PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator, cpu_local_virtual=cpu_local), STATUS_OK)
        self.assertEqual(record.cpu_local_pages, 2)
        stack_top = 0xFFFF800000010000
        mappings = {
            stack_top - PAGE: record.stack_base,
            cpu_local & -PAGE: record.cpu_local_base,
            (cpu_local & -PAGE) + PAGE: record.cpu_local_base + PAGE,
        }
        context: dict[str, int] = {}
        self.assertTrue(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                        cpu_local=cpu_local, stack_code_base=0, context=context))

    def test_bind_rejects_cpu_local_page_count_that_omits_virtual_offset(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        cpu_local = 0xFFFF800000020020
        record = ResourceRecord(14, 13, PAGE, PAGE)
        self.assertEqual(allocate_resources(record, allocator, cpu_local_virtual=cpu_local), STATUS_OK)
        record.cpu_local_pages = 1  # stale/under-counted record must not bind
        stack_top = 0xFFFF800000010000
        mappings = {
            stack_top - PAGE: record.stack_base,
            cpu_local & -PAGE: record.cpu_local_base,
            (cpu_local & -PAGE) + PAGE: record.cpu_local_base + PAGE,
        }
        context = {"sentinel": 9}
        before = dict(context)
        self.assertFalse(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                        cpu_local=cpu_local, stack_code_base=0, context=context))
        self.assertEqual(context, before)

    def test_bind_rejects_wrong_interior_translation_without_context_mutation(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(3, 8, 2 * PAGE, 2 * PAGE)
        stack_top = 0xFFFF800000010000
        cpu_local = 0xFFFF800000020000
        self.assertEqual(allocate_resources(record, allocator, cpu_local_virtual=cpu_local), STATUS_OK)
        mappings = {
            stack_top - 2 * PAGE: record.stack_base,
            stack_top - PAGE: record.stack_base + 2 * PAGE,  # wrong interior page
            cpu_local: record.cpu_local_base,
            cpu_local + PAGE: record.cpu_local_base + PAGE,
        }
        context = {"sentinel": 55}
        before = dict(context)
        self.assertFalse(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                         cpu_local=cpu_local, stack_code_base=0, context=context))
        self.assertEqual(context, before)

    def test_bind_rejects_wrong_owner_or_stale_generation(self) -> None:
        allocator = Allocator(free=[(0x200000, 8)])
        record = ResourceRecord(3, 9, PAGE, PAGE)
        stack_top = 0xFFFF800000010000
        cpu_local = 0xFFFF800000020000
        self.assertEqual(allocate_resources(record, allocator, cpu_local_virtual=cpu_local), STATUS_OK)
        mappings = {stack_top - PAGE: record.stack_base, cpu_local: record.cpu_local_base}
        ctx = {}
        allocator.owners[0] = (record.stack_base, record.stack_pages, OWNER_KERNEL)
        before = dict(ctx)
        self.assertFalse(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                         cpu_local=cpu_local, stack_code_base=0, context=ctx))
        self.assertEqual(ctx, before)
        allocator.owners[0] = (record.stack_base, record.stack_pages, OWNER_AP_STACK)
        self.assertFalse(bind_resources(record, allocator, mappings, stack_top=stack_top,
                                         cpu_local=cpu_local, stack_code_base=0, context=ctx,
                                         generation=allocator.generation + 1))

    def test_context_and_resource_abis_are_fixed_and_page_bases_are_consumed(self) -> None:
        self.assertIn("AP_TRAMPOLINE_VALIDATE_CONTEXT_size != 128", ABI)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_RECORD_size != 96", ABI)
        self.assertIn(".stack_physical_base:           resq 1", ABI)
        self.assertIn(".cpu_local_physical_base:       resq 1", ABI)
        self.assertIn("AP_TRAMPOLINE_REQUEST.cpu_local", ALLOC)
        self.assertIn("let cpu_end = cpu_local.checked_add(cpu_bytes).ok_or(STATUS_INVALID)?;", ALLOC_RUST)
        self.assertIn("check(cpu_end != 0 && canonical(cpu_end - 1, bits), STATUS_INVALID)?;", ALLOC_RUST)
        self.assertIn("call page_allocator_release", ALLOC)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED", ALLOC)
        self.assertIn("call ap_trampoline_resources_init_validate_resource_owners", ALLOC)
        self.assertIn("page_access_owner_contains(", INIT_RUST)
        self.assertIn("validate_resource_owner_extents(", INIT_RUST)
        self.assertIn('"$ROOT/kernel/cpu/ap_trampoline_resources.asm"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-ap-trampoline-resources.o"'), 3)  # assemble + two kernel links
        self.assertIn("let leftovers = r64(rec + record::ALLOCATOR_GENERATION)", ALLOC_RUST)
        self.assertIn("check(leftovers == 0, STATUS_INVALID)", ALLOC_RUST)
        self.assertIn("mov rax, %1", ALLOC)  # memory-safe pairwise range checks
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_ALLOCATOR", ABI)
        self.assertIn("tools/test_ap_trampoline_resources.py", MAKE)

    def test_lifecycle_uses_rust_root_set_validation_external(self) -> None:
        self.assertIn(
            'fn paging_root_set_validate_locked(root_set: u64) -> u32;',
            LIFECYCLE_RUST,
        )
        self.assertIn("paging_root_set_validate_locked(root_set)", LIFECYCLE_RUST)
        self.assertNotIn("EXTERN paging_root_set_validate_locked", ALLOC)
        self.assertNotIn("call paging_root_set_validate_locked", ALLOC)

    def test_initializer_stack_limit_uses_checked_unsigned_32_bit_bound(self) -> None:
        self.assertIn("stack_bytes > u64::from(u32::MAX)", INIT_RUST)
        self.assertIn("stack_bytes & 15 != 0", INIT_RUST)
        self.assertIn("caller_stack_extent_rejects_bad_geometry_and_frame_containment", INIT_RUST)

    def test_live_ap_resource_smoke_covers_invalid_request_extent_owners_and_release(self) -> None:
        smoke = ALLOC.split("ap_trampoline_resources_runtime_smoke:", 1)[1]
        self.assertIn("call ap_trampoline_resources_runtime_smoke_try_acquire_lock", smoke)
        self.assertIn("unsafe fn try_acquire_global_mutation_lock", LIFECYCLE_RUST)
        self.assertIn("rflags & (1 << 9) == 0", LIFECYCLE_RUST)
        self.assertIn("fn paging_global_lock_try_acquire", LIFECYCLE_RUST)
        self.assertIn("AP_RES_SMOKE_BAD_CANONICAL_VA", smoke)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_INVALID", smoke)
        self.assertIn("AP_RES_SMOKE_CPU_LOCAL_VA", smoke)
        self.assertIn("mov r15d, 7", smoke)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 1", smoke)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], 2", smoke)
        self.assertIn("PAGE_OWNER_AP_STACK", smoke)
        self.assertIn("PAGE_OWNER_AP_CPU_LOCAL", smoke)
        self.assertIn("call page_access_init", smoke)
        self.assertEqual(smoke.count("call page_access_zero_owned"), 2)
        self.assertIn("PAGE_ACCESS_ERROR_NOT_MAPPED", smoke)
        self.assertIn("PAGE_ACCESS_INFO.mapping_count", smoke)
        self.assertIn("PAGE_ACCESS_INFO.allocator_generation", smoke)
        self.assertIn("AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END", smoke)
        self.assertIn("AP_RES_SMOKE_LOCAL_FRAME_END", smoke)
        self.assertIn("sub rsp, 152", smoke)
        self.assertIn("add rsp, 152", smoke)
        self.assertNotIn("add rsp, 56", smoke)
        self.assertIn("and r15d, ~8", smoke)
        self.assertIn("call page_allocator_release", smoke)
        self.assertIn("call ap_trampoline_resources_runtime_smoke_release_lock", smoke)
        self.assertIn("unsafe fn release_global_mutation_lock_if_owned", LIFECYCLE_RUST)
        self.assertIn("fn paging_global_lock_release", LIFECYCLE_RUST)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED", smoke)
        for token in (
            "PAGE_ALLOCATOR_INFO.free_pages",
            "PAGE_ALLOCATOR_INFO.owned_pages",
            "PAGE_ALLOCATOR_INFO.total_pages",
            "PAGE_ALLOCATOR_INFO.generation",
            "PAGE_ALLOCATOR_INFO.free_range_count",
            "PAGE_ALLOCATOR_INFO.owner_count",
        ):
            with self.subTest(token=token):
                self.assertIn(token, smoke)
        self.assertIn("test r15d, 3", smoke)
        self.assertIn("test r15d, 4", smoke)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATE_READY", smoke)
        self.assertIn("an unexpectedly READY allocation must be cleaned up", smoke)
        for forbidden in ("wrmsr", "invlpg", "mov cr3", "apic_icr_init_assert", "apic_icr_startup_base"):
            self.assertNotIn(forbidden, smoke.lower())

    def test_live_ap_resource_smoke_is_between_allocator_and_page_access_smokes(self) -> None:
        entry = (ROOT / "kernel" / "entry.asm").read_text(encoding="utf-8")
        allocator = entry.index("call page_allocator_runtime_smoke")
        ap_resource = entry.index("call ap_trampoline_resources_runtime_smoke")
        access = entry.index("call page_access_init")
        self.assertLess(allocator, ap_resource)
        self.assertLess(ap_resource, access)
        self.assertIn("cmp dword [rel page_allocator_runtime_smoke_status], 0", entry[allocator:ap_resource])
        self.assertIn("serial_ap_resource_runtime_smoke_ready", entry[ap_resource:access])
        self.assertIn("serial_ap_resource_runtime_smoke_failed", entry[ap_resource:access])
        self.assertIn("ap_resource_runtime_smoke_record:", entry)
        self.assertIn("lea rcx, [rel page_access_info_record]", entry[allocator:ap_resource])
        self.assertIn("lea r8, [rel page_access_ranges]", entry[allocator:ap_resource])
        self.assertIn("PAGING_INFO.virtual_address_bits", entry[allocator:ap_resource])
        self.assertIn("serial_ap_resource_zero_gate_ready", entry[ap_resource:access])
        self.assertIn("ap_resource_runtime_smoke_request:", entry)

    def test_resource_module_does_not_start_or_reconfigure_cpus(self) -> None:
        forbidden = (
            "wrmsr", "invlpg", "mov cr0", "mov cr3", "mov cr4",
            "APIC_ICR_INIT_ASSERT", "APIC_ICR_STARTUP_BASE", "startup_low_base",
        )
        lowered = ALLOC.lower()
        for token in forbidden:
            self.assertNotIn(token.lower(), lowered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
