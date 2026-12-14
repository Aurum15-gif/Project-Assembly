#!/usr/bin/env python3
"""Reference-model tests for inactive address-space mapping lifecycle bookkeeping.

These tests do not execute NASM or modify real page tables. They specify the
ledger contract: verified registration, post-unmap unregistration, and sealing
with an explicit future PCID-0 flush requirement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import copy
import unittest
from typing import Callable

PAGE = 4096
MAX_MAPPINGS = 256
MAX_PAGES_PER_MAP = 65536
MAP_WRITE = 1
MAP_USER = 2
MAP_NX = 4
MAP_MASK = MAP_WRITE | MAP_USER | MAP_NX
FLAG_VALID = 1
FLAG_SEALED = 2
FLAG_EVER_ACTIVATED = 4
FLAG_TLB_FLUSH_REQUIRED = 8
ERR_INPUT = 26
ERR_CONTEXT = 27
ERR_ACTIVE_ROOT = 28
ERR_IF_ENABLED = 29
ERR_LOCKED = 30
ERR_STALE = 31
ERR_OWNER = 32
ERR_MAPPING = 33
ERR_NOT_ABSENT = 34
ERR_CAPACITY = 35
ERR_OVERFLOW = 36
ERR_SEALED = 37
ERR_LEDGER = 38
ERR_NOT_PRESENT = 7


class SpaceError(RuntimeError):
    def __init__(self, code: int):
        super().__init__(f"address-space error {code}")
        self.code = code


@dataclass(frozen=True)
class Request:
    virtual_base: int
    physical_base: int
    page_count: int
    owner_id: int
    map_flags: int


@dataclass(frozen=True)
class Mapping:
    virtual_base: int
    physical_base: int
    page_count: int
    owner_id: int
    map_flags: int

    @property
    def virtual_end(self) -> int:
        return self.virtual_base + self.page_count * PAGE


@dataclass(frozen=True)
class Walk:
    physical_address: int
    page_size: int = PAGE
    present: bool = True
    writable: bool = False
    user: bool = False
    nx: bool = False
    global_page: bool = False


@dataclass
class Context:
    target_root: int
    active_root_snapshot: int
    active_root_live: int
    level_count: int = 4
    virtual_bits: int = 48
    physical_bits: int = 48
    active_snapshot_valid: bool = True
    active_context_unchanged: bool = True
    interrupts_enabled: bool = False
    lock_held: bool = False
    table_owners: dict[int, int] = field(default_factory=dict)
    page_owners: dict[int, int] = field(default_factory=dict)
    translations: dict[int, Walk] = field(default_factory=dict)
    target_validator: Callable[[int, int, int], bool] | None = None
    on_validate: Callable[[], None] | None = None

    def owns_table(self, pa: int) -> bool:
        return self.table_owners.get(pa) == 2  # PAGE_OWNER_PAGE_TABLE

    def owns_page(self, pa: int, owner: int, map_flags: int) -> bool:
        if self.target_validator is not None:
            return bool(self.target_validator(pa, owner, map_flags))
        return self.page_owners.get(pa) == owner

    def walk(self, va: int) -> Walk:
        if self.on_validate is not None:
            self.on_validate()
        try:
            return self.translations[va]
        except KeyError:
            raise SpaceError(ERR_NOT_PRESENT) from None


@dataclass
class AddressSpace:
    root: int
    level_count: int = 4
    virtual_bits: int = 48
    physical_bits: int = 48
    capacity: int = MAX_MAPPINGS
    pcid: int = 0
    generation: int = 1
    activation_generation: int = 0
    flags: int = FLAG_VALID | FLAG_TLB_FLUSH_REQUIRED
    mappings: list[Mapping] = field(default_factory=list)
    last_error: int = 0

    def _canonical(self, start: int, length: int) -> bool:
        if length <= 0 or start < 0 or start > 0xFFFF_FFFF_FFFF_FFFF:
            return False
        end = start + length
        if end > 0x1_0000_0000_0000_0000:
            return False
        last = end - 1
        bits = self.virtual_bits

        def one(value: int) -> bool:
            sign = (value >> (bits - 1)) & 1
            upper = value >> bits
            wanted = (1 << (64 - bits)) - 1 if sign else 0
            return upper == wanted

        if not one(start) or not one(last):
            return False
        return ((start >> (bits - 1)) & 1) == ((last >> (bits - 1)) & 1)

    def _validate_pair(self, ctx: Context) -> None:
        if not (self.flags & FLAG_VALID) or self.flags & ~(FLAG_VALID | FLAG_SEALED | FLAG_EVER_ACTIVATED | FLAG_TLB_FLUSH_REQUIRED):
            raise SpaceError(ERR_CONTEXT)
        if self.pcid != 0 or self.root & (PAGE - 1):
            raise SpaceError(ERR_CONTEXT)
        if self.level_count not in (4, 5) or self.virtual_bits != (48 if self.level_count == 4 else 57):
            raise SpaceError(ERR_CONTEXT)
        if not (32 <= self.physical_bits <= 52) or not (self.root < (1 << self.physical_bits)):
            raise SpaceError(ERR_CONTEXT)
        if ctx.target_root != self.root or ctx.level_count != self.level_count:
            raise SpaceError(ERR_CONTEXT)
        if ctx.virtual_bits != self.virtual_bits or ctx.physical_bits != self.physical_bits:
            raise SpaceError(ERR_CONTEXT)
        if ctx.active_snapshot_valid is not True or ctx.active_context_unchanged is not True:
            raise SpaceError(ERR_STALE)
        if ctx.active_root_live != ctx.active_root_snapshot:
            raise SpaceError(ERR_STALE)
        if ctx.active_root_snapshot == self.root:
            raise SpaceError(ERR_ACTIVE_ROOT)
        if self.root not in ctx.table_owners or not ctx.owns_table(self.root):
            raise SpaceError(ERR_OWNER)

    def _validate_ledger(self) -> None:
        if self.capacity <= 0 or self.capacity > MAX_MAPPINGS or len(self.mappings) > self.capacity:
            raise SpaceError(ERR_LEDGER)
        previous_end = 0
        for index, row in enumerate(self.mappings):
            if row.page_count <= 0 or row.page_count > MAX_PAGES_PER_MAP:
                raise SpaceError(ERR_LEDGER)
            if row.virtual_base % PAGE or row.physical_base % PAGE or row.owner_id <= 0:
                raise SpaceError(ERR_LEDGER)
            if row.map_flags & ~MAP_MASK:
                raise SpaceError(ERR_LEDGER)
            va_end = row.virtual_end
            pa_end = row.physical_base + row.page_count * PAGE
            if va_end > 0x1_0000_0000_0000_0000 or pa_end > 0x1_0000_0000_0000_0000:
                raise SpaceError(ERR_LEDGER)
            if not self._canonical(row.virtual_base, row.page_count * PAGE):
                raise SpaceError(ERR_LEDGER)
            if pa_end - 1 >= (1 << self.physical_bits):
                raise SpaceError(ERR_LEDGER)
            if index and row.virtual_base < previous_end:
                raise SpaceError(ERR_LEDGER)
            previous_end = va_end

    def _begin_mutation(self, ctx: Context) -> None:
        self._validate_pair(ctx)
        if self.flags & (FLAG_SEALED | FLAG_EVER_ACTIVATED):
            raise SpaceError(ERR_SEALED)
        if ctx.interrupts_enabled:
            raise SpaceError(ERR_IF_ENABLED)
        if ctx.lock_held:
            raise SpaceError(ERR_LOCKED)
        ctx.lock_held = True
        try:
            self._validate_pair(ctx)
            if self.flags & (FLAG_SEALED | FLAG_EVER_ACTIVATED):
                raise SpaceError(ERR_SEALED)
            self._validate_ledger()
        except Exception:
            ctx.lock_held = False
            raise

    @staticmethod
    def _permissions_match(walk: Walk, flags: int) -> bool:
        return (
            walk.present
            and walk.page_size == PAGE
            and walk.writable == bool(flags & MAP_WRITE)
            and walk.user == bool(flags & MAP_USER)
            and walk.nx == bool(flags & MAP_NX)
            and not walk.global_page
        )

    def register_verified(self, ctx: Context, request: Request) -> None:
        self._begin_mutation(ctx)
        try:
            if request.map_flags & ~MAP_MASK or request.owner_id <= 0:
                raise SpaceError(ERR_INPUT)
            if request.page_count <= 0 or request.page_count > MAX_PAGES_PER_MAP:
                raise SpaceError(ERR_CAPACITY if request.page_count > MAX_PAGES_PER_MAP else ERR_INPUT)
            if request.virtual_base % PAGE or request.physical_base % PAGE:
                raise SpaceError(ERR_INPUT)
            byte_count = request.page_count * PAGE
            va_end = request.virtual_base + byte_count
            pa_end = request.physical_base + byte_count
            if va_end > 0x1_0000_0000_0000_0000 or pa_end > 0x1_0000_0000_0000_0000:
                raise SpaceError(ERR_OVERFLOW)
            if not self._canonical(request.virtual_base, byte_count):
                raise SpaceError(ERR_INPUT)
            if pa_end - 1 >= (1 << self.physical_bits):
                raise SpaceError(ERR_OVERFLOW)
            if len(self.mappings) >= self.capacity:
                raise SpaceError(ERR_CAPACITY)
            new = Mapping(request.virtual_base, request.physical_base, request.page_count, request.owner_id, request.map_flags)
            for old in self.mappings:
                if not (old.virtual_end <= new.virtual_base or old.virtual_base >= new.virtual_end):
                    raise SpaceError(ERR_MAPPING)
            if self.generation == 0xFFFF_FFFF_FFFF_FFFF:
                raise SpaceError(ERR_OVERFLOW)
            # Request is frozen/snapshotted before callbacks. Check every leaf.
            for page_index in range(request.page_count):
                pa = request.physical_base + page_index * PAGE
                va = request.virtual_base + page_index * PAGE
                if not ctx.owns_page(pa, request.owner_id, request.map_flags):
                    raise SpaceError(ERR_OWNER)
                walk = ctx.walk(va)
                if walk.physical_address != pa or not self._permissions_match(walk, request.map_flags):
                    raise SpaceError(ERR_MAPPING)
            # Callbacks may have altered the active root or context; revalidate.
            self._validate_pair(ctx)
            self._validate_ledger()
            self.mappings.append(new)
            self.mappings.sort(key=lambda item: item.virtual_base)
            self.generation += 1
            self.last_error = 0
        except SpaceError as error:
            self.last_error = error.code
            raise
        finally:
            ctx.lock_held = False

    def unregister_unmapped(self, ctx: Context, request: Request) -> None:
        self._begin_mutation(ctx)
        try:
            try:
                index = self.mappings.index(Mapping(
                    request.virtual_base, request.physical_base,
                    request.page_count, request.owner_id, request.map_flags,
                ))
            except ValueError:
                raise SpaceError(ERR_MAPPING) from None
            if self.generation == 0xFFFF_FFFF_FFFF_FFFF:
                raise SpaceError(ERR_OVERFLOW)
            # Do not release the physical ownership here: this is metadata-only
            # cleanup after a separate backend has removed every PTE and TLB.
            for page_index in range(request.page_count):
                pa = request.physical_base + page_index * PAGE
                va = request.virtual_base + page_index * PAGE
                if not ctx.owns_page(pa, request.owner_id, request.map_flags):
                    raise SpaceError(ERR_OWNER)
                try:
                    ctx.walk(va)
                except SpaceError as error:
                    if error.code == ERR_NOT_PRESENT:
                        continue
                    raise
                raise SpaceError(ERR_NOT_ABSENT)
            self._validate_pair(ctx)
            self._validate_ledger()
            del self.mappings[index]
            self.generation += 1
            self.last_error = 0
        except SpaceError as error:
            self.last_error = error.code
            raise
        finally:
            ctx.lock_held = False

    def seal_for_activation(self, ctx: Context, expected_generation: int) -> None:
        self._validate_pair(ctx)
        if self.flags & (FLAG_SEALED | FLAG_EVER_ACTIVATED):
            raise SpaceError(ERR_SEALED)
        if self.generation != expected_generation:
            raise SpaceError(ERR_STALE)
        if ctx.interrupts_enabled:
            raise SpaceError(ERR_IF_ENABLED)
        if ctx.lock_held:
            raise SpaceError(ERR_LOCKED)
        ctx.lock_held = True
        try:
            if self.generation != expected_generation:
                raise SpaceError(ERR_STALE)
            self._validate_pair(ctx)
            self._validate_ledger()
            if not (self.flags & FLAG_TLB_FLUSH_REQUIRED):
                raise SpaceError(ERR_CONTEXT)
            if self.activation_generation == 0xFFFF_FFFF_FFFF_FFFF:
                raise SpaceError(ERR_OVERFLOW)
            self.activation_generation += 1
            self.flags |= FLAG_VALID | FLAG_SEALED | FLAG_TLB_FLUSH_REQUIRED
            self.last_error = 0
        except SpaceError as error:
            self.last_error = error.code
            raise
        finally:
            ctx.lock_held = False


class PagingSpaceLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.space = AddressSpace(root=0x20000, capacity=4)
        self.ctx = Context(
            target_root=0x20000,
            active_root_snapshot=0x10000,
            active_root_live=0x10000,
            table_owners={0x20000: 2},
            page_owners={0x40000: 10, 0x41000: 10, 0x42000: 11},
            translations={
                0x4000: Walk(0x40000, writable=True, nx=True),
                0x5000: Walk(0x41000, writable=True, nx=True),
                0x6000: Walk(0x42000, writable=False, nx=True),
            },
        )

    def expect_error(self, code: int, function: Callable[[], None]) -> None:
        before_space = copy.deepcopy(self.space)
        before_maps = dict(self.ctx.translations)
        before_lock = self.ctx.lock_held
        with self.assertRaises(SpaceError) as caught:
            function()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.space.mappings, before_space.mappings)
        self.assertEqual(self.space.generation, before_space.generation)
        self.assertEqual(self.ctx.translations, before_maps)
        self.assertEqual(self.ctx.lock_held, before_lock)

    def request(self, va: int = 0x4000, pa: int = 0x40000, pages: int = 1,
                owner: int = 10, flags: int = MAP_WRITE | MAP_NX) -> Request:
        return Request(va, pa, pages, owner, flags)

    def test_register_verified_and_maintains_sorted_ledger(self) -> None:
        self.space.register_verified(self.ctx, self.request(0x5000, 0x41000))
        self.space.register_verified(self.ctx, self.request(0x4000, 0x40000))
        self.assertEqual([m.virtual_base for m in self.space.mappings], [0x4000, 0x5000])
        self.assertEqual(self.space.generation, 3)

    def test_register_two_disjoint_two_page_ranges_as_sorted_rows(self) -> None:
        space = AddressSpace(root=0x20000, capacity=4)
        ctx = Context(
            target_root=0x20000,
            active_root_snapshot=0x10000,
            active_root_live=0x10000,
            table_owners={0x20000: 2},
            page_owners={0x40000: 10, 0x41000: 10, 0x42000: 10, 0x43000: 10},
            translations={
                0x4000: Walk(0x40000, writable=True, nx=True),
                0x5000: Walk(0x41000, writable=True, nx=True),
                0x7000: Walk(0x42000, writable=True, nx=True),
                0x8000: Walk(0x43000, writable=True, nx=True),
            },
        )
        # Register the higher range first. The ledger must sort both records
        # and preserve the unmapped page between their virtual extents.
        space.register_verified(ctx, Request(0x7000, 0x42000, 2, 10, MAP_WRITE | MAP_NX))
        space.register_verified(ctx, Request(0x4000, 0x40000, 2, 10, MAP_WRITE | MAP_NX))
        self.assertEqual(
            [(m.virtual_base, m.physical_base, m.page_count) for m in space.mappings],
            [(0x4000, 0x40000, 2), (0x7000, 0x42000, 2)],
        )
        self.assertEqual(space.generation, 3)
        with self.assertRaises(SpaceError) as caught:
            ctx.walk(0x6000)
        self.assertEqual(caught.exception.code, ERR_NOT_PRESENT)

    def test_register_two_contiguous_pages_as_one_ledger_range(self) -> None:
        request = self.request(pages=2)
        self.space.register_verified(self.ctx, request)
        self.assertEqual(len(self.space.mappings), 1)
        self.assertEqual(self.space.mappings[0], Mapping(
            request.virtual_base, request.physical_base, 2,
            request.owner_id, request.map_flags,
        ))
        self.assertEqual(self.space.generation, 2)

    def test_reject_missing_owner_on_second_page_of_range(self) -> None:
        del self.ctx.page_owners[0x41000]
        self.expect_error(ERR_OWNER, lambda: self.space.register_verified(self.ctx, self.request(pages=2)))

    def test_reject_wrong_translation_on_second_page_of_range(self) -> None:
        self.ctx.translations[0x5000] = Walk(0x42000, writable=True, nx=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request(pages=2)))

    def test_reject_owner_mismatch(self) -> None:
        self.expect_error(ERR_OWNER, lambda: self.space.register_verified(self.ctx, self.request(owner=99)))

    def test_reject_wrong_translation(self) -> None:
        self.ctx.translations[0x4000] = Walk(0x41000, writable=True, nx=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_reject_large_page_leaf(self) -> None:
        self.ctx.translations[0x4000] = Walk(0x40000, page_size=2 * 1024 * 1024, writable=True, nx=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_user_rx_and_user_rw_nx_ranges_register_with_exact_permissions(self) -> None:
        self.ctx.translations[0x4000] = Walk(0x40000, user=True, writable=False, nx=False)
        self.ctx.translations[0x6000] = Walk(0x42000, user=True, writable=True, nx=True)
        self.space.register_verified(self.ctx, self.request(flags=MAP_USER))
        self.space.register_verified(
            self.ctx,
            self.request(va=0x6000, pa=0x42000, owner=11, flags=MAP_USER | MAP_WRITE | MAP_NX),
        )
        self.assertEqual(
            [row.map_flags for row in self.space.mappings],
            [MAP_USER, MAP_USER | MAP_WRITE | MAP_NX],
        )
        self.assertEqual(self.space.generation, 3)

    def test_permissions_must_match_exactly(self) -> None:
        self.ctx.translations[0x4000] = Walk(0x40000, writable=False, nx=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request(flags=MAP_WRITE | MAP_NX)))
        self.ctx.translations[0x4000] = Walk(0x40000, writable=True, nx=False)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request(flags=MAP_WRITE | MAP_NX)))
        self.ctx.translations[0x4000] = Walk(0x40000, writable=True, user=True, nx=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request(flags=MAP_WRITE | MAP_NX)))

    def test_global_leaf_is_rejected_for_pcid_zero_lifecycle(self) -> None:
        self.ctx.translations[0x4000] = Walk(0x40000, writable=True, nx=True, global_page=True)
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_reject_overlapping_virtual_ranges(self) -> None:
        self.space.register_verified(self.ctx, self.request(0x4000, 0x40000))
        self.expect_error(ERR_MAPPING, lambda: self.space.register_verified(self.ctx, self.request(0x4000, 0x41000)))

    def test_reject_invalid_flags_and_unaligned_input(self) -> None:
        self.expect_error(ERR_INPUT, lambda: self.space.register_verified(self.ctx, self.request(flags=0x80)))
        self.expect_error(ERR_INPUT, lambda: self.space.register_verified(self.ctx, self.request(va=0x4001)))

    def test_capacity_exhaustion_is_atomic(self) -> None:
        self.space.capacity = 1
        self.space.register_verified(self.ctx, self.request())
        self.expect_error(ERR_CAPACITY, lambda: self.space.register_verified(self.ctx, self.request(0x5000, 0x41000)))

    def test_interrupts_and_lock_must_be_clear(self) -> None:
        self.space.last_error = 91
        self.ctx.interrupts_enabled = True
        self.expect_error(ERR_IF_ENABLED, lambda: self.space.register_verified(self.ctx, self.request()))
        self.assertEqual(self.space.last_error, 91)  # no metadata writes before lock ownership
        self.ctx.interrupts_enabled = False
        self.ctx.lock_held = True
        self.expect_error(ERR_LOCKED, lambda: self.space.register_verified(self.ctx, self.request()))
        self.assertEqual(self.space.last_error, 91)
        self.ctx.lock_held = False

    def test_stale_active_root_after_callback_does_not_commit(self) -> None:
        changed = False
        def mutate() -> None:
            nonlocal changed
            if not changed:
                self.ctx.active_root_live = 0x30000
                changed = True
        self.ctx.on_validate = mutate
        self.expect_error(ERR_STALE, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_target_root_must_be_inactive_and_owned(self) -> None:
        self.ctx.active_root_live = self.space.root
        self.ctx.active_root_snapshot = self.space.root
        self.expect_error(ERR_ACTIVE_ROOT, lambda: self.space.register_verified(self.ctx, self.request()))
        self.ctx.active_root_live = 0x10000
        self.ctx.active_root_snapshot = 0x10000
        self.ctx.table_owners.clear()
        self.expect_error(ERR_OWNER, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_unregister_requires_pte_absent(self) -> None:
        req = self.request()
        self.space.register_verified(self.ctx, req)
        before = copy.deepcopy(self.space.mappings)
        with self.assertRaises(SpaceError) as caught:
            self.space.unregister_unmapped(self.ctx, req)
        self.assertEqual(caught.exception.code, ERR_NOT_ABSENT)
        self.assertEqual(self.space.mappings, before)
        self.assertEqual(self.space.generation, 2)

    def test_unregister_exact_record_after_external_unmap(self) -> None:
        req = self.request()
        self.space.register_verified(self.ctx, req)
        del self.ctx.translations[req.virtual_base]  # separate unmap backend did this
        self.space.unregister_unmapped(self.ctx, req)
        self.assertEqual(self.space.mappings, [])
        self.assertEqual(self.space.generation, 3)
        # Ownership remains with the page's owner; this API is ledger cleanup only.
        self.assertEqual(self.ctx.page_owners[req.physical_base], req.owner_id)

    def test_unregister_rejects_inexact_request(self) -> None:
        req = self.request()
        self.space.register_verified(self.ctx, req)
        del self.ctx.translations[req.virtual_base]
        wrong = self.request(owner=11)
        self.expect_error(ERR_MAPPING, lambda: self.space.unregister_unmapped(self.ctx, wrong))

    def test_unregister_requires_owner_until_cleanup(self) -> None:
        req = self.request()
        self.space.register_verified(self.ctx, req)
        del self.ctx.translations[req.virtual_base]
        del self.ctx.page_owners[req.physical_base]
        self.expect_error(ERR_OWNER, lambda: self.space.unregister_unmapped(self.ctx, req))

    def test_generation_overflow_blocks_mutation(self) -> None:
        self.space.generation = 0xFFFF_FFFF_FFFF_FFFF
        self.expect_error(ERR_OVERFLOW, lambda: self.space.register_verified(self.ctx, self.request()))

    def test_seal_requires_expected_generation(self) -> None:
        self.expect_error(ERR_STALE, lambda: self.space.seal_for_activation(self.ctx, 9))

    def test_seal_keeps_flush_requirement_and_freezes_mutations(self) -> None:
        req = self.request()
        self.space.register_verified(self.ctx, req)
        generation = self.space.generation
        self.space.seal_for_activation(self.ctx, generation)
        self.assertTrue(self.space.flags & FLAG_SEALED)
        self.assertTrue(self.space.flags & FLAG_TLB_FLUSH_REQUIRED)
        self.assertEqual(self.space.activation_generation, 1)
        self.expect_error(ERR_SEALED, lambda: self.space.register_verified(self.ctx, self.request(0x5000, 0x41000)))

    def test_seal_requires_interrupts_disabled_and_lock_free(self) -> None:
        self.ctx.interrupts_enabled = True
        self.expect_error(ERR_IF_ENABLED, lambda: self.space.seal_for_activation(self.ctx, self.space.generation))
        self.ctx.interrupts_enabled = False
        self.ctx.lock_held = True
        self.expect_error(ERR_LOCKED, lambda: self.space.seal_for_activation(self.ctx, self.space.generation))
        self.ctx.lock_held = False

    def test_seal_rejects_activation_generation_overflow(self) -> None:
        self.space.activation_generation = 0xFFFF_FFFF_FFFF_FFFF
        self.expect_error(ERR_OVERFLOW, lambda: self.space.seal_for_activation(self.ctx, self.space.generation))

    def test_ledger_rejects_corrupt_physical_width_and_overlap(self) -> None:
        self.space.physical_bits = 32
        self.ctx.physical_bits = 32
        self.space.mappings = [Mapping(0x4000, 0x1_0000_0000, 1, 10, MAP_WRITE | MAP_NX)]
        self.expect_error(ERR_LEDGER, lambda: self.space.seal_for_activation(self.ctx, self.space.generation))

    def test_active_snapshot_mismatch_rejected(self) -> None:
        self.ctx.active_root_live = 0x18000
        self.expect_error(ERR_STALE, lambda: self.space.register_verified(self.ctx, self.request()))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PagingSpaceLifecycleTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
