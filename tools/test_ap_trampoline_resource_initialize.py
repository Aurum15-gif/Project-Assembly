#!/usr/bin/env python3
"""Reference and source-contract tests for AP resource alias verification/zeroing."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ABI = (ROOT / "include/ap_trampoline.inc").read_text()
ALLOC_PATH = ROOT / "kernel/cpu/ap_trampoline_resources.asm"
INIT_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_initialize.rs").read_text()
KERNEL = (ROOT / "kernel/entry.asm").read_text()
MAKE = (ROOT / "Makefile").read_text()

PAGE = 4096
OWNER_STACK = 6
OWNER_LOCAL = 7
DIRECT48 = 0xFFFF800000000000
DIRECT57 = 0xFF00000000000000


@dataclass(frozen=True)
class Extent:
    physical_base: int
    pages: int
    owner_id: int

    @property
    def end(self) -> int:
        return self.physical_base + self.pages * PAGE


@dataclass
class PageProof:
    physical: int
    present: bool = True
    writable: bool = True
    user: bool = False
    nx: bool = True
    pat_index: int = 0
    effective_wb: bool = True


@dataclass(frozen=True)
class RegistryRow:
    virtual_base: int
    physical_base: int
    pages: int
    owner_id: int


@dataclass
class Registry:
    capacity: int
    generation: int
    virtual_bits: int
    rows: list[RegistryRow] = field(default_factory=list)


@dataclass
class InitContext:
    active_root: int = 0x1000
    active_snapshot_root: int = 0x1000
    target_root: int = 0x9000
    virtual_bits: int = 48
    allocator_generation: int = 7
    registry_generation: int = 7
    interrupts_disabled: bool = True
    lock_owned: bool = True
    reclamation_allowed: bool = True
    stack_alias: int = DIRECT48 + 0x300000
    local_alias: int = DIRECT48 + 0x400000
    bsp_stack: tuple[int, int] = (0xFFFF900000000000, 0xFFFF900000004000)
    metadata_ranges: tuple[tuple[int, int], ...] = ()


def canonical(address: int, bits: int) -> bool:
    if bits not in (48, 57) or not 0 <= address < (1 << 64):
        return False
    sign = 1 << (bits - 1)
    upper = ((1 << 64) - 1) ^ ((1 << bits) - 1)
    return (address & upper) == (upper if address & sign else 0)


def overlaps(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def initialize_resources(
    stack: Extent,
    local: Extent,
    context: InitContext,
    registry: Registry,
    page_proofs: dict[int, PageProof],
    physical_memory: dict[int, bytearray],
    *,
    resource_ready: bool = True,
    transaction_ledgered: bool = True,
    request_root: int = 0x9000,
    generation: int = 7,
) -> str:
    """Model the fail-closed order; `page_proofs` represent active-root walks."""
    if not resource_ready or not transaction_ledgered:
        return "state"
    if generation == 0 or context.allocator_generation == 0 or generation < context.allocator_generation:
        return "generation"
    if context.active_root != context.active_snapshot_root:
        return "generation"
    if context.target_root == context.active_root or request_root != context.target_root:
        return "state"
    if not context.interrupts_disabled or not context.lock_owned or not context.reclamation_allowed:
        return "lock"
    if context.virtual_bits not in (48, 57) or registry.virtual_bits != context.virtual_bits:
        return "alias"
    if stack.owner_id != OWNER_STACK or local.owner_id != OWNER_LOCAL:
        return "owner"
    if min(stack.physical_base, local.physical_base) <= 0:
        return "owner"
    if stack.pages <= 0 or local.pages <= 0:
        return "input"
    if stack.end > (1 << 52) or local.end > (1 << 52):
        return "input"
    if overlaps(stack.physical_base, stack.end, local.physical_base, local.end):
        return "input"
    if registry.generation != generation:
        initial_rows: list[RegistryRow] = []
    else:
        initial_rows = list(registry.rows)

    extents = ((stack, context.stack_alias), (local, context.local_alias))
    aliases: list[tuple[int, int, Extent]] = []
    # Aliases are supplied by the caller but are not trusted until each page is
    # independently proven through the captured active root.
    # Preflight both full extents before touching the registry or resource bytes.
    for extent, alias in extents:
        alias_end = alias + extent.pages * PAGE
        if alias % PAGE or alias_end > (1 << 64) or not canonical(alias, context.virtual_bits) or not canonical(alias_end - 1, context.virtual_bits):
            return "alias"
        if ((alias >> (context.virtual_bits - 1)) & 1) != (((alias_end - 1) >> (context.virtual_bits - 1)) & 1):
            return "alias"
        for start, end in context.metadata_ranges + (context.bsp_stack,):
            if overlaps(alias, alias_end, start, end):
                return "alias"
        for offset in range(extent.pages):
            va = alias + offset * PAGE
            pa = extent.physical_base + offset * PAGE
            proof = page_proofs.get(va)
            if (proof is None or proof.physical != pa or not proof.present
                    or not proof.writable or proof.user or not proof.nx
                    or proof.pat_index != 0 or not proof.effective_wb):
                return "alias"
        aliases.append((alias, alias_end, extent))

    if overlaps(aliases[0][0], aliases[0][1], aliases[1][0], aliases[1][1]):
        return "alias"

    staged = list(initial_rows)
    for alias, alias_end, extent in aliases:
        exact = False
        for row in staged:
            row_end = row.virtual_base + row.pages * PAGE
            row_pa_end = row.physical_base + row.pages * PAGE
            if row.pages <= 0 or row_end > (1 << 64) or row_pa_end > (1 << 64):
                return "ledger"
            same = (row.virtual_base == alias and row.physical_base == extent.physical_base
                    and row.pages == extent.pages and row.owner_id == extent.owner_id)
            if same:
                exact = True
            elif (overlaps(alias, alias_end, row.virtual_base, row_end)
                  or overlaps(extent.physical_base, extent.end, row.physical_base, row_pa_end)):
                return "ledger"
        if exact:
            continue
        if len(staged) >= registry.capacity:
            return "capacity"
        staged.append(RegistryRow(alias, extent.physical_base, extent.pages, extent.owner_id))
    # Runtime zero_owned preflights every requested page before each write. Here,
    # all bytes are represented as accessible backing pages by the test fixture.
    for extent, _alias in extents:
        for offset in range(extent.pages):
            page = physical_memory.get(extent.physical_base + offset * PAGE)
            if page is None or len(page) != PAGE:
                return "zero"
    registry.rows = staged
    registry.generation = generation
    for extent, _alias in extents:
        for offset in range(extent.pages):
            physical_memory[extent.physical_base + offset * PAGE][:] = bytes(PAGE)
    return "ok"


class APResourceInitializeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = Extent(0x300000, 2, OWNER_STACK)
        self.local = Extent(0x400000, 2, OWNER_LOCAL)
        self.context = InitContext()
        self.registry = Registry(8, 7, 48)
        self.proofs: dict[int, PageProof] = {}
        self.memory: dict[int, bytearray] = {}
        for extent, alias in ((self.stack, self.context.stack_alias),
                              (self.local, self.context.local_alias)):
            for index in range(extent.pages):
                va = alias + index * PAGE
                pa = extent.physical_base + index * PAGE
                self.proofs[va] = PageProof(pa)
                self.memory[pa] = bytearray(b"Z" * PAGE)

    def run_init(self) -> str:
        return initialize_resources(self.stack, self.local, self.context,
                                    self.registry, self.proofs, self.memory)

    def test_success_verifies_then_registers_and_zeros_both_extents(self) -> None:
        self.assertEqual(self.run_init(), "ok")
        self.assertEqual(len(self.registry.rows), 2)
        self.assertTrue(all(page == bytearray(PAGE) for page in self.memory.values()))

    def test_second_extent_failure_changes_neither_registry_nor_bytes(self) -> None:
        local_alias = self.context.local_alias + PAGE
        self.proofs[local_alias].writable = False
        before = {address: bytes(page) for address, page in self.memory.items()}
        self.assertEqual(self.run_init(), "alias")
        self.assertEqual(self.registry.rows, [])
        self.assertEqual({address: bytes(page) for address, page in self.memory.items()}, before)

    def test_active_root_and_lifecycle_gates_are_mandatory(self) -> None:
        for field, value, expected in (
            ("active_root", 0x2000, "generation"),
            ("target_root", 0x1000, "state"),
            ("interrupts_disabled", False, "lock"),
            ("lock_owned", False, "lock"),
            ("reclamation_allowed", False, "lock"),
            ("allocator_generation", 8, "generation"),
        ):
            with self.subTest(field=field):
                ctx = InitContext()
                setattr(ctx, field, value)
                result = initialize_resources(self.stack, self.local, ctx,
                                              Registry(8, 7, 48), self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()})
                self.assertEqual(result, expected)

    def test_later_allocator_epoch_preserves_exact_resource_owner_proofs(self) -> None:
        context = InitContext(allocator_generation=7)
        registry = Registry(8, 8, 48)
        self.assertEqual(initialize_resources(
            self.stack, self.local, context, registry, self.proofs,
            {k: bytearray(v) for k, v in self.memory.items()}, generation=8,
        ), "ok")
        self.assertEqual(registry.generation, 8)
        self.assertEqual(len(registry.rows), 2)

    def test_unaligned_or_overlapping_caller_aliases_fail_before_mutation(self) -> None:
        unaligned = InitContext(stack_alias=self.context.stack_alias + 1)
        before = {address: bytes(page) for address, page in self.memory.items()}
        self.assertEqual(initialize_resources(self.stack, self.local, unaligned,
                                              Registry(8, 7, 48), self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "alias")
        overlapping = InitContext(local_alias=self.context.stack_alias + PAGE)
        self.assertEqual(initialize_resources(self.stack, self.local, overlapping,
                                              Registry(8, 7, 48), self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "alias")
        self.assertEqual({address: bytes(page) for address, page in self.memory.items()}, before)

    def test_bad_pte_or_cache_proof_fails_closed(self) -> None:
        va = self.context.stack_alias
        for attr, value in (("present", False), ("writable", False),
                            ("user", True), ("nx", False),
                            ("pat_index", 1), ("effective_wb", False),
                            ("physical", 0x500000)):
            with self.subTest(attr=attr):
                proof = PageProof(self.stack.physical_base)
                setattr(proof, attr, value)
                proofs = dict(self.proofs)
                proofs[va] = proof
                before = bytes(self.memory[self.stack.physical_base])
                registry = Registry(8, 7, 48)
                result = initialize_resources(self.stack, self.local,
                                              InitContext(), registry, proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()})
                self.assertEqual(result, "alias")
                self.assertEqual(registry.rows, [])
                self.assertEqual(before, bytes(self.memory[self.stack.physical_base]))

    def test_aliases_must_not_overlap_metadata_or_caller_stack(self) -> None:
        alias = self.context.stack_alias
        for protected in (((alias, alias + PAGE),), ((self.context.local_alias,
                                                      self.context.local_alias + PAGE),)):
            with self.subTest(protected=protected):
                ctx = InitContext(metadata_ranges=protected)
                self.assertEqual(initialize_resources(self.stack, self.local, ctx,
                                                      Registry(8, 7, 48), self.proofs,
                                                      {k: bytearray(v) for k, v in self.memory.items()}), "alias")
        ctx = InitContext(bsp_stack=(alias, alias + PAGE))
        self.assertEqual(initialize_resources(self.stack, self.local, ctx,
                                              Registry(8, 7, 48), self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "alias")

    def test_capacity_and_existing_row_conflicts_are_preflighted(self) -> None:
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              Registry(1, 7, 48), self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "capacity")
        alias = self.context.stack_alias
        registry = Registry(8, 7, 48, [RegistryRow(alias + PAGE, self.stack.physical_base,
                                                   1, OWNER_STACK)])
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              registry, self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "ledger")

        # A distinct virtual address that aliases the same physical resource
        # page is also a conflict, even though the VA intervals do not overlap.
        physical_alias = Registry(8, 7, 48, [RegistryRow(
            self.context.stack_alias + 0x800000, self.stack.physical_base, 1, OWNER_STACK)])
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              physical_alias, self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "ledger")

        # A virtual overlap with a different physical target is likewise
        # rejected rather than being treated as a reusable mapping.
        virtual_conflict = Registry(8, 7, 48, [RegistryRow(
            alias + PAGE, 0x800000, 1, OWNER_STACK)])
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              virtual_conflict, self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "ledger")

    def test_exact_rows_are_idempotent_and_full_capacity_is_allowed(self) -> None:
        registry = Registry(2, 7, 48, [
            RegistryRow(self.context.stack_alias,
                        self.stack.physical_base, 2, OWNER_STACK),
            RegistryRow(self.context.local_alias,
                        self.local.physical_base, 2, OWNER_LOCAL),
        ])
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              registry, self.proofs, self.memory), "ok")
        self.assertEqual(len(registry.rows), 2)

    def test_stale_registry_generation_is_rebuilt(self) -> None:
        registry = Registry(2, 6, 48, [RegistryRow(0xFFFF800000800000, 0x800000, 1, 5)])
        self.assertEqual(initialize_resources(self.stack, self.local, InitContext(),
                                              registry, self.proofs,
                                              {k: bytearray(v) for k, v in self.memory.items()}), "ok")
        self.assertEqual(len(registry.rows), 2)
        self.assertEqual(registry.generation, 7)

    def test_aliases_are_supplied_and_not_derived_from_prospective_direct_map(self) -> None:
        ctx = InitContext(stack_alias=0xFFFF900000300000,
                          local_alias=0xFFFF900000400000)
        proofs: dict[int, PageProof] = {}
        for extent, alias in ((self.stack, ctx.stack_alias), (self.local, ctx.local_alias)):
            for index in range(extent.pages):
                proofs[alias + index * PAGE] = PageProof(extent.physical_base + index * PAGE)
        memory = {k: bytearray(b"Z" * PAGE) for k in self.memory}
        registry = Registry(8, 7, 48)
        self.assertEqual(initialize_resources(self.stack, self.local, ctx,
                                              registry, proofs, memory), "ok")

    def test_five_level_aliases_are_supported(self) -> None:
        ctx = InitContext(virtual_bits=57,
                          stack_alias=DIRECT57 + self.stack.physical_base,
                          local_alias=DIRECT57 + self.local.physical_base,
                          bsp_stack=(0xFF10000000000000, 0xFF10000000004000))
        registry = Registry(8, 7, 57)
        proofs: dict[int, PageProof] = {}
        for extent, alias in ((self.stack, ctx.stack_alias), (self.local, ctx.local_alias)):
            for index in range(extent.pages):
                proofs[alias + index * PAGE] = PageProof(extent.physical_base + index * PAGE)
        memory = {k: bytearray(b"Z" * PAGE) for k in self.memory}
        self.assertEqual(initialize_resources(self.stack, self.local, ctx,
                                              registry, proofs, memory), "ok")


class APResourceInitializeSourceTests(unittest.TestCase):
    def test_context_abi_is_88_bytes_and_has_explicit_aliases(self) -> None:
        block = ABI.split("struc AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT", 1)[1].split("endstruc", 1)[0]
        self.assertIn(".stack_alias:           resq 1", block)
        self.assertIn(".cpu_local_alias:       resq 1", block)
        self.assertIn(".bsp_stack_base:        resq 1", block)
        self.assertIn(".bsp_stack_bytes:       resq 1", block)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size != 88", ABI)

    def test_rust_owns_the_initializer_sysv64_entry_and_orchestration(self) -> None:
        self.assertFalse(ALLOC_PATH.exists())
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_initialize(',
            INIT_RUST,
        )
        self.assertIn("struct NativeInitializerPlatform", INIT_RUST)
        self.assertIn("trait InitializerPlatform", INIT_RUST)
        self.assertIn(
            "initializer_orchestration_runs_all_preflights_before_publication",
            INIT_RUST,
        )

    def test_both_active_root_aliases_are_verified_before_registry_or_zeroing(self) -> None:
        body = INIT_RUST.split("unsafe fn initialize_with_platform", 1)[1].split(
            "#[cfg(not(test))]\nstruct NativeInitializerPlatform", 1
        )[0]
        stack_verify = body.index("InitializerOperation::VerifyStackAlias")
        local_verify = body.index("InitializerOperation::VerifyLocalAlias")
        registry = body.index("InitializerOperation::ValidateRegistryCapacity")
        publish = body.index("InitializerOperation::PublishZeroAliases")
        self.assertLess(stack_verify, local_verify)
        self.assertLess(local_verify, registry)
        self.assertLess(registry, publish)
        self.assertIn("verify_active_alias_extent(", INIT_RUST)
        self.assertIn("cache_range_is_wb", INIT_RUST)
        self.assertIn("publish_and_zero_aliases(", INIT_RUST)

    def test_allocator_owner_and_backing_storage_preflights_are_rust_owned(self) -> None:
        for token in (
            "ap_trampoline_resources_init_validate_resource_owners",
            "ap_trampoline_resources_init_validate_allocator_arrays",
            "ap_trampoline_resources_init_validate_backing_arrays",
            "ap_trampoline_resources_init_validate_alias_pair",
            "pub const FREE_RANGES: u64",
            "pub const OWNERS: u64",
            "pub const SPACE_MAPPINGS: u64",
            "pub const SPACE_MAP_BYTES: u64",
            "pub const CALL_STACK_BASE: u64",
        ):
            self.assertIn(token, INIT_RUST)

    def test_control_bundle_and_target_space_validation_are_rust_owned(self) -> None:
        for token in (
            "ap_trampoline_resources_init_capture_input_bundle",
            "ap_trampoline_resources_init_validate_space_context",
            "init_input_bundle_is_valid",
            "validate_space_context_snapshot",
            "init_input_bundle_accepts_valid_disjoint_control_and_context_records",
        ):
            self.assertIn(token, INIT_RUST)

    def test_ready_allocator_lock_and_caller_stack_gates_are_rust_owned(self) -> None:
        for token in (
            "ap_trampoline_resources_init_validate_ready_state",
            "validate_ready_resource_state",
            "ap_trampoline_resources_init_validate_allocator_context",
            "validate_allocator_snapshot",
            "ap_trampoline_resources_init_validate_lock",
            "initializer_lock_gate_is_valid",
            "ap_trampoline_resources_init_validate_caller_stack",
            "validate_caller_stack_extent",
        ):
            self.assertIn(token, INIT_RUST)

    def test_input_bundle_rejections_have_specific_startup_diagnostics(self) -> None:
        transaction_offsets = INIT_RUST.split("mod extent_transaction {", 1)[1].split("}", 1)[0]
        for token in (
            "STACK_VIRTUAL_BASE: u64 = 40",
            "CPU_LOCAL_VIRTUAL_BASE: u64 = 48",
            "STACK_PAGE_COUNT: u64 = 56",
            "CPU_LOCAL_PAGE_COUNT: u64 = 64",
            "STACK_MAPPED_COUNT: u64 = 72",
            "CPU_LOCAL_MAPPED_COUNT: u64 = 80",
            "STACK_LEDGERED_COUNT: u64 = 88",
            "CPU_LOCAL_LEDGERED_COUNT: u64 = 96",
        ):
            self.assertIn(token, transaction_offsets)
        self.assertIn("fn derive_resource_extents_failure_stage", INIT_RUST)
        for stage in ("return 31;", "return 32;", "return 33;", "return 34;",
                      "return 35;", "return 36;", "return 371;", "return 372;",
                      "return 373;", "return 374;", "return 38;"):
            self.assertIn(stage, INIT_RUST)
        self.assertIn("fn init_input_bundle_failure_stage", INIT_RUST)
        self.assertIn("ap_trampoline_resources_init_debug_set_stage(diagnostic_stage)", INIT_RUST)
        for stage in ("return 11;", "return 12;", "return 13;", "return 14;",
                      "return 15;", "return 16;", "return 17;", "return 18;"):
            self.assertIn(stage, INIT_RUST)

    def test_initializer_runs_before_kernel_root_seal_without_activation(self) -> None:
        self.assertEqual(KERNEL.count("call ap_trampoline_resources_initialize"), 1)
        startup = KERNEL.split("call address_space_build_seal", 1)[0]
        self.assertIn("call ap_trampoline_resources_map", startup)
        self.assertLess(
            startup.index("call ap_trampoline_resources_map"),
            startup.index("call ap_trampoline_resources_initialize"),
        )
        stack_top_store = startup.index(
            "mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top], rax"
        )
        self.assertLess(stack_top_store, startup.index("call ap_trampoline_resources_initialize"))
        self.assertIn(
            "AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base",
            startup[:startup.index("call ap_trampoline_resources_initialize")],
        )
        self.assertNotIn("call paging_root_set_activate_kernel_root", startup)
        self.assertNotIn("call ap_trampoline_prepare", startup)
        self.assertNotRegex(INIT_RUST, r"\bmov\s+cr3\b|\binvlpg\b|\bwrmsr\b")

    def test_test_script_is_in_bounded_validation_and_bytecode_checks(self) -> None:
        self.assertIn("tools/test_ap_trampoline_resource_initialize.py", MAKE)
        audit_pycompile = MAKE.split("py_compile", 1)[1].split("\n", 1)[0]
        self.assertIn("tools/test_ap_trampoline_resource_initialize.py", audit_pycompile)


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"AP resource initializer: {result.testsRun} tests passed.")


if __name__ == "__main__":
    main()
