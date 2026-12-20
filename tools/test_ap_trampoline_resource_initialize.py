    def test_capacity_and_existing_row_conflicts_are_preflighted(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_validate_registry_capacity", body)
        self.assertNotIn("call ap_trampoline_resources_init_scan_registry_rows", body)
        self.assertNotIn("call ap_trampoline_resources_init_registry_rows_fit", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_registry_capacity',
            INIT_RUST,
        )
        self.assertIn("registry_capacity_preflight_rebuilds_stale_epochs_with_two_rows", INIT_RUST)
        self.assertIn("registry_capacity_preflight_reuses_only_the_missing_exact_rows", INIT_RUST)
        self.assertIn("registry_rows_fit(", INIT_RUST)
        self.assertIn("ap_trampoline_resources_init_scan_registry_rows(frame, record)", INIT_RUST)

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
    def test_initializer_control_bundle_is_captured_and_validated_by_rust(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_capture_input_bundle", body)
        self.assertNotIn("RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, rbp", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_capture_input_bundle',
            INIT_RUST,
        )
        policy = INIT_RUST.split("fn init_input_bundle_is_valid", 1)[1].split(
            "/// Validate and snapshot the initializer's four primary control pointers", 1
        )[0]
        for token in (
            "INIT_BUNDLE_RESOURCE_RECORD_SIZE", "INIT_BUNDLE_REQUEST_SIZE",
            "INIT_BUNDLE_MAP_TRANSACTION_SIZE", "INIT_BUNDLE_CONTEXT_VALID",
            "extents_disjoint", "caller_stack_bytes < 4 * PAGE_SIZE",
            "caller_stack_bytes > u64::from(u32::MAX)", "resolver == 0",
            "stack_alias & (PAGE_SIZE - 1)", "local_alias & (PAGE_SIZE - 1)",
        ):
            self.assertIn(token, policy)
        self.assertIn("init_input_bundle_accepts_valid_disjoint_control_and_context_records", INIT_RUST)
        self.assertIn("init_input_bundle_rejects_control_aliases_bad_context_and_pointer_geometry", INIT_RUST)

    def test_context_abi_is_88_bytes_and_has_explicit_aliases(self) -> None:
        block = ABI.split("struc AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT", 1)[1].split("endstruc", 1)[0]
        self.assertIn(".stack_alias:           resq 1", block)
        self.assertIn(".cpu_local_alias:       resq 1", block)
        self.assertIn(".bsp_stack_base:        resq 1", block)
        self.assertIn(".bsp_stack_bytes:       resq 1", block)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size != 88", ABI)

    def test_target_space_and_mapping_ledger_preflight_is_owned_by_rust(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_validate_space_context", body)
        self.assertNotIn("call paging_space_validate_pair", body)
        self.assertNotIn("call paging_space_validate_ledger", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_space_context',
            INIT_RUST,
        )
        self.assertIn("SPACE_INIT_MAPPING_MAX", INIT_RUST)
        self.assertIn("backing_array_bytes(", INIT_RUST)
        self.assertIn("paging_space_validate_pair(space_info, space_context)", INIT_RUST)
        self.assertIn("paging_space_validate_ledger(space_info, space_context)", INIT_RUST)
        for test_name in (
            "space_context_snapshot_accepts_matching_inactive_root_and_resolver",
            "space_context_snapshot_rejects_invalid_terminal_or_active_target_roots",
            "space_context_snapshot_rejects_root_or_resolver_mismatches",
        ):
            self.assertIn(test_name, INIT_RUST)

    def test_bsp_lock_and_reclamation_gate_is_owned_by_rust(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertEqual(body.count("call ap_trampoline_resources_init_validate_lock"), 1)
        self.assertNotIn("call paging_global_lock_is_owned", body)
        self.assertNotIn("call paging_smp_reclamation_allowed", body)
        self.assertIn(
            'pub extern "sysv64" fn ap_trampoline_resources_init_validate_lock',
            INIT_RUST,
        )
        self.assertIn("initializer_lock_gate_is_valid", INIT_RUST)
        self.assertIn(
            "initializer_lock_gate_requires_disabled_interrupts_owned_lock_and_clear_reclamation",
            INIT_RUST,
        )

    def test_live_alias_walk_and_wb_proof_precede_registry_and_zeroing(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_derive_resource_extents", body)
        verify_call = "call ap_trampoline_resources_init_verify_alias_extent"
        self.assertEqual(body.count(verify_call), 2)
        first_verify = body.index(verify_call)
        second_verify = body.index(verify_call, first_verify + len(verify_call))
        self.assertNotIn("RI_VERIFY_EXTENT", ALLOC)
        publish_call = "call ap_trampoline_resources_init_publish_zero_aliases"
        self.assertEqual(body.count(publish_call), 1)
        self.assertLess(first_verify, body.index(publish_call))
        self.assertLess(second_verify, body.index(publish_call))
        self.assertNotIn("call page_access_register_verified", body)
        self.assertNotIn("call page_access_zero_owned", body)
        publish = INIT_RUST.split("pub fn publish_and_zero_aliases", 1)[1].split(
            "#[cfg(not(test))]\nstruct NativeAliasRegistryPlatform", 1
        )[0]
        self.assertIn("platform.register_verified", publish)
        self.assertIn("platform.zero_owned", publish)
        self.assertLess(publish.index("platform.register_verified"), publish.index("platform.zero_owned"))
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_init_publish_zero_aliases', INIT_RUST)
        for test_name in (
            "registry_publication_and_zeroing_register_both_extents_before_mutation",
            "registry_publication_preserves_capacity_and_partial_registration_failures",
            "registry_zeroing_stops_after_stack_or_cpu_local_failure",
            "registry_publication_rejects_overflowing_and_overlapping_extents_before_calls",
        ):
            self.assertIn(test_name, INIT_RUST)
        self.assertIn("call ap_trampoline_resources_init_scan_registry_rows", body)
        self.assertNotIn("RI_REGISTRY_ROW_CHECK", ALLOC)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_init_scan_registry_rows', INIT_RUST)
        self.assertIn("accumulate_registry_row_matches", INIT_RUST)
        self.assertIn("registry_row_scan_collects_exact_stack_and_cpu_local_reuse", INIT_RUST)
        self.assertIn("registry_row_scan_rejects_partial_virtual_or_physical_overlap", INIT_RUST)
        policy = INIT_RUST.split("pub fn classify_existing_registry_row", 1)[1].split(
            "/// SysV64 adapter for one PAGE_ACCESS_RANGE row", 1
        )[0]
        for token in (
            "candidate_virtual_base", "candidate_physical_base", "candidate_pages",
            "row_virtual_base", "row_physical_base", "row_pages", "row_owner",
            "row_flags", "PAGE_ACCESS_RANGE_FLAGS_REQUIRED", "ranges_overlap",
        ):
            self.assertIn(token, policy)
        self.assertIn("registry_row_classifier_distinguishes_disjoint_exact_and_conflicting_ranges", INIT_RUST)
        self.assertIn("registry_row_classifier_requires_exact_owner_and_valid_row_metadata", INIT_RUST)
        capacity = body.split(".init_registry_current_done:", 1)[1].split(".init_register:", 1)[0]
        self.assertIn("call ap_trampoline_resources_init_registry_rows_fit", capacity)
        self.assertIn(".init_registry_stale:", capacity)
        capacity_policy = INIT_RUST.split("pub fn registry_rows_fit", 1)[1].split(
            "/// SysV64 adapter for the existing-row-aware capacity admission decision", 1
        )[0]
        self.assertIn("mapping_count.checked_add(missing)", capacity_policy)
        self.assertIn("registry_capacity_accounts_for_reused_stack_and_local_rows", INIT_RUST)
        self.assertIn("registry_capacity_rejects_corrupt_counts_and_existing_row_flags", INIT_RUST)
        derived = INIT_RUST.split("pub fn derive_resource_extents", 1)[1].split(
            "unsafe fn read_u32", 1
        )[0]
        for token in (
            "MIN_STACK_BYTES", "MAX_STACK_BYTES", "PAGE_SIZE - 1",
            "stack_top - input.stack_bytes", "local_offset",
            "checked_add(PAGE_SIZE - 1)", "MAX_CPU_LOCAL_PAGES",
            "stack_mapped_pages", "stack_ledgered_pages",
            "cpu_local_mapped_pages", "cpu_local_ledgered_pages",
        ):
            self.assertIn(token, derived)
        for test_name in (
            "derived_extent_policy_accepts_stack_and_offset_rounded_cpu_local_geometry",
            "derived_extent_policy_rejects_bad_stack_and_cpu_local_geometry",
            "derived_extent_policy_rejects_page_count_and_virtual_base_mismatches",
            "derived_extent_policy_rejects_mapping_or_ledger_progress_mismatch_as_state",
            "derived_extent_policy_rejects_request_reserved_fields",
        ):
            self.assertIn(test_name, INIT_RUST)
        self.assertIn("call ap_trampoline_resources_init_validate_alias_pair", body)
        self.assertNotIn("RI_ALIAS_DISJOINT_MAIN", ALLOC)
        self.assertNotIn("RI_BUFFER_DISJOINT_MAIN", ALLOC)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_alias_pair',
            INIT_RUST,
        )
        self.assertIn("alias_pair_ranges_are_disjoint", INIT_RUST)
        self.assertIn("alias_pair_ranges_accept_disjoint_nonwrapping_intervals", INIT_RUST)
        self.assertIn("alias_pair_ranges_reject_empty_overlapping_and_wrapping_intervals", INIT_RUST)
        alias_policy = INIT_RUST.split("pub fn alias_range_disjoint_from_protected", 1)[1].split(
            "/// Validate one candidate alias", 1
        )[0]
        for token in ("candidate_base", "candidate_bytes", "protected.iter()", "ranges_disjoint"):
            self.assertIn(token, alias_policy)
        self.assertIn("ALIAS_INIT_FRAME_SIZE", INIT_RUST)
        self.assertIn("alias_frame::TARGET_INFO", INIT_RUST)
        self.assertIn("alias_frame::ORIGINAL_ACTIVE", INIT_RUST)
        self.assertIn("alias_frame::CALL_STACK_BASE", INIT_RUST)
        self.assertIn("alias_frame::ACCESS_RANGES", INIT_RUST)
        self.assertIn("alias_frame::CACHE_RANGES", INIT_RUST)
        self.assertIn("alias_range_disjointness_accepts_only_nonempty_nonwrapping_separated_ranges", INIT_RUST)
        self.assertIn("alias_range_disjointness_rejects_empty_and_overflowing_protected_extents", INIT_RUST)
        self.assertIn("pub unsafe extern \"sysv64\" fn ap_trampoline_resources_init_validate_alias_disjoint", INIT_RUST)
        self.assertIn("ap_trampoline_resources_init_validate_array_disjoint(", INIT_RUST)
        array_policy = INIT_RUST.split("pub fn array_range_disjoint_from_protected", 1)[1].split(
            "/// SysV64 adapter for backing-array/control-block", 1
        )[0]
        self.assertIn("alias_range_disjoint_from_protected", array_policy)
        self.assertIn("backing_arrays.iter()", array_policy)
        self.assertIn("array_range_disjointness_checks_candidate_and_backing_arrays_against_frame", INIT_RUST)
        self.assertIn("array_range_disjointness_rejects_empty_and_overflowing_candidates_or_rows", INIT_RUST)
        self.assertNotIn("RI_BUFFER_DISJOINT_MAIN", ALLOC)
        self.assertIn("ap_trampoline_resources_init_validate_buffer_disjoint(", INIT_RUST)
        buffer_policy = INIT_RUST.split("pub fn buffer_range_disjoint_from_protected", 1)[1].split(
            "/// SysV64 adapter for the initializer", 1
        )[0]
        self.assertIn("alias_range_disjoint_from_protected", buffer_policy)
        self.assertIn("buffer_range_disjointness_rejects_control_record_stack_and_frame_aliases", INIT_RUST)
        self.assertIn("buffer_range_disjointness_rejects_empty_and_wrapping_candidates", INIT_RUST)
        self.assertLess(body.index("call ap_trampoline_resources_init_scan_registry_rows"), first_register)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_init_verify_alias_extent', INIT_RUST)
        verify = INIT_RUST.split("pub fn verify_active_alias_extent", 1)[1].split(
            "#[cfg(not(test))]", 1
        )[0]
        for token in (
            "active_alias_page_evidence_valid", "cache_range_is_wb",
            "platform.walk_virtual", "platform.record_walk_result",
            "debug_stage + 1", "debug_stage + 5", "debug_stage + 6",
        ):
            self.assertIn(token, verify)
        self.assertNotIn("RI_VERIFY_EXTENT", ALLOC)
        evidence = INIT_RUST.split("pub fn active_alias_page_evidence_valid", 1)[1].split(
            "/// SysV64 adapter", 1
        )[0]
        for token in (
            "PAGING_RESULT_PRESENT", "PAGING_RESULT_WRITABLE", "PAGING_RESULT_USER",
            "result.physical_address != expected_physical",
            "PTE_WRITE_THROUGH", "PTE_CACHE_DISABLE",
            "PTE_LARGE_PAGE_OR_PAT_4K", "PTE_PAT_LARGE_PAGE",
        ):
            self.assertIn(token, evidence)
        for test_name in (
            "active_alias_page_evidence_accepts_exact_writable_supervisor_pat_zero_pages",
            "active_alias_page_evidence_rejects_wrong_physical_permissions_and_pat_bits",
            "active_alias_page_evidence_rejects_unsupported_leaf_sizes_and_unaligned_bases",
        ):
            self.assertIn(test_name, INIT_RUST)
        self.assertIn("call ap_trampoline_resources_init_validate_active_root", body)
        self.assertNotIn("call paging_capture_context", body)
        self.assertIn("EXTERN ap_trampoline_resources_init_validate_active_root", ALLOC)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_active_root',
            INIT_RUST,
        )
        active_gate = INIT_RUST.split("fn validate_active_root_snapshot", 1)[1].split(
            "const STATUS_OK", 1
        )[0]
        for token in (
            "PAGING_FLAG_VALID", "PAGING_FLAG_NXE", "PAGING_FLAG_WRITE_PROTECT",
            "PAGING_SPACE_FLAG_EVER_ACTIVATED", "PAGING_SPACE_FLAG_DESTROYED",
            "cache_physical_address_bits", "access_virtual_address_bits",
            "space_context.table_resolver", "space_context.resolver_cookie",
        ):
            self.assertIn(token, active_gate)
        for test_name in (
            "active_root_snapshot_accepts_matching_48_and_57_bit_contexts",
            "active_root_snapshot_rejects_root_or_cr3_generation_changes",
            "active_root_snapshot_rejects_active_target_and_terminal_space_states",
            "active_root_snapshot_rejects_unsupported_or_mismatched_paging_capabilities",
            "active_root_snapshot_rejects_wrong_space_binding_and_resolver_identity",
        ):
            self.assertIn(test_name, INIT_RUST)
        for token in (
            "AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.stack_alias",
            "AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_local_alias",
        ):
            self.assertIn(token, body)
        self.assertNotIn("direct_map_plan_address", body)
        self.assertNotIn("DIRECT_MAP_FLAG_PLAN_ONLY", body)


    def test_allocator_context_generation_and_disjointness_are_validated_by_rust(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_validate_allocator_context", body)
        self.assertNotIn("cmp dword [r14 + PAGE_ALLOCATOR_INFO.flags]", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_allocator_context',
            INIT_RUST,
        )
        policy = INIT_RUST.split("fn validate_allocator_snapshot", 1)[1].split(
            "/// Validate allocator metadata identity", 1
        )[0]
        self.assertIn("generation < claimed_generation", policy)
        self.assertIn("flags != PAGE_ALLOCATOR_FLAG_VALID", policy)
        self.assertIn("allocator_snapshot_accepts_current_and_later_epochs_with_valid_flags", INIT_RUST)
        self.assertIn("allocator_snapshot_rejects_bad_flags_zero_generation_and_epoch_regression", INIT_RUST)

    def test_ready_resource_and_map_journal_preflight_is_owned_by_rust(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_validate_ready_state", body)
        self.assertNotIn("cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.state]", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_ready_state',
            INIT_RUST,
        )
        policy = INIT_RUST.split("fn validate_ready_resource_state", 1)[1].split(
            "/// Validate the READY resource record", 1
        )[0]
        for token in (
            "RESOURCE_STATE_READY", "MAP_TRANSACTION_STATE_LEDGERED",
            "pending_kind", "pending_virtual", "pending_physical",
            "transaction_record != snapshot.record_address",
            "resource_generation != snapshot.request_generation",
            "resource_generation != snapshot.transaction_generation",
        ):
            self.assertIn(token, policy)
        for test_name in (
            "ready_resource_state_accepts_only_a_clean_ledgered_generation",
            "ready_resource_state_distinguishes_recoverable_state_from_bad_identity",
            "ready_resource_state_rejects_zero_or_mismatched_generations",
        ):
            self.assertIn(test_name, INIT_RUST)

    def test_caller_stack_extent_and_canonicality_are_validated_by_rust(self) -> None:
        self.assertIn("frame_address.checked_sub(PAGE_SIZE)", INIT_RUST)
        self.assertIn("frame_address.checked_add(ALIAS_INIT_FRAME_SIZE + 56)", INIT_RUST)
        self.assertIn("fn caller_stack_range_is_canonical", INIT_RUST)
        self.assertIn("fn canonical_address_is_valid", INIT_RUST)
        self.assertIn("caller_stack_range_must_be_canonical_nonwrapping_and_within_one_half", INIT_RUST)
        self.assertNotIn("call ap_trampoline_validate_canonical", ALLOC)


    def test_stack_and_backing_storage_alias_checks_are_present(self) -> None:
        body = ALLOC.split("ap_trampoline_resources_initialize:", 1)[1]
        self.assertIn("call ap_trampoline_resources_init_validate_resource_owners", body)
        self.assertNotIn("call paging_space_ranges_disjoint", body)
        self.assertIn(
            "ranges_disjoint(stack_physical, stack_bytes, local_physical, local_bytes)",
            INIT_RUST,
        )
        self.assertIn("call ap_trampoline_resources_init_validate_allocator_arrays", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_allocator_arrays',
            INIT_RUST,
        )
        self.assertIn("allocator_array_spans_accept_valid_descriptors_and_exact_byte_lengths", INIT_RUST)
        self.assertIn("allocator_array_spans_reject_bad_counts_capacity_alignment_and_overflow", INIT_RUST)
        self.assertNotIn("call page_access_owner_contains", body)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_resource_owners',
            INIT_RUST,
        )
        self.assertIn("resource_owner_validation_checks_both_exclusive_physical_extents", INIT_RUST)
        self.assertIn("resource_owner_validation_rejects_mismatched_owner_ranges_and_bad_geometry", INIT_RUST)
        self.assertIn("call ap_trampoline_resources_init_validate_space_context", body)
        self.assertIn("call ap_trampoline_resources_init_validate_backing_arrays", body)
        self.assertNotIn("RI_BUFFER_DISJOINT_MAIN", body)
        self.assertNotIn("RI_REQUIRE_DISJOINT", body)
        self.assertIn("let stack_controls = [", INIT_RUST)
        self.assertIn("let controls = [", INIT_RUST)
        self.assertIn("fn metadata_ranges_are_disjoint(", INIT_RUST)
        self.assertIn("ranges_disjoint(free_ranges, free_bytes, owners, owner_bytes)", INIT_RUST)
        self.assertIn("ranges_disjoint(free_ranges, free_bytes, space_mappings", INIT_RUST)
        self.assertIn("ranges_disjoint(owners, owner_bytes, space_mappings", INIT_RUST)
        self.assertIn("metadata_range_validation_rejects_control_stack_and_pairwise_overlaps", INIT_RUST)
        self.assertIn("backing_array_disjointness_rejects_aliasing_free_owner_and_space_ledgers", INIT_RUST)
        for token in (
            "call ap_trampoline_resources_init_validate_alias_disjoint",
            "call ap_trampoline_resources_init_validate_buffer_disjoint",
            "call ap_trampoline_resources_init_validate_backing_arrays",
        ):
            self.assertIn(token, ALLOC)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_backing_arrays',
            INIT_RUST,
        )
        self.assertIn("ap_trampoline_resources_init_validate_array_disjoint(", INIT_RUST)
        self.assertIn("RI_ALIAS_DISJOINT_MAIN RI_LOCAL_LOCAL_ALIAS, RI_LOCAL_LOCAL_EXTENT_BYTES", body)

    def test_initializer_is_called_before_kernel_root_seal_without_activation(self) -> None:
        self.assertEqual(KERNEL.count("call ap_trampoline_resources_initialize"), 1)
        startup = KERNEL.split("call address_space_build_seal", 1)[0]
        self.assertIn("call ap_trampoline_resources_map", startup)
        self.assertLess(startup.index("call ap_trampoline_resources_map"),
                        startup.index("call ap_trampoline_resources_initialize"))
        self.assertNotIn("call paging_root_set_activate_kernel_root", startup)
        self.assertNotIn("call ap_trampoline_prepare", startup)
        code = "\n".join(line.split(";", 1)[0]
                         for line in ALLOC.split("ap_trampoline_resources_initialize:", 1)[1].split(".init_invalid_nostack:", 1)[0].splitlines())
        self.assertNotRegex(code, r"\bmov\s+cr3\b|\binvlpg\b|\bwrmsr\b")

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
