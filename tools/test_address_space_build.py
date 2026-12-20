#!/usr/bin/env python3
"""Structural tests for ordered inactive address-space orchestration."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
ADDRESS_SPACE_BUILD_RUST = (ROOT / "kernel" / "rust" / "src" / "address_space_build.rs").read_text(encoding="utf-8")
ASM = (ROOT / "kernel/mm/address_space_build.asm").read_text()
MEMORY_INFO = (ROOT / "include/memory_info.inc").read_text()
BOOT_MAP_RUST = (ROOT / "kernel/rust/src/boot_map.rs").read_text()
ABI = (ROOT / "include/address_space_build.inc").read_text()
TRANSITION_ABI = (ROOT / "include/transition_state.inc").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
DESCRIPTORS = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text()
DESCRIPTOR_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text()
LINKER = (ROOT / "kernel/linker.ld").read_text()
CACHE_POLICY_ABI = (ROOT / "include/cache_policy.inc").read_text()
assert "GLOBAL address_space_build_inactive" in ASM
assert "EXTERN address_space_build_preflight" in ASM
assert "call address_space_build_preflight" in ASM
assert 'pub unsafe extern "sysv64" fn address_space_build_preflight' in ADDRESS_SPACE_BUILD_RUST
assert '%include "include/memory_info.inc"' in ASM
assert "%define MEMORY_MAP_MAX_RANGES" in MEMORY_INFO
assert "BOOT_MAP_BOOTINFO_MAGIC" in BOOT_MAP_RUST
assert "boot_info_u64(boot_info, 0)" in BOOT_MAP_RUST
assert "BOOT_MAP_BOOTINFO_VERSION" in BOOT_MAP_RUST
assert ASM.index("call direct_map_install") < ASM.index("call boot_map_install")
assert "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_PARTIAL" in ASM
assert "target_paging.root_physical" in ADDRESS_SPACE_BUILD_RUST
assert "mov cr3" not in ASM.lower() and "invlpg" not in ASM.lower()
assert "kernel/mm/address_space_build.asm" in BUILD
assert "kernel-address-space-build.o" in BUILD
for name, size in (("ADDRESS_SPACE_BUILD_INFO", 32), ("ADDRESS_SPACE_BUILD_CONTEXT", 80), ("ADDRESS_SPACE_MAPPING_OWNER_CONTEXT", 40), ("ADDRESS_SPACE_ACTIVATION_REPORT", 48)):
    match = re.search(rf"struc {name}\n(.*?)endstruc", ABI, re.S)
    assert match, name
    assert f"%if {name}_size != {size}" in ABI
assert "ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK" in ABI
assert "ADDRESS_SPACE_BUILD_FLAG_BOOT_OK" in ABI
print("address-space build orchestration: 12 structural checks passed")

# Probe both ends of the first boot range before ledger publication.
# Rust unit tests exercise ownership routing, bounds and cache selectors.
ledger = ASM[ASM.index("address_space_build_inactive:"):ASM.index("GLOBAL address_space_build_prepare_activation")]
assert "call address_space_build_probe_boot_ledger_owners" in ledger
assert "call address_space_build_validate_mapping_owner" not in ledger
assert ledger.index("call address_space_build_probe_boot_ledger_owners") < ledger.index("call address_space_build_register_boot_ledger_ranges")
probe = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn probe_boot_ledger_owners_inner", 1)[1].split(
    "/// Bind the Rust owner callback", 1
)[0]
for token in (
    "MappingOwnerContext", "space.target_validator = platform.expected_validator()",
    "space.target_cookie = build.mapping_owner_context", "plan.range_count",
    "first.base", "last_page", "platform.validate_owner(", "platform.record_status(",
):
    assert token in probe, token
assert "boot_ledger_owner_probe_binds_callback_and_checks_first_and_last_pages" in ADDRESS_SPACE_BUILD_RUST
assert "boot_ledger_owner_probe_fails_closed_on_bad_extent_or_owner_result" in ADDRESS_SPACE_BUILD_RUST
assert " .ledger_boot_fail_recorded:\n    add rsp, 80\n    jmp .ledger_error" .strip() in ASM
assert "space_context.target_validator != platform.expected_validator()" in ADDRESS_SPACE_BUILD_RUST
for diagnostic in (
    "address_space_ledger_validator_seen", "address_space_ledger_cookie_seen",
    "address_space_ledger_pa_seen", "address_space_ledger_owner_seen",
    "address_space_ledger_flags_seen", "address_space_ledger_return_seen",
):
    assert diagnostic in ADDRESS_SPACE_BUILD_RUST
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
assert "space_context.table_owner_validator" in seal
assert "space_context.table_owner_cookie" in seal
post_refresh = ENTRY[ENTRY.index("call page_allocator_mapping_refresh_access"):ENTRY.index("call address_space_build_seal")]
assert "page_allocator_validate_table_owner" in post_refresh
assert "PAGING_SPACE_CONTEXT.table_owner_validator" in post_refresh
assert "PAGING_SPACE_CONTEXT.table_owner_cookie" in post_refresh
print("Composite ledger owner probes passed")

# The original lock-independent table-owner callback remains in the
# persistent space context so root-pair validation succeeds before
# paging_space_register_verified acquires the global mutation lock.
ledger_start = ASM.index("address_space_build_inactive:")
ledger_end = ASM.index("GLOBAL address_space_build_prepare_activation")
ledger = ASM[ledger_start:ledger_end]
assert "page_allocator_validate_table_owner_claim" not in ledger
assert "PAGING_SPACE_CONTEXT.table_owner_validator" not in ledger
assert "address_space_build_probe_boot_ledger_owners" in ledger
assert "target_validator" in ADDRESS_SPACE_BUILD_RUST
assert "target_cookie" in ADDRESS_SPACE_BUILD_RUST


# The final inactive-root seal is a Rust export with behavior coverage.
assert "address_space_seal_rewalks_both_maps_registers_root_and_publishes_generation" in ADDRESS_SPACE_BUILD_RUST
assert 'pub unsafe extern "sysv64" fn address_space_build_seal' in ADDRESS_SPACE_BUILD_RUST
assert "address_space_build_seal:" not in ASM
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
for token in (
    "direct_install.expected_4k_leaves", "direct_install.committed_4k_leaves",
    "direct_install.expected_2m_leaves", "direct_install.committed_2m_leaves",
    "boot_install.expected_pages", "boot_install.committed_pages",
    "ADDRESS_SPACE_BUILD_FLAG_SEALED", "info.sealed_generation",
    "ADDRESS_SPACE_BUILD_ERROR_GENERATION", "platform.verify_boot_mappings(",
    "platform.verify_direct_mappings(", "platform.register_inactive_root(",
):
    assert token in seal, token
for forbidden in ("mov cr3", "invlpg", "invpcid", "wrmsr"):
    assert forbidden not in seal.lower()
print("address-space Rust seal and behavior checks passed")

# Boot-continuity extents are registered through the verified paging-space
# ledger in bounded chunks, and sealing requires ledger completion.
assert "EXTERN address_space_build_register_boot_ledger_ranges" in ASM
assert "call address_space_build_register_boot_ledger_ranges" in ASM
assert "call paging_space_register_verified" not in ASM
assert "register_boot_ledger_ranges_inner" in ADDRESS_SPACE_BUILD_RUST
assert "boot_ledger_range_registration_translates_all_ranges_and_records_indices" in ADDRESS_SPACE_BUILD_RUST
assert "boot_ledger_range_registration_rejects_malformed_ranges_before_commit" in ADDRESS_SPACE_BUILD_RUST
assert "register_ledger_chunks_inner" in ADDRESS_SPACE_BUILD_RUST
assert "boot.ranges_pointer" in ADDRESS_SPACE_BUILD_RUST
assert "boot.ranges_capacity" in ADDRESS_SPACE_BUILD_RUST
assert "plan.ranges_pointer" in ADDRESS_SPACE_BUILD_RUST
assert "4-KiB leaves" in ASM
assert "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves" in ASM
assert "PAGING_SPACE_MAP_REQUEST" in ASM
assert "ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK" in ASM
assert "space_info.mapping_count == 0" in ADDRESS_SPACE_BUILD_RUST
preflight = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn inactive_build_preflight_inner", 1)[1].split(
    "/// SysV64 preflight adapter", 1
)[0]
assert "platform.validate_space_pair(" in preflight
assert "platform.validate_ledger(" in preflight
assert preflight.index("platform.validate_space_pair(") < preflight.index("platform.validate_ledger(")
assert "space_info.flags & PAGING_SPACE_FLAG_VALID == 0" in preflight
assert "space_info.root_physical" in preflight
assert "inactive_build_preflight_checks_shared_root_owner_and_ledger_before_initializing" in ADDRESS_SPACE_BUILD_RUST
assert "cmp dword [r14 + PAGING_SPACE_INFO.mapping_count], 0" not in ledger
assert "sub rsp, 80" not in ASM and "call .ledger_register_chunks" not in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_LEDGER" in ABI
assert "ADDRESS_SPACE_BUILD_CONTEXT_size != 80" in ABI
assert "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 40" in ABI
assert "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base" in ENTRY

assert "call address_space_build_probe_boot_ledger_owners" in ASM
assert "page_allocator_validate_table_owner_claim" not in ledger
assert "space_context.table_owner_validator" in ADDRESS_SPACE_BUILD_RUST
assert "space_context.table_owner_cookie" in ADDRESS_SPACE_BUILD_RUST
assert "space_context.target_validator != platform.expected_validator()" in ADDRESS_SPACE_BUILD_RUST
assert "space_context.target_cookie != owner_context" in ADDRESS_SPACE_BUILD_RUST
assert "mov rdx, [rel address_space_build_validate_mapping_owner]" not in ASM
assert "mov cr3" not in ASM.lower() and "invlpg" not in ASM.lower()
print("address-space mapping ledger integration: 10 structural checks passed")

# The final seal re-walks every boot-continuity page and checks
# translation, permissions, supervisor isolation, and cache selector bits.
assert "EXTERN address_space_build_verify_boot_mappings" in ASM
verify_boot = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_boot_mappings_inner", 1)[1].split(
    "/// Rewalk every boot-continuity identity range", 1
)[0]
for token in (
    "BootMapContextView", "BootMapPlanView", "BootMapRangeView",
    "BOOT_MAP_FLAG_VALID", "BOOT_MAP_MAX_RANGES",
    "plan.ranges_pointer != boot_map.ranges_pointer",
    "range.base & (PAGE_SIZE - 1)", "range.length & (PAGE_SIZE - 1)",
    "range.map_flags & !PAGING_MAP_FLAG_MASK",
    "PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_LARGE_2M",
    "platform.walk(", "result.physical_address != physical_page",
    "result.page_size != PAGE_SIZE", "PAGING_RESULT_PRESENT",
    "PAGING_RESULT_USER", "PAGING_RESULT_WRITABLE", "PAGING_RESULT_NO_EXECUTE",
    "expected_cache_bits", "result.leaf_entry & ((1 << 7) | (1 << 8))",
):
    assert token in verify_boot, token
assert "fn boot_mapping_rewalk_checks_identity_permissions_cache_bits_and_bounds" in ADDRESS_SPACE_BUILD_RUST
assert "ranges[" not in verify_boot
assert "call address_space_build_verify_boot_mappings" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_VERIFY" in ABI
assert "mov cr3" not in verify_boot.lower() and "invlpg" not in verify_boot.lower()
print("address-space permission/cache re-verification: 12 structural checks passed")

# The final allocator generation may exceed both installer baselines.
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
assert "direct_context.page_allocator_info != boot_context.page_allocator_info" in seal
assert "allocator.generation < boot_install.allocator_generation" in seal
assert "info.sealed_generation = allocator.generation" in seal
print("address-space final allocator-generation Rust seal checks passed")


# final activation-readiness gate verifies allocator stability,
# root inactivity, explicit PCID-0 flush policy, boot mappings, and seals the
# paging-space ledger without changing architectural paging state.
assert "GLOBAL address_space_build_prepare_activation" in ASM
prepare = ASM[ASM.index("address_space_build_prepare_activation:"):]
for token in (
    "ADDRESS_SPACE_ACTIVATION_REPORT_READY",
    "call address_space_activation_validate_installer_accounting",
    "call address_space_activation_finish",
):
    assert token in prepare, token
finish = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn finish_activation_inner", 1)[1].split(
    "/// SysV64 adapter for the activation finalizer", 1
)[0]
for token in (
    "platform.verify_direct_mappings(", "platform.verify_boot_mappings(",
    "platform.capture_transition_state(", "platform.verify_transition_preconditions(",
    "platform.seal_paging_space(", "publish_activation_ready_inner(",
    "ADDRESS_SPACE_BUILD_ERROR_VERIFY", "ADDRESS_SPACE_BUILD_ERROR_ACTIVATION",
):
    assert token in finish, token
assert "activation_finish_orders_rewalk_capture_preconditions_seal_and_ready_report" in ADDRESS_SPACE_BUILD_RUST
accounting = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn prepare_activation_installer_accounting_inner", 1)[1].split(
    "/// SysV64 adapter for final inactive-installer and allocator accounting", 1
)[0]
for token in (
    "direct_context.page_allocator_info != boot_context.page_allocator_info",
    "allocator.free_range_count > allocator.free_range_capacity",
    "allocator.owner_count > allocator.owner_capacity",
    "allocator.free_pages.checked_add(allocator.owned_pages)",
    "direct_install.expected_4k_leaves != direct_install.committed_4k_leaves",
    "direct_install.expected_2m_leaves != direct_install.committed_2m_leaves",
    "boot_install.expected_pages != boot_install.committed_pages",
    "direct_install.allocator_generation > allocator.generation",
    "boot_install.allocator_generation > allocator.generation",
    "build_info.sealed_generation != allocator.generation",
    "report.allocator_generation = allocator.generation",
    "report.flags |= ACTIVATION_REPORT_ALLOCATOR_STABLE",
):
    assert token in accounting, token
assert "activation_installer_accounting_checks_both_budgets_and_final_allocator_generation" in ADDRESS_SPACE_BUILD_RUST
assert "mov cr3" not in prepare.lower()
assert "invlpg" not in prepare.lower()
assert "ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR" in ABI
assert "ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT" in ABI
assert "ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY" in ABI
assert "ADDRESS_SPACE_ACTIVATION_REPORT_size != 48" in ABI
print("activation readiness gate: 14 structural checks passed")
# The final generation is published by the Rust installer-accounting validator;
# the activation frame carries it across the lock/seal boundary for comparison.
assert "mov rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation]" in prepare
assert "mov [rsp + 144], rax" in prepare
assert "cmp rax, [rsp + 144]" in prepare
assert "activation_installer_accounting_checks_both_budgets_and_final_allocator_generation" in ADDRESS_SPACE_BUILD_RUST
precondition_capture = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn capture_transition_preconditions", 1)[1].split(
    "unsafe fn revalidate_transition_preconditions", 1
)[0]
assert "direct_install.allocator_generation > allocator.generation" in precondition_capture
assert "boot_install.allocator_generation > allocator.generation" in precondition_capture
print("post-boot-map allocator-generation sealing policy checks passed")


# Root enrollment precedes publishing the SEALED flag.
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
assert "context.root_set" in seal
assert "context.root_descriptor" in seal
assert "TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE" in seal
assert "ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY" in seal
assert seal.index("platform.register_inactive_root(") < seal.index("info.flags |= ADDRESS_SPACE_BUILD_FLAG_SEALED")
print("Rust root inventory lifecycle integration passed")


# readiness is committed only after the final rewalk, locked
# paging-space seal, and post-seal allocator stability check.
finish = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn finish_activation_inner", 1)[1].split(
    "/// SysV64 adapter for the activation finalizer", 1
)[0]
ordered_positions = (
    finish.index("platform.verify_direct_mappings("),
    finish.index("platform.verify_boot_mappings("),
    finish.index("platform.capture_transition_state("),
    finish.index("platform.verify_transition_preconditions("),
    finish.index("platform.seal_paging_space("),
    finish.index("publish_activation_ready_inner("),
)
assert ordered_positions == tuple(sorted(ordered_positions)), "activation readiness commit order changed"
publisher = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn publish_activation_ready_inner", 1)[1].split(
    "/// SysV64 adapter for the post-seal READY-report publication check", 1
)[0]
for token in (
    "PAGING_SPACE_FLAG_SEALED", "space_info.pcid != 0",
    "allocator.generation != report.allocator_generation",
    "report.space_generation = space_info.generation",
    "report.activation_generation = space_info.activation_generation",
    "report.flags |= ACTIVATION_REPORT_LEDGER_SEALED | ACTIVATION_REPORT_READY",
):
    assert token in publisher, token
assert "activation_ready_publication_rechecks_sealed_space_and_allocator_generation" in ADDRESS_SPACE_BUILD_RUST
assert "mov cr3" not in prepare.lower()
assert "invlpg" not in prepare.lower()
assert "invpcid" not in prepare.lower()

# Any reported failure clears READY before publishing the error code.
failure_record = ASM[ASM.index(".activation_record:", prepare_start):prepare_end]
assert ASM[ASM.index(".activation_stale:", prepare_start):].startswith(".activation_stale:\n    mov eax, ADDRESS_SPACE_BUILD_ERROR_STALE\n.activation_record:")
assert "and dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ~ADDRESS_SPACE_ACTIVATION_REPORT_READY" in failure_record
for label in (
    ".activation_bad_context:",
    ".activation_incomplete:",
    ".activation_allocator:",
    ".activation_active_root:",
    ".activation_tlb_policy:",
    ".activation_verify:",
    ".activation_seal_error:",
    ".activation_capture_error:",
):
    block = ASM[ASM.index(label, prepare_start):]
    assert "jmp .activation_record" in block[:180], label

# Reset non-ready activation reports in Rust; retain exact READY snapshots.
assert "EXTERN address_space_activation_report_prepare" in ASM
assert "call address_space_activation_report_prepare" in ASM
# Fresh-root and PCID-0 eligibility is checked by the Rust candidate preflight.
assert "EXTERN address_space_activation_prepare_candidate_root" in ASM
assert "call address_space_activation_prepare_candidate_root" in ASM
candidate = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn prepare_activation_candidate_root_inner", 1)[1].split(
    "/// SysV64 candidate-root preflight used by activation orchestration", 1
)[0]
for token in (
    "PAGING_SPACE_FLAG_VALID", "PAGING_SPACE_FLAG_SEALED",
    "PAGING_SPACE_FLAG_EVER_ACTIVATED", "PAGING_SPACE_FLAG_RETIRING",
    "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED", "space_info.pcid != 0",
    "space_context.target_paging_info", "space_context.active_paging_info",
    "target.root_physical != build_info.root_physical",
    "report.flags |= ACTIVATION_REPORT_ROOT_INACTIVE",
):
    assert token in candidate, token
assert "activation_candidate_preflight_checks_seal_pcid_and_active_root_policy" in ADDRESS_SPACE_BUILD_RUST
report_prepare = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn prepare_activation_report_inner", 1)[1].split(
    "/// SysV64 report-preparation helper", 1
)[0]
assert "report.flags == ACTIVATION_REPORT_READY_FLAGS" in report_prepare
assert "flags: ACTIVATION_REPORT_VALID" in report_prepare
assert "activation_report_preparation_resets_non_ready_state" in ADDRESS_SPACE_BUILD_RUST
assert "activation_report_preparation_preserves_ready_state_and_rejects_bad_extent" in ADDRESS_SPACE_BUILD_RUST
# An exact READY report is revalidated in Rust against current generations and root identity.
assert "EXTERN address_space_activation_report_revalidate" in ASM
assert "call address_space_activation_report_revalidate" in ASM
idempotent = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_activation_report_current_inner", 1)[1].split(
    "/// SysV64 wrapper for idempotent activation-report revalidation", 1
)[0]
for token in (
    "platform.validate_space_pair(", "allocator.generation", "space_info.generation",
    "space_info.activation_generation", "space_info.root_physical",
    "space_context.target_paging_info", "space_context.active_paging_info",
    "report.required_cr3_flush", "report.pcid",
):
    assert token in idempotent, token
assert "activation_report_revalidation_checks_live_generations_and_inactive_root" in ADDRESS_SPACE_BUILD_RUST
for forbidden in ("mov cr3", "invlpg", "invpcid", "wrmsr"):
    assert forbidden not in idempotent.lower()
print("activation readiness idempotence revalidation passed")


# The standalone live-state verifier checks the actual
# captured continuation and descriptor-table extents against the inactive root.
assert '%include "include/transition_state.inc"' in ASM
assert "EXTERN address_space_build_verify_transition_state" in ASM
transition = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_transition_state_inner", 1)[1].split(
    "/// Verify the captured BSP continuation", 1
)[0]
for token in (
    "BSP_TRANSITION_STATE_FLAG_VALID",
    "state.rip",
    "state.rsp",
    "state.rflags",
    "state.gdtr_base",
    "state.gdtr_limit",
    "state.idtr_base",
    "state.idtr_limit",
    "state.tr_selector",
    "PagingSpaceContext",
    "space_context.target_paging_info",
    "space_context.active_paging_info",
    "space_context.table_resolver",
    "space_context.resolver_cookie",
    "ADDRESS_SPACE_BUILD_FLAGS_COMPLETE",
    "DirectMapInstallContext",
    "BootMapContextView",
):
    assert token in transition, token
assert "let requests = [" in transition
assert transition.count("verify_range(") == 1
assert "state_rip" in transition and "state_rsp" in transition
assert "state_gdtr_base" in transition and "state_idtr_base" in transition
assert "platform.verify_live_cache_snapshot(cache_policy)" in transition
assert "size_of::<BspTransitionState>() == 144" in ADDRESS_SPACE_BUILD_RUST
assert "offset_of!(BspTransitionState, gdtr_base) == 34" in ADDRESS_SPACE_BUILD_RUST
assert "offset_of!(BspTransitionState, idtr_base) == 50" in ADDRESS_SPACE_BUILD_RUST
for forbidden in ("mov cr3", "invlpg", "invpcid", "wrmsr", "lgdt", "lidt", "ltr"):
    assert forbidden not in transition.lower()
assert "call address_space_build_verify_transition_state" not in ENTRY.lower()
for token in (
    "ADDRESS_SPACE_TRANSITION_MAP_WRITE",
    "ADDRESS_SPACE_TRANSITION_MAP_NX",
    "ADDRESS_SPACE_TRANSITION_MAP_EXEC",
    "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY",
):
    assert token in ABI
for token in (
    "%if BSP_TRANSITION_STATE.gdtr_limit != 32",
    "BSP_TRANSITION_STATE.gdtr_base != 34",
    "%if BSP_TRANSITION_STATE.idtr_limit != 48",
    "BSP_TRANSITION_STATE.idtr_base != 50",
):
    assert token in TRANSITION_ABI
print("live BSP candidate-root continuity verifier: 24 structural checks passed")


# Validate descriptor bytes, TSS state, live exception stacks,
# and all IDT gate targets against the candidate root.
assert '%include "include/x86_64_descriptor.inc"' in ASM
assert '%include "include/x86_64_descriptor.inc"' in DESCRIPTORS
for token in (
    "BSP_KERNEL_CS_SELECTOR",
    "BSP_KERNEL_DS_SELECTOR",
    "BSP_TSS_SELECTOR",
    "BSP_GDT_BYTE_SIZE",
    "BSP_GDT_CODE_DESCRIPTOR",
    "BSP_GDT_DATA_DESCRIPTOR",
    "BSP_GDT_TSS_ACCESS_AVAILABLE",
    "BSP_GDT_TSS_ACCESS_BUSY",
    "BSP_IDT_ENTRY_COUNT",
    "BSP_IDT_GATE_BYTES",
    "BSP_IDT_INTERRUPT_GATE_ATTR",
    "BSP_IDT_USER_GATE_ATTR",
    "BSP_USER_SYSCALL_VECTOR",
    "BSP_TSS_SIZE",
    "BSP_TSS_RSP0",
    "BSP_TSS_IST1",
    "BSP_TSS_IST2",
    "BSP_TSS_IST3",
    "BSP_TSS_IST7",
    "BSP_TSS_IO_MAP_BASE",
    "BSP_TSS_STACK_BYTES",
):
    assert token in DESCRIPTOR_ABI, token

range_helper = ADDRESS_SPACE_BUILD_RUST.split("#[cfg(test)]\nmod tests", 1)[0]
assert "EXTERN address_space_transition_verify_range" in ASM
assert "#[no_mangle]" in ADDRESS_SPACE_BUILD_RUST
assert "address_space_transition_verify_range_rust" in ADDRESS_SPACE_BUILD_RUST
assert "sub rsp, 24" in range_helper
assert "mov qword ptr [rsp], r10" in range_helper
assert "call address_space_transition_verify_range_rust" in range_helper
assert "address_space_build_range_set_stage" in range_helper
assert "platform.walk(" in range_helper
assert "result.physical_address != page" in range_helper
assert "result.leaf_entry & leaf_forbidden" in range_helper
for token in (
    "PAGING_RESULT_PRESENT", "PAGING_RESULT_USER", "PAGING_RESULT_WRITABLE",
    "PAGING_RESULT_NO_EXECUTE", "PagingResult",
):
    assert token in range_helper, token

assert "EXTERN address_space_build_verify_descriptor_state" in ASM
descriptor = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_descriptor_state_inner", 1)[1].split(
    "#[cfg(not(test))]\\n#[no_mangle]\\npub unsafe extern", 1
)[0]
for token in (
    "platform.read_descriptor_registers()",
    "verify_transition_state_inner(platform, context_address, state_address)",
    "verify_cpu_state_inner(platform, context_address, state_address)",
    "BSP_KERNEL_CS_SELECTOR", "BSP_KERNEL_DS_SELECTOR", "BSP_TSS_SELECTOR",
    "BSP_GDT_CODE_DESCRIPTOR", "BSP_GDT_DATA_DESCRIPTOR",
    "BSP_GDT_USER_DATA_DESCRIPTOR", "BSP_GDT_USER_CODE_DESCRIPTOR",
    "BSP_GDT_TSS_DESCRIPTOR_OFFSET", "BSP_GDT_TSS_ACCESS_BUSY",
    "BSP_TSS_LIMIT", "BSP_TSS_SIZE", "BSP_TSS_STACK_BYTES",
    "BSP_IDT_ENTRY_COUNT", "BSP_IDT_GATE_BYTES",
    "BSP_IDT_INTERRUPT_GATE_ATTR", "BSP_IDT_USER_GATE_ATTR",
    "BSP_USER_SYSCALL_VECTOR", "descriptor_read_u64(gdtr_base",
    "descriptor_read_u64(tss_base", "descriptor_read_u16(tss_base",
    "descriptor_read_u8(gate_address", "descriptor_read_u32(gate_address",
    "descriptor_ranges_overlap(", "while vector < BSP_IDT_ENTRY_COUNT",
    "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC",
    "ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX",
):
    assert token in descriptor, token
assert "for offset in [12u64, 20, 28, 60, 68, 76, 84, 92]" in descriptor
assert "fn descriptor_state_verifier_checks_gdt_tss_ist_and_every_idt_gate" in ADDRESS_SPACE_BUILD_RUST
assert "gate.attributes = BSP_IDT_USER_GATE_ATTR" in ADDRESS_SPACE_BUILD_RUST
assert "platform.descriptor_registers.gdtr_base = gdtr_base + 8" in ADDRESS_SPACE_BUILD_RUST
for forbidden in ("lgdt", "lidt", "ltr", "mov cr3", "invlpg", "invpcid", "wrmsr"):
    assert forbidden not in descriptor.lower()
assert "call address_space_build_verify_descriptor_state" not in ENTRY.lower()
prepare_activation = ASM[ASM.index("address_space_build_prepare_activation:"):]
assert "call address_space_build_verify_descriptor_state" not in prepare_activation
for token in (
    "dq BSP_GDT_CODE_DESCRIPTOR",
    "dq BSP_GDT_DATA_DESCRIPTOR",
    "mov byte [rel gdt_tss_descriptor + 5], BSP_GDT_TSS_ACCESS_AVAILABLE",
    "mov word [rel tss64 + TSS_IO_MAP_BASE], TSS_SIZE",
    "resb BSP_IDT_BYTE_SIZE",
    "resb EARLY_STACK_BYTES",
):
    assert token in DESCRIPTORS, token
print("GDT/IDT/TSS candidate-root continuity audit: 42 structural checks passed")


# Reconcile the 144-byte live CPU snapshot with the fresh
# active paging context, the inactive candidate root, and segment-base anchors.
assert "EXTERN address_space_build_verify_cpu_state" in ASM
cpu_state = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_cpu_state_inner", 1)[1].split(
    "/// Verify live CPU mode and segment-base state", 1
)[0]
for token in (
    "platform.validate_space_pair(", "context.paging_space_info",
    "context.paging_space_context", "space_context.target_paging_info",
    "space_context.active_paging_info", "active_paging.cr0",
    "active_paging.cr3_raw", "active_paging.cr4", "active_paging.efer",
    "state_cr0", "state_cr3", "state_cr4", "state_efer", "space_info.pcid",
    "PAGING_FLAG_WRITE_PROTECT", "PAGING_FLAG_NXE", "PAGING_FLAG_LA57",
    "PAGING_FLAG_PCID", "PAGING_FLAG_GLOBAL_PAGES", "PAGING_FLAG_PAGE_1G",
    "ADDRESS_SPACE_BUILD_ERROR_CPU_MODE", "ADDRESS_SPACE_BUILD_ERROR_STALE",
    "platform.read_rflags()", "platform.read_control_registers()",
    "platform.read_msr(0xC000_0100)", "platform.read_msr(0xC000_0101)",
    "platform.read_msr(0xC000_0102)", "fs_base", "gs_base", "kernel_gs_base",
    "verify_range(",
):
    assert token in cpu_state, token

assert "ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE" in ABI
range_policy = range_helper
for token in (
    "result.page_size == PAGE_SIZE",
    "LARGE_PAGE_SIZE_2M",
    "LARGE_PAGE_SIZE_1G",
    "LEAF_FORBIDDEN_LARGE",
    "LEAF_FORBIDDEN_4K",
):
    assert token in range_policy, token

for control_field, paging_field in (
    ("state_cr0", "active_paging.cr0"),
    ("state_cr3", "active_paging.cr3_raw"),
    ("state_cr4", "active_paging.cr4"),
    ("state_efer", "active_paging.efer"),
):
    assert control_field in cpu_state and paging_field in cpu_state
assert "space_info.pcid != 0" in cpu_state
assert "state_cr3 & (1 << 63)" in cpu_state
assert "state_cr3 & 0xFFF" in cpu_state
assert "state_cr3 & 0xFE0" in cpu_state
assert cpu_state.count("platform.read_msr(") == 3
for base in ("fs_base", "gs_base", "kernel_gs_base"):
    assert base in cpu_state
assert "ADDRESS_SPACE_TRANSITION_MAP_NX" in cpu_state
assert "ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE" in cpu_state
for forbidden in (
    r"(?m)^\s*mov\s+cr0\s*,",
    r"(?m)^\s*mov\s+cr3\s*,",
    r"(?m)^\s*mov\s+cr4\s*,",
    r"(?m)^\s*wrmsr\b",
    r"(?m)^\s*invlpg\b",
    r"(?m)^\s*invpcid\b",
    r"(?m)^\s*lgdt\b",
    r"(?m)^\s*lidt\b",
    r"(?m)^\s*ltr\b",
):
    assert re.search(forbidden, cpu_state) is None, forbidden

# Descriptor verification composes range and CPU-state
# verification, but startup and activation readiness remain disconnected.
assert "verify_cpu_state_inner(platform, context_address, state_address)" in descriptor
assert "call address_space_build_verify_cpu_state" not in ENTRY.lower()
prepare_start = ASM.index("address_space_build_prepare_activation:")
prepare_end = ASM.find("\nGLOBAL ", prepare_start + 1)
prepare_block = ASM[prepare_start:] if prepare_end < 0 else ASM[prepare_start:prepare_end]
assert "call address_space_build_verify_cpu_state" not in prepare_block
assert "ADDRESS_SPACE_BUILD_ERROR_CPU_MODE" in ABI
print("paging-mode and segment-base continuity audit: 35 structural checks passed")


# Verify live PAT/MTRR state and require effective WB for every
# physical page used by the transition continuity audit.
assert '%include "include/cache_policy.inc"' in ASM
assert "EXTERN cache_policy_verify_live_snapshot" in ASM
assert "EXTERN cache_policy_range_is_wb" in ASM

range_helper = ADDRESS_SPACE_BUILD_RUST.split("#[cfg(test)]\nmod tests", 1)[0]
assert "platform.interrupts_enabled()" in range_helper
assert "platform.verify_live_cache_snapshot(request.cache_policy)" in range_helper
assert "platform.walk(" in range_helper
assert "platform.range_is_wb(request.cache_policy, page, PAGE_SIZE)" in range_helper
assert "cache_policy_verify_live_snapshot" in range_helper
assert "cache_policy_range_is_wb" in range_helper
# Effective PTE flags are captured before page-size selection and then used for
# the independent W^X policy checks.
effective_flags_load = range_helper.index("let effective_flags = result.effective_flags")
page_size_check = range_helper.index("let leaf_forbidden = if result.page_size == PAGE_SIZE")
write_permission_check = range_helper.index("effective_flags & PAGING_RESULT_WRITABLE")
assert effective_flags_load < page_size_check < write_permission_check

transition = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_transition_state_inner", 1)[1].split(
    "/// Verify the captured BSP continuation", 1
)[0]
assert "direct_map.cache_policy_info" in transition
assert "platform.verify_live_cache_snapshot(cache_policy)" in transition
assert "let requests = [" in transition
assert "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC" in transition
assert "ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX" in transition
assert transition.count("verify_range(") == 1

cpu_state = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_cpu_state_inner", 1)[1].split(
    "/// Verify live CPU mode and segment-base state", 1
)[0]
assert "direct_map.cache_policy_info" in cpu_state
assert "platform.verify_live_cache_snapshot(cache_policy)" in cpu_state
assert "platform.read_msr(" in cpu_state
assert "verify_range(" in cpu_state

descriptor = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_descriptor_state_inner", 1)[1].split(
    "#[cfg(not(test))]\\n#[no_mangle]\\npub unsafe extern", 1
)[0]
assert "platform.read_descriptor_registers()" in descriptor
assert "platform.verify_live_cache_snapshot(cache_policy)" in descriptor
assert "verify_transition_state_inner(" in descriptor
assert "verify_cpu_state_inner(" in descriptor
assert "verify_range(" in descriptor
assert "BSP_TSS_STACK_BYTES" in descriptor
assert "BSP_IDT_ENTRY_COUNT" in descriptor
assert "call address_space_build_verify_descriptor_state" not in ENTRY.lower()
prepare_start = ASM.index("address_space_build_prepare_activation:")
prepare_end = ASM.find("\nGLOBAL ", prepare_start + 1)
prepare_block = ASM[prepare_start:] if prepare_end < 0 else ASM[prepare_start:prepare_end]
assert "call address_space_build_verify_transition_state" not in prepare_block
assert "call address_space_build_verify_cpu_state" not in prepare_block
assert "call address_space_build_verify_descriptor_state" not in prepare_block
print("live PAT/MTRR candidate-root cache continuity audit: 42 structural checks passed")


# Aggregate transition preconditions run in Rust across two lock windows.
assert "EXTERN address_space_build_verify_transition_preconditions" in ASM
preconditions = ADDRESS_SPACE_BUILD_RUST.split(
    "unsafe fn verify_transition_preconditions_inner", 1
)[1].split(
    "/// Check the generation-sealed metadata", 1
)[0]
for token in (
    "platform.validate_space_pair(", "platform.lock_try_acquire()",
    "platform.lock_release()", "platform.validate_root_set_locked(",
    "platform.verify_fault_path(", "platform.verify_live_cache_snapshot(",
    "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED", "ADDRESS_SPACE_BUILD_FLAGS_COMPLETE",
    "DIRECT_MAP_INSTALL_INFO_VALID", "TRANSITION_BOOT_INSTALL_VALID",
    "TRANSITION_ROOT_SET_FLAGS", "TRANSITION_ROOT_FLAG_INACTIVE",
    "TRANSITION_ALLOCATOR_VALID", "TRANSITION_DIRECT_CONTEXT_VALID",
    "context.paging_space_info", "context.paging_space_context", "context.root_set",
    "space_context.table_resolver", "direct_context.page_allocator_info",
    "direct_context.cache_policy_info", "direct_install.allocator_generation",
    "boot_install.allocator_generation", "precondition_candidate_valid(",
    "precondition_allocator_matches(", "precondition_contexts_match(",
    "revalidate_transition_preconditions(",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE",
):
    assert token in preconditions, token
assert "transition_preconditions_snapshot_and_revalidate_all_shared_metadata" in ADDRESS_SPACE_BUILD_RUST
assert "precondition_fault_path_calls, 1" in ADDRESS_SPACE_BUILD_RUST
assert "precondition_allocator_mutation" in ADDRESS_SPACE_BUILD_RUST
assert "call address_space_build_verify_transition_preconditions" not in ENTRY.lower()
assert "call address_space_build_verify_transition_preconditions" in ASM[ASM.index("address_space_build_prepare_activation:"):]
for forbidden in ("mov cr3", "wrmsr", "invlpg", "invpcid", "lgdt", "lidt", "ltr"):
    assert forbidden not in preconditions.lower()
print("sealed transition precondition Rust verifier and behavior tests passed")


# prove the NMI/double-fault/MCE entry and fatal-dispatch
# dependency chain is resident in the candidate root, including its serial
# diagnostic dependencies and linker-section ownership.
assert "EXTERN address_space_build_verify_fault_path" in ASM
fault_path = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_fault_path_inner", 1)[1].split(
    "/// Verify the fatal exception dependency chain", 1
)[0]
for token in (
    "verify_descriptor_state_inner(platform, context_address, state_address)",
    "bounds.isr_common", "bounds.kernel_exception_dispatch",
    "bounds.arch_serial_write", "bounds.exception_halt_message",
    "bounds.exception_cs_diagnostic", "bounds.nmi_exception_message",
    "bounds.mce_exception_message", "bounds.double_fault_exception_message",
    "bounds.double_fault_test_trigger", "bounds.fault_diagnostics_start",
    "bounds.serial_ready", "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC",
    "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX",
    "ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX",
    "fault_path_range_length(start, end)", "for (start, end, policy_flags) in requests",
):
    assert token in fault_path, token
assert "fn fault_path_range_length(start: u64, end: u64) -> Option<u64>" in ADDRESS_SPACE_BUILD_RUST
assert "address_space_read_fault_path_bounds" in ADDRESS_SPACE_BUILD_RUST
assert "pub unsafe extern \"sysv64\" fn address_space_build_verify_fault_path" in ADDRESS_SPACE_BUILD_RUST
assert "call address_space_build_verify_fault_path" in preconditions
assert "call address_space_build_verify_fault_path" not in ENTRY.lower()

# The exception-vector stubs use the architectural error-code split. NMI and
# MCE push synthetic zero codes; double fault uses the CPU-pushed error code.
error_vectors = [int(line.split()[1]) for line in DESCRIPTORS.splitlines() if line.strip().startswith("ISR_ERROR_CODE")]
no_error_vectors = [int(line.split()[1]) for line in DESCRIPTORS.splitlines() if line.strip().startswith("ISR_NO_ERROR_CODE")]
assert error_vectors == [8, 10, 11, 12, 13, 14, 17, 21, 29, 30]
assert no_error_vectors == [0, 1, 2, 3, 4, 5, 6, 7, 9, 15, 16, 18, 19, 20, 22, 23, 24, 25, 26, 27, 28, 31]
for token in (
    "INSTALL_ISR 2, 2, 2",
    "INSTALL_ISR 8, 8, 1",
    "INSTALL_ISR 18, 18, 3",
    "lea rax, [rel double_fault_stack_top]",
    "lea rax, [rel nmi_stack_top]",
    "lea rax, [rel machine_check_stack_top]",
    "global isr_common",
    "isr_common_end:",
):
    assert token in DESCRIPTORS, token

common_start = DESCRIPTORS.index("isr_common:")
common_end = DESCRIPTORS.index("kernel_exception_dispatch:", common_start)
common = DESCRIPTORS[common_start:common_end]
for token in (
    "cld",
    "push rax",
    "push rbx",
    "push r15",
    "mov rdi, rsp",
    "and rsp, -16",
    "call kernel_exception_dispatch",
    "iretq",
):
    assert token in common, token

dispatch_start = DESCRIPTORS.index("kernel_exception_dispatch:")
dispatch_end = DESCRIPTORS.index("kernel_exception_dispatch_end:", dispatch_start)
dispatch = DESCRIPTORS[dispatch_start:dispatch_end]
for token in (
    "cli",
    "last_exception_vector",
    "last_exception_error",
    "last_exception_rip",
    "last_exception_cs",
    "last_exception_rflags",
    "mov rax, cr2",
    "last_exception_cr2",
    "cmp byte [rel double_fault_test_armed], 1",
    "cmp qword [rdi + 120], 2",
    "mov byte [rel double_fault_test_armed], 0",
    "ret",
    "cmp qword [rel last_exception_vector], 2",
    "lea rdi, [rel nmi_exception_message]",
    "cmp qword [rel last_exception_vector], 18",
    "lea rdi, [rel mce_exception_message]",
    "cmp qword [rel last_exception_vector], 8",
    "lea rdi, [rel double_fault_exception_message]",
    "call arch_serial_write",
    "sub rsp, 8",
    "lea rdi, [rel exception_halt_message]",
    "call arch_serial_write",
    ".exception_halt:",
    "hlt",
    "jmp .exception_halt",
):
    assert token in dispatch, token
dispatch_code = "\n".join(line.split(";", 1)[0] for line in dispatch.splitlines())
for forbidden in (
    r"(?im)^\s*iretq\b",
    r"(?im)^\s*sti\b",
    r"(?im)^\s*wrmsr\b",
    r"(?im)^\s*invlpg\b",
    r"(?im)^\s*invpcid\b",
    r"(?im)^\s*mov\s+cr3\s*,",
):
    assert re.search(forbidden, dispatch_code) is None, forbidden
assert len(re.findall(r"(?im)^\s*ret\b", dispatch_code)) == 4  # #BP, one-shot NMI, TLB IPI, and validated M211 user exit
assert "call kernel_user_exit_handler" in dispatch_code
assert "rdmsr" not in dispatch.lower()  # MCE bank/status registers are not decoded.
assert "0x17a" not in dispatch.lower() and "0x179" not in dispatch.lower()

# Bounded COM1 output is the only external device interaction in the fatal
# dispatcher. It is port I/O, not an MMIO dereference or page-table mapping.
# Rust UART tests exercise the port sequence and timeout boundary.
assert "exception_halt_message_end:" in DESCRIPTORS
assert "exception_cs_diagnostic_end:" in DESCRIPTORS
assert "nmi_exception_message_end:" in DESCRIPTORS
assert "Project Assembly: NMI vector 2 dispatched" in DESCRIPTORS
assert "mce_exception_message_end:" in DESCRIPTORS
assert "Project Assembly: machine-check vector 18 dispatched" in DESCRIPTORS
assert "double_fault_exception_message_end:" in DESCRIPTORS
assert "Project Assembly: double-fault vector 8 dispatched" in DESCRIPTORS
assert "double_fault_test_trigger:" in DESCRIPTORS
trigger_start = DESCRIPTORS.index("double_fault_test_trigger:")
trigger_end = DESCRIPTORS.index("double_fault_test_trigger_end:", trigger_start)
trigger_code = DESCRIPTORS[trigger_start:trigger_end]
assert "mov rsp, 0x0200000000000008" in trigger_code
assert trigger_code.index("mov rsp, 0x0200000000000008") < trigger_code.index("push rax")
assert "ud2" in trigger_code
assert "double_fault_test_trigger_end:" in DESCRIPTORS
assert "double_fault_test_trigger:" in DESCRIPTORS
assert "double_fault_test_trigger_end:" in DESCRIPTORS
assert "call double_fault_test_trigger" not in ENTRY.lower()
assert "fault_diagnostics_start:" in DESCRIPTORS and "fault_diagnostics_end:" in DESCRIPTORS
assert "double_fault_test_armed:" in DESCRIPTORS

# All fatal-path objects are included in the four kernel linker protection
# classes and the boot-map planner emits/re-walks every page of those ranges.
for token in (
    "*(.text*)",
    "*(.rdata*) *(.rodata*)",
    "*(.data*)",
    "*(.bss*) *(COMMON)",
    "__kernel_memory_end = __bss_end",
):
    assert token in LINKER, token
for token in (
    "__image_start", "__kernel_memory_end",
    "__kernel_text_start", "__kernel_text_end",
    "__kernel_rodata_start", "__kernel_rodata_end",
    "__kernel_data_start", "boot_map_read_linker_bounds",
    "linker.image_start", "linker.kernel_memory_end",
    "linker.kernel_text_start", "linker.kernel_text_end",
    "linker.kernel_rodata_start", "linker.kernel_rodata_end",
    "linker.kernel_data_start",
    "boot_map_emit_kernel_section(", "boot_map_require_wb(",
):
    assert token in BOOT_MAP_RUST, token
assert BOOT_MAP_RUST.count("boot_map_emit_kernel_section(") >= 4
verify_boot = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_boot_mappings_inner", 1)[1].split(
    "/// Rewalk every boot-continuity identity range", 1
)[0]
for token in (
    "BootMapPlanView", "BootMapRangeView", "range_count",
    "plan.ranges_pointer", "boot_map.ranges_pointer", "platform.walk(",
    "PAGING_RESULT_PRESENT", "PAGING_RESULT_USER",
    "PAGING_RESULT_WRITABLE", "PAGING_RESULT_NO_EXECUTE",
):
    assert token in verify_boot, token
assert "call address_space_build_verify_boot_mappings" in ASM
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
assert seal.index("platform.verify_boot_mappings(") < seal.index("platform.verify_direct_mappings(")

# This is a standalone verification API only. Normal startup and activation
# readiness remain unchanged; no NMI/MCE fault-injection result is claimed.
assert "call address_space_build_verify_fault_path" not in ENTRY.lower()
assert "call address_space_build_verify_fault_path" not in ASM[ASM.index("address_space_build_prepare_activation:"):]
print("NMI/double-fault/MCE fatal-path continuity: 48 structural checks passed")

# The inactive build wires the Rust validator into the persistent ledger.
assert "EXTERN address_space_build_probe_boot_ledger_owners" in ASM
build = ASM[ASM.index("address_space_build_inactive:"):ASM.index("address_space_build_prepare_activation:")]
assert "call direct_map_install" in build
assert "call boot_map_plan_build" not in build
assert "call boot_map_install" in build
assert build.index("call direct_map_install") < build.index("call boot_map_install")
assert "call address_space_build_validate_boot_table_capacity" in build
assert "BOOT_MAP_PLAN_INFO.level_count" not in build
assert "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count" not in build
assert "PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)" not in build
capacity = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn validate_boot_table_capacity_inner", 1)[1].split(
    "/// SysV64 entry used by the remaining NASM inactive-root builder", 1
)[0]
for token in (
    "plan.level_count != paging.level_count",
    "cookie.table_count > cookie.table_capacity",
    "cookie.table_capacity > BOOT_TABLE_MAX_TRACKED",
    "plan.table_pages.checked_add(u64::from(cookie.table_count))",
    "BOOT_ACCESS_REGISTRY_MAX - BOOT_ACCESS_RESERVED_MAPPINGS",
):
    assert token in capacity, token
assert "boot_table_capacity_preflight_checks_mode_and_both_capacity_limits" in ADDRESS_SPACE_BUILD_RUST
assert "boot_table_capacity_preflight_rejects_invalid_cookie_counts_and_overflow" in ADDRESS_SPACE_BUILD_RUST
assert "ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context" in build
assert "ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK" in build
assert "call address_space_build_probe_boot_ledger_owners" in build
assert "probe_boot_ledger_owners_inner" in ADDRESS_SPACE_BUILD_RUST
assert "space.target_validator = platform.expected_validator()" in ADDRESS_SPACE_BUILD_RUST
assert "space.target_cookie = build.mapping_owner_context" in ADDRESS_SPACE_BUILD_RUST
assert "mov [r15 + PAGING_SPACE_CONTEXT.target_validator], rdx" in build
assert "mov [r15 + PAGING_SPACE_CONTEXT.target_cookie], rax" in build
assert "mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]\n    mov [r15 + PAGING_SPACE_CONTEXT.target_cookie], rax" in build

# Existing inactive roots are reused only when all resolver/owner fields match.
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
for token in (
    "entry.table_resolver != space_context.table_resolver",
    "entry.resolver_cookie != space_context.resolver_cookie",
    "entry.table_owner_validator != space_context.table_owner_validator",
    "entry.owner_cookie != space_context.table_owner_cookie",
    "TRANSITION_ROOT_FLAG_INACTIVE",
):
    assert token in seal, token

# Startup uses the full direct-map + boot-map + ledger orchestrator, refreshes
# the page-access registry for every retained table page, then seals inactive.
assert "call address_space_build_inactive" in ENTRY
assert "call page_allocator_mapping_refresh_access" in ENTRY
assert "call address_space_build_seal" in ENTRY
startup = ENTRY[ENTRY.index("call address_space_build_inactive"):ENTRY.index(".memory_map_done:", ENTRY.index("call address_space_build_inactive"))]
assert startup.index("call address_space_build_inactive") < startup.index("call page_allocator_mapping_refresh_access") < startup.index("call address_space_build_seal")
assert "serial_address_space_build_ready" in ENTRY
assert "address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.flags" in ENTRY
assert "mov cr3" not in startup.lower() and "invlpg" not in startup.lower()
print("M175 inactive boot-continuity build and seal integration checks passed")


# M176: startup consumes the metadata-only activation-readiness gate only after
# M175 build sealing, validates the complete report, and halts on any mismatch.
assert "extern address_space_build_prepare_activation" in ENTRY
assert ENTRY.count("call address_space_build_prepare_activation") == 1
activation_call = ENTRY.index("call address_space_build_prepare_activation")
seal_call = ENTRY.index("call address_space_build_seal")
ready_marker = ENTRY.index("serial_address_space_activation_ready")
memory_done = ENTRY.index(".memory_map_done:", activation_call)
assert seal_call < activation_call < ready_marker < memory_done
activation_start = ENTRY.rindex("call address_space_build_prepare_activation")
activation_block = ENTRY[activation_start:memory_done]
for token in (
    "ADDRESS_SPACE_ACTIVATION_REPORT_VALID",
    "ADDRESS_SPACE_ACTIVATION_REPORT_READY",
    "ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED",
    "ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE",
    "ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE",
    "ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED",
    "ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED",
    "ADDRESS_SPACE_ACTIVATION_REPORT.root_physical",
    "ADDRESS_SPACE_ACTIVATION_REPORT.space_generation",
    "ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation",
    "ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation",
    "ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0",
    "PAGING_SPACE_FLAG_SEALED",
    "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED",
    ".address_space_activation_report_invalid:",
    ".address_space_activation_failed:",
    "jmp kernel_halt",
):
    assert token in activation_block, token
assert "mov cr3" not in activation_block.lower()
assert "invlpg" not in activation_block.lower()
assert "invpcid" not in activation_block.lower()
print("M176 startup activation-readiness report and fail-closed checks passed")

# The final direct-map rewalk is implemented in Rust. Its behavior tests
# cover range inventory validation, WB failures, mixed leaf sizes, translation
# drift, and supervisor/cache permission requirements.
assert "EXTERN address_space_build_verify_direct_mappings" in ASM
direct_verify = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn verify_direct_mappings_inner", 1)[1].split(
    "/// Verify the committed allocator-RAM direct map", 1
)[0]
for token in (
    "DIRECT_MAP_FLAG_VALID", "DIRECT_MAP_FLAG_PLAN_ONLY",
    "DIRECT_MAP_FLAG_CACHE_WB_VERIFIED", "DIRECT_MAP_INSTALL_INFO_VALID",
    "DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE", "DIRECT_MAP_RANGE_FLAG_VALID",
    "DIRECT_MAP_MAX_RANGES", "direct_range_is_wb(", "verify_direct_leaf(",
    "DIRECT_MAP_PAGE_SIZE_2M", "DIRECT_MAP_PAGES_PER_2M",
    "install_info.expected_4k_leaves", "install_info.committed_4k_leaves",
    "install_info.expected_2m_leaves", "install_info.committed_2m_leaves",
    "direct_map.total_bytes", "direct_map.total_pages",
):
    assert token in direct_verify, token
assert "fn direct_map_rewalk_verifies_range_inventory_budget_wb_and_large_leafs" in ADDRESS_SPACE_BUILD_RUST
assert "fn direct_map_leaf_rewalk_verifies_4k_and_2m_wb_supervisor_leaves" in ADDRESS_SPACE_BUILD_RUST
assert "fn verify_direct_leaf<P: DirectMapRewalkPlatform>" in ADDRESS_SPACE_BUILD_RUST
assert ASM.count("call address_space_build_verify_direct_mappings") == 1
seal = ADDRESS_SPACE_BUILD_RUST.split("unsafe fn seal_address_space_inner", 1)[1].split(
    "/// Finalize a verified inactive root", 1
)[0]
assert seal.index("platform.verify_boot_mappings(") < seal.index("platform.verify_direct_mappings(")
activation = ASM[ASM.index("address_space_build_prepare_activation:"):]
assert activation.index("call address_space_build_verify_direct_mappings") < activation.index("call address_space_build_verify_boot_mappings")


