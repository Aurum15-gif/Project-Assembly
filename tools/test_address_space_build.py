#!/usr/bin/env python3
"""Source contract for the Rust address-space build and activation transaction."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUST_PATH = ROOT / "kernel/rust/src/address_space_build.rs"
RUST = RUST_PATH.read_text(encoding="utf-8")
LIB = (ROOT / "kernel/rust/src/lib.rs").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
SOURCE_CHECK = (ROOT / "tools/check_source.py").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")

# The Rust module is compiled into the flat kernel image and owns the same
# SysV64 symbols previously supplied by the assembly translation unit.
assert "pub mod address_space_build;" in LIB
for symbol in (
    "address_space_build_inactive",
    "address_space_build_preflight",
    "address_space_build_register_boot_ledger_ranges",
    "address_space_build_verify_transition_preconditions",
    "address_space_build_verify_fault_path",
    "address_space_build_verify_boot_mappings",
    "address_space_build_verify_direct_mappings",
    "address_space_build_seal",
    "address_space_build_prepare_activation",
):
    assert f'pub unsafe extern "sysv64" fn {symbol}' in RUST, symbol

# The assembly caller keeps using the established public entrypoint.
assert "extern address_space_build_inactive" in ENTRY
assert "call address_space_build_inactive" in ENTRY
assert "address_space_build.asm" not in BUILD
assert "kernel-address-space-build.o" not in BUILD
assert "cell = sym address_space_build_owner_probe_status" in RUST
assert "kernel/mm/address_space_build.asm" not in SOURCE_CHECK

# Cargo executes these behavior tests. Keep the native source contract tied
# to their names so a refactor cannot silently drop the exercised scenarios.
for test_name in (
    "inactive_build_preflight_checks_shared_root_owner_and_ledger_before_initializing",
    "boot_ledger_range_registration_translates_all_ranges_and_records_indices",
    "boot_ledger_range_registration_rejects_malformed_ranges_before_commit",
    "direct_map_rewalk_verifies_range_inventory_budget_wb_and_large_leafs",
    "direct_map_leaf_rewalk_verifies_4k_and_2m_wb_supervisor_leaves",
    "transition_preconditions_snapshot_and_revalidate_all_shared_metadata",
    "address_space_seal_rewalks_both_maps_registers_root_and_publishes_generation",
    "activation_installer_accounting_checks_both_budgets_and_final_allocator_generation",
    "activation_ready_publication_rechecks_sealed_space_and_allocator_generation",
    "activation_finish_orders_rewalk_capture_preconditions_seal_and_ready_report",
    "activation_entry_orders_preparation_candidate_accounting_and_finish",
    "inactive_build_orders_installers_and_ledger_and_preserves_failure_statuses",
    "inactive_build_rejects_invalid_context_before_any_installer_callback"
):
    assert f"fn {test_name}" in RUST, test_name

# ABI records used across assembly/Rust boundaries remain compile-time checked.
for invariant in (
    "size_of::<BootMapInstallInfoView>() == 72",
    "offset_of!(BootMapInstallInfoView, allocator_generation) == 64",
    "size_of::<BspTransitionState>() == 144",
    "offset_of!(BspTransitionState, kernel_gs_base) == 136",
):
    assert invariant in RUST, invariant

print("Rust address-space build and activation contracts passed")
