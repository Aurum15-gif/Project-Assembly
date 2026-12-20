#!/usr/bin/env python3
"""Static source-contract tests for the concrete AP lifecycle dispatcher.

These checks complement the Python lifecycle model. They do not assemble or
execute NASM and make no claim about native machine-code behavior.
"""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/cpu/ap_trampoline_resources.asm").read_text()
AP_INC = (ROOT / "include/ap_trampoline.inc").read_text()
TEARDOWN_INC = (ROOT / "include/paging_teardown.inc").read_text()
PAGE_ACCESS_INC = (ROOT / "include/page_access.inc").read_text()
LIFECYCLE_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_lifecycle_begin.rs").read_text()


def section(start: str, end: str) -> str:
    begin = ASM.index(start)
    finish = ASM.index(end, begin + len(start))
    return ASM[begin:finish]


DISPATCH = section("ap_trampoline_resources_lifecycle_dispatch:\n", "%undef LIFE_DISPATCH_REQUIRE_DISJOINT")
STEP = section("ap_trampoline_resources_lifecycle_step:\\n", "ap_trampoline_resources_lifecycle_dispatch:\\n")
DISJOINT_MACRO = section("%macro LIFE_DISPATCH_REQUIRE_DISJOINT", "ap_trampoline_resources_lifecycle_dispatch:")
RELEASE = section(".life_dispatch_release_common:\n", "; Helpers ------------------------------------------------------------------")
MAP_VERIFY = section(".life_dispatch_map_verify:\n", ".life_dispatch_bind:\n")
FINALIZE = section(".life_dispatch_finalize:\n", ".life_dispatch_release_local:\n")
UNMAP = section(".life_dispatch_unmap_common:\n", ".life_dispatch_finalize:\n")
UNMAP_STATE = section(".life_dispatch_unmap_state:\n", ".life_dispatch_retry_saved:\n")


class LifecycleDispatcherContracts(unittest.TestCase):
    def test_lifecycle_step_is_exported_by_rust_and_not_assembly(self):
        self.assertNotIn("GLOBAL ap_trampoline_resources_lifecycle_step", STEP)
        self.assertNotIn("ap_trampoline_resources_lifecycle_step:", STEP)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_step',
            LIFECYCLE_RUST,
        )
        implementation = LIFECYCLE_RUST.split("pub unsafe fn lifecycle_step", 1)[1].split(
            "#[cfg(not(test))]\nmod kernel", 1
        )[0]
        for token in (
            "validate_step_entry(", "validate_step_map_transaction(",
            "validate_step_space_cursor(", "capture_step_journal(",
            "invoke_step_callback(", "verify_step_context_snapshot(",
            "verify_step_journal(", "verify_step_post_identity(",
            "apply_callback_result(", "verify_step_success_postconditions(",
            "advance(",
        ):
            self.assertIn(token, implementation)
        for test_name in (
            "lifecycle_step_retry_preserves_phase_and_records_callback_outcome",
            "lifecycle_step_success_verifies_record_then_advances_one_phase",
            "lifecycle_step_fatal_callback_captures_edx_error_and_marks_failed",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)


    def test_adapter_abi_is_fixed_and_uses_teardown_context(self):
        self.assertIn("AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size != 112", AP_INC)
        self.assertRegex(AP_INC, r"\.teardown_context:\s+resq 1\s*; PAGING_SPACE_TEARDOWN_CONTEXT")
        self.assertNotIn(".finalize_context:      resq 1", AP_INC)
        self.assertIn("%if PAGING_SPACE_TEARDOWN_CONTEXT_size != 72", TEARDOWN_INC)

    def test_dispatcher_is_exported_and_installed_by_exact_cookie(self):
        self.assertIn("GLOBAL ap_trampoline_resources_lifecycle_dispatch", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_dispatch_adapter", DISPATCH)
        self.assertIn("context + DISPATCH_CONTEXT_COOKIE", LIFECYCLE_RUST)
        self.assertIn("context + DISPATCH_CONTEXT_CALLBACK", LIFECYCLE_RUST)
        self.assertIn("dispatch_adapter::FLAGS", LIFECYCLE_RUST)

    def test_adapter_range_is_disjoint_from_every_referenced_control_block(self):
        dispatch_body = DISPATCH.split("ap_trampoline_resources_lifecycle_dispatch:", 1)[1]
        self.assertNotIn("test rdi, rdi", dispatch_body[:220])
        self.assertNotIn("life_dispatch_invalid_nostack", DISPATCH)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_dispatch_adapter", DISPATCH)
        for field in (
            "RESOURCE_RECORD", "REQUEST", "MAP_TRANSACTION", "SPACE_INFO",
            "SPACE_CONTEXT", "VALIDATE_CONTEXT", "MAP_ADAPTER_CONTEXT",
            "INITIALIZE_CONTEXT", "UNMAP_CONTEXT", "ROOT_SET", "TEARDOWN_CONTEXT",
        ):
            self.assertIn(f"dispatch_adapter::{field}", LIFECYCLE_RUST)
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_dispatch_adapter", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for token in (
            "dispatch_adapter::RESOURCE_RECORD", "dispatch_adapter::REQUEST",
            "dispatch_adapter::MAP_TRANSACTION", "dispatch_adapter::SPACE_INFO",
            "dispatch_adapter::SPACE_CONTEXT", "dispatch_adapter::VALIDATE_CONTEXT",
            "dispatch_adapter::MAP_ADAPTER_CONTEXT", "dispatch_adapter::INITIALIZE_CONTEXT",
            "dispatch_adapter::UNMAP_CONTEXT", "dispatch_adapter::ROOT_SET",
            "dispatch_adapter::TEARDOWN_CONTEXT", "ranges_disjoint(adapter",
        ):
            self.assertIn(token, gate)
        self.assertIn("lifecycle_dispatch_adapter_preflight_accepts_exact_callback_bundle", LIFECYCLE_RUST)
        self.assertIn("lifecycle_dispatch_adapter_preflight_rejects_cookie_phase_apic_and_child_mismatches", LIFECYCLE_RUST)

    def test_dispatcher_lock_helpers_are_owned_by_rust(self):
        self.assertEqual(DISPATCH.count("call ap_trampoline_resources_lifecycle_validate_interrupts_disabled"), 1)
        self.assertNotIn("pushfq", DISPATCH)
        self.assertIn(
            'pub extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_interrupts_disabled()',
            LIFECYCLE_RUST,
        )
        self.assertNotIn("call ap_trampoline_resources_lifecycle_dispatch_try_acquire_lock", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_dispatch_release_lock", DISPATCH)
        self.assertNotIn(".life_dispatch_acquire:", DISPATCH)
        self.assertNotIn(".life_dispatch_release_lock:", DISPATCH)
        self.assertIn("dispatch_try_acquire_lock(lock_flag_address)", LIFECYCLE_RUST)
        self.assertIn("dispatch_release_lock(lock_flag_address)", LIFECYCLE_RUST)
        self.assertIn("ap_trampoline_resources_lifecycle_invoke_allocate_action", LIFECYCLE_RUST)
        self.assertIn("ap_trampoline_resources_lifecycle_invoke_locked_resource_action", LIFECYCLE_RUST)
        self.assertNotIn("call paging_global_lock_try_acquire", DISPATCH)
        self.assertNotIn("call paging_global_lock_release", DISPATCH)
        self.assertIn("pushfq", LIFECYCLE_RUST)
        self.assertIn("rflags & (1 << 9) == 0", LIFECYCLE_RUST)
        self.assertIn("fn paging_global_lock_try_acquire", LIFECYCLE_RUST)
        self.assertIn("fn paging_global_lock_release", LIFECYCLE_RUST)
        self.assertIn("dispatcher_lock_policy_requires_interrupts_disabled_and_tracks_ownership", LIFECYCLE_RUST)
        self.assertIn("call ap_trampoline_resources_runtime_smoke_try_acquire_lock", ASM)
        self.assertIn("call ap_trampoline_resources_runtime_smoke_release_lock", ASM)
        self.assertNotIn("call paging_global_lock_try_acquire", ASM)
        self.assertNotIn("call paging_global_lock_release", ASM)

    def test_allocate_bind_and_initialize_use_existing_low_level_apis(self):
        self.assertNotIn("call ap_trampoline_resources_allocate", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_bind", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_initialize", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_allocate_action',
            LIFECYCLE_RUST,
        )
        self.assertIn("verify_allocated_resource_ownership(lifecycle, record)", LIFECYCLE_RUST)
        self.assertIn("classify_allocate_dispatch_result(", LIFECYCLE_RUST)
        self.assertIn(
            "allocate_dispatch_reconciles_ready_owner_exactness_and_empty_state",
            LIFECYCLE_RUST,
        )
        self.assertIn("allocate_dispatch_preserves_lock_retry_and_unlock_failure", LIFECYCLE_RUST)
        self.assertNotIn("call ap_trampoline_resources_initialize", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_locked_resource_action',
            LIFECYCLE_RUST,
        )
        self.assertIn("fn ap_trampoline_resources_bind(", LIFECYCLE_RUST)
        self.assertIn("fn ap_trampoline_resources_initialize(", LIFECYCLE_RUST)
        self.assertIn("classify_bind_result(raw_status)", LIFECYCLE_RUST)
        self.assertIn("classify_resource_operation_status(raw_status,", LIFECYCLE_RUST)
        self.assertIn("packed_resource_callback_result(outcome, diagnostic)", LIFECYCLE_RUST)
        self.assertIn("locked_resource_callback_result_distinguishes_lock_bind_and_initialize_outcomes", LIFECYCLE_RUST)
        self.assertIn("call ap_trampoline_resources_lifecycle_invoke_locked_resource_action", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_classify_bind_result", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_classify_resource_operation_status", DISPATCH)

    def test_map_dispatch_routes_every_durable_state_through_rust(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_execute_map_operation", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_select_map_action", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_invoke_map_action", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_map_operation',
            LIFECYCLE_RUST,
        )
        for test_name in (
            "map_dispatch_action_routes_every_durable_state_to_one_entry_point",
            "map_dispatch_action_rejects_unknown_transaction_states",
            "map_dispatch_callback_result_preserves_verify_uncertain_retry_and_fatal_outcomes",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)
        for test_name in (
            "map_dispatch_action_routes_every_durable_state_to_one_entry_point",
            "map_dispatch_action_rejects_unknown_transaction_states",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)
        for state in (
            "TXN_PREPARED", "TXN_MAPPING_STACK", "TXN_MAPPING_CPU_LOCAL",
            "TXN_MAPPING_RECOVERY", "TXN_COMMITTED_UNLEDGERED",
            "TXN_LEDGER_PARTIAL", "TXN_ROLLBACK_REQUIRED", "TXN_LEDGERED",
        ):
            self.assertIn(state, LIFECYCLE_RUST)
        self.assertIn("map_transaction_result_classifier_routes_every_durable_state", LIFECYCLE_RUST)
        self.assertIn("call ap_trampoline_resources_lifecycle_invoke_map_action", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_map", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_map_recover", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_ledger_recover", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_map_rollback_recover", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_map_action',
            LIFECYCLE_RUST,
        )
        for api in (
            "fn ap_trampoline_resources_map(",
            "fn ap_trampoline_resources_map_recover(",
            "fn ap_trampoline_resources_ledger_recover(",
            "fn ap_trampoline_resources_map_rollback_recover(",
        ):
            self.assertIn(api, LIFECYCLE_RUST)

    def test_map_completion_revalidates_pair_then_runs_rust_page_and_ledger_audit(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_execute_map_operation", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_validate_space_pair_ledger", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_verify_map_completion_pages", DISPATCH)
        map_operation = LIFECYCLE_RUST.split(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_map_operation',
            1,
        )[1].split("/// Report whether the lifecycle dispatcher", 1)[0]
        self.assertIn("ap_trampoline_resources_lifecycle_validate_space_pair_ledger(", map_operation)
        self.assertIn("ap_trampoline_resources_lifecycle_verify_map_completion_pages(", map_operation)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_space_pair_ledger',
            LIFECYCLE_RUST,
        )
        self.assertIn("dispatch_space_pair_extent_gate_accepts_only_complete_aligned_disjoint_records", LIFECYCLE_RUST)
        self.assertIn("paging_space_validate_pair(space_info, space_context)", LIFECYCLE_RUST)
        self.assertIn("paging_space_validate_ledger(space_info, space_context)", LIFECYCLE_RUST)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_map_completion_pages", MAP_VERIFY)
        self.assertNotIn(".life_dispatch_map_verify_stack:", ASM)
        self.assertNotIn(".life_dispatch_map_verify_local:", ASM)
        self.assertNotIn(".life_dispatch_verify_ledger_page:", ASM)
        proof = LIFECYCLE_RUST.split("pub unsafe fn verify_map_completion_pages", 1)[1].split(
            "/// Check the exact ledger key for one map-completion page", 1
        )[0]
        for token in (
            "txn::STATE", "TXN_LEDGERED", "txn::STACK_MAPPED", "txn::STACK_LEDGERED",
            "txn::CPU_LOCAL_MAPPED", "txn::CPU_LOCAL_LEDGERED",
            "txn::STACK_VIRTUAL_BASE", "txn::CPU_LOCAL_VIRTUAL_BASE",
            "verify_mapping_ledger_page_from_rows", "invoke_map_verify_page",
            "DISPATCH_PAGE_OWNER_AP_STACK", "DISPATCH_PAGE_OWNER_AP_CPU_LOCAL",
        ):
            self.assertIn(token, proof)
        self.assertIn("map_completion_verifies_every_stack_and_cpu_local_page", LIFECYCLE_RUST)
        self.assertIn("map_completion_rejects_incomplete_journal_bad_virtual_extent_and_aliasing", LIFECYCLE_RUST)

    def test_apic_snapshot_requires_bsp_topology_and_known_flags(self):
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_dispatch_adapter", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        self.assertIn("DISPATCH_APIC_FLAGS_MASK", gate)
        self.assertIn("DISPATCH_APIC_FLAGS_REQUIRED", gate)
        self.assertIn("r32(apic_info + 16)", gate)
        self.assertIn("DISPATCH_CONTEXT_VALID_QUIESCED", gate)
        self.assertIn("DISPATCH_CONTEXT_RESERVED", gate)

    def test_launch_quiescence_proof_is_required_for_every_teardown_path(self):
        self.assertNotIn("call .life_dispatch_launch_proof", DISPATCH)
        for api in (
            "ap_trampoline_resources_lifecycle_retire_root",
            "ap_trampoline_resources_lifecycle_execute_unmap_page",
            "ap_trampoline_resources_lifecycle_finalize_root",
            "ap_trampoline_resources_lifecycle_release_operation",
        ):
            self.assertIn(api, LIFECYCLE_RUST)
        for body_name in (
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_retire_root',
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_unmap_page',
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_finalize_root',
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_release_operation',
        ):
            start = LIFECYCLE_RUST.index(body_name)
            body = LIFECYCLE_RUST[start:LIFECYCLE_RUST.find("\n    /// ", start + 8)]
            self.assertIn("invoke_launch_state_proof(lifecycle, adapter)", body)

    def test_unmap_page_target_derivation_is_owned_by_rust(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_execute_unmap_page", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_derive_unmap_page_target", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_derive_unmap_page_target',
            LIFECYCLE_RUST,
        )
        self.assertIn(
            "ap_trampoline_resources_lifecycle_derive_unmap_page_target(",
            LIFECYCLE_RUST.split(
                'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_unmap_page',
                1,
            )[1],
        )
        self.assertIn("unmap_page_target_derives_exact_stack_and_cpu_local_page_tuples", LIFECYCLE_RUST)
        self.assertIn("unmap_page_target_rejects_bad_owner_geometry_index_and_overflow", LIFECYCLE_RUST)

    def test_unmap_requires_exact_pte_and_rust_transition_classification(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_execute_unmap_page", DISPATCH)
        self.assertNotIn("call paging_space_unmap_page", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_verify_unmap_page_state", DISPATCH)
        operation = LIFECYCLE_RUST.split(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_unmap_page',
            1,
        )[1].split("/// Report whether the lifecycle dispatcher", 1)[0]
        self.assertIn("invoke_launch_state_proof(lifecycle, adapter)", operation)
        self.assertIn("verify_unmap_page_state(", operation)
        self.assertIn("paging_space_unmap_page(", operation)
        self.assertIn("classify_unmap_page_transition(", operation)
        for test_name in (
            "unmap_transition_outcome_maps_done_already_retry_and_fatal_to_callback_states",
            "unmap_transition_classifier_distinguishes_done_already_retry_and_fatal",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)
        for token in (
            "AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_DONE",
            "AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_ALREADY",
            "AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_RETRY",
            "AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_FATAL",
        ):
            self.assertIn(token, AP_INC)
        policy = LIFECYCLE_RUST.split("pub fn classify_unmap_page_transition", 1)[1].split(
            "/// Return exact ledger/PTE agreement", 1
        )[0]
        for token in (
            "DISPATCH_UNMAP_ACTION_DONE", "DISPATCH_UNMAP_ACTION_ALREADY",
            "DISPATCH_UNMAP_ACTION_RETRY", "DISPATCH_UNMAP_ACTION_FATAL",
            "before_state", "api_status", "after_state", "table_release_failures",
        ):
            self.assertIn(token, policy)
        self.assertIn("unmap_transition_classifier_distinguishes_done_already_retry_and_fatal", LIFECYCLE_RUST)

    def test_root_retirement_operation_and_inventory_revalidation_are_owned_by_rust(self):
        retire = DISPATCH[DISPATCH.index(".life_dispatch_retire:"):DISPATCH.index(".life_dispatch_unmap_local:")]
        self.assertEqual(retire.count("call ap_trampoline_resources_lifecycle_retire_root"), 1)
        self.assertNotIn("call paging_root_set_retire_inactive", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_verify_retiring_root_inventory", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_classify_root_retire_failure", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_retire_root',
            LIFECYCLE_RUST,
        )
        self.assertIn("invoke_launch_state_proof(lifecycle, adapter)", LIFECYCLE_RUST)
        self.assertIn("paging_root_set_retire_inactive(", LIFECYCLE_RUST)
        self.assertIn("verify_retiring_root_inventory(lifecycle, adapter)", LIFECYCLE_RUST)
        self.assertIn("retire_dispatch_outcome_preserves_done_already_retry_and_fatal_paths", LIFECYCLE_RUST)
        self.assertIn("root_retire_failure_classifier_retries_only_locked_state", LIFECYCLE_RUST)

    def test_finalization_teardown_and_status_policy_are_owned_by_rust(self):
        self.assertEqual(FINALIZE.count("call ap_trampoline_resources_lifecycle_finalize_root"), 1)
        self.assertNotIn("call paging_space_teardown_step", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_classify_teardown_status", DISPATCH)
        self.assertNotIn("call paging_root_set_finalize_retired", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_finalize_root',
            LIFECYCLE_RUST,
        )
        self.assertIn("paging_space_teardown_step(teardown_context)", LIFECYCLE_RUST)
        self.assertIn("classify_teardown_status(raw_status)", LIFECYCLE_RUST)
        self.assertIn("finalize_dispatch_outcome_accepts_only_destroyed_space_and_absent_root", LIFECYCLE_RUST)
        self.assertIn("teardown_status_classifier_maps_complete_retry_and_fatal_states", LIFECYCLE_RUST)

    def test_destroyed_space_release_gate_is_owned_by_rust(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_finalize_root", FINALIZE)
        self.assertIn("call ap_trampoline_resources_lifecycle_release_operation", RELEASE)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_verify_destroyed_space_state", DISPATCH)
        self.assertIn("pub unsafe fn verify_destroyed_space_state", LIFECYCLE_RUST)
        self.assertIn("destroyed_space_state_accepts_only_exact_terminal_record", LIFECYCLE_RUST)
        self.assertIn("verify_destroyed_space_state(space_info)", LIFECYCLE_RUST)

    def test_root_is_removed_from_inventory_before_any_data_page_release(self):
        self.assertLess(DISPATCH.index(".life_dispatch_finalize:"), DISPATCH.index(".life_dispatch_release_local:"))
        self.assertIn("call ap_trampoline_resources_lifecycle_finalize_root", FINALIZE)
        self.assertIn("call ap_trampoline_resources_lifecycle_release_operation", RELEASE)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_verify_root_absent_inventory", DISPATCH)
        self.assertNotIn("call paging_root_set_validate_locked", DISPATCH)
        self.assertNotIn(".life_dispatch_root_absent_scan:", FINALIZE)
        self.assertNotIn(".life_dispatch_release_root_scan:", RELEASE)
        self.assertIn("verify_root_absent_from_inventory(lifecycle, adapter)", LIFECYCLE_RUST)
        self.assertIn("root_absence_check_accepts_inventory_without_target_root", LIFECYCLE_RUST)
        self.assertIn("root_absence_check_rejects_bad_header_storage_and_descriptor_pointers", LIFECYCLE_RUST)

    def test_release_extent_derivation_and_mutation_are_owned_by_rust(self):
        release = DISPATCH[DISPATCH.index(".life_dispatch_release_local:"):DISPATCH.index(".life_dispatch_release_bad:")]
        self.assertIn("call ap_trampoline_resources_lifecycle_release_operation", release)
        self.assertNotIn("shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT", release)
        self.assertNotIn("call page_access_free_contains", DISPATCH)
        self.assertNotIn("call paging_root_set_validate_locked", DISPATCH)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_release_operation',
            LIFECYCLE_RUST,
        )
        self.assertIn("derive_dispatch_release_extent(", LIFECYCLE_RUST)
        self.assertIn("classify_release_extent(", LIFECYCLE_RUST)
        self.assertIn("release_dispatch_outcome_preserves_done_already_retry_and_fatal_paths", LIFECYCLE_RUST)
        self.assertIn("release_extent_derivation_accepts_exact_stack_and_cpu_local_records", LIFECYCLE_RUST)
        self.assertIn("release_extent_derivation_rejects_bad_owner_alignment_limits_and_overflow", LIFECYCLE_RUST)

    def test_release_reconciliation_precedence_is_owned_by_rust(self):
        release = DISPATCH[DISPATCH.index(".life_dispatch_release_local:"):DISPATCH.index(".life_dispatch_release_bad:")]
        self.assertIn("call ap_trampoline_resources_lifecycle_release_operation", release)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_classify_release_extent", DISPATCH)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_release_ap_owned_extent", DISPATCH)
        self.assertIn("fn release_extent_decision(owner_status, free_status, after_release)", LIFECYCLE_RUST)
        self.assertIn("fn release_dispatch_outcome(", LIFECYCLE_RUST)
        self.assertIn("release_extent_decision_preserves_pre_release_owner_precedence", LIFECYCLE_RUST)
        self.assertIn("release_extent_decision_preserves_post_release_free_precedence", LIFECYCLE_RUST)
        self.assertIn("release_dispatch_outcome_preserves_done_already_retry_and_fatal_paths", LIFECYCLE_RUST)
        self.assertIn("page_access_owner_contains(", LIFECYCLE_RUST)
        self.assertIn("page_access_free_contains(", LIFECYCLE_RUST)
        self.assertIn("je .life_dispatch_retry", RELEASE)
        self.assertIn("jmp .life_dispatch_fatal", RELEASE)
        self.assertIn("PAGE_ACCESS_ERROR_NOT_FREE", PAGE_ACCESS_INC)

    def test_cpu_local_extent_is_released_before_stack_extent(self):
        self.assertIn(".life_dispatch_release_local:", DISPATCH)
        self.assertIn(".life_dispatch_release_stack:", DISPATCH)
        self.assertLess(DISPATCH.index(".life_dispatch_release_local:"), DISPATCH.index(".life_dispatch_release_stack:"))
        self.assertIn("PAGE_OWNER_AP_CPU_LOCAL", RELEASE)
        self.assertIn("PAGE_OWNER_AP_STACK", DISPATCH)
        self.assertIn("Stack release is last", DISPATCH)


    def test_teardown_child_contexts_are_bound_to_the_same_address_space(self):
        checks = (
            "PAGING_SPACE_TEARDOWN_CONTEXT.space_info",
            "PAGING_SPACE_TEARDOWN_CONTEXT.space_context",
            "PAGING_SPACE_TEARDOWN_CONTEXT.unmap_context",
            "PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set",
            "PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info",
            "PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context",
            "PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical",
        )
        for field in checks:
            self.assertIn(field.split(".")[-1], LIFECYCLE_RUST)
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_dispatch_adapter", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for token in ("dispatch_teardown_context::SPACE_INFO", "dispatch_teardown_context::SPACE_CONTEXT",
                      "dispatch_finalize_context::ROOT_SET", "dispatch_finalize_context::ROOT_PHYSICAL",
                      "r64(finalize_context + dispatch_finalize_context::ROOT_PHYSICAL)"):
            self.assertIn(token, gate)

    def test_rollback_required_creation_is_admitted_only_for_clean_owned_state(self):
        journal = LIFECYCLE_RUST.split("pub unsafe fn validate_step_map_transaction", 1)[1].split(
            "/// Validate that the lifecycle still names the expected live/destroyed root", 1
        )[0]
        rollback = journal.split("if operation == LIFE_MAP && state == TXN_ROLLBACK_REQUIRED", 1)[1].split(
            "if operation == LIFE_MAP {", 1
        )[0]
        self.assertIn("TXN_ROLLBACK_REQUIRED", journal)
        for token in (
            "txn::PENDING_KIND", "txn::PENDING_VIRTUAL", "txn::PENDING_PHYSICAL",
            "txn::STACK_MAPPED", "txn::STACK_LEDGERED", "txn::CPU_LOCAL_MAPPED",
            "txn::CPU_LOCAL_LEDGERED", "txn::ERRORS + 4", "txn::RESERVED",
        ):
            self.assertIn(token, journal)
            self.assertIn(token, rollback)
        self.assertIn("stack_mapped != r64(transaction + txn::STACK_LEDGERED)", rollback)
        self.assertIn("local_mapped != r64(transaction + txn::CPU_LOCAL_LEDGERED)", rollback)
        self.assertIn("r32(transaction + txn::PENDING_KIND) != 0", rollback)
        self.assertIn("r32(transaction + txn::ERRORS + 4) == 0", rollback)
        routing = DISPATCH[DISPATCH.index(".life_dispatch_map:\n"):DISPATCH.index(".life_dispatch_map_invoke:")]
        self.assertIn("mov r10d, AP_TRAMPOLINE_MAP_MODE_ROLLBACK", routing)
        self.assertIn("call ap_trampoline_resources_map_rollback_recover", DISPATCH)
        result = DISPATCH[DISPATCH.index(".life_dispatch_map_result:"):DISPATCH.index(".life_dispatch_map_verify:")]
        self.assertIn("call ap_trampoline_resources_lifecycle_classify_map_transaction_result", DISPATCH)
        self.assertIn("TXN_PREPARED", LIFECYCLE_RUST)
        self.assertIn(".life_dispatch_retry_saved", result)



    def test_retiring_root_inventory_proof_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_verify_retiring_root_inventory", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_retiring_root_inventory", DISPATCH)
        self.assertNotIn(".life_dispatch_retiring_scan:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_retiring_root_inventory', LIFECYCLE_RUST)
        proof = LIFECYCLE_RUST.split("pub unsafe fn verify_retiring_root_inventory", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for token in (
            "DISPATCH_ROOT_SET_FLAGS_REQUIRED", "DISPATCH_ROOT_SET_MAX_ROOTS",
            "DISPATCH_ROOT_FLAGS_RETIRING", "DISPATCH_SPACE_FLAGS_RETIRING",
            "dispatch_root_set::ROOTS_POINTER", "dispatch_root_descriptor::PAGING_INFO",
            "dispatch_paging_info::ROOT_PHYSICAL", "exact_matches != 1",
        ):
            self.assertIn(token, proof)
        self.assertIn("retiring_root_inventory_requires_one_exact_descriptor_and_space_identity", LIFECYCLE_RUST)
        self.assertIn("retiring_root_inventory_rejects_mismatched_target_and_descriptor_flags", LIFECYCLE_RUST)

    def test_dispatcher_context_mode_is_checked_by_rust(self):
        self.assertIn("DISPATCH_CONTEXT_FLAGS", LIFECYCLE_RUST)
        self.assertIn("DISPATCH_CONTEXT_VALID_QUIESCED", LIFECYCLE_RUST)
        self.assertIn("DISPATCH_CONTEXT_RESERVED", LIFECYCLE_RUST)
        self.assertIn("lifecycle_dispatch_adapter_requires_creation_or_quiesced_context_mode", LIFECYCLE_RUST)

    def test_concrete_adapter_preflight_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_validate_dispatch_adapter", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_dispatch_adapter", DISPATCH)
        self.assertNotIn("LIFE_DISPATCH_REQUIRE_DISJOINT r12", DISPATCH)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_dispatch_adapter', LIFECYCLE_RUST)
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_dispatch_adapter", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for token in (
            "DISPATCH_ADAPTER_SIZE", "dispatch_adapter::LAUNCH_STATE_VALIDATE",
            "request::APIC_INFO", "DISPATCH_APIC_FLAGS_MASK",
            "DISPATCH_TEARDOWN_MAX_PAGES", "dispatch_finalize_context::RELEASE_ROOT_PAGE",
            "ranges_disjoint(adapter",
        ):
            self.assertIn(token, gate)

    def test_launch_proof_callback_invocation_is_owned_by_rust(self):
        self.assertIn("call ap_trampoline_resources_lifecycle_invoke_launch_state_proof", ASM)
        self.assertNotIn("call qword [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.launch_state_validate]", ASM)
        self.assertIn("core::mem::transmute(callback_address as usize)", LIFECYCLE_RUST)
        self.assertIn("dispatch_adapter::LAUNCH_COOKIE", LIFECYCLE_RUST)
        self.assertIn("launch_state_proof_invokes_the_exact_adapter_callback_and_arguments", LIFECYCLE_RUST)
        self.assertIn("launch_state_proof_rejects_missing_cookie_pointer_and_invalid_records", LIFECYCLE_RUST)

    def test_dispatcher_does_not_enable_ap_startup_or_cr3_activation(self):
        self.assertNotRegex(DISPATCH, r"\b(?:wrmsr|out|int|lidt|ltr)\b")
        self.assertNotIn("mov cr3", DISPATCH.lower())
        self.assertIn("call ap_trampoline_resources_lifecycle_invoke_launch_state_proof", DISPATCH)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_launch_state_proof', LIFECYCLE_RUST)


if __name__ == "__main__":
    unittest.main(verbosity=2)
