#!/usr/bin/env python3
"""Source-contract tests for the Rust AP lifecycle dispatcher.

These checks complement the Rust behavior tests and Python lifecycle model.
They verify the linked ABI/ownership boundary; they do not claim native
execution behavior, which remains covered by the repository's OVMF workflow.
"""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ASM_PATH = ROOT / "kernel/cpu/ap_trampoline_resources.asm"
ASM = ""
AP_INC = (ROOT / "include/ap_trampoline.inc").read_text()
TEARDOWN_INC = (ROOT / "include/paging_teardown.inc").read_text()
PAGE_ACCESS_INC = (ROOT / "include/page_access.inc").read_text()
LIFECYCLE_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_lifecycle_begin.rs").read_text()


def rust_function(name: str) -> str:
    start = LIFECYCLE_RUST.index(f'pub unsafe extern "sysv64" fn {name}(')
    end = LIFECYCLE_RUST.find("\n    /// ", start + 8)
    return LIFECYCLE_RUST[start:] if end < 0 else LIFECYCLE_RUST[start:end]


DISPATCH = rust_function("ap_trampoline_resources_lifecycle_dispatch")
STEP = rust_function("ap_trampoline_resources_lifecycle_step")
MAP_OPERATION = rust_function("ap_trampoline_resources_lifecycle_execute_map_operation")
UNMAP_OPERATION = rust_function("ap_trampoline_resources_lifecycle_execute_unmap_page")


class LifecycleDispatcherContracts(unittest.TestCase):
    def test_lifecycle_step_and_dispatcher_are_exported_by_rust(self) -> None:
        self.assertFalse(ASM_PATH.exists())
        self.assertFalse(ASM_PATH.exists())
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_step',
            LIFECYCLE_RUST,
        )
        self.assertNotIn("GLOBAL ap_trampoline_resources_lifecycle_step", ASM)
        self.assertNotIn("ap_trampoline_resources_lifecycle_step:", ASM)
        self.assertIn("pub unsafe fn lifecycle_step(", LIFECYCLE_RUST)
        self.assertIn("invoke_step_callback(", LIFECYCLE_RUST)
        self.assertIn("verify_step_journal(", LIFECYCLE_RUST)
        self.assertIn("advance(", LIFECYCLE_RUST)

        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_dispatch',
            LIFECYCLE_RUST,
        )
        self.assertNotIn("GLOBAL ap_trampoline_resources_lifecycle_dispatch", ASM)
        self.assertNotIn("ap_trampoline_resources_lifecycle_dispatch:", ASM)
        for arg in (
            "lifecycle: u64",
            "context: u64",
            "operation: u32",
            "page_index: u64",
            "adapter: u64",
        ):
            self.assertIn(arg, DISPATCH)

    def test_dispatcher_callback_abi_returns_eax_and_edx_as_two_words(self) -> None:
        self.assertIn("#[repr(C)]", LIFECYCLE_RUST)
        self.assertIn("pub struct ApLifecycleDispatchCallbackRegisters", LIFECYCLE_RUST)
        self.assertIn("pub outcome: u64", LIFECYCLE_RUST)
        self.assertIn("pub diagnostic: u64", LIFECYCLE_RUST)
        self.assertIn("callback_registers_from_packed(", DISPATCH)
        self.assertIn("callback_registers_from_simple_status(", DISPATCH)
        self.assertIn(
            "dispatcher_callback_abi_keeps_outcome_and_diagnostic_in_separate_register_words",
            LIFECYCLE_RUST,
        )
        self.assertIn(
            "dispatcher_simple_operation_results_preserve_retry_and_failure_diagnostics",
            LIFECYCLE_RUST,
        )

    def test_adapter_preflight_and_interrupt_gate_precede_operation_dispatch(self) -> None:
        self.assertIn("super::validate_dispatch_adapter(", DISPATCH)
        self.assertIn("ap_trampoline_resources_lifecycle_dispatch as usize as u64", DISPATCH)
        self.assertIn("ap_trampoline_resources_lifecycle_validate_interrupts_disabled()", DISPATCH)
        self.assertLess(
            DISPATCH.index("super::validate_dispatch_adapter("),
            DISPATCH.index("ap_trampoline_resources_lifecycle_validate_interrupts_disabled()"),
        )
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_dispatch_adapter", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for field in (
            "dispatch_adapter::RESOURCE_RECORD",
            "dispatch_adapter::REQUEST",
            "dispatch_adapter::MAP_TRANSACTION",
            "dispatch_adapter::SPACE_INFO",
            "dispatch_adapter::SPACE_CONTEXT",
            "dispatch_adapter::VALIDATE_CONTEXT",
            "dispatch_adapter::MAP_ADAPTER_CONTEXT",
            "dispatch_adapter::INITIALIZE_CONTEXT",
            "dispatch_adapter::UNMAP_CONTEXT",
            "dispatch_adapter::ROOT_SET",
            "dispatch_adapter::TEARDOWN_CONTEXT",
        ):
            self.assertIn(field, gate)
        self.assertIn("dispatch_adapter::FLAGS", gate)
        self.assertIn("DISPATCH_CONTEXT_VALID_QUIESCED", gate)
        self.assertIn("ranges_disjoint(adapter", gate)

    def test_dispatcher_routes_every_durable_lifecycle_phase(self) -> None:
        routes = (
            ("super::LIFE_ALLOCATE", "ap_trampoline_resources_lifecycle_invoke_allocate_action"),
            ("super::LIFE_MAP", "ap_trampoline_resources_lifecycle_execute_map_operation"),
            ("super::LIFE_BIND | super::LIFE_INITIALIZE", "ap_trampoline_resources_lifecycle_invoke_locked_resource_action"),
            ("super::LIFE_RETIRE_ROOT", "ap_trampoline_resources_lifecycle_retire_root"),
            ("super::LIFE_UNMAP_CPU_LOCAL | super::LIFE_UNMAP_STACK", "ap_trampoline_resources_lifecycle_execute_unmap_page"),
            ("super::LIFE_FINALIZE_ROOT", "ap_trampoline_resources_lifecycle_finalize_root"),
            ("super::LIFE_RELEASE_CPU_LOCAL", "super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL"),
            ("super::LIFE_RELEASE_STACK", "super::DISPATCH_PAGE_OWNER_AP_STACK"),
        )
        for phase, api in routes:
            self.assertIn(phase, DISPATCH)
            self.assertIn(api, DISPATCH)
        self.assertIn("super::CALLBACK_FATAL, super::STATUS_STATE", DISPATCH)

    def test_allocate_bind_and_initialize_keep_their_existing_low_level_apis(self) -> None:
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_allocate_action',
            LIFECYCLE_RUST,
        )
        self.assertIn("verify_allocated_resource_ownership(lifecycle, record)", LIFECYCLE_RUST)
        self.assertIn("classify_allocate_dispatch_result(", LIFECYCLE_RUST)
        self.assertIn(
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_locked_resource_action',
            LIFECYCLE_RUST,
        )
        self.assertIn("fn ap_trampoline_resources_allocate(", LIFECYCLE_RUST)
        self.assertIn("fn ap_trampoline_resources_bind(", LIFECYCLE_RUST)
        self.assertIn("fn ap_trampoline_resources_initialize(", LIFECYCLE_RUST)
        self.assertIn("dispatch_try_acquire_lock(lock_flag_address)", LIFECYCLE_RUST)
        self.assertIn("dispatch_release_lock(lock_flag_address)", LIFECYCLE_RUST)

    def test_map_path_selects_invokes_reclassifies_and_verifies_in_rust(self) -> None:
        self.assertIn("select_map_dispatch_action(state)", MAP_OPERATION)
        self.assertIn("ap_trampoline_resources_lifecycle_invoke_map_action(", MAP_OPERATION)
        self.assertIn("classify_map_transaction_result_state(after_state)", MAP_OPERATION)
        self.assertIn("ap_trampoline_resources_lifecycle_validate_space_pair_ledger(", MAP_OPERATION)
        self.assertIn("ap_trampoline_resources_lifecycle_verify_map_completion_pages(", MAP_OPERATION)
        self.assertIn("map_dispatch_action_routes_every_durable_state_to_one_entry_point", LIFECYCLE_RUST)
        self.assertIn("map_dispatch_callback_result_preserves_verify_uncertain_retry_and_fatal_outcomes", LIFECYCLE_RUST)

    def test_unmap_path_proves_quiescence_and_exact_page_transition_in_rust(self) -> None:
        for call in (
            "invoke_launch_state_proof(lifecycle, adapter)",
            "ap_trampoline_resources_lifecycle_derive_unmap_page_target(",
            "verify_unmap_page_state(",
            "paging_space_unmap_page(",
            "classify_unmap_page_transition(",
        ):
            self.assertIn(call, UNMAP_OPERATION)
        self.assertIn("unmap_transition_outcome_maps_done_already_retry_and_fatal_to_callback_states", LIFECYCLE_RUST)
        self.assertNotIn("call paging_space_unmap_page", ASM)
        self.assertNotIn("call ap_trampoline_resources_lifecycle_derive_unmap_page_target", ASM)

    def test_root_retirement_finalization_and_release_are_owned_by_rust(self) -> None:
        for api in (
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_retire_root',
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_finalize_root',
            'pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_release_operation',
        ):
            self.assertIn(api, LIFECYCLE_RUST)
        for name in (
            "retire_dispatch_outcome_preserves_done_already_retry_and_fatal_paths",
            "finalize_dispatch_outcome_accepts_only_destroyed_space_and_absent_root",
            "release_dispatch_outcome_preserves_done_already_retry_and_fatal_paths",
            "release_extent_decision_preserves_pre_release_owner_precedence",
            "release_extent_decision_preserves_post_release_free_precedence",
        ):
            self.assertIn(name, LIFECYCLE_RUST)
        self.assertIn("paging_root_set_retire_inactive(", LIFECYCLE_RUST)
        self.assertIn("paging_space_teardown_step(teardown_context)", LIFECYCLE_RUST)
        self.assertIn("verify_root_absent_from_inventory(lifecycle, adapter)", LIFECYCLE_RUST)
        self.assertIn("page_access_owner_contains(", LIFECYCLE_RUST)
        self.assertIn("page_access_free_contains(", LIFECYCLE_RUST)

    def test_dispatcher_does_not_enable_ap_startup_or_cr3_activation(self) -> None:
        self.assertNotRegex(DISPATCH, r"\b(?:wrmsr|out|int|lidt|ltr)\b")
        self.assertNotIn("mov cr3", DISPATCH.lower())
        self.assertIn("invoke_launch_state_proof(lifecycle, adapter)", LIFECYCLE_RUST)
        self.assertNotIn("mov cr3", ASM.lower())

    def test_context_and_teardown_abi_contracts_remain_fixed(self) -> None:
        self.assertIn("AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size != 112", AP_INC)
        self.assertRegex(AP_INC, r"\.teardown_context:\s+resq 1\s*; PAGING_SPACE_TEARDOWN_CONTEXT")
        self.assertNotIn(".finalize_context:      resq 1", AP_INC)
        self.assertIn("%if PAGING_SPACE_TEARDOWN_CONTEXT_size != 72", TEARDOWN_INC)
        self.assertIn("PAGING_SPACE_TEARDOWN_CONTEXT.space_info", AP_INC)
        self.assertIn("PAGING_SPACE_TEARDOWN_CONTEXT.space_context", AP_INC)
        self.assertIn("PAGING_SPACE_TEARDOWN_CONTEXT.unmap_context", AP_INC)
        self.assertIn("PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set", AP_INC)
        self.assertIn("PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical", AP_INC)
        self.assertIn("PAGE_ACCESS_ERROR_NOT_FREE", PAGE_ACCESS_INC)

if __name__ == "__main__":
    unittest.main(verbosity=2)
