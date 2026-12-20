#!/usr/bin/env python3
"""Reference and source-contract tests for the AP resource lifecycle coordinator."""
from __future__ import annotations

from pathlib import Path
import unittest

from ap_resource_lifecycle import (
    CONTEXT_AP_QUIESCED,
    CONTEXT_VALID,
    Environment,
    Lifecycle,
    Outcome,
    Phase,
    Status,
)

ROOT = Path(__file__).resolve().parents[1]
ABI = (ROOT / "include/ap_trampoline.inc").read_text()
ASM = (ROOT / "kernel/cpu/ap_trampoline_resources.asm").read_text()
LIFECYCLE_RUST = (ROOT / "kernel/rust/src/cpu/ap_resources_lifecycle_begin.rs").read_text()
MAKE = (ROOT / "Makefile").read_text()
DOC_PATH = ROOT / "docs/AP_RESOURCE_LIFECYCLE.md"


def make_lifecycle(stack_pages: int = 3, local_pages: int = 2) -> Lifecycle:
    status, lifecycle = Lifecycle.begin(
        apic_id=4,
        launch_generation=9,
        root_physical=0x9000,
        stack_pages=stack_pages,
        cpu_local_pages=local_pages,
    )
    assert status == Status.OK and lifecycle is not None
    return lifecycle


def normal_callback(env: Environment, calls: list[tuple[Phase, int]]):
    def callback(journal, operation: Phase, index: int):
        calls.append((operation, index))
        changed = env.apply(operation, index)
        return (Outcome.DONE if changed else Outcome.ALREADY), 0
    return callback


def make_ready(lifecycle: Lifecycle, calls=None) -> list[tuple[Phase, int]]:
    calls = [] if calls is None else calls
    callback = normal_callback(lifecycle.env, calls)
    for expected in (Phase.ALLOCATE, Phase.MAP, Phase.BIND, Phase.INITIALIZE):
        assert lifecycle.journal.state == expected
        assert lifecycle.step(context_flags=CONTEXT_VALID, callback=callback) == Status.OK
    assert lifecycle.journal.state == Phase.READY
    return calls


class LifecycleReferenceTests(unittest.TestCase):
    def test_complete_create_teardown_and_reverse_order(self):
        life = make_lifecycle(stack_pages=3, local_pages=2)
        calls: list[tuple[Phase, int]] = []
        make_ready(life, calls)
        self.assertEqual(life.journal.completed_mask, 0x0F)
        self.assertEqual(life.begin_teardown(context_flags=CONTEXT_VALID), Status.CONTEXT)
        self.assertEqual(
            life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED),
            Status.OK,
        )
        cb = normal_callback(life.env, calls)
        while life.journal.state not in (Phase.COMPLETE, Phase.FAILED):
            self.assertEqual(
                life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb),
                Status.OK,
            )
        self.assertEqual(life.journal.state, Phase.COMPLETE)
        self.assertEqual(life.journal.completed_mask, 0x3FF)
        self.assertEqual(life.journal.resource_state, "released")
        self.assertEqual(life.env.allocated, set())
        self.assertEqual(life.env.released, {"cpu_local", "stack"})

        teardown = calls[4:]
        self.assertEqual(teardown[0], (Phase.RETIRE_ROOT, 0))
        self.assertEqual(
            [i for op, i in teardown if op == Phase.UNMAP_CPU_LOCAL], [1, 0]
        )
        self.assertEqual(
            [i for op, i in teardown if op == Phase.UNMAP_STACK], [2, 1, 0]
        )
        op_sequence = [op for op, _ in teardown]
        self.assertLess(op_sequence.index(Phase.FINALIZE_ROOT), op_sequence.index(Phase.RELEASE_CPU_LOCAL))
        self.assertLess(op_sequence.index(Phase.RELEASE_CPU_LOCAL), op_sequence.index(Phase.RELEASE_STACK))

    def test_transient_retry_preserves_operation_cursor_and_generation(self):
        life = make_lifecycle()
        journal = life.journal
        original = (journal.state, journal.pending_index, journal.generation)
        calls = 0

        def callback(j, operation, index):
            nonlocal calls
            calls += 1
            if calls == 1:
                return Outcome.RETRY, 77
            life.env.apply(operation, index)
            return Outcome.DONE, 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.RETRY)
        self.assertEqual((journal.state, journal.pending_index, journal.generation), original)
        self.assertEqual((journal.last_status, journal.last_error), (Outcome.RETRY, 77))
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.OK)
        self.assertEqual(journal.state, Phase.MAP)
        self.assertEqual(calls, 2)

    def test_uncertain_side_effect_is_reconciled_as_already(self):
        life = make_lifecycle()
        calls = 0

        def callback(j, operation, index):
            nonlocal calls
            calls += 1
            if calls == 1:
                life.env.apply(operation, index)
                return Outcome.UNCERTAIN, 91
            changed = life.env.apply(operation, index)
            return (Outcome.DONE if changed else Outcome.ALREADY), 0

        generation = life.journal.generation
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.UNCERTAIN)
        self.assertEqual(life.journal.state, Phase.ALLOCATE)
        self.assertEqual(life.journal.generation, generation)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.OK)
        self.assertEqual(life.journal.state, Phase.MAP)
        self.assertEqual(calls, 2)

    def test_uncertain_unmap_retries_same_page_without_double_advance(self):
        life = make_lifecycle(stack_pages=1, local_pages=1)
        make_ready(life)
        self.assertEqual(life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED), Status.OK)
        cb = normal_callback(life.env, [])
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        self.assertEqual(life.journal.state, Phase.UNMAP_CPU_LOCAL)
        self.assertEqual(life.journal.pending_index, 0)
        calls = 0

        def callback(j, operation, index):
            nonlocal calls
            calls += 1
            if calls == 1:
                life.env.apply(operation, index)
                return Outcome.UNCERTAIN, 33
            return (Outcome.ALREADY if not life.env.apply(operation, index) else Outcome.DONE), 0

        before = life.journal.generation
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=callback), Status.UNCERTAIN)
        self.assertEqual(life.journal.pending_index, 0)
        self.assertEqual(life.journal.generation, before)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=callback), Status.OK)
        self.assertEqual(life.journal.state, Phase.UNMAP_STACK)
        self.assertEqual(calls, 2)

    def test_partial_mapping_retry_keeps_phase_until_full_ledger(self):
        life = make_lifecycle(stack_pages=2, local_pages=2)
        calls = 0

        def callback(journal, operation, index):
            nonlocal calls
            calls += 1
            if operation == Phase.ALLOCATE:
                life.env.apply(operation, index)
                return Outcome.DONE, 0
            if operation == Phase.MAP and calls == 2:
                life.env.guard_reserved = True
                life.env.mapped_pages.add(("stack", 0))
                life.env.ledger_pages.add(("stack", 0))
                return Outcome.RETRY, 41
            changed = life.env.apply(operation, index)
            return (Outcome.DONE if changed else Outcome.ALREADY), 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.OK)
        self.assertEqual(life.journal.state, Phase.MAP)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.RETRY)
        self.assertEqual(life.journal.state, Phase.MAP)
        self.assertEqual(life.journal.completed_mask, 0x01)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.OK)
        self.assertEqual(life.journal.state, Phase.BIND)
        expected = ({("stack", i) for i in range(2)}
                    | {("cpu_local", i) for i in range(2)})
        self.assertEqual(life.env.mapped_pages, expected)
        self.assertEqual(life.env.ledger_pages, expected)

    def test_guard_stays_reserved_until_root_finalization(self):
        life = make_lifecycle(stack_pages=1, local_pages=1)
        make_ready(life)
        self.assertTrue(life.env.guard_reserved)
        self.assertEqual(life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED), Status.OK)
        cb = normal_callback(life.env, [])
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        self.assertEqual(life.journal.state, Phase.UNMAP_CPU_LOCAL)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        self.assertEqual(life.journal.state, Phase.UNMAP_STACK)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        self.assertEqual(life.journal.state, Phase.FINALIZE_ROOT)
        self.assertTrue(life.env.guard_reserved)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        self.assertEqual(life.journal.state, Phase.RELEASE_CPU_LOCAL)
        self.assertFalse(life.env.guard_reserved)

    def test_pte_ledger_disagreement_is_not_repaired_during_unmap(self):
        life = make_lifecycle(stack_pages=1, local_pages=1)
        make_ready(life)
        self.assertEqual(life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED), Status.OK)
        cb = normal_callback(life.env, [])
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.OK)
        key = ("cpu_local", 0)
        life.env.mapped_pages.remove(key)
        self.assertIn(key, life.env.ledger_pages)
        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=cb), Status.FATAL)
        self.assertEqual(life.journal.state, Phase.FAILED)
        self.assertIn(key, life.env.ledger_pages)
        self.assertEqual(life.env.released, set())

    def test_callback_cannot_mutate_auxiliary_journal_field(self):
        life = make_lifecycle()

        def corrupt(journal, operation, index):
            journal.resource_state = "released"
            life.env.apply(operation, index)
            return Outcome.DONE, 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=corrupt), Status.FATAL)
        self.assertEqual(life.journal.state, Phase.FAILED)

    def test_release_before_root_finalization_fails_closed(self):
        life = make_lifecycle()
        make_ready(life)
        life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED)
        # Skip directly to a corrupted release phase.
        life.journal.state = Phase.RELEASE_CPU_LOCAL
        life.journal.pending_index = 0
        life.journal.completed_mask = 0xFF

        def callback(j, operation, index):
            try:
                life.env.apply(operation, index)
            except RuntimeError:
                return Outcome.FATAL, 5
            return Outcome.DONE, 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED, callback=callback), Status.FATAL)
        self.assertEqual(life.journal.state, Phase.FAILED)
        self.assertEqual(life.env.allocated, {"stack", "cpu_local"})

    def test_quiescence_must_be_proved_by_callback_not_only_context_bit(self):
        life = make_lifecycle()
        make_ready(life)
        life.env.ap_never_launched_or_quiesced = False
        self.assertEqual(
            life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED),
            Status.STATE,
        )
        self.assertEqual(life.journal.state, Phase.READY)

    def test_teardown_step_requires_quiesced_context_each_time(self):
        life = make_lifecycle()
        make_ready(life)
        life.begin_teardown(context_flags=CONTEXT_VALID | CONTEXT_AP_QUIESCED)
        cb = normal_callback(life.env, [])
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=cb), Status.CONTEXT)
        self.assertEqual(life.journal.state, Phase.RETIRE_ROOT)

    def test_callback_cannot_mutate_coordinator_journal(self):
        life = make_lifecycle()

        def corrupt(j, operation, index):
            j.pending_index += 1
            return Outcome.DONE, 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=corrupt), Status.FATAL)
        self.assertEqual(life.journal.state, Phase.FAILED)

    def test_done_without_postcondition_is_fatal(self):
        life = make_lifecycle()
        self.assertEqual(
            life.step(context_flags=CONTEXT_VALID, callback=lambda *_: (Outcome.DONE, 0)),
            Status.FATAL,
        )
        self.assertEqual(life.journal.state, Phase.FAILED)

    def test_bitmap_mismatch_blocks_callback(self):
        life = make_lifecycle()
        life.journal.completed_mask = 1
        called = False

        def callback(*_):
            nonlocal called
            called = True
            return Outcome.DONE, 0

        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=callback), Status.STATE)
        self.assertFalse(called)

    def test_invalid_resource_counts_and_active_root_are_rejected(self):
        for count in (0, 17):
            status, life = Lifecycle.begin(
                apic_id=1, launch_generation=1, root_physical=0x1000,
                stack_pages=count, cpu_local_pages=1,
            )
            self.assertEqual(status, Status.INVALID)
            self.assertIsNone(life)
        status, life = Lifecycle.begin(
            apic_id=1, launch_generation=1, root_physical=0x1000,
            stack_pages=1, cpu_local_pages=1, inactive=False,
        )
        self.assertEqual(status, Status.STATE)
        self.assertIsNone(life)

    def test_callback_fatal_outcome_is_terminal(self):
        life = make_lifecycle()
        self.assertEqual(
            life.step(context_flags=CONTEXT_VALID, callback=lambda *_: (Outcome.FATAL, 14)),
            Status.FATAL,
        )
        self.assertEqual(life.step(context_flags=CONTEXT_VALID, callback=lambda *_: (Outcome.DONE, 0)), Status.STATE)


class LifecycleSourceContractTests(unittest.TestCase):
    def test_fixed_abi_sizes_and_release_state(self):
        self.assertIn("AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size != 128", ABI)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size != 24", ABI)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATE_RELEASED", ABI)

    def test_all_coordinator_entry_points_are_exported(self):
        for symbol in (
            "ap_trampoline_resources_lifecycle_step",
        ):
            self.assertIn(f"GLOBAL {symbol}", ASM)
            self.assertIn(f"{symbol}:", ASM)









    def test_lifecycle_success_postconditions_are_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_verify_step_success_postconditions", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_step_success_postconditions", ASM)
        self.assertNotIn(".life_step_post_map_empty:", ASM)
        self.assertNotIn(".life_step_check_map:", ASM)
        self.assertNotIn(".life_step_check_retire:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_success_postconditions', LIFECYCLE_RUST)
        post = LIFECYCLE_RUST.split("pub unsafe fn verify_step_success_postconditions", 1)[1].split(
            "/// Verify callback-side object identity", 1
        )[0]
        for token in (
            "TXN_EMPTY", "TXN_LEDGERED", "record::ALLOCATOR_GENERATION",
            "record::STACK_BASE", "record::CPU_LOCAL_BASE",
            "txn::STACK_MAPPED", "txn::STACK_LEDGERED",
            "txn::CPU_LOCAL_MAPPED", "txn::CPU_LOCAL_LEDGERED",
            "SPACE_FLAG_RETIRING", "SPACE_FLAG_DESTROYED",
            "SPACE_TABLE_RELEASE_FAILURES",
        ):
            self.assertIn(token, post)
        self.assertIn("lifecycle_success_postconditions_cover_allocate_map_bind_init_and_teardown", LIFECYCLE_RUST)
        self.assertIn("lifecycle_success_postconditions_require_retiring_and_finalized_roots", LIFECYCLE_RUST)

    def test_lifecycle_post_callback_identity_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_verify_step_post_identity", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_step_post_identity", ASM)
        self.assertIn("life::REQUEST", post)
        self.assertIn("SPACE_ROOT_PHYSICAL", post)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_post_identity', LIFECYCLE_RUST)
        post = LIFECYCLE_RUST.split("pub unsafe fn verify_step_post_identity", 1)[1].split(
            "/// Apply the coordinator policy", 1
        )[0]
        for token in (
            "life::RESOURCE_RECORD", "life::REQUEST", "life::MAP_TRANSACTION",
            "record::LAUNCH_GENERATION", "request::LAUNCH_GENERATION",
            "record::APIC_ID", "SPACE_FLAG_DESTROYED",
            "SPACE_MAPPING_COUNT", "SPACE_TABLE_RELEASE_FAILURES",
            "LIFE_FINALIZE_ROOT",
        ):
            self.assertIn(token, post)
        self.assertIn("lifecycle_post_callback_identity_accepts_live_and_destroyed_root_states", LIFECYCLE_RUST)
        self.assertIn("lifecycle_post_callback_identity_rejects_pointer_launch_apic_and_root_mutation", LIFECYCLE_RUST)

    def test_lifecycle_journal_snapshot_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_capture_step_journal", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_capture_step_journal", ASM)
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_verify_step_journal", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_step_journal", ASM)
        self.assertNotIn("mov [rsp + 80], eax", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_capture_step_journal', LIFECYCLE_RUST)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_journal', LIFECYCLE_RUST)
        capture = LIFECYCLE_RUST.split("pub unsafe fn capture_step_journal", 1)[1].split(
            "/// Verify callback-side immutability", 1
        )[0]
        verify = LIFECYCLE_RUST.split("pub unsafe fn verify_step_journal", 1)[1].split(
            "/// Apply the coordinator policy", 1
        )[0]
        for field in (
            "life::COMPLETED_MASK", "life::FLAGS", "life::APIC_ID",
            "life::LAUNCH_GENERATION", "life::ROOT_PHYSICAL",
            "life::STACK_PAGE_COUNT", "life::CPU_LOCAL_PAGE_COUNT",
            "life::CPU_LOCAL_UNMAP_INDEX", "life::STACK_UNMAP_INDEX",
            "life::LAST_STATUS", "life::LAST_ERROR",
        ):
            self.assertIn(field, capture)
            self.assertIn(field, verify)
        self.assertIn("lifecycle_journal_snapshot_captures_exact_fields_and_detects_mutation", LIFECYCLE_RUST)
        self.assertIn("lifecycle_journal_snapshot_rejects_overlap_misalignment_and_overflow", LIFECYCLE_RUST)

    def test_callback_result_policy_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_apply_callback_result", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_apply_callback_result", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_apply_callback_result', LIFECYCLE_RUST)
        policy = LIFECYCLE_RUST.split("pub unsafe fn apply_callback_result", 1)[1].split(
            "/// Advance one successful lifecycle callback", 1
        )[0]
        for token in (
            "CALLBACK_DONE", "CALLBACK_ALREADY", "CALLBACK_RETRY",
            "CALLBACK_UNCERTAIN", "CALLBACK_FATAL",
            "STATUS_RETRY", "STATUS_UNCERTAIN", "STATUS_FATAL",
            "life::LAST_STATUS", "life::LAST_ERROR", "LIFE_FAILED",
        ):
            self.assertIn(token, policy)
        self.assertIn("callback_result_policy_preserves_success_retry_uncertain_and_fatal_states", LIFECYCLE_RUST)
        self.assertIn("callback_success_with_error_is_fatal_and_bad_record_is_rejected", LIFECYCLE_RUST)

    def test_lifecycle_space_cursor_gate_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_validate_space_cursor", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_space_cursor", ASM)
        self.assertNotIn(".life_step_expect_destroyed_space:", ASM)
        self.assertNotIn(".life_step_check_local_index:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_space_cursor', LIFECYCLE_RUST)
        gate = LIFECYCLE_RUST.split("pub unsafe fn validate_step_space_cursor", 1)[1].split(
            "/// Advance one successful lifecycle callback", 1
        )[0]
        for token in (
            "SPACE_FLAG_DESTROYED", "SPACE_MAPPING_COUNT", "SPACE_TABLE_RELEASE_FAILURES",
            "life::CPU_LOCAL_UNMAP_INDEX", "life::STACK_UNMAP_INDEX",
            "record::APIC_ID", "LIFE_RELEASE_CPU_LOCAL",
        ):
            self.assertIn(token, gate)
        self.assertIn("lifecycle_space_cursor_gate_checks_live_root_and_reverse_unmap_indices", LIFECYCLE_RUST)
        self.assertIn("lifecycle_space_cursor_gate_rejects_destroyed_root_and_wrong_unmap_cursor", LIFECYCLE_RUST)

    def test_lifecycle_map_journal_gate_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_validate_map_transaction", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_map_transaction", ASM)
        self.assertNotIn(".life_step_check_empty_map_journal:", ASM)
        self.assertNotIn(".life_step_check_rollback_map_journal:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_map_transaction', LIFECYCLE_RUST)
        journal = LIFECYCLE_RUST.split("pub unsafe fn validate_step_map_transaction", 1)[1].split(
            "/// Advance one successful lifecycle callback", 1
        )[0]
        for token in (
            "TXN_ROLLBACK_REQUIRED", "TXN_LEDGERED", "TXN_PENDING_CPU_LOCAL",
            "txn::STACK_MAPPED", "txn::STACK_LEDGERED",
            "txn::CPU_LOCAL_MAPPED", "txn::CPU_LOCAL_LEDGERED",
            "txn::PENDING_VIRTUAL", "txn::PENDING_PHYSICAL",
            "txn::ERRORS + 4", "life::LAUNCH_GENERATION",
        ):
            self.assertIn(token, journal)
        self.assertIn("lifecycle_map_journal_gate_accepts_empty_partial_rollback_and_ledgered_states", LIFECYCLE_RUST)
        self.assertIn("lifecycle_map_journal_gate_rejects_extent_identity_and_pointer_corruption", LIFECYCLE_RUST)

    def test_lifecycle_step_entry_gate_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_validate_step", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_validate_step", ASM)
        self.assertNotIn(".life_step_context_valid:", ASM)
        self.assertNotIn(".life_step_teardown_mask:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_step', LIFECYCLE_RUST)
        entry = LIFECYCLE_RUST.split("pub unsafe fn validate_step_entry", 1)[1].split(
            "/// Advance one successful lifecycle callback", 1
        )[0]
        for token in (
            "CONTEXT_VALID_QUIESCED", "CONTEXT_STEP_CALLBACK", "CONTEXT_COOKIE",
            "life::COMPLETED_MASK", "life::PENDING_OPERATION", "u64::MAX - 31",
            "LIFE_UNMAP_CPU_LOCAL", "LIFE_RELEASE_STACK",
        ):
            self.assertIn(token, entry)
        for test_name in (
            "lifecycle_step_entry_accepts_exact_creation_and_teardown_phases",
            "lifecycle_step_entry_rejects_context_mask_pending_and_generation_corruption",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)

    def test_phase_advancement_is_owned_by_rust(self):
        self.assertIn("EXTERN ap_trampoline_resources_lifecycle_advance", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_advance", ASM)
        self.assertNotIn(".life_step_to_map:", ASM)
        self.assertNotIn(".life_step_to_complete:", ASM)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_advance', LIFECYCLE_RUST)
        for test_name in (
            "advance_moves_creation_phases_and_commits_completion_bits",
            "advance_teardown_walks_page_indices_in_reverse_and_releases_last",
            "advance_rejects_phase_mask_index_and_generation_corruption",
        ):
            self.assertIn(test_name, LIFECYCLE_RUST)

    def test_operation_sequence_and_exact_page_index_validation(self):
        for token in (
            "AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_MAP",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_BIND",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL",
            "AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK",
        ):
            self.assertIn(token, ABI)
            self.assertIn(token, ASM)
        for token in (
            "life::CPU_LOCAL_UNMAP_INDEX", "life::STACK_UNMAP_INDEX",
            "SPACE_FLAG_DESTROYED", "RECORD_RELEASED",
        ):
            self.assertIn(token, LIFECYCLE_RUST)

    def test_callback_retry_and_journal_immutability_contract(self):
        self.assertIn("AP_TRAMPOLINE_LIFECYCLE_CALLBACK_RETRY", ABI)
        self.assertIn("AP_TRAMPOLINE_LIFECYCLE_CALLBACK_UNCERTAIN", ABI)
        self.assertIn("AP_TRAMPOLINE_LIFECYCLE_CALLBACK_ALREADY", ABI)
        self.assertIn(".life_step_callback_retry", ASM)
        self.assertIn(".life_step_callback_uncertain", ASM)
        self.assertIn(".life_step_callback_fatal", ASM)
        self.assertIn("life::COMPLETED_MASK", LIFECYCLE_RUST)
        self.assertIn("life::PENDING_OPERATION", LIFECYCLE_RUST)
        self.assertIn("verify_step_journal", LIFECYCLE_RUST)

    def test_teardown_requires_quiescence_and_root_finalization(self):
        self.assertIn("CONTEXT_VALID_QUIESCED", LIFECYCLE_RUST)
        self.assertIn("LIFE_FLAG_TEARDOWN", LIFECYCLE_RUST)
        self.assertIn("paging_root_set_finalize_retired", DOC_PATH.read_text() if DOC_PATH.exists() else "")
        self.assertIn("RETIRE_ROOT", ABI)
        self.assertIn("RELEASE_CPU_LOCAL", ABI)
        self.assertIn("SPACE_FLAG_TLB_FLUSH_REQUIRED", LIFECYCLE_RUST)

    def test_partial_mapping_journal_bounds_and_postmap_completion_gate(self):
        self.assertIn("AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count", ASM)
        self.assertIn("AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count", ASM)
        self.assertIn("AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count", ASM)
        self.assertIn("AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind", ASM)
        self.assertIn("TXN_PENDING_CPU_LOCAL", LIFECYCLE_RUST)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED", ASM)

    def test_callback_context_reserved_is_immutable(self):
        self.assertIn("[rsp + 152], eax", ASM)
        self.assertIn("call ap_trampoline_resources_lifecycle_verify_step_context_snapshot", ASM)
        self.assertIn("CONTEXT_RESERVED", LIFECYCLE_RUST)
        self.assertIn('pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_context_snapshot', LIFECYCLE_RUST)
        self.assertIn("callback_context_snapshot_accepts_exact_context_and_rejects_each_mutation", LIFECYCLE_RUST)

    def test_callback_adapter_boundary_is_documented(self):
        documentation = DOC_PATH.read_text() if DOC_PATH.exists() else ""
        self.assertIn("AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER", documentation)
        self.assertIn("ap_trampoline_resources_lifecycle_dispatch", documentation)
        self.assertIn("PAGING_SPACE_TEARDOWN_CONTEXT", documentation)
        self.assertIn("not a live-AP hot-", documentation)
        self.assertIn("The dispatcher uses an explicit 112-byte", documentation)
        self.assertIn("routes EMPTY/PREPARED, mapping recovery, ledger recovery, and rollback-required", documentation)
        self.assertNotIn("not a default concrete callback dispatcher", documentation)

    def test_new_test_is_wired_once(self):
        self.assertEqual(MAKE.count("tools/test_ap_resource_lifecycle.py"), 2)
        memory = MAKE.split("check-memory:", 1)[1].split("\ndoctor:", 1)[0]
        self.assertEqual(memory.count("tools/test_ap_resource_lifecycle.py"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
