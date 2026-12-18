#!/usr/bin/env python3
"""Source-level regression tests for the kernel's pre-validation safety contract."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel" / "entry.asm").read_text(encoding="utf-8")
DESCRIPTORS = (ROOT / "kernel" / "arch" / "x86_64" / "descriptors.asm").read_text(encoding="utf-8")
TRANSITION_ABI = (ROOT / "include" / "transition_state.inc").read_text(encoding="utf-8")
ELF64_ABI = (ROOT / "include" / "elf64.inc").read_text(encoding="utf-8")
ELF64_ASM = (ROOT / "kernel" / "elf64.asm").read_text(encoding="utf-8")
SERIAL = (ROOT / "kernel" / "arch" / "x86_64" / "serial.asm").read_text(encoding="utf-8")
DIRECT_MAP = (ROOT / "kernel" / "mm" / "direct_map.asm").read_text(encoding="utf-8")
ALLOCATOR = (ROOT / "kernel" / "mm" / "page_allocator.asm").read_text(encoding="utf-8")
PAGING_COMMIT = (ROOT / "kernel" / "mm" / "paging_commit.asm").read_text(encoding="utf-8")
PAGING_FULL_COMMIT = (ROOT / "kernel" / "mm" / "paging_commit_full.asm").read_text(encoding="utf-8")
LAPIC_OWNERSHIP = (ROOT / "kernel" / "bus" / "lapic_ownership.asm").read_text(encoding="utf-8")


class KernelStartupContractTests(unittest.TestCase):
    def test_entry_disables_interrupts_and_clears_direction_flag_first(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        instructions = [line.strip().lower() for line in entry.splitlines() if line.strip() and not line.lstrip().startswith(";")]
        self.assertEqual(instructions[:2], ["cli", "cld"])

    def test_retained_process_root_builds_supervisor_maps_without_activation(self) -> None:
        helper = SOURCE.split("kernel_elf64_build_process_kernel_mappings:", 1)[1].split(
            "section .rdata", 1
        )[0]
        for symbol in (
            "call address_space_build_inactive",
            "call address_space_build_verify_boot_mappings",
            "call address_space_build_verify_direct_mappings",
            "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE",
            "BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE",
        ):
            with self.subTest(symbol=symbol):
                self.assertIn(symbol, helper)
        self.assertIn("ELF64_PROCESS_STATE_FLAG_NOT_ACTIVATION_READY", ELF64_ABI)
        self.assertIn("ELF64_PROCESS_STATE_FLAG_KERNEL_MAPPINGS_VALID", ELF64_ABI)
        self.assertIn("global kernel_elf64_build_process_kernel_mappings", SOURCE)
        self.assertNotIn("call address_space_build_seal", helper)
        self.assertNotRegex(helper, r"\bmov\s+cr3\s*,")
        self.assertIn("PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED", helper)

    def test_elf64_backing_verification_zero_extends_32_bit_segment_index(self) -> None:
        verify = ELF64_ASM.split(".pmap_verify_segment:", 1)[1].split(
            ".pmap_verify_no_user:", 1
        )[0]
        self.assertRegex(
            verify,
            r"mov eax, \[rsp \+ 24\]\s+imul rdx, rax, ELF64_BACKING_SEGMENT_size",
        )
        self.assertNotIn("imul rdx, qword [rsp + 24]", verify)

    def test_private_stack_is_aligned_before_first_call(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        self.assertRegex(entry, r"lea\s+rsp,\s*\[rel\s+kernel_stack_top\]")
        self.assertRegex(entry, r"and\s+rsp,\s*-16")
        self.assertLess(entry.index("and rsp, -16"), entry.index("call "))

    def test_bss_is_cleared_before_any_external_routine(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        clear_end = entry.index("rep stosb")
        first_call = entry.index("call ")
        self.assertLess(clear_end, first_call)
        self.assertIn("__bss_start", entry[:clear_end])
        self.assertIn("__bss_end", entry[:clear_end])

    def test_bss_alignment_uses_noninitializing_nasm_directives(self) -> None:
        for name, source in (("kernel entry", SOURCE), ("descriptor tables", DESCRIPTORS)):
            with self.subTest(name=name):
                self.assertIn("section .bss", source)
                bss = source.split("section .bss", 1)[1]
                self.assertIsNone(re.search(r"(?m)^\s*align(?:\s|$)", bss))
                self.assertRegex(bss, r"(?m)^\s*alignb\s+\d+")

    def test_resolver_diagnostic_records_requested_and_covering_descriptors(self) -> None:
        paging = (ROOT / "kernel" / "mm" / "paging.asm").read_text(encoding="utf-8")
        for token in (
            "paging_uefi_resolver_diag_stage",
            "paging_uefi_resolver_diag_page",
            "paging_uefi_resolver_diag_cover_found",
            "paging_uefi_resolver_diag_cover_type",
            "paging_uefi_resolver_diag_cover_attributes",
        ):
            self.assertIn(token, paging)
        self.assertIn("arch_serial_write_hex64", SOURCE)
        self.assertIn('db "0123456789ABCDEF"', SERIAL)
        self.assertIn("resb 19", SERIAL)

    def test_direct_map_cache_gate_exposes_failure_stage_and_nested_status(self) -> None:
        for token in (
            "direct_map_cache_failure_stage",
            "direct_map_cache_inner_error",
            ".cache_plan_address_ok:",
            ".cache_range_wb_ok:",
        ):
            self.assertIn(token, DIRECT_MAP)
        self.assertIn("serial_direct_map_cache_failure_stage", SOURCE)
        self.assertIn("serial_direct_map_cache_inner_error", SOURCE)

    def test_cache_policy_failures_report_capture_or_range_validation_status(self) -> None:
        for token in (
            ".direct_map_cache_capture_unavailable:",
            ".direct_map_cache_validate_unavailable:",
            "serial_direct_map_cache_capture_failed",
            "serial_direct_map_cache_validate_failed",
            "direct_map_cache_capture_status",
            "call cache_policy_capture",
            "call direct_map_validate_cache",
        ):
            self.assertIn(token, SOURCE)

    def test_boot_map_descriptor_failure_reports_overlapping_uefi_descriptor(self) -> None:
        for token in (
            "boot_map_descriptor_diag_requested_type",
            "boot_map_descriptor_diag_overlap_count",
            "boot_map_descriptor_diag_type",
            "boot_map_descriptor_diag_base",
            "boot_map_descriptor_diag_length",
            "boot_map_descriptor_diag_flags",
        ):
            self.assertIn(token, (ROOT / "kernel" / "mm" / "boot_map.asm").read_text(encoding="utf-8"))
        for token in (
            "serial_boot_map_descriptor_requested_type",
            "serial_boot_map_descriptor_overlap_count",
            "serial_boot_map_descriptor_candidate_type",
            "serial_boot_map_descriptor_candidate_base",
            "serial_boot_map_descriptor_candidate_length",
            "serial_boot_map_descriptor_candidate_flags",
        ):
            self.assertIn(token, SOURCE)

    def test_boot_map_normalizer_and_table_estimator_failure_stages_are_distinct(self) -> None:
        source = SOURCE
        for token in (
            "boot_map_plan_helper_status",
            "boot_map_plan_pages_diag",
            "boot_map_plan_ranges_diag",
            "boot_map_plan_tables_diag",
            "serial_boot_map_helper_status",
            "serial_boot_map_pages",
            "serial_boot_map_ranges",
            "serial_boot_map_table_pages",
        ):
            self.assertIn(token, source)

    def test_boot_map_plan_reports_descriptor_failure_stage(self) -> None:
        self.assertIn("boot_map_plan_failure_stage", SOURCE)
        self.assertIn("serial_boot_map_plan_stage", SOURCE)
        self.assertIn("boot_map_plan_failure_stage", (ROOT / "kernel" / "mm" / "boot_map.asm").read_text(encoding="utf-8"))

    def test_smp_and_boot_map_admission_failures_report_numeric_status(self) -> None:
        for token in (
            "paging_smp_init_failure_stage",
            "paging_smp_init_failure_status",
            "serial_paging_smp_init_failed",
            "serial_paging_smp_init_stage",
            "boot_map_plan_status",
            "serial_boot_map_plan_status",
        ):
            self.assertIn(token, SOURCE + (ROOT / "kernel" / "mm" / "paging_smp.asm").read_text(encoding="utf-8"))

    def test_startup_reports_progress_before_later_planning_gates(self) -> None:
        for token in (
            "serial_direct_map_plan_start",
            "serial_direct_map_cache_verify_start",
            "serial_acpi_discovery_start",
            "serial_paging_root_inventory_init_start",
        ):
            self.assertIn(token, SOURCE)

    def test_uefi_paging_resolver_failure_is_reported_by_category(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        for token in (
            "PAGING_ERROR_RESOLVER",
            "PAGING_ERROR_NOT_PRESENT",
            "PAGING_ERROR_RESERVED",
            ".paging_resolver_translation_mismatch:",
            ".paging_resolver_not_present:",
            ".paging_resolver_user_mapped:",
            "serial_paging_resolver_table_denied",
            "serial_paging_resolver_walk_not_present",
            "serial_paging_resolver_translation_mismatch",
        ):
            self.assertIn(token, entry if token.startswith(".") or token.startswith("PAGING_") else SOURCE)
        self.assertIn("PAGING_INFO.last_error", entry)
        self.assertIn("test eax, PAGING_RESULT_USER", entry)

    def test_boot_information_is_validated_before_firmware_pointer_reads(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        validation = entry.index("cmp dword [r12 + BI_VERSION]")
        acpi_pointer = entry.index("mov rdi, [r12 + BI_ACPI_RSDP]")
        memory_map_pointer = entry.index("mov rdx, [r12 + BI_MEMORY_MAP]")
        self.assertLess(validation, acpi_pointer)
        self.assertLess(validation, memory_map_pointer)

    def test_framebuffer_is_fully_validated_before_first_clear_write(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        clear = entry.index("rep stosd")
        for check in ("BI_FRAMEBUFFER_BASE", "BI_FRAMEBUFFER_WIDTH", "BI_FRAMEBUFFER_HEIGHT",
                      "BI_FRAMEBUFFER_STRIDE", "BI_FRAMEBUFFER_SIZE", "BI_FRAMEBUFFER_PIXEL_FORMAT"):
            self.assertIn(check, entry[:clear])

    def test_allocator_runtime_smoke_runs_after_allocator_init_before_page_access(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        init = entry.index("call page_allocator_init")
        smoke = entry.index("call page_allocator_runtime_smoke")
        access = entry.index("call page_access_init")
        self.assertLess(init, smoke)
        self.assertLess(smoke, access)
        self.assertLess(entry.index("call paging_smp_init"), smoke)
        self.assertIn("serial_page_allocator_runtime_smoke_ready", entry[smoke:access])
        self.assertIn("serial_page_allocator_runtime_smoke_failed", entry[smoke:access])

    def test_allocator_runtime_smoke_exercises_aligned_allocate_owner_rejection_and_release(self) -> None:
        smoke = ALLOCATOR.split("page_allocator_runtime_smoke:", 1)[1].split(".smoke_check_original_state:", 1)[0]
        self.assertIn("call paging_global_lock_try_acquire", smoke)
        self.assertIn("call page_allocator_allocate", smoke)
        self.assertIn("mov edx, 3", smoke)  # malformed alignment is rejected first
        self.assertIn("mov edx, 512", smoke)  # two-page request aligned to 2 MiB
        self.assertIn("mov ecx, PAGE_OWNER_DRIVER", smoke)
        self.assertIn("PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH", smoke)
        self.assertIn("mov ecx, PAGE_OWNER_GENERIC", smoke)
        self.assertGreaterEqual(smoke.count("call page_allocator_release"), 3)
        self.assertIn("call paging_global_lock_release", smoke)
        self.assertIn("SMOKE_LOCAL_GENERATION", smoke)
        self.assertIn("SMOKE_LOCAL_FREE_COUNT", smoke)
        self.assertIn("SMOKE_LOCAL_OWNER_COUNT", smoke)

    def test_allocator_runtime_smoke_assertion_helpers_account_for_call_frame(self) -> None:
        helpers = ALLOCATOR.split(".smoke_check_original_state:", 1)[1].split(".smoke_state_bad:", 1)[0]
        self.assertIn("[rsp + SMOKE_LOCAL_FREE_PAGES + 8]", helpers)
        self.assertIn("[rsp + SMOKE_LOCAL_OUTPUT + 8]", helpers)
        self.assertIn("[rsp + SMOKE_LOCAL_OUTPUT + 8]", helpers)

    def test_pre_handoff_startup_does_not_enable_interrupts_or_modify_paging_state(self) -> None:
        forbidden = (
            r"\bsti\b", r"\bmov\s+cr[034]\s*,", r"\bmov\s+cr[034],",
            r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b",
        )
        # APIC timer register writes and STI are intentionally allowed only
        # after the sealed kernel root has been activated in kernel_idle.
        pre_handoff = SOURCE.split("kernel_entry:", 1)[1].split("kernel_idle:", 1)[0]
        code = "\n".join(line.split(";", 1)[0] for line in pre_handoff.splitlines())
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code, flags=re.IGNORECASE))

    def test_acpi_and_madt_are_ready_before_smp_initialization(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        self.assertLess(entry.index("call memory_map_plan_usable"), entry.index("call acpi_discover"))
        self.assertLess(entry.index("call acpi_discover"), entry.index("call madt_parse"))
        self.assertLess(entry.index("call madt_parse"), entry.index("call paging_smp_init"))
        self.assertEqual(entry.count("call acpi_discover"), 1)
        self.assertEqual(entry.count("call madt_parse"), 1)

    def test_bsp_apic_preflight_is_nonfatal_and_follows_smp_init(self) -> None:
        entry = SOURCE.split("kernel_entry:", 1)[1]
        self.assertLess(entry.index("call paging_smp_init"), entry.index("call apic_probe_bsp"))
        self.assertIn(".apic_probe_unavailable:", entry)
        self.assertLess(entry.index("call apic_probe_bsp"), entry.index("call lapic_validate_resource_ownership"))
        self.assertLess(entry.index("call lapic_validate_resource_ownership"), entry.index("call mmio_registry_init"))
        self.assertLess(entry.index("call mmio_registry_init"), entry.index("call mmio_registry_claim"))
        self.assertLess(entry.index("call mmio_registry_claim"), entry.index("mov edi, 2", entry.index("call mmio_registry_claim")))
        self.assertIn("lapic_ownership_status", entry)
        self.assertIn("lapic_claim_status", entry)
        self.assertIn("lapic_claim_transaction_fatal", entry)
        self.assertLess(entry.index("call mmio_registry_claim"), entry.index("call mmio_registry_authorize_mapping"))
        self.assertLess(entry.index("call mmio_registry_authorize_mapping"), entry.index("call cache_policy_range_is_uc"))
        self.assertIn("lapic_mapping_policy_status", entry)
        self.assertIn("AP startup remains offline", entry)

    def test_startup_requests_ap_admission_only_after_tlb_transport_is_ready(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.splitlines())
        for pattern in (r"\bmov\s+cr3\s*,", r"\binvlpg\b", r"\binvpcid\b"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code, flags=re.IGNORECASE))
        # Entry calls the dedicated APIC transport; ICR writes remain isolated
        # in the APIC module. M194 launches after READY; M196 requires local
        # cache qualification before the AP's ARRIVED publication.
        self.assertNotIn("mov ecx, 0x830", code)
        self.assertNotIn("[rbx + 0x300]", code)
        self.assertNotIn("[rbx + 0x310]", code)
        self.assertIn("mov ecx, 0x80B", code)
        activation = code.index("call paging_root_set_activate_kernel_root")
        prepare = code.index("call apic_prepare_startup_sequence")
        init = code.index("call apic_send_init_sequence")
        callback = code.index("call paging_smp_set_ipi_sender")
        bind = code.index("call ap_trampoline_resources_bind")
        trampoline = code.index("call ap_trampoline_prepare")
        ready = code.index("lea rdi, [rel serial_ap_trampoline_ready]")
        sipi = code.index("call apic_send_startup_sequence")
        arrived = code.index("lea rdi, [rel serial_ap_trampoline_arrived]")
        self.assertLess(activation, prepare)
        self.assertLess(prepare, init)
        self.assertLess(init, bind)
        self.assertLess(bind, trampoline)
        self.assertLess(trampoline, ready)
        self.assertLess(ready, sipi)
        self.assertLess(sipi, arrived)
        self.assertLess(arrived, callback)
        self.assertIn("AP_TRAMPOLINE_STATE_LONG_MODE", code[sipi:arrived])
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED", code[sipi:arrived])
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY", code[sipi:arrived])
        self.assertLess(code.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED", sipi), code.index("call paging_global_lock_release", sipi))
        arrival = code.index(".ap_trampoline_scheduler_running_observed:")
        sender_ready = code.index("call paging_smp_set_ipi_sender")
        admission_request = code.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST")
        online_marker = code.index("serial_ap_online")
        self.assertIn("PAGING_SMP_INFO.online_count], 1", code[arrival:sender_ready])
        self.assertLess(sender_ready, admission_request)
        self.assertLess(admission_request, online_marker)
        self.assertIn("add eax, 2", code)
        self.assertIn("cmp [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], eax", code)
        self.assertIn("cmp eax, [rel ap_startup_resource_slot_count]", code)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED", code)
        remote_start = code.index(".ap_remote_tlb_shootdown:")
        remote_call = code.index("call paging_smp_tlb_shootdown", remote_start)
        remote_marker = code.index("serial_remote_tlb_ready", remote_start)
        scheduler_start = code.index("call kernel_scheduler_init", remote_start)
        self.assertLess(online_marker, remote_start)
        self.assertLess(remote_call, remote_marker)
        self.assertLess(remote_marker, scheduler_start)
        remote = code[remote_start:scheduler_start]
        self.assertIn("PAGING_SMP_SCOPE_GLOBAL", remote)
        self.assertIn("PAGING_SMP_INFO.next_shootdown_generation", remote)
        self.assertIn("PAGING_SMP_CPU.acknowledge_generation", remote)
        self.assertIn("PAGING_SMP_FLAG_SHOOTDOWN_PENDING", remote)
        self.assertIn("serial_remote_tlb_skipped", code)
        self.assertIn("serial_ap_online_skipped", code)
        no_ap_admission = code.split(".ap_online_admission_skipped:", 1)[1].split(
            ".ap_online_admission_failed:", 1
        )[0]
        self.assertIn("PAGING_SMP_INFO.online_count], 1", no_ap_admission)
        self.assertIn("serial_ap_init_skipped", code)
        self.assertIn("serial_ap_init_complete", code)

        scheduler = (ROOT / "kernel" / "scheduler.asm").read_text(encoding="utf-8")
        ap_idle = scheduler.split("kernel_scheduler_ap_idle:", 1)[1].split(
            ".ap_scheduler_idle_fault:", 1
        )[0]
        online_call = ap_idle.index("call paging_smp_cpu_online")
        online_flag = ap_idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE")
        sti = ap_idle.index("\n    sti\n")
        interrupt_ready = ap_idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED")
        self.assertLess(online_call, online_flag)
        self.assertLess(online_flag, sti)
        self.assertLess(sti, interrupt_ready)
        no_ap = code.split(".apic_init_have_madt:", 1)[1].split(
            ".apic_init_have_candidate:", 1
        )[0]
        self.assertIn("APIC_INFO.ap_candidate_count", no_ap)
        self.assertIn("jmp .apic_init_complete", no_ap)
        self.assertNotIn("jmp .apic_init_failed", no_ap)
        self.assertNotIn("APIC_ICR_STARTUP_BASE", code)

    def test_each_ap_mapping_uses_the_loaded_slot_apic_id(self) -> None:
        mapping = SOURCE.split(
            "; M204 maps and zero-initializes every retained AP", 1
        )[1].split(".ap_startup_map_gate:", 1)[0]
        slot_loop = mapping.split(".ap_startup_map_slot_loop:", 1)[1].split(
            ".ap_startup_map_candidate_loaded:", 1
        )[0]
        record_restore = slot_loop.index(
            "lea rdi, [rel ap_startup_resource_record]"
        )
        record_copy = slot_loop.index("rep movsq", record_restore)
        request_restore = slot_loop.index(
            "lea rdi, [rel ap_startup_resource_request]", record_copy
        )
        request_copy = slot_loop.index("rep movsq", request_restore)
        load_apic_id = slot_loop.index(
            "mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]",
            request_copy,
        )
        select_target = slot_loop.index(
            "mov [rel apic_init_target_id], eax", load_apic_id
        )
        validate_target = mapping.index(
            "cmp eax, [rel apic_init_target_id]",
            mapping.index(".ap_startup_map_candidate_loaded:"),
        )
        self.assertLess(record_copy, request_copy)
        self.assertLess(request_copy, load_apic_id)
        self.assertLess(load_apic_id, select_target)
        self.assertLess(select_target, validate_target)

    def test_ap_cpu_local_runtime_pointer_is_nonzero_and_16_byte_aligned(self) -> None:
        allocation = SOURCE.split(".ap_startup_resource_found:", 1)[1].split(
            ".ap_startup_resource_lock_failed:", 1
        )[0]
        self.assertIn("mov rax, 0xFFFFC00000010120", allocation)
        self.assertNotIn("mov rax, 0xFFFFC00000010123", allocation)
        scheduler = (ROOT / "kernel" / "scheduler.asm").read_text(encoding="utf-8")
        initializer = scheduler.split("kernel_scheduler_ap_init:", 1)[1].split(
            ".ap_scheduler_invalid:", 1
        )[0]
        self.assertIn("test rdi, 15", initializer)

    def test_ap_arrival_failure_reports_scheduler_and_stack_state(self) -> None:
        failure = SOURCE.split(
            ".ap_trampoline_arrival_failed:", 1
        )[1].split(".apic_init_complete:", 1)[0]
        for field in (
            "descriptor_state",
            "scheduler_state",
            "scheduler_flags",
            "scheduler_error",
            "stack_top",
            "scheduler_current_thread",
            "scheduler_idle_entry",
            "scheduler_thread_a_frame",
            "scheduler_thread_b_frame",
        ):
            with self.subTest(field=field):
                self.assertIn(f"AP_TRAMPOLINE_CPU_LOCAL.{field}", failure)

    def test_replacement_address_space_readiness_gate_runs_without_root_switch(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.splitlines())
        self.assertEqual(code.lower().count("call address_space_build_prepare_activation"), 1)
        self.assertNotIn("call paging_space_activate", code.lower())
        # Startup seals the M211 smoke root, the M470 static /init root,
        # and the M607 combined dynamic-image root (see check_source.py).
        self.assertEqual(code.lower().count("call paging_space_seal_for_activation"), 3)
        init_body = code.split("kernel_run_init:", 1)[1].split(".init_absent:", 1)[0]
        map_calls = [
            index for index in range(len(init_body))
            if init_body.startswith("call kernel_elf64_map_backing_smoke", index)
        ]
        seal_calls = [
            index for index in range(len(init_body))
            if init_body.startswith("call paging_space_seal_for_activation", index)
        ]
        self.assertEqual((len(map_calls), len(seal_calls)), (2, 2))
        self.assertLess(map_calls[0], seal_calls[0])
        self.assertLess(seal_calls[0], map_calls[1])
        self.assertLess(map_calls[1], seal_calls[1])
        dynamic_start = init_body.index(".dynamic_interp_base_zero_instruction:")
        dynamic_body = init_body[dynamic_start:]
        self.assertLess(
            dynamic_body.index(".dynamic_interp_base_zero_instruction:"),
            dynamic_body.index(".dynamic_interp_base_publish_instruction:"),
        )
        self.assertLess(
            dynamic_body.index(".dynamic_interp_base_publish_instruction:"),
            dynamic_body.index("call kernel_elf64_prepare_linux_stack"),
        )
        self.assertLess(
            dynamic_body.index("call kernel_elf64_prepare_linux_stack"),
            dynamic_body.index("call kernel_elf64_map_backing_smoke"),
        )
        self.assertLess(
            dynamic_body.index("call kernel_elf64_map_backing_smoke"),
            dynamic_body.index(".dynamic_interp_entry_store_instruction:"),
        )
        self.assertLess(
            dynamic_body.index(".dynamic_interp_entry_store_instruction:"),
            dynamic_body.index("call paging_space_seal_for_activation"),
        )
        self.assertLess(
            dynamic_body.index("call paging_space_seal_for_activation"),
            dynamic_body.index("call kernel_enter_user_smoke"),
        )
        self.assertLess(
            code.lower().index("call address_space_build_seal"),
            code.lower().index("call address_space_build_prepare_activation"),
        )
        self.assertIsNone(re.search(r"(?im)^\s*mov\s+cr3\s*,", code))
        self.assertIsNone(re.search(r"(?i)\binvlpg\b|\binvpcid\b", code))
        self.assertIn("serial_address_space_activation_ready", SOURCE)
        self.assertIn("ADDRESS_SPACE_ACTIVATION_REPORT_READY", SOURCE)
        self.assertIn(
            "kernel/boot/ACPI/framebuffer identity-map plan complete; not installed",
            SOURCE,
        )
        self.assertNotIn("replacement address space activated", SOURCE.lower())

    def test_kernel_root_inventory_handoff_preflight_runs_after_readiness(self) -> None:
        readiness = SOURCE.index("call address_space_build_prepare_activation")
        preflight = SOURCE.index("call paging_root_set_prepare_kernel_activation")
        self.assertGreater(preflight, readiness)
        self.assertIn("serial_kernel_root_inventory_preflight_ready", SOURCE)
        self.assertIn("extern paging_root_set_prepare_kernel_activation", SOURCE)
        self.assertIn("kernel-active root inventory handoff preflight passed; firmware root remains active", SOURCE)


    def test_x2apic_mode_never_claims_or_maps_legacy_lapic_mmio(self) -> None:
        entry = SOURCE.split("call mmio_registry_init", 1)[1].split(".paging_root_set_done:", 1)[0]
        self.assertIn("APIC_MODE_XAPIC", entry)
        self.assertIn(".lapic_claim_x2apic:", entry)
        self.assertIn("x2APIC uses MSR access", entry)
        self.assertLess(entry.index("APIC_MODE_XAPIC"), entry.index("call mmio_registry_claim"))

    def test_xapic_mapping_uses_guarded_commit_journal_manifest_and_ledger(self) -> None:
        start = SOURCE.index("; A claimed xAPIC page is mapped only after")
        end = SOURCE.index(".lapic_mapping_done:", start)
        mapping = SOURCE[start:end]
        ordered = (
            "call paging_alias_guard_callback",
            "call paging_plan_map_4k",
            "call paging_commit_map_4k_guarded",
            "call page_allocator_mapping_refresh_access",
            "mov edi, 5",
            "call paging_alias_guard_callback",
            "call paging_space_register_verified",
            "mov edi, 2",
            "call paging_alias_guard_callback",
        )
        positions = []
        cursor = 0
        for token in ordered:
            position = mapping.index(token, cursor)
            positions.append(position)
            cursor = position + len(token)
        self.assertEqual(positions, sorted(positions))
        self.assertIn("direct_map_table_alloc_context", mapping)
        self.assertIn("direct_map_table_cookie", SOURCE)
        self.assertIn("lapic_mapping_target_validate", mapping)
        self.assertIn("lapic_mmio_handle", mapping)
        self.assertIn("PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD", mapping)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.owner_id", mapping)
        self.assertIn("0x4C415049", mapping)
        self.assertIn("PAGING_SPACE_INFO.mapping_capacity", mapping)
        self.assertIn("PAGING_SPACE_INFO.generation], -1", mapping)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity", mapping)
        self.assertIn("PAGE_ACCESS_INFO.mapping_capacity", mapping)
        self.assertIn(".lapic_mapping_fatal_locked:", mapping)
        self.assertNotIn(".lapic_mapping_fatal_unlocked:", mapping)
        self.assertIn("lapic_mapping_access_refresh_status", mapping)
        self.assertIn("cmp dword [rel lapic_mapping_access_refresh_status], 1", SOURCE)

    def test_guarded_existing_path_commit_borrows_only_exact_active_range(self) -> None:
        self.assertIn("EXTERN paging_alias_guard_held_for_range", PAGING_COMMIT)
        self.assertIn("call paging_alias_guard_held_for_range", PAGING_COMMIT)
        self.assertIn("mov rdi, [rbp + PAGING_EDIT_PLAN.physical_address]", PAGING_COMMIT)
        self.assertIn("mov esi, 4096", PAGING_COMMIT)
        self.assertIn(".commit_success_borrowed_lock:", PAGING_COMMIT)
        wrapper = PAGING_FULL_COMMIT.split("paging_commit_map_4k_guarded:", 1)[1].split("paging_commit_map_full:", 1)[0]
        self.assertIn("cmp dword [rsi + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID", wrapper)
        self.assertIn("PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING", wrapper)
        self.assertIn("call paging_alias_guard_held_for_range", wrapper)
        self.assertIn("PAGING_EDIT_PLAN.physical_address", wrapper)

    def test_lapic_target_callback_checks_exact_uc_plan_and_owner_context(self) -> None:
        self.assertIn("GLOBAL lapic_mapping_target_validate", LAPIC_OWNERSHIP)
        body = LAPIC_OWNERSHIP.split("lapic_mapping_target_validate:", 1)[1]
        self.assertIn("cmp esi, 0x4C415049", body)
        self.assertIn("PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD", body)
        self.assertIn("ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base", body)

    def test_ring3_descriptor_slots_and_bsp_rsp0_are_verified_before_cpu_discovery(self) -> None:
        descriptors = DESCRIPTORS.split("arch_verify_user_descriptors:", 1)[1].split(
            "arch_init_ap_descriptors:", 1
        )[0]
        for token in (
            "BSP_GDT_BYTE_SIZE - 1",
            "BSP_GDT_USER_DATA_DESCRIPTOR",
            "BSP_GDT_USER_CODE_DESCRIPTOR",
            "BSP_USER_DS_SELECTOR",
            "BSP_USER_CS_SELECTOR",
            "BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET",
            "BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET",
            "BSP_GDT_TSS_DESCRIPTOR_OFFSET",
            "BSP_GDT_TSS_ACCESS_BUSY",
            "BSP_TSS_SELECTOR",
            "BSP_TSS_RSP0",
            "privilege_stack_top",
            "BSP_TSS_IO_MAP_BASE",
            "sidt [rsp]",
            "BSP_USER_SYSCALL_VECTOR",
            "BSP_IDT_USER_GATE_ATTR",
        ):
            self.assertIn(token, descriptors)
        self.assertIn("call arch_verify_user_descriptors", SOURCE)
        self.assertLess(SOURCE.index("call arch_verify_user_descriptors"), SOURCE.index("call cpu_detect"))
        self.assertIn("serial_user_descriptors_ready", SOURCE)
        self.assertIn("DPL3 exit gate", SOURCE)

    def test_cpl3_exit_is_bound_to_the_saved_user_frame_and_restores_kernel_root(self) -> None:
        handler = SOURCE.split("kernel_user_exit_handler:", 1)[1].split(
            "section .rdata", 1
        )[0]
        for token in (
            "BSP_USER_SYSCALL_VECTOR",
            "IRQ_FRAME_CS_OFFSET",
            "IRQ_FRAME_SS_OFFSET",
            "IRQ_FRAME_RDI_OFFSET",
            "IRQ_FRAME_RSI_OFFSET",
            "IRQ_FRAME_RDX_OFFSET",
            "LINUX_SYS_WRITE",
            "LINUX_SYS_EXIT",
            "LINUX_SYS_EXIT_GROUP",
            "LINUX_ENOSYS",
            "LINUX_SYS_GETPID",
            "LINUX_SYS_GETTID",
            "LINUX_SYS_GETPPID",
            "LINUX_SYS_GETEUID",
            "LINUX_INIT_PID",
            "LINUX_SYS_BRK",
            "LINUX_SYS_MMAP",
            "LINUX_SYS_WRITEV",
            "LINUX_SYS_NANOSLEEP",
            "LINUX_SYS_SCHED_YIELD",
            "LINUX_SYS_RT_SIGACTION",
            "LINUX_UNBLOCKABLE_MASK",
            "kernel_user_sigactions",
            "LINUX_ENOTTY",
            "LINUX_SYS_MUNMAP",
            "kernel_user_mmap_next",
            "kernel_user_heap_limit",
            "kernel_user_mmap_limit",
            "kernel_user_current_break",
            "LINUX_SYS_UNAME",
            "LINUX_SYS_ARCH_PRCTL",
            "LINUX_SYS_CLOCK_GETTIME",
            "kernel_tsc_hz",
            "LINUX_CLOCK_REALTIME",
            "kernel_boot_epoch_seconds",
            "LINUX_SYS_SET_TID_ADDRESS",
            "LINUX_SYS_SET_ROBUST_LIST",
            "LINUX_SYS_GETRANDOM",
            "rdrand rax",
            "LINUX_MSR_FS_BASE",
            "kernel_user_saved_fs_base",
            "call kernel_user_range_writable",
            "call kernel_user_initial_break",
            "LINUX_EBADF",
            "LINUX_EFAULT",
            "call kernel_user_range_readable",
            "IRQ_FRAME_RAX_OFFSET",
            "ELF64_PROCESS_STATE_RETAINED_FLAGS",
            "kernel_user_write_count",
            "call arch_serial_write",
            "kernel_root_physical",
            "kernel_user_exit_return",
        ):
            with self.subTest(token=token):
                self.assertIn(token, handler)
        # Sync may temporarily enter the kernel root for device I/O and must
        # return to the process root; the CPL3 writeback fixture exercises this.
        # No other syscall, especially exit, may switch roots in this handler.
        before_sync, sync_and_after = handler.split(".sys_snapshot_sync:", 1)
        _, after_sync = sync_and_after.split(".sys_flock:", 1)
        self.assertNotIn(
            "call paging_root_set_switch_active_root", before_sync + after_sync
        )
        continuation = SOURCE.split("kernel_user_exit_return:", 1)[1].split(
            "kernel_user_exit_handler:", 1
        )[0]
        self.assertIn("call paging_root_set_switch_active_root", continuation)
        self.assertIn("PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED", continuation)
        self.assertIn("ELF64_PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID", continuation)
        self.assertIn("ELF64_BOOTSTRAP_TEST_EXIT_CODE", SOURCE)
        self.assertIn("ELF64_PROCESS_STATE_ROUNDTRIP_FLAGS", ELF64_ABI)
        self.assertIn("movzx eax, byte [rbx + IRQ_FRAME_RDI_OFFSET]", handler)
        self.assertIn("call arch_serial_write_bytes", handler)

    def test_initial_user_fixture_prints_hello_then_requests_exit(self) -> None:
        fixture = ELF64_ASM.split("kernel_elf64_test_image:", 1)[1].split(
            "kernel_elf64_test_image_end:", 1
        )[0]
        for token in (
            "ELF64_BOOTSTRAP_TEST_WRITE_SYSCALL",
            "ELF64_BOOTSTRAP_TEST_HELLO_VA",
            "ELF64_BOOTSTRAP_TEST_HELLO_LENGTH",
            "ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL",
            "ELF64_BOOTSTRAP_TEST_EXIT_CODE",
            "db 'hello', 13, 10, 0",
        ):
            self.assertIn(token, fixture)
        self.assertIn(
            "0x83, 0xF8, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH, 0x74, 0x02, 0x0F, 0x0B",
            fixture,
        )
        self.assertIn("ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE", ELF64_ABI)
        self.assertIn("ELF64_BOOTSTRAP_TEST_WRITE_RETURN_RIP", ELF64_ABI)
        self.assertIn("ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP", ELF64_ABI)
        self.assertRegex(ELF64_ABI, r"ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP\s+\(ELF64_BOOTSTRAP_TEST_ENTRY_VA \+ 0x5B5\)")
        self.assertIn("cmp qword [rel kernel_user_write_count], 2", SOURCE)
        self.assertIn("serial_kernel_elf64_user_hello_ready", SOURCE)

    def test_private_gdt_clears_inherited_fs_gs_selectors(self) -> None:
        init = DESCRIPTORS.split("arch_init_descriptors:", 1)[1].split(
            "arch_capture_transition_state:", 1
        )[0].lower()
        reload = init.split(".reload_cs:", 1)[1]
        self.assertIn("mov ss, ax", reload)
        self.assertIn("xor eax, eax", reload)
        self.assertIn("mov fs, ax", reload)
        self.assertIn("mov gs, ax", reload)
        self.assertLess(reload.index("mov ss, ax"), reload.index("mov fs, ax"))
        self.assertLess(reload.index("mov fs, ax"), reload.index("mov gs, ax"))
        self.assertLess(reload.index("mov gs, ax"), reload.index("ltr ax"))
        self.assertNotIn("wrmsr", reload)

    def test_transition_state_capture_is_read_only_and_records_the_call_boundary(self) -> None:
        capture = DESCRIPTORS.split("arch_capture_transition_state:", 1)[1].split(
            "; RDI = IDT entry address", 1
        )[0]
        code = "\n".join(line.split(";", 1)[0] for line in capture.splitlines()).lower()
        for token in (
            "pushfq",
            "pop r8",
            "mov r9, [rsp]",
            "lea rdx, [rsp + 8]",
            "sgdt [r10 + bsp_transition_state.gdtr_limit]",
            "sidt [r10 + bsp_transition_state.idtr_limit]",
            "str ax",
            "bsp_transition_state.tr_selector",
            "bsp_transition_state.cs_selector",
            "bsp_transition_state.ss_selector",
            "bsp_transition_state.ds_selector",
            "bsp_transition_state.es_selector",
            "bsp_transition_state.fs_selector",
            "bsp_transition_state.gs_selector",
            "mov rax, cr0",
            "mov rax, cr3",
            "mov rax, cr4",
            "bsp_transition_state.cr0",
            "bsp_transition_state.cr3",
            "bsp_transition_state.cr4",
            "mov ecx, 0xc0000080",
            "bsp_transition_state.efer",
            "mov ecx, 0xc0000100",
            "bsp_transition_state.fs_base",
            "mov ecx, 0xc0000101",
            "bsp_transition_state.gs_base",
            "mov ecx, 0xc0000102",
            "bsp_transition_state.kernel_gs_base",
        ):
            self.assertIn(token, code)
        valid_publish = code.index(
            "mov dword [r10 + bsp_transition_state.flags], bsp_transition_state_flag_valid"
        )
        for field in (
            "bsp_transition_state.rip",
            "bsp_transition_state.rsp",
            "bsp_transition_state.rflags",
            "bsp_transition_state.gdtr_limit",
            "bsp_transition_state.idtr_limit",
            "bsp_transition_state.gs_selector",
            "bsp_transition_state.cr0",
            "bsp_transition_state.cr3",
            "bsp_transition_state.cr4",
            "bsp_transition_state.efer",
            "bsp_transition_state.fs_base",
            "bsp_transition_state.gs_base",
            "bsp_transition_state.kernel_gs_base",
        ):
            self.assertLess(code.index(field), valid_publish)
        for pattern in (
            r"\bcli\b", r"\bsti\b", r"\bmov\s+cr[034]\s*,",
            r"\binvlpg\b", r"\binvpcid\b", r"\bwrmsr\b",
            r"\blgdt\b", r"\blidt\b", r"\bltr\b",
        ):
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code))
        self.assertEqual(code.count("rdmsr"), 4)
        msr_fields = (
            ("mov ecx, 0xc0000080", "bsp_transition_state.efer"),
            ("mov ecx, 0xc0000100", "bsp_transition_state.fs_base"),
            ("mov ecx, 0xc0000101", "bsp_transition_state.gs_base"),
            ("mov ecx, 0xc0000102", "bsp_transition_state.kernel_gs_base"),
        )
        last_read = -1
        for msr, field in msr_fields:
            msr_at = code.index(msr)
            rdmsr_at = code.index("rdmsr", msr_at)
            field_at = code.index(field, rdmsr_at)
            self.assertGreater(msr_at, last_read)
            self.assertLess(rdmsr_at, field_at)
            last_read = field_at
        self.assertIn("%if bsp_transition_state_size != 144", TRANSITION_ABI.lower())
        for offset in (
            "%if bsp_transition_state.cr0 != 88",
            "%if bsp_transition_state.cr3 != 96 || bsp_transition_state.cr4 != 104",
            "%if bsp_transition_state.efer != 112",
            "%if bsp_transition_state.fs_base != 120 || bsp_transition_state.gs_base != 128",
            "%if bsp_transition_state.kernel_gs_base != 136",
        ):
            self.assertIn(offset, TRANSITION_ABI.lower())
        self.assertIn("%if bsp_transition_state.gdtr_limit != 32", TRANSITION_ABI.lower())
        self.assertIn("bsp_transition_state.gdtr_base != 34", TRANSITION_ABI.lower())
        self.assertIn("%if bsp_transition_state.idtr_limit != 48", TRANSITION_ABI.lower())
        self.assertIn("bsp_transition_state.idtr_base != 50", TRANSITION_ABI.lower())
        self.assertNotIn("call arch_capture_transition_state", SOURCE.lower())

    def test_timer_vector_software_smoke_runs_only_after_kernel_root_activation(self) -> None:
        entry = SOURCE.split("kernel_idle:", 1)[1]
        activation = entry.index("call paging_root_set_activate_kernel_root")
        smoke = entry.index("int 0x20")
        marker = entry.index("serial_irq_dispatch_smoke_ready")
        idle = entry.index(".idle_loop:")
        self.assertLess(activation, smoke)
        self.assertLess(smoke, marker)
        self.assertLess(marker, idle)
        self.assertEqual(entry[:smoke].count("call arch_register_timer_irq_handler"), 2)
        self.assertIn("cmp eax, 1", entry[:smoke])
        self.assertIn("cmp qword [rel kernel_irq_smoke_count], 1", entry[smoke:marker])
        self.assertIn("cmp qword [rel kernel_irq_smoke_frame_error], 0", entry[smoke:marker])
        # The frame error-code and IF-clear checks run inside the smoke handler,
        # which records any violation in kernel_irq_smoke_frame_error.
        handler = SOURCE.split("kernel_irq_smoke_handler:", 1)[1].split(
            ".smoke_frame_bad_vector:", 1
        )[0]
        self.assertIn("IRQ_FRAME_ERROR_OFFSET", handler)
        self.assertIn("IRQ_FRAME_RFLAGS_OFFSET", handler)
        self.assertIn(".smoke_frame_ap_timer:", handler)
        self.assertIn("cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 33", handler)
        self.assertIn("jz .smoke_frame_bad_if", handler)
        error_paths = SOURCE.split(".smoke_frame_bad_vector:", 1)[1].split(
            "section .rdata", 1
        )[0]
        self.assertIn("kernel_irq_smoke_frame_error", error_paths)
        self.assertIn("APIC timer ticks counted on serial for 1 s", SOURCE)
        self.assertIn("sti", entry)
        self.assertIn("kernel_apic_timer_ticks", entry)

    def test_idle_and_fatal_paths_are_interrupt_safe_halt_loops(self) -> None:
        idle = SOURCE.split("kernel_idle:", 1)[1].split("kernel_halt:", 1)[0]
        halt = SOURCE.split("kernel_halt:", 1)[1].split("; draw_text input:", 1)[0]
        self.assertRegex(idle, r"(?m)^\s*hlt\s*$")
        self.assertRegex(idle, r"(?m)^\s*jmp\s+\.idle_loop\s*$")
        # The one-shot kernel-root handoff precedes the idle marker, and its
        # failure path halts instead of idling on an undefined root.
        self.assertLess(idle.index("call paging_root_set_activate_kernel_root"), idle.index(".idle_loop:"))
        self.assertLess(idle.index("kernel_root_activation_attempted], 1"), idle.index("call paging_root_set_activate_kernel_root"))
        failed = idle.split(".kernel_root_activation_failed:", 1)[1]
        self.assertIn("jmp kernel_halt", failed)
        self.assertRegex(halt, r"(?m)^\s*cli\s*$")
        self.assertRegex(halt, r"(?m)^\s*hlt\s*$")
        self.assertRegex(halt, r"(?m)^\s*jmp\s+\.halt\s*$")

    def test_post_handoff_path_does_not_mutate_or_rescan_roots(self) -> None:
        idle = SOURCE.split("kernel_idle:", 1)[1].split("kernel_halt:", 1)[0]
        post_handoff = idle.split("call paging_root_set_activate_kernel_root", 1)[1].split(
            ".idle_loop:", 1
        )[0]
        # Until retained root descriptors have post-handoff table resolvers,
        # the live-root verification is read-only and no alias-guard scan or
        # page-table/ledger mutation may run after the CR3 switch.
        forbidden = (
            "paging_alias_guard_callback",
            "paging_commit_map",
            "paging_commit_map_full",
            "paging_space_register_verified",
            "paging_space_unmap",
            "paging_plan_map",
            "page_allocator_allocate",
        )
        for symbol in forbidden:
            self.assertNotIn(symbol, post_handoff)
        self.assertGreaterEqual(post_handoff.count("call paging_walk_virtual"), 3)
        self.assertIn("call direct_map_resolve_table", post_handoff)

    def test_kernel_idle_marker_follows_scheduler_ready_marker(self) -> None:
        idle = SOURCE.split("kernel_idle:", 1)[1].split("kernel_halt:", 1)[0]
        self.assertNotIn("serial_kernel_idle", idle)
        report = SOURCE.split("kernel_scheduler_report_ready:", 1)[1].split(
            "; draw_text input:", 1
        )[0]
        self.assertIn("lea rdi, [rel serial_scheduler_ready]", report)
        self.assertIn("lea rdi, [rel serial_kernel_idle]", report)
        self.assertLess(report.index("serial_scheduler_ready"), report.index("serial_kernel_idle"))
        self.assertEqual(report.count("call arch_serial_write"), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
