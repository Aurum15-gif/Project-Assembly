#!/usr/bin/env python3
"""Structural tests for ordered inactive address-space orchestration."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/address_space_build.asm").read_text()
MEMORY_INFO = (ROOT / "include/memory_info.inc").read_text()
BOOT_MAP_ASM = (ROOT / "kernel/mm/boot_map.asm").read_text()
ABI = (ROOT / "include/address_space_build.inc").read_text()
TRANSITION_ABI = (ROOT / "include/transition_state.inc").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
DESCRIPTORS = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text()
DESCRIPTOR_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text()
SERIAL_ASM = (ROOT / "kernel/arch/x86_64/serial.asm").read_text()
LINKER = (ROOT / "kernel/linker.ld").read_text()
CACHE_POLICY_ASM = (ROOT / "kernel/mm/cache_policy.asm").read_text()
CACHE_POLICY_ABI = (ROOT / "include/cache_policy.inc").read_text()
assert "GLOBAL address_space_build_inactive" in ASM
assert '%include "include/memory_info.inc"' in ASM
assert "%define MEMORY_MAP_MAX_RANGES" in MEMORY_INFO
assert re.search(r"mov rdx, BOOTINFO_MAGIC\s+cmp rax, rdx", BOOT_MAP_ASM)
assert "cmp rax, BOOTINFO_MAGIC" not in BOOT_MAP_ASM
assert ASM.index("call direct_map_install") < ASM.index("call boot_map_install")
assert "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_PARTIAL" in ASM
assert "PAGING_INFO.root_physical" in ASM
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

# M175: owner validation is installed in the persistent ledger context and
# both the first and last page of the first immutable boot range are probed
# before any ledger record is published.
owner_callback = ASM[ASM.index("address_space_build_validate_mapping_owner:"):ASM.index("address_space_build_inactive:")]
for token in (
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base",
    "cmp r13d, 0x4C415049",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base",
    "test rax, rax",
    "cmp r12, rax",
    "PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX",
    "BOOT_MAP_PLAN_INFO.ranges_pointer",
    "BOOT_MAP_RANGE.owner_id",
    "BOOT_MAP_RANGE.map_flags",
    "and ecx, PAGING_SPACE_MAP_MASK",
    "call boot_map_target_validate",
    "call page_allocator_validate_mapping_owner",
):
    assert token in owner_callback, token
ledger = ASM[ASM.index("address_space_build_inactive:"):ASM.index("GLOBAL address_space_build_verify_transition_state")]
for token in (
    "PAGING_SPACE_CONTEXT.target_validator",
    "PAGING_SPACE_CONTEXT.target_cookie",
    "address_space_build_validate_mapping_owner",
    "address_space_build_owner_probe_status",
    "sub rdi, PAGE_ALLOCATOR_PAGE_SIZE",
    "ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER",
):
    assert token in ledger, token
assert ledger.index("call address_space_build_validate_mapping_owner") < ledger.index("call paging_space_register_verified")
assert " .ledger_boot_fail_recorded:\n    add rsp, 80\n    jmp .ledger_error" .strip() in ASM
assert "Re-check the persistent validator/cookie pair at the exact API" in ASM
assert "address_space_ledger_validator_seen" in ASM
assert "mov cr3" not in owner_callback.lower() and "invlpg" not in owner_callback.lower()
seal = ASM[ASM.index("address_space_build_seal:"):ASM.index("address_space_build_prepare_activation:")]
assert "PAGING_ROOT_DESCRIPTOR.table_owner_validator" in seal
assert "PAGING_ROOT_DESCRIPTOR.owner_cookie" in seal
post_refresh = ENTRY[ENTRY.index("call page_allocator_mapping_refresh_access"):ENTRY.index("call address_space_build_seal")]
assert "page_allocator_validate_table_owner" in post_refresh
assert "PAGING_SPACE_CONTEXT.table_owner_validator" in post_refresh
assert "PAGING_SPACE_CONTEXT.table_owner_cookie" in post_refresh
print("M175 composite ledger owner validation and probes: 18 checks passed")

# M175 keeps the original lock-independent table-owner callback in the
# persistent space context so the initial root-pair validation succeeds before
# paging_space_register_verified acquires the global mutation lock.
ledger_start = ASM.index("address_space_build_inactive:")
ledger_end = ASM.index("GLOBAL address_space_build_verify_transition_state")
ledger = ASM[ledger_start:ledger_end]
assert "page_allocator_validate_table_owner_claim" not in ledger
assert "PAGING_SPACE_CONTEXT.table_owner_validator" not in ledger
assert "address_space_build_validate_mapping_owner" in ledger
assert "PAGING_SPACE_CONTEXT.target_validator" in ledger


# Milestone 35 seal validates final installer accounting and never activates CR3.
assert "GLOBAL address_space_build_seal" in ASM
seal = ASM[ASM.index("address_space_build_seal:"): ]
for token in ("DIRECT_MAP_INSTALL_INFO.expected_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_2m_leaves",
              "BOOT_MAP_INSTALL_INFO.expected_pages",
              "BOOT_MAP_INSTALL_INFO.committed_pages",
              "ADDRESS_SPACE_BUILD_FLAG_SEALED",
              "ADDRESS_SPACE_BUILD_INFO.sealed_generation",
              "ADDRESS_SPACE_BUILD_ERROR_GENERATION"):
    assert token in seal, token
assert "mov cr3" not in seal.lower() and "invlpg" not in seal.lower()
print("address-space seal: 10 structural checks passed")

# Milestone 36: both installed range sets are registered through the existing
# verified paging-space ledger, and sealing requires ledger completion.
assert "EXTERN paging_space_register_verified" in ASM
assert "call paging_space_register_verified" in ASM
# The lifecycle ledger keeps only W/U/NX; owner verification must recover
# the original cache policy from the immutable boot range (notably UC framebuffer).
owner_start = ASM.index("address_space_build_validate_mapping_owner:")
owner_end = ASM.index(".mapping_owner_done_no:", owner_start)
owner_code = ASM[owner_start:owner_end]
assert "and ecx, PAGING_SPACE_MAP_MASK" in owner_code
assert "BOOT_MAP_RANGE.map_flags" in owner_code
assert "mov edx, [rax + BOOT_MAP_RANGE.map_flags]" in owner_code
assert "call boot_map_target_validate" in owner_code
assert "BOOT_MAP_CONTEXT.ranges_pointer" in ASM
assert "BOOT_MAP_CONTEXT.ranges_capacity" in ASM
assert "BOOT_MAP_PLAN_INFO.ranges_pointer" in ASM
assert "4-KiB leaves" in ASM
assert "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves" in ASM
assert "PAGING_SPACE_MAP_REQUEST" in ASM
assert "ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK" in ASM
assert "PAGING_SPACE_INFO.mapping_count" in ASM
assert "PAGE_OWNER_USER_IMAGE" in owner_code
assert "call page_allocator_validate_mapping_owner_claim" in owner_code
assert "call paging_space_validate_ledger" in ledger
assert ledger.index("call paging_space_validate_ledger") < ledger.index("call direct_map_install")
assert "cmp dword [r14 + PAGING_SPACE_INFO.mapping_count], 0" not in ledger
assert "push rax" in ASM and "lea rdx, [rsp + 16]" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_LEDGER" in ABI
assert "ADDRESS_SPACE_BUILD_CONTEXT_size != 80" in ABI
assert "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 40" in ABI
assert "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base" in ENTRY

assert "lea rdx, [rel address_space_build_validate_mapping_owner]" in ASM
assert "page_allocator_validate_table_owner_claim" not in ledger
assert "PAGING_SPACE_CONTEXT.table_owner_validator" in ASM
assert "PAGING_SPACE_CONTEXT.table_owner_cookie" in ASM
assert "mov rdx, [rel address_space_build_validate_mapping_owner]" not in ASM
assert "mov cr3" not in ASM.lower() and "invlpg" not in ASM.lower()
print("address-space mapping ledger integration: 10 structural checks passed")

# Milestone 37: final seal re-walks every boot-continuity page and checks
# translation, permissions, supervisor isolation, and cache selector bits.
assert "GLOBAL address_space_build_verify_boot_mappings" in ASM
verify = ASM[ASM.index("address_space_build_verify_boot_mappings:"):ASM.index("GLOBAL address_space_build_seal")]
for token in ("call paging_walk_virtual",
              "PAGING_RESULT.physical_address",
              "PAGING_RESULT.page_size",
              "PAGING_RESULT_WRITABLE",
              "PAGING_RESULT_NO_EXECUTE",
              "PAGING_RESULT_USER",
              "PAGING_MAP_FLAG_WRITE",
              "PAGING_MAP_FLAG_NX",
              "PAGING_MAP_FLAG_PWT",
              "PAGING_MAP_FLAG_PCD",
              "PAGING_MAP_FLAG_USER",
              "PAGING_MAP_FLAG_LARGE_2M",
              "PAGING_RESULT.leaf_entry"):
    assert token in verify, token
assert "call address_space_build_verify_boot_mappings" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_VERIFY" in ABI
assert "mov cr3" not in verify.lower() and "invlpg" not in verify.lower()
print("address-space permission/cache re-verification: 12 structural checks passed")

# The seal captures the final allocator generation, which may be newer than
# the boot-map installation baseline after guarded page-table allocations.
seal = ASM[ASM.index("address_space_build_seal:"): ]
assert "mov r14, [rax + PAGE_ALLOCATOR_INFO.generation]" in seal
assert "mov rcx, [r13 + BOOT_MAP_CONTEXT.page_allocator_info]" in seal
assert "cmp rax, rcx" in seal and "jne .seal_generation" in seal
assert "cmp r14, rdx" in seal and "jb .seal_generation" in seal
assert "mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], r14" in seal
assert "push r14" in seal and "pop r14" in seal
print("address-space final allocator-generation seal checks passed")


# Milestone 38: final activation-readiness gate verifies allocator stability,
# root inactivity, explicit PCID-0 flush policy, boot mappings, and seals the
# paging-space ledger without changing architectural paging state.
assert "GLOBAL address_space_build_prepare_activation" in ASM
prepare = ASM[ASM.index("address_space_build_prepare_activation:"):]
for token in (
    "ADDRESS_SPACE_ACTIVATION_REPORT_READY",
    "DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info",
    "BOOT_MAP_CONTEXT.page_allocator_info",
    "PAGE_ALLOCATOR_INFO.generation",
    "PAGE_ALLOCATOR_INFO.free_pages",
    "PAGE_ALLOCATOR_INFO.owned_pages",
    "PAGE_ALLOCATOR_INFO.total_pages",
    "BOOT_MAP_INSTALL_INFO.allocator_generation",
    "BOOT_MAP_INSTALL_INFO.expected_pages",
    "BOOT_MAP_INSTALL_INFO.committed_pages",
    "DIRECT_MAP_INSTALL_INFO.expected_4k_leaves",
    "DIRECT_MAP_INSTALL_INFO.committed_4k_leaves",
    "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves",
    "DIRECT_MAP_INSTALL_INFO.committed_2m_leaves",
    "ADDRESS_SPACE_BUILD_INFO.sealed_generation",
    "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED",
    "PAGING_SPACE_INFO.pcid",
    "PAGING_SPACE_CONTEXT.active_paging_info",
    "call address_space_build_verify_boot_mappings",
    "call paging_space_seal_for_activation",
    "ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0",
):
    assert token in prepare, token
assert "mov cr3" not in prepare.lower()
assert "invlpg" not in prepare.lower()
assert "ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR" in ABI
assert "ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT" in ABI
assert "ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY" in ABI
assert "ADDRESS_SPACE_ACTIVATION_REPORT_size != 48" in ABI
print("activation readiness gate: 14 structural checks passed")
# The boot-map installer generation is a lower-bound baseline. The build seal
# captures the final allocator generation after any later guarded table allocs.
assert "cmp rdx, [rsp + 144]" in prepare
assert "cmp rcx, [rsp + 144]" in prepare
assert "ja .activation_allocator" in prepare
assert "mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rax" in prepare
pre_start = ASM.index("address_space_build_verify_transition_preconditions:")
pre_end = ASM.index("GLOBAL address_space_build_verify_fault_path", pre_start)
pre = ASM[pre_start:pre_end]
assert "cmp rdx, [rsp + 80]" in pre
assert pre.count("ja .precond_bad_allocator") >= 1
assert "ja .precond_generation_locked" in pre
print("post-boot-map allocator-generation sealing policy checks passed")


# Milestone 69: a sealed inactive root is enrolled into the global root set
# before the address-space build seal becomes visible.
assert "EXTERN paging_root_set_register_inactive" in ASM
assert "call paging_root_set_register_inactive" in ASM
assert "ADDRESS_SPACE_BUILD_CONTEXT.root_set" in ASM
assert "ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor" in ASM
assert "PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY" in ASM
assert ASM.index("call paging_root_set_register_inactive") < ASM.index("ADDRESS_SPACE_BUILD_FLAG_SEALED", ASM.index("address_space_build_seal:"))
print("root inventory lifecycle integration: 7 structural checks passed")


# Milestone 143: readiness is committed only after the final rewalk, locked
# paging-space seal, and post-seal allocator stability check.
prepare_start = ASM.index("address_space_build_prepare_activation:")
prepare_end = ASM.index(".activation_no_record:", prepare_start)
prepare = ASM[prepare_start:prepare_end]
capture_call = prepare.index("call arch_capture_transition_state")
precondition_call = prepare.index("call address_space_build_verify_transition_preconditions")
seal_call = prepare.index("call paging_space_seal_for_activation")
post_seal_generation = prepare.index(
    "mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]", seal_call
)
ready_commit = prepare.index(
    "ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_READY"
)
ordered_positions = (
    prepare.index("call address_space_build_verify_boot_mappings"),
    capture_call,
    prepare.index("test eax, eax", capture_call),
    precondition_call,
    prepare.index("test eax, eax", precondition_call),
    seal_call,
    prepare.index("test eax, eax", seal_call),
    post_seal_generation,
    prepare.index("cmp rax, [rsp + 144]", post_seal_generation),
    ready_commit,
)
assert ordered_positions == tuple(sorted(ordered_positions)), "activation readiness commit order changed"
assert seal_call < post_seal_generation < ready_commit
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

# Idempotent READY is revalidated against both live generations and the
# current inactive-root relationship before returning success.
idempotent = ASM[ASM.index(".activation_idempotent:", prepare_start):prepare_end]
for token in (
    "call paging_space_validate_pair",
    "PAGE_ALLOCATOR_INFO.generation",
    "PAGING_SPACE_INFO.generation",
    "PAGING_SPACE_INFO.activation_generation",
    "PAGING_SPACE_INFO.root_physical",
    "PAGING_SPACE_CONTEXT.active_paging_info",
    "ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0",
):
    assert token in idempotent, token
assert "mov cr3" not in idempotent.lower()
print("activation readiness commit ordering and idempotence: 12 checks passed")


# Milestone 147: the standalone live-state verifier checks the actual
# captured continuation and descriptor-table extents against the inactive root.
assert '%include "include/transition_state.inc"' in ASM
assert "GLOBAL address_space_build_verify_transition_state" in ASM
transition_start = ASM.index("address_space_build_verify_transition_state:")
transition_end = ASM.index("GLOBAL address_space_transition_verify_range", transition_start)
transition = ASM[transition_start:transition_end]
for token in (
    "BSP_TRANSITION_STATE_FLAG_VALID",
    "BSP_TRANSITION_STATE.rip",
    "BSP_TRANSITION_STATE.rsp",
    "BSP_TRANSITION_STATE.rflags",
    "BSP_TRANSITION_STATE.gdtr_base",
    "BSP_TRANSITION_STATE.gdtr_limit",
    "BSP_TRANSITION_STATE.idtr_base",
    "BSP_TRANSITION_STATE.idtr_limit",
    "BSP_TRANSITION_STATE.tr_selector",
    "PAGING_SPACE_CONTEXT.target_paging_info",
    "PAGING_SPACE_CONTEXT.active_paging_info",
    "PAGING_SPACE_CONTEXT.table_resolver",
    "PAGING_SPACE_CONTEXT.resolver_cookie",
    "ADDRESS_SPACE_BUILD_FLAG_SEALED",
    "call address_space_transition_verify_range",
):
    assert token in transition, token
assert transition.count("call address_space_transition_verify_range") == 4
assert "mov rax, [r12 + BSP_TRANSITION_STATE.rsp]" in transition
assert "sub rax, 8" not in transition
assert transition.index("BSP_TRANSITION_STATE.rip") < transition.index("BSP_TRANSITION_STATE.rsp")
assert transition.index("BSP_TRANSITION_STATE.gdtr_base") < transition.index("BSP_TRANSITION_STATE.idtr_base")
assert "mov cr3" not in transition.lower()
assert "invlpg" not in transition.lower()
assert "invpcid" not in transition.lower()
assert "wrmsr" not in transition.lower()
assert "lgdt" not in transition.lower()
assert "lidt" not in transition.lower()
assert "ltr" not in transition.lower()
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


# Milestone 148: validate descriptor bytes, TSS state, live exception stacks,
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

assert "GLOBAL address_space_transition_verify_range" in ASM
range_start = ASM.index("address_space_transition_verify_range:")
range_end = ASM.index("GLOBAL address_space_build_verify_descriptor_state", range_start)
range_helper = ASM[range_start:range_end]
assert "call paging_walk_virtual" in range_helper
assert "PAGING_RESULT.physical_address" in range_helper
assert "PAGING_RESULT.leaf_entry" in range_helper
for token in ("PAGING_RESULT.physical_address", "PAGING_RESULT.page_size", "PAGING_RESULT.effective_flags", "PAGING_RESULT_PRESENT", "PAGING_RESULT_USER", "PAGING_RESULT_WRITABLE", "PAGING_RESULT_NO_EXECUTE"):
    assert token in range_helper, token

descriptor_start = ASM.index("address_space_build_verify_descriptor_state:")
descriptor_end = ASM.index("GLOBAL address_space_build_verify_transition_preconditions", descriptor_start)
descriptor = ASM[descriptor_start:descriptor_end]
for token in (
    "call address_space_build_verify_transition_state",
    "pushfq",
    "test rax, (1 << 9)",
    "sgdt [rsp + 64]",
    "sidt [rsp + 74]",
    "str ax",
    "BSP_TRANSITION_STATE.gdtr_limit",
    "BSP_TRANSITION_STATE.gdtr_base",
    "BSP_TRANSITION_STATE.idtr_limit",
    "BSP_TRANSITION_STATE.idtr_base",
    "BSP_TRANSITION_STATE.tr_selector",
    "BSP_TRANSITION_STATE.cs_selector",
    "BSP_TRANSITION_STATE.ss_selector",
    "BSP_TRANSITION_STATE.ds_selector",
    "BSP_TRANSITION_STATE.es_selector",
    "BSP_TRANSITION_STATE.fs_selector",
    "BSP_TRANSITION_STATE.gs_selector",
    "BSP_GDT_CODE_DESCRIPTOR",
    "BSP_GDT_DATA_DESCRIPTOR",
    "BSP_GDT_USER_DATA_DESCRIPTOR",
    "BSP_GDT_USER_CODE_DESCRIPTOR",
    "BSP_GDT_TSS_DESCRIPTOR_OFFSET",
    "BSP_GDT_TSS_ACCESS_BUSY",
    "BSP_TSS_LIMIT",
    "BSP_TSS_RSP0",
    "BSP_TSS_IST1",
    "BSP_TSS_IST2",
    "BSP_TSS_IST3",
    "BSP_TSS_IST4",
    "BSP_TSS_IST7",
    "BSP_TSS_RESERVED2",
    "BSP_TSS_IO_MAP_BASE",
    "BSP_TSS_STACK_BYTES",
    "BSP_IDT_ENTRY_COUNT",
    "BSP_IDT_INTERRUPT_GATE_ATTR",
    "BSP_KERNEL_CS_SELECTOR",
    "call address_space_transition_verify_range",
    "PAGING_SPACE_CONTEXT.table_resolver",
    "PAGING_SPACE_CONTEXT.resolver_cookie",
):
    assert token in descriptor, token
assert descriptor.count("VERIFY_TSS_STACK ") == 5
assert "sub rsp, 88" in descriptor
assert "add rsp, 88" in descriptor
assert ".descriptor_early_input:\n    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT\n    ret" in descriptor
assert "cmp qword [r13 + BSP_TSS_IST4], 0" in descriptor
assert "cmp qword [r13 + BSP_TSS_IST7], 0" in descriptor
assert "cmp qword [r13 + BSP_TSS_RESERVED2], 0" in descriptor
assert "cmp word [r13 + BSP_TSS_IO_MAP_BASE], BSP_TSS_SIZE" in descriptor
assert "cmp rax, BSP_IDT_ENTRY_COUNT" in descriptor
assert "cmp qword [rsp + 24], BSP_USER_SYSCALL_VECTOR" in descriptor
assert "cmp byte [r11 + 5], BSP_IDT_USER_GATE_ATTR" in descriptor
assert "cmp byte [r11 + 5], BSP_IDT_INTERRUPT_GATE_ATTR" in descriptor
for vector, ist in ((2, 2), (8, 1), (18, 3)):
    assert f"cmp qword [rsp + 24], {vector}" in descriptor
    assert f"mov edx, {ist}" in descriptor
assert "mov cr3" not in descriptor.lower()
assert "invlpg" not in descriptor.lower()
assert "invpcid" not in descriptor.lower()
assert "wrmsr" not in descriptor.lower()
assert "lgdt" not in descriptor.lower()
assert "lidt" not in descriptor.lower()
assert "ltr" not in descriptor.lower()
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


# Milestone 150: reconcile the 144-byte live CPU snapshot with the fresh
# active paging context, the inactive candidate root, and segment-base anchors.
assert "GLOBAL address_space_build_verify_cpu_state" in ASM
cpu_start = ASM.index("address_space_build_verify_cpu_state:")
cpu_end = ASM.index("GLOBAL address_space_build_verify_descriptor_state", cpu_start)
cpu_state = ASM[cpu_start:cpu_end]
for token in (
    "call paging_space_validate_pair",
    "ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info",
    "ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context",
    "PAGING_SPACE_CONTEXT.target_paging_info",
    "PAGING_SPACE_CONTEXT.active_paging_info",
    "PAGING_INFO.cr0",
    "PAGING_INFO.cr3_raw",
    "PAGING_INFO.cr4",
    "PAGING_INFO.efer",
    "BSP_TRANSITION_STATE.cr0",
    "BSP_TRANSITION_STATE.cr3",
    "BSP_TRANSITION_STATE.cr4",
    "BSP_TRANSITION_STATE.efer",
    "PAGING_SPACE_INFO.pcid",
    "PAGING_FLAG_WRITE_PROTECT",
    "PAGING_FLAG_NXE",
    "PAGING_FLAG_LA57",
    "PAGING_FLAG_PCID",
    "PAGING_FLAG_GLOBAL_PAGES",
    "PAGING_FLAG_PAGE_1G",
    "ADDRESS_SPACE_BUILD_ERROR_CPU_MODE",
    "ADDRESS_SPACE_BUILD_ERROR_STALE",
    "pushfq",
    "test rax, (1 << 9)",
    "mov ecx, 0xC0000100",
    "mov ecx, 0xC0000101",
    "mov ecx, 0xC0000102",
    "BSP_TRANSITION_STATE.fs_base",
    "BSP_TRANSITION_STATE.gs_base",
    "BSP_TRANSITION_STATE.kernel_gs_base",
    "call address_space_transition_verify_range",
):
    assert token in cpu_state, token

assert "ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE" in ABI
range_policy_start = ASM.index("address_space_transition_verify_range:")
range_policy_end = ASM.index("GLOBAL address_space_build_verify_cpu_state", range_policy_start)
range_policy = ASM[range_policy_start:range_policy_end]
for token in (
    "cmp rax, 0x1000",
    "cmp rax, 0x200000",
    "cmp rax, 0x40000000",
    "(1 << 3) | (1 << 4) | (1 << 8) | (1 << 12)",
    "(1 << 3) | (1 << 4) | (1 << 7) | (1 << 8)",
):
    assert token in range_policy, token

for control_field, paging_field in (
    ("BSP_TRANSITION_STATE.cr0", "PAGING_INFO.cr0"),
    ("BSP_TRANSITION_STATE.cr3", "PAGING_INFO.cr3_raw"),
    ("BSP_TRANSITION_STATE.cr4", "PAGING_INFO.cr4"),
    ("BSP_TRANSITION_STATE.efer", "PAGING_INFO.efer"),
):
    assert control_field in cpu_state and paging_field in cpu_state
assert "cmp dword [rax + PAGING_SPACE_INFO.pcid], 0" in cpu_state
assert "bt rax, 63" in cpu_state
assert "test eax, 0xFFF" in cpu_state
assert "test eax, 0xFE0" in cpu_state
assert "VERIFY_CPU_SEGMENT_BASE " in cpu_state
assert cpu_state.count("VERIFY_CPU_SEGMENT_BASE ") == 4
assert cpu_state.count("rdmsr") == 3
for token in (
    "VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.fs_base",
    "VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.gs_base",
    "VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.kernel_gs_base",
    "mov r9d, ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE",
    "mov r8d, 1",
):
    assert token in cpu_state, token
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

# M148 descriptor verification now composes M147 range and M150 CPU-state
# verification, but startup and activation readiness remain disconnected.
assert "call address_space_build_verify_cpu_state" in descriptor
assert "call address_space_build_verify_cpu_state" not in ENTRY.lower()
prepare_start = ASM.index("address_space_build_prepare_activation:")
prepare_end = ASM.find("\nGLOBAL ", prepare_start + 1)
prepare_block = ASM[prepare_start:] if prepare_end < 0 else ASM[prepare_start:prepare_end]
assert "call address_space_build_verify_cpu_state" not in prepare_block
assert "ADDRESS_SPACE_BUILD_ERROR_CPU_MODE" in ABI
print("paging-mode and segment-base continuity audit: 35 structural checks passed")


# Milestone 151: verify live PAT/MTRR state and require effective WB for every
# physical page used by the M147/M148/M150 transition continuity audit.
assert "GLOBAL cache_policy_verify_live_snapshot" in CACHE_POLICY_ASM
assert "GLOBAL cache_policy_range_is_wb" in CACHE_POLICY_ASM
assert '%include "include/cache_policy.inc"' in ASM
assert "EXTERN cache_policy_verify_live_snapshot" in ASM
assert "EXTERN cache_policy_range_is_wb" in ASM

live_start = CACHE_POLICY_ASM.index("cache_policy_verify_live_snapshot:")
live_end = CACHE_POLICY_ASM.index("cache_policy_range_is_wb:", live_start)
live_cache = CACHE_POLICY_ASM[live_start:live_end]
for token in (
    "CACHE_POLICY_INFO.flags",
    "CACHE_POLICY_INFO.last_error",
    "CACHE_POLICY_INFO.physical_address_bits",
    "CACHE_POLICY_INFO.variable_count",
    "CACHE_POLICY_INFO.variable_capacity",
    "CACHE_POLICY_INFO.ranges_pointer",
    "CACHE_POLICY_INFO.pat_msr",
    "CACHE_POLICY_INFO.mtrr_cap",
    "CACHE_POLICY_INFO.mtrr_def_type",
    "CACHE_POLICY_INFO.fixed_mtrrs",
    "CACHE_POLICY_INFO.cr0_snapshot",
    "mov ecx, 0x277",
    "mov ecx, 0xFE",
    "mov ecx, 0x2FF",
    "mov ecx, 0x250",
    "add ecx, 0x268",
    "add ecx, 0x200",
    "inc ecx",
    "CACHE_MTRR_RANGE.base",
    "CACHE_MTRR_RANGE.end",
    "CACHE_MTRR_RANGE.memory_type",
    "CACHE_MTRR_RANGE.flags",
    "CACHE_POLICY_ERROR_MSR",
    "CACHE_POLICY_ERROR_MTRR",
    "CACHE_POLICY_ERROR_PAT",
    "CACHE_POLICY_ERROR_LEDGER",
):
    assert token in live_cache, token
assert live_cache.count("rdmsr") >= 5
assert "mov ecx, 0xFE" in live_cache and "mov ecx, 0x2FF" in live_cache
assert "mov ecx, 0x277" in live_cache
assert "0x200" in live_cache and "CACHE_MTRR_RANGE_VALID" in live_cache
for forbidden in (
    r"(?m)^\s*wrmsr\b",
    r"(?m)^\s*mov\s+cr0\s*,",
    r"(?m)^\s*mov\s+cr3\s*,",
    r"(?m)^\s*mov\s+cr4\s*,",
    r"(?m)^\s*invlpg\b",
    r"(?m)^\s*invpcid\b",
):
    assert re.search(forbidden, live_cache) is None, forbidden

range_start = ASM.index("address_space_transition_verify_range:")
range_end = ASM.index("GLOBAL address_space_build_verify_cpu_state", range_start)
range_helper = ASM[range_start:range_end]
assert "pushfq" in range_helper and "test rax, (1 << 9)" in range_helper
assert "mov [rsp], r10" in range_helper
assert "mov rdi, [rsp]" in range_helper
assert "call cache_policy_verify_live_snapshot" in range_helper
assert "mov edx, 0x1000" in range_helper
assert "call cache_policy_range_is_wb" in range_helper
assert "jnz .transition_range_error" in range_helper
# Leaf-size inspection clobbers EAX; permission checks must reload effective
# PTE flags rather than testing the numeric page-size value (for example 0x1000).
permission_start = range_helper.index(".transition_range_permissions:")
page_size_check = range_helper.index("PAGING_RESULT.page_size", range_helper.index(".transition_range_page:"))
effective_flags_reload = range_helper.index(
    "mov eax, [rsp + 8 + PAGING_RESULT.effective_flags]", permission_start
)
write_permission_check = range_helper.index("test eax, PAGING_RESULT_WRITABLE", permission_start)
assert page_size_check < permission_start < effective_flags_reload < write_permission_check

transition_start = ASM.index("address_space_build_verify_transition_state:")
transition_end = ASM.index("GLOBAL address_space_transition_verify_range", transition_start)
transition = ASM[transition_start:transition_end]
assert "mov r15, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]" in transition
assert "call cache_policy_verify_live_snapshot" in transition
assert transition.count("mov r10, r15") == 4
assert transition.count("call address_space_transition_verify_range") == 4

cpu_start = ASM.index("address_space_build_verify_cpu_state:")
cpu_end = ASM.index("GLOBAL address_space_build_verify_descriptor_state", cpu_start)
cpu_state = ASM[cpu_start:cpu_end]
assert "DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info" in cpu_state
assert "call cache_policy_verify_live_snapshot" in cpu_state
assert "mov [rsp], rax" in cpu_state
assert "mov r10, [rsp]" in cpu_state
assert "call address_space_transition_verify_range" in cpu_state

descriptor_start = ASM.index("address_space_build_verify_descriptor_state:")
descriptor_end = ASM.index("GLOBAL address_space_build_verify_transition_preconditions", descriptor_start)
descriptor = ASM[descriptor_start:descriptor_end]
assert "mov [rsp + 16], rax" in descriptor
assert descriptor.count("mov r10, [rsp + 16]") == 3
assert descriptor.count("call address_space_transition_verify_range") == 3
assert "call address_space_build_verify_transition_state" in descriptor
assert "call address_space_build_verify_cpu_state" in descriptor
assert "call address_space_build_verify_descriptor_state" not in ENTRY.lower()
prepare_start = ASM.index("address_space_build_prepare_activation:")
prepare_end = ASM.find("\\nGLOBAL ", prepare_start + 1)
prepare_block = ASM[prepare_start:] if prepare_end < 0 else ASM[prepare_start:prepare_end]
assert "call address_space_build_verify_transition_state" not in prepare_block
assert "call address_space_build_verify_cpu_state" not in prepare_block
assert "call address_space_build_verify_descriptor_state" not in prepare_block
print("live PAT/MTRR candidate-root cache continuity audit: 42 structural checks passed")


# Milestone 152: aggregate transition preconditions are accepted only when
# paging-space, allocator, root inventory, build, callback and cache snapshots
# remain unchanged across the full M147-M151/M148 audit.
assert "GLOBAL address_space_build_verify_transition_preconditions" in ASM
pre_start = ASM.index("address_space_build_verify_transition_preconditions:")
pre_end = ASM.index("GLOBAL address_space_build_verify_fault_path", pre_start)
preconditions = ASM[pre_start:pre_end]
for token in (
    "call paging_space_validate_pair",
    "call address_space_build_verify_fault_path",
    "call paging_global_lock_try_acquire",
    "call paging_global_lock_release",
    "call paging_root_set_validate_locked",
    "PAGING_ROOT_SET_INFO.generation",
    "PAGING_ROOT_SET_INFO.count",
    "PAGING_ROOT_SET_INFO.capacity",
    "PAGING_ROOT_SET_INFO.roots_pointer",
    "PAGING_SPACE_INFO.generation",
    "PAGING_SPACE_INFO.activation_generation",
    "PAGING_SPACE_INFO.mapping_count",
    "PAGING_SPACE_INFO.mappings_pointer",
    "PAGE_ALLOCATOR_INFO.generation",
    "PAGE_ALLOCATOR_INFO.free_ranges_pointer",
    "PAGE_ALLOCATOR_INFO.owners_pointer",
    "PAGE_ALLOCATOR_INFO.total_pages",
    "PAGE_ALLOCATOR_INFO.free_pages",
    "PAGE_ALLOCATOR_INFO.owned_pages",
    "ADDRESS_SPACE_BUILD_INFO.sealed_generation",
    "DIRECT_MAP_INSTALL_INFO.allocator_generation",
    "BOOT_MAP_INSTALL_INFO.allocator_generation",
    "PAGING_SPACE_CONTEXT.table_resolver",
    "PAGING_SPACE_CONTEXT.table_owner_validator",
    "PAGING_SPACE_CONTEXT.target_validator",
    "PAGING_SPACE_CONTEXT.serialization_lock",
    "call cache_policy_verify_live_snapshot",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE",
):
    assert token in preconditions, token

assert preconditions.count("call paging_global_lock_try_acquire") == 2
assert preconditions.count("call paging_root_set_validate_locked") == 2
assert preconditions.count("call cache_policy_verify_live_snapshot") == 3
assert preconditions.count("call address_space_build_verify_fault_path") == 1
assert "call address_space_build_verify_descriptor_state" not in preconditions
assert preconditions.count("call paging_space_validate_pair") == 3
assert preconditions.count("call .precond_check_candidate_root") == 2
assert "cmp rax, [rsp + 88]" in preconditions
assert "cmp rax, [rsp + 64]" in preconditions
assert "cmp rax, [rsp + 80]" in preconditions
assert "cmp rdx, [rsp + 112]" in preconditions
assert "cmp eax, [rsp + 324]" in preconditions
assert "mov dword [rsp + 320], 1" in preconditions
assert "mov dword [rsp + 320], 0" in preconditions
assert "sub rsp, 472" in preconditions
assert "add rsp, 472" in preconditions
first_lock = preconditions.index("call paging_global_lock_try_acquire")
first_space_generation = preconditions.index("mov rax, [r13 + PAGING_SPACE_INFO.generation]")
first_allocator_generation = preconditions.index("mov rcx, [rax + PAGE_ALLOCATOR_INFO.generation]")
assert first_lock < first_space_generation < first_allocator_generation
exception_path_audit = preconditions.index("call address_space_build_verify_fault_path")
first_release = preconditions.index("call paging_global_lock_release")
second_lock = preconditions.index("call paging_global_lock_try_acquire", first_lock + 1)
second_release = preconditions.index("call paging_global_lock_release", first_release + 1)
assert first_release < exception_path_audit < second_lock < second_release
for token in (
    "PAGING_SPACE_CONTEXT.resolver_cookie",
    "PAGING_SPACE_CONTEXT.table_owner_cookie",
    "PAGING_SPACE_CONTEXT.target_cookie",
    "PAGING_SPACE_CONTEXT.serialization_lock",
    "PAGING_SPACE_CONTEXT.flags",
    "PAGING_SPACE_INFO.mappings_pointer",
    "PAGE_ALLOCATOR_INFO.free_range_count",
    "PAGE_ALLOCATOR_INFO.free_range_capacity",
    "PAGE_ALLOCATOR_INFO.owner_count",
    "PAGE_ALLOCATOR_INFO.owner_capacity",
    "DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info",
    "DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info",
    "DIRECT_MAP_INSTALL_CONTEXT.install_info",
    "BOOT_MAP_CONTEXT.page_allocator_info",
    "BOOT_MAP_CONTEXT.cache_policy_info",
    "BOOT_MAP_CONTEXT.install_info",
):
    assert token in preconditions, token
candidate_scan = preconditions[
    preconditions.index(".precond_check_candidate_root:"):
    preconditions.index(".precond_registry_locked:")
]
# This is a local CALL, so its frame-relative references include the pushed
# return-address slot and must be eight bytes beyond the caller's local slots.
assert "mov r14, [rsp + 112]" in candidate_scan
assert "mov ecx, [rsp + 104]" in candidate_scan
assert "mov r8, [rsp + 32]" in candidate_scan
assert "cmp r8, [rsp + 128]" in candidate_scan
assert "PAGING_ROOT_FLAG_INACTIVE" in candidate_scan

for forbidden in (
    r"(?m)^\\s*mov\\s+cr[0-4]\\s*,",
    r"(?m)^\\s*wrmsr\\b",
    r"(?m)^\\s*invlpg\\b",
    r"(?m)^\\s*invpcid\\b",
    r"(?m)^\\s*lgdt\\b",
    r"(?m)^\\s*lidt\\b",
    r"(?m)^\\s*ltr\\b",
):
    assert re.search(forbidden, preconditions) is None, forbidden
assert "call address_space_build_verify_transition_preconditions" not in ENTRY.lower()
assert "call arch_capture_transition_state" in prepare_block
assert "call address_space_build_verify_transition_preconditions" in prepare_block
assert prepare_block.index("call arch_capture_transition_state") < prepare_block.index("call address_space_build_verify_transition_preconditions")
assert prepare_block.index("call address_space_build_verify_transition_preconditions") < prepare_block.index("call paging_space_seal_for_activation")
assert "sub rsp, 152" in prepare_block and "add rsp, 152" in prepare_block
assert "mov [rsp + 144], rax" in prepare_block
assert "cmp rdx, [rsp + 144]" in prepare_block
assert "cmp rax, [rsp + 144]" in prepare_block
assert "mov rdi, rsp" in prepare_block and "mov rsi, rsp" in prepare_block
assert "test eax, eax\n    jnz .activation_record" in prepare_block
assert (8 - (6 * 8) - 152) % 16 == 0  # entry RSP=8, six saved registers, aligned 152-byte local frame
capture_error_start = prepare_block.index(".activation_capture_error:")
capture_error_end = prepare_block.index(".activation_bad_context:", capture_error_start)
capture_error = prepare_block[capture_error_start:capture_error_end]
assert "mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT" in capture_error
assert "jmp .activation_record" in capture_error
precondition_return = prepare_block[
    prepare_block.index("call address_space_build_verify_transition_preconditions"):
    prepare_block.index("call paging_space_seal_for_activation")
]
assert "test eax, eax\n    jnz .activation_record" in precondition_return
assert "mov eax," not in precondition_return  # preserve the verifier's precise error code
assert "call address_space_build_verify_transition_preconditions" not in ENTRY.lower()
for forbidden in (
    r"(?im)^\s*mov\s+cr[0-4]\s*,",
    r"(?im)^\s*wrmsr\b",
    r"(?im)^\s*invlpg\b",
    r"(?im)^\s*invpcid\b",
    r"(?im)^\s*lgdt\b",
    r"(?im)^\s*lidt\b",
    r"(?im)^\s*ltr\b",
):
    assert re.search(forbidden, prepare_block) is None, forbidden
for token in (
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK 17",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY 18",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE 19",
    "ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE 20",
):
    assert token in ABI
print("sealed transition precondition snapshot: 50 structural checks passed")


# Milestone 152: prove the NMI/double-fault/MCE entry and fatal-dispatch
# dependency chain is resident in the candidate root, including its serial
# diagnostic dependencies and linker-section ownership.
assert "GLOBAL address_space_build_verify_fault_path" in ASM
fault_start = ASM.index("address_space_build_verify_fault_path:")
fault_end = ASM.index("address_space_build_verify_boot_mappings", fault_start)
fault_path = ASM[fault_start:fault_end]
assert "call address_space_build_verify_descriptor_state" in fault_path
for token in (
    "VERIFY_FAULT_PATH_RANGE isr_common, isr_common_end",
    "VERIFY_FAULT_PATH_RANGE kernel_exception_dispatch, kernel_exception_dispatch_end",
    "VERIFY_FAULT_PATH_RANGE arch_serial_write, arch_serial_write_end",
    "VERIFY_FAULT_PATH_RANGE exception_halt_message, exception_halt_message_end",
    "VERIFY_FAULT_PATH_RANGE exception_cs_diagnostic, exception_cs_diagnostic_end",
    "VERIFY_FAULT_PATH_RANGE nmi_exception_message, nmi_exception_message_end",
    "VERIFY_FAULT_PATH_RANGE mce_exception_message, mce_exception_message_end",
    "VERIFY_FAULT_PATH_RANGE double_fault_exception_message, double_fault_exception_message_end",
    "VERIFY_FAULT_PATH_RANGE double_fault_test_trigger, double_fault_test_trigger_end",
    "VERIFY_FAULT_PATH_RANGE fault_diagnostics_start, fault_diagnostics_end",
    "VERIFY_FAULT_PATH_RANGE serial_ready, serial_ready_end",
    "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC",
    "ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX",
    "ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX",
    "DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info",
    "PAGING_SPACE_CONTEXT.table_resolver",
    "PAGING_SPACE_CONTEXT.resolver_cookie",
    "call address_space_transition_verify_range",
):
    assert token in fault_path, token
assert fault_path.count("VERIFY_FAULT_PATH_RANGE ") == 12  # macro definition + 11 ranges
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
serial_start = SERIAL_ASM.index("arch_serial_write:")
serial_end = SERIAL_ASM.index("arch_serial_write_end:", serial_start)
serial_write = SERIAL_ASM[serial_start:serial_end]
for token in (
    "cmp byte [rel serial_ready], 1",
    "mov ecx, UART_POLL_LIMIT",
    ".wait:",
    "in al, dx",
    "loop .wait",
    "jmp .advance",
    "out dx, al",
):
    assert token in serial_write, token
assert "UART_POLL_LIMIT 0x10000" in SERIAL_ASM
assert "COM1_BASE       0x3F8" in SERIAL_ASM
serial_init = SERIAL_ASM[SERIAL_ASM.index("arch_serial_init:"):SERIAL_ASM.index("arch_serial_write_hex64:")]
assert "mov dx, UART_IER" in serial_init and "xor al, al" in serial_init
assert "global serial_ready" in SERIAL_ASM and "serial_ready_end:" in SERIAL_ASM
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
    "lea rax, [rel __image_start]",
    "[r12 + BI_KERNEL_BASE]",
    "[r12 + BI_KERNEL_SIZE]",
    "lea rdx, [rel __kernel_memory_end]",
    "lea rsi, [rel __kernel_text_start]",
    "lea rdx, [rel __kernel_text_end]",
    "lea rsi, [rel __kernel_rodata_start]",
    "lea rdx, [rel __kernel_rodata_end]",
    "lea rsi, [rel __kernel_data_start]",
    "lea rdx, [rel __kernel_memory_end]",
    "call boot_map_emit_kernel_section",
    "call boot_map_require_wb",
):
    assert token in BOOT_MAP_ASM, token
verify_boot_start = ASM.index("address_space_build_verify_boot_mappings:")
verify_boot_end = ASM.index("address_space_build_seal:", verify_boot_start)
verify_boot = ASM[verify_boot_start:verify_boot_end]
for token in (
    "BOOT_MAP_PLAN_INFO.range_count",
    "BOOT_MAP_RANGE.base",
    "BOOT_MAP_RANGE.length",
    "call paging_walk_virtual",
    "PAGING_RESULT.physical_address",
    "PAGING_RESULT.effective_flags",
    "PAGING_RESULT_PRESENT",
    "PAGING_RESULT_USER",
    "PAGING_RESULT_WRITABLE",
    "PAGING_RESULT_NO_EXECUTE",
):
    assert token in verify_boot, token
seal_start = ASM.index("address_space_build_seal:")
seal_end = ASM.index("address_space_build_prepare_activation:", seal_start)
assert "call address_space_build_verify_boot_mappings" in ASM[seal_start:seal_end]

# This is a standalone verification API only. Normal startup and activation
# readiness remain unchanged; no NMI/MCE fault-injection result is claimed.
assert "call address_space_build_verify_fault_path" not in ENTRY.lower()
assert "call address_space_build_verify_fault_path" not in ASM[ASM.index("address_space_build_prepare_activation:"):]
print("NMI/double-fault/MCE fatal-path continuity: 48 structural checks passed")

# M175: the inactive build installs boot-continuity mappings after the direct
# map, budgets their combined table journal/access-registry footprint, and
# keeps the custom boot owner classes valid in the persistent mapping ledger.
assert "GLOBAL address_space_build_validate_mapping_owner" in ASM
owner = ASM[ASM.index("address_space_build_validate_mapping_owner:"):ASM.index("address_space_build_inactive:")]
for token in ("ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags",
              "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info",
              "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context",
              "call page_allocator_validate_mapping_owner",
              "call boot_map_target_validate",
              "BOOT_MAP_PLAN_INFO.ranges_pointer"):
    assert token in owner, token
build = ASM[ASM.index("address_space_build_inactive:"):ASM.index("address_space_build_seal:")]
assert "call direct_map_install" in build
assert "call boot_map_plan_build" not in build
assert "call boot_map_install" in build
assert build.index("call direct_map_install") < build.index("call boot_map_install")
assert "BOOT_MAP_PLAN_INFO.level_count" in build
assert "PAGING_INFO.level_count" in build
for token in ("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count",
              "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity",
              "PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)",
              "ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context",
              "ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK",
              "address_space_build_validate_mapping_owner"):
    assert token in build, token
assert "mov [r15 + PAGING_SPACE_CONTEXT.target_validator], rdx" in build
assert "mov [r15 + PAGING_SPACE_CONTEXT.target_cookie], rax" in build
assert "mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]\n    mov [r15 + PAGING_SPACE_CONTEXT.target_cookie], rax" in build

# M175: the final seal accepts an already-registered inactive root only when
# its resolver and ownership descriptor exactly match the build context.
seal = ASM[ASM.index("address_space_build_seal:"):]
for token in (".seal_root_existing_loop",
              ".seal_root_existing_match",
              "PAGING_ROOT_DESCRIPTOR.table_resolver",
              "PAGING_ROOT_DESCRIPTOR.resolver_cookie",
              "PAGING_ROOT_DESCRIPTOR.table_owner_validator",
              "PAGING_ROOT_DESCRIPTOR.owner_cookie"):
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

# M177: the installed RAM direct map is re-walked at both final boundaries.
direct_verify = ASM[
    ASM.index("address_space_build_verify_direct_mappings:"):
    ASM.index("; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.\n; This final seal")
]
for token in ("DIRECT_MAP_INFO.range_count", "DIRECT_MAP_RANGE.physical_base",
              "DIRECT_MAP_RANGE.virtual_base", "DIRECT_MAP_RANGE.page_count",
              "DIRECT_MAP_INSTALL_INFO.expected_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_2m_leaves",
              "DIRECT_MAP_INFO.total_bytes", "call cache_policy_range_is_wb",
              "call paging_walk_virtual", "PAGING_RESULT.physical_address",
              "PAGING_RESULT.page_size", "PAGING_RESULT_PRESENT",
              "PAGING_RESULT_WRITABLE", "PAGING_RESULT_NO_EXECUTE",
              "PAGING_RESULT_USER", "DIRECT_MAP_INFO.virtual_base"):
    assert token in direct_verify, token
assert "cmp dword [r10 + DIRECT_MAP_RANGE.reserved], 0" in direct_verify
assert "cmp rax, [r10 + DIRECT_MAP_RANGE.virtual_base]" in direct_verify
assert "rsp + 88 + DIRECT_MAP_RANGE" not in direct_verify
assert direct_verify.count("call paging_walk_virtual") == 1
assert ASM.count("call address_space_build_verify_direct_mappings") == 2
seal_start = ASM.index("address_space_build_seal:")
seal_end = ASM.index(".seal_verify_error:", seal_start)
seal = ASM[seal_start:seal_end]
assert seal.index("call address_space_build_verify_boot_mappings") < seal.index("call address_space_build_verify_direct_mappings")
activation = ASM[ASM.index("address_space_build_prepare_activation:"):]
assert activation.index("call address_space_build_verify_direct_mappings") < activation.index("call address_space_build_verify_boot_mappings")
assert "mov cr3" not in direct_verify.lower() and "invlpg" not in direct_verify.lower()
print("M177 direct-map final rewalk source contracts passed")

leaf_helper = ASM[ASM.index(".dmv_check_leaf:"):ASM.index(".dmv_leaf_bad:")]
assert "mov rsi, [rsp + 72]" in leaf_helper
assert "cmp rax, [rsp + 56]" in leaf_helper
assert "add [rsp + 56], rax" in leaf_helper
assert "add [rsp + 72], rax" in leaf_helper

