; Ordered orchestration for a complete inactive kernel address space.
; This routine does not activate CR3. Any failure after direct-map construction
; leaves the target root inactive and unsuitable for activation; destroy it as
; a whole rather than attempting to resume a partially built transaction.
BITS 64
DEFAULT REL
%include "include/address_space_build.inc"
%include "include/transition_state.inc"
%include "include/x86_64_descriptor.inc"
%include "include/direct_map_install.inc"
%include "include/memory_info.inc"
%include "include/boot_map.inc"
%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/direct_map.inc"
%include "include/cache_policy.inc"
EXTERN direct_map_install
EXTERN boot_map_install
EXTERN boot_map_target_validate
EXTERN page_allocator_validate_mapping_owner
EXTERN page_allocator_validate_table_owner_claim
EXTERN paging_space_register_verified
EXTERN paging_walk_virtual
EXTERN paging_space_seal_for_activation
EXTERN paging_space_validate_pair
EXTERN paging_space_validate_ledger
EXTERN page_allocator_validate_mapping_owner_claim
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_root_set_validate_locked
EXTERN cache_policy_verify_live_snapshot
EXTERN cache_policy_range_is_wb
EXTERN arch_capture_transition_state
EXTERN paging_root_set_register_inactive
EXTERN address_space_build_stage
EXTERN address_space_build_ledger_range
EXTERN address_space_build_ledger_error
EXTERN address_space_build_owner_detail
EXTERN address_space_build_owner_pa
EXTERN address_space_build_owner_owner
EXTERN address_space_build_owner_flags
EXTERN address_space_build_owner_probe_status
EXTERN address_space_build_owner_call_count
EXTERN address_space_build_owner_callback_result
EXTERN address_space_ledger_validator_seen
EXTERN address_space_ledger_cookie_seen
EXTERN address_space_ledger_pa_seen
EXTERN address_space_ledger_owner_seen
EXTERN address_space_ledger_flags_seen
EXTERN address_space_ledger_return_seen
EXTERN isr_common
EXTERN isr_common_end
EXTERN kernel_exception_dispatch
EXTERN kernel_exception_dispatch_end
EXTERN fault_diagnostics_start
EXTERN fault_diagnostics_end
EXTERN exception_halt_message
EXTERN exception_halt_message_end
EXTERN exception_cs_diagnostic
EXTERN exception_cs_diagnostic_end
EXTERN nmi_exception_message
EXTERN nmi_exception_message_end
EXTERN mce_exception_message
EXTERN mce_exception_message_end
EXTERN double_fault_exception_message
EXTERN double_fault_exception_message_end
EXTERN double_fault_test_trigger
EXTERN double_fault_test_trigger_end
EXTERN arch_serial_write
EXTERN arch_serial_write_end
EXTERN serial_ready
EXTERN serial_ready_end
SECTION .text
GLOBAL address_space_build_inactive
GLOBAL address_space_build_validate_mapping_owner

; RDI=physical page, ESI=owner ID, EDX=map flags, RCX=ADDRESS_SPACE_MAPPING_OWNER_CONTEXT *.
; User-image rows are checked against allocator ownership; boot-continuity
; owners are checked against the immutable BOOT_MAP_PLAN_INFO range set.
address_space_build_validate_mapping_owner:
    inc dword [rel address_space_build_owner_call_count]
    mov dword [rel address_space_build_owner_detail], 1
    mov [rel address_space_build_owner_pa], rdi
    mov [rel address_space_build_owner_owner], esi
    mov [rel address_space_build_owner_flags], edx
    test rdi, 0xFFF
    jnz .mapping_owner_no
    test esi, esi
    jz .mapping_owner_no
    test rcx, rcx
    jz .mapping_owner_no
    test rcx, 7
    jnz .mapping_owner_no
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rcx
    mov r12, rdi
    mov r13d, esi
    mov r14d, edx
    cmp dword [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags], ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
    jne .mapping_owner_done_no
    cmp dword [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved], 0
    jne .mapping_owner_done_no
    mov rax, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info]
    test rax, rax
    jz .mapping_owner_done_no
    test rax, 7
    jnz .mapping_owner_done_no
    mov rax, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context]
    test rax, rax
    jz .mapping_owner_done_no
    test rax, 7
    jnz .mapping_owner_done_no
    mov dword [rel address_space_build_owner_detail], 2

    ; The LAPIC ledger owner is a dedicated stable tag, not a page-allocator
    ; owner class or a boot-map range. Its physical extent is exactly the
    ; preflighted MADT LAPIC page; the guarded commit independently revalidates
    ; the live MMIO handle and UC policy before publishing its PTE.
    cmp r13d, 0x454D564E
    je .mapping_owner_nvme
    cmp r13d, 0x4C415049
    jne .mapping_owner_classify
    mov rax, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base]
    test rax, rax
    jz .mapping_owner_done_no
    cmp r12, rax
    jne .mapping_owner_done_no
    cmp r14d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .mapping_owner_done_no
    mov dword [rel address_space_build_owner_detail], 0x4C415049
    jmp .mapping_owner_done_yes

.mapping_owner_nvme:
    ; M220: the NVMe ledger owner is the stable "NVME" tag for exactly the
    ; claimed BAR0 register page; the guarded commit revalidates the live
    ; MMIO handle and UC policy before PTE publication.
    mov rax, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.nvme_physical_base]
    test rax, rax
    jz .mapping_owner_done_no
    cmp r12, rax
    jb .mapping_owner_done_no
    add rax, 0x2000                 ; NVME_CLAIM_BYTES: register + doorbell pages
    cmp r12, rax
    jae .mapping_owner_done_no
    cmp r14d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .mapping_owner_done_no
    mov dword [rel address_space_build_owner_detail], 0x454D564E
    jmp .mapping_owner_done_yes

.mapping_owner_classify:
    cmp r13d, PAGE_OWNER_USER_IMAGE
    je .mapping_owner_user_image
    cmp r13d, PAGE_OWNER_AP_CPU_LOCAL
    jbe .mapping_owner_allocator
    mov r15, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context]
    cmp dword [r15 + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .mapping_owner_done_no
    cmp dword [r15 + BOOT_MAP_CONTEXT.reserved], 0
    jne .mapping_owner_done_no
    mov rax, [r15 + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .mapping_owner_done_no
    test rax, 7
    jnz .mapping_owner_done_no
    mov edx, [rax + BOOT_MAP_PLAN_INFO.flags]
    mov ecx, edx
    and ecx, ~(BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY | BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED)
    jnz .mapping_owner_done_no
    and edx, (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
    cmp edx, (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
    jne .mapping_owner_done_no
    mov dword [rel address_space_build_owner_detail], 3
    mov r8, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    test r8, r8
    jz .mapping_owner_done_no
    cmp r8, [r15 + BOOT_MAP_CONTEXT.ranges_pointer]
    jne .mapping_owner_done_no
    mov [rsp], r8
    mov dword [rel address_space_build_owner_detail], 4
    mov ebp, [rax + BOOT_MAP_PLAN_INFO.range_count]
    cmp ebp, [rax + BOOT_MAP_PLAN_INFO.range_capacity]
    ja .mapping_owner_done_no
    cmp ebp, [r15 + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .mapping_owner_done_no
    cmp ebp, BOOT_MAP_MAX_RANGES
    ja .mapping_owner_done_no
    xor ebp, ebp
.mapping_owner_boot_range_loop:
    cmp ebp, [r15 + BOOT_MAP_CONTEXT.ranges_capacity]
    jae .mapping_owner_done_no
    mov rax, [r15 + BOOT_MAP_CONTEXT.plan_info]
    cmp ebp, [rax + BOOT_MAP_PLAN_INFO.range_count]
    jae .mapping_owner_done_no
    mov rax, rbp
    imul rax, BOOT_MAP_RANGE_size
    add rax, r8
    ; The lifecycle ledger intentionally omits PAT selector bits. Compare its
    ; permission subset with the planned range, then use the range's original
    ; full flags (including UC framebuffer PWT/PCD) for owner validation.
    cmp [rax + BOOT_MAP_RANGE.owner_id], r13d
    je .mapping_owner_owner_match
    mov dword [rel address_space_build_owner_detail], 0x81
    jmp .mapping_owner_boot_next
.mapping_owner_owner_match:
    mov edx, [rax + BOOT_MAP_RANGE.map_flags]
    mov ecx, edx
    and ecx, PAGING_SPACE_MAP_MASK
    cmp ecx, r14d
    je .mapping_owner_flags_match
    mov dword [rel address_space_build_owner_detail], 0x82
    jmp .mapping_owner_boot_next
.mapping_owner_flags_match:
    mov rdi, r12
    mov esi, r13d
    mov rcx, rax
    mov dword [rel address_space_build_stage], 7
    mov dword [rel address_space_build_owner_detail], 0x83
    call boot_map_target_validate
    cmp eax, 1
    je .mapping_owner_validated
    mov dword [rel address_space_build_owner_detail], 0x84
    jmp .mapping_owner_boot_next
.mapping_owner_validated:
    mov dword [rel address_space_build_owner_detail], 0xFF
    jmp .mapping_owner_done_yes
.mapping_owner_boot_next:
    mov r8, [rsp]
    inc ebp
    jmp .mapping_owner_boot_range_loop

.mapping_owner_user_image:
    mov rdi, r12
    mov esi, r13d
    mov edx, r14d
    mov rcx, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info]
    call page_allocator_validate_mapping_owner_claim
    cmp eax, 1
    je .mapping_owner_done_yes
    jmp .mapping_owner_done_no

.mapping_owner_allocator:
    mov rdi, r12
    mov esi, r13d
    mov edx, r14d
    mov rcx, [rbx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info]
    call page_allocator_validate_mapping_owner
    cmp eax, 1
    je .mapping_owner_done_yes
.mapping_owner_done_no:
    xor eax, eax
    jmp .mapping_owner_done
.mapping_owner_done_yes:
    mov eax, 1
.mapping_owner_done:
    mov [rel address_space_build_owner_callback_result], eax
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.mapping_owner_no:
    xor eax, eax
    ret

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
address_space_build_inactive:
    test rdi, rdi
    jz .input
    test rdi, 7
    jnz .input
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    mov dword [rel address_space_build_stage], 0x101
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .bad_context
    mov dword [rel address_space_build_stage], 0x102
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .bad_context
    mov dword [rel address_space_build_stage], 0x103
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test r12, r12
    jz .bad_context
    test r12, 7
    jnz .bad_context
    mov dword [rel address_space_build_stage], 0x104
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test r13, r13
    jz .bad_context
    test r13, 7
    jnz .bad_context
    mov dword [rel address_space_build_stage], 0x105
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rax, rax
    jz .bad_context
    test rax, 7
    jnz .bad_context
    mov rdx, rax
    add rdx, ADDRESS_SPACE_BUILD_INFO_size
    jc .bad_context
    test r12, r12
    jz .bad_context
    test r12, 7
    jnz .bad_context
    test r13, r13
    jz .bad_context
    test r13, 7
    jnz .bad_context
    ; Both stages must target the exact same PAGING_INFO and hence root.
    mov dword [rel address_space_build_stage], 0x106
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    test rax, rax
    jz .root_error
    cmp rax, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    jne .root_error
    test rax, 7
    jnz .root_error
    ; The mapping-owner validator context binds allocator-owned smoke pages
    ; and boot-map ranges for both ledger registration and later unmapping.
    mov dword [rel address_space_build_stage], 0x107
    mov rdx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    test rdx, rdx
    jz .bad_context
    test rdx, 7
    jnz .bad_context
    mov dword [rel address_space_build_stage], 0x108
    cmp dword [rdx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags], ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
    jne .bad_context
    cmp dword [rdx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved], 0
    jne .bad_context
    mov dword [rel address_space_build_stage], 0x109
    mov rcx, [r12 + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    cmp rcx, [rdx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info]
    jne .bad_context
    mov dword [rel address_space_build_stage], 0x10A
    cmp r13, [rdx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context]
    jne .bad_context
    ; Require a fresh, initialized ledger for this same inactive root before
    ; either installer mutates the page tables.
    mov dword [rel address_space_build_stage], 0x10B
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov dword [rel address_space_build_stage], 0x10C
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .bad_context
    test r15, r15
    jz .bad_context
    test r14, 7
    jnz .bad_context
    test r15, 7
    jnz .bad_context
    mov dword [rel address_space_build_stage], 0x10D
    cmp [r15 + PAGING_SPACE_CONTEXT.target_paging_info], rax
    jne .bad_context
    test dword [r14 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_VALID
    jz .bad_context
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .bad_context
    mov dword [rel address_space_build_stage], 0x10E
    mov rdi, r14
    mov rsi, r15
    call paging_space_validate_pair
    test eax, eax
    jnz .bad_context
    mov dword [rel address_space_build_stage], 0x10F
    mov rdi, r14
    mov rsi, r15
    call paging_space_validate_ledger
    test eax, eax
    jnz .bad_context
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    mov rdx, [rax + PAGING_INFO.root_physical]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical], rdx
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.direct_error], 0
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.boot_error], 0

    mov dword [rel address_space_build_stage], 2
    mov rdi, r12
    call direct_map_install
    test eax, eax
    jnz .direct_failed
    mov dword [rel address_space_build_stage], 3
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK

    ; Direct-map installer must report a complete inactive build for this root.
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .partial
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .partial
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp rdx, [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .partial

    ; The boot-map planner records a conservative full-tree table bound.
    ; Its estimate is independent of existing root entries; require the plan's
    ; paging depth to match the inactive root before using that bound.
    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    mov rdx, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    mov ecx, [rax + BOOT_MAP_PLAN_INFO.level_count]
    cmp ecx, [rdx + PAGING_INFO.level_count]
    jne .boot_plan_mode_error

    ; The boot-map estimate must fit in the remaining shared allocation journal
    ; and in the final active-root access registry before its first leaf commit.
    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .allocator_error
    mov rdx, [rax + BOOT_MAP_PLAN_INFO.table_pages]
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.table_alloc_context]
    test rax, rax
    jz .allocator_error
    mov rax, [rax + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie]
    test rax, rax
    jz .allocator_error
    test rax, 7
    jnz .allocator_error
    cmp dword [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    jne .allocator_error
    cmp dword [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    jne .allocator_error
    mov ecx, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov r8d, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    test r8d, r8d
    jz .allocator_error
    cmp r8d, PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    ja .allocator_error
    cmp ecx, r8d
    ja .allocator_error
    add rdx, rcx
    jc .allocator_error
    cmp rdx, r8
    ja .allocator_error
    cmp rdx, PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)
    ja .allocator_error

    mov dword [rel address_space_build_stage], 4
    mov rdi, r13
    call boot_map_install
    test eax, eax
    jnz .boot_failed
    mov dword [rel address_space_build_stage], 5
    mov rax, [r13 + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .partial
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .partial
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp rdx, [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .partial
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_BOOT_OK

    mov dword [rel address_space_build_stage], 6
    ; The generic lifecycle ledger currently models 4-KiB leaves. Register
    ; boot-continuity identity extents here; the direct-map installer retains
    ; its own verified 4-KiB/2-MiB leaf accounting and is checked by the seal.
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .ledger_error
    test r15, r15
    jz .ledger_error
    test r14, 7
    jnz .ledger_error
    test r15, 7
    jnz .ledger_error
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .ledger_error
    cmp rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    jne .ledger_error
    cmp rax, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    jne .ledger_error
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .ledger_error
    test dword [r14 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_VALID
    jz .ledger_error
    ; Retain existing user-image ledger rows while appending boot mappings.
    ; Preserve the M173 table-owner callback/cookie already registered with
    ; the root inventory. It validates the allocator ledger without requiring
    ; the global mutation lock, so paging_space_validate_pair can run before
    ; paging_space_register_verified acquires that lock. The strict locked
    ; callback remains confined to direct/boot-map commit backends.

    ; Install the composite owner validator persistently so boot-map owner IDs
    ; remain valid for later ledger validation and unmapping.
    lea rdx, [rel address_space_build_validate_mapping_owner]
    mov [r15 + PAGING_SPACE_CONTEXT.target_validator], rdx
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    mov [r15 + PAGING_SPACE_CONTEXT.target_cookie], rax

    ; Assert the callback pair survived the earlier root/installer setup, then
    ; probe both ends of the first immutable boot-map range before ledger writes.
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_validator]
    lea rcx, [rel address_space_build_validate_mapping_owner]
    cmp rax, rcx
    jne .ledger_owner_context_error
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_cookie]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    cmp rax, rcx
    jne .ledger_owner_context_error

    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    mov rcx, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    test rcx, rcx
    jz .ledger_owner_context_error
    mov rdi, [rcx + BOOT_MAP_RANGE.base]
    mov esi, [rcx + BOOT_MAP_RANGE.owner_id]
    mov edx, [rcx + BOOT_MAP_RANGE.map_flags]
    and edx, PAGING_SPACE_MAP_MASK
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    call address_space_build_validate_mapping_owner
    mov [rel address_space_build_owner_probe_status], eax
    cmp eax, 1
    jne .ledger_owner_probe_error

    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    mov rcx, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    mov rdi, [rcx + BOOT_MAP_RANGE.base]
    mov rdx, [rcx + BOOT_MAP_RANGE.length]
    add rdi, rdx
    jc .ledger_owner_context_error
    sub rdi, PAGE_ALLOCATOR_PAGE_SIZE
    mov esi, [rcx + BOOT_MAP_RANGE.owner_id]
    mov edx, [rcx + BOOT_MAP_RANGE.map_flags]
    and edx, PAGING_SPACE_MAP_MASK
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    call address_space_build_validate_mapping_owner
    mov [rel address_space_build_owner_probe_status], eax
    cmp eax, 1
    jne .ledger_owner_probe_error

    sub rsp, 80

    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .ledger_boot_fail
    mov edx, [rax + BOOT_MAP_PLAN_INFO.range_count]
    cmp edx, [r13 + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .ledger_boot_fail
    mov [rsp + 56], rdx
    mov rdx, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    mov rax, [r13 + BOOT_MAP_CONTEXT.ranges_pointer]
    test rax, rax
    jz .ledger_boot_fail
    cmp rax, rdx
    jne .ledger_boot_fail
    mov [rsp + 48], rax
    mov qword [rsp + 64], 0
.boot_range_loop:
    mov r10, [rsp + 64]
    mov [rel address_space_build_ledger_range], r10d
    cmp r10, [rsp + 56]
    jae .ledger_done
    imul rax, r10, BOOT_MAP_RANGE_size
    add rax, [rsp + 48]
    mov r11, rax
    mov rax, [r11 + BOOT_MAP_RANGE.length]
    test rax, 0xFFF
    jnz .ledger_boot_fail
    shr rax, 12
    test rax, rax
    jz .ledger_boot_fail
    mov [rsp + 40], rax
    mov [rsp + PAGING_SPACE_MAP_REQUEST.page_count], rax
    mov rax, [r11 + BOOT_MAP_RANGE.base]
    mov [rsp + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov [rsp + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov eax, [r11 + BOOT_MAP_RANGE.owner_id]
    mov [rsp + PAGING_SPACE_MAP_REQUEST.owner_id], eax
    mov eax, [r11 + BOOT_MAP_RANGE.map_flags]
    and eax, PAGING_SPACE_MAP_MASK
    mov [rsp + PAGING_SPACE_MAP_REQUEST.map_flags], eax
    call .ledger_register_chunks
    test eax, eax
    jnz .ledger_boot_fail
    inc qword [rsp + 64]
    jmp .boot_range_loop

.ledger_done:
    mov dword [rel address_space_build_stage], 9
    add rsp, 80
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK
    xor eax, eax
    jmp .return
.ledger_boot_fail:
    cmp dword [rel address_space_build_ledger_error], 0
    jne .ledger_boot_fail_recorded
    mov dword [rel address_space_build_ledger_error], 0xFFFFFFFF
.ledger_boot_fail_recorded:
    add rsp, 80
    jmp .ledger_error
.ledger_owner_context_error:
    mov dword [rel address_space_build_ledger_error], 0xFFFFFFFD
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
    jmp .return
.ledger_owner_probe_error:
    mov dword [rel address_space_build_ledger_error], 0xFFFFFFFC
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
    jmp .return
.ledger_error:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_LEDGER
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_LEDGER
    jmp .return

; R14=PAGING_SPACE_INFO, R15=PAGING_SPACE_CONTEXT, request at [RSP].
; Split very large extents to the ledger's per-record page limit.
.ledger_register_chunks:
    ; Local call entered with RSP misaligned by its return address. One push
    ; restores SysV call alignment and keeps the caller's request at RSP+16.
    push rax
.ledger_chunk_loop:
    mov rax, [rsp + 56] ; caller's remaining page count at +40
    cmp rax, PAGING_SPACE_MAX_PAGES_PER_MAP
    jbe .ledger_set_chunk
    mov eax, PAGING_SPACE_MAX_PAGES_PER_MAP
.ledger_set_chunk:
    mov [rsp + 16 + PAGING_SPACE_MAP_REQUEST.page_count], rax
    mov [rsp + 48], rax ; preserve chunk across the API call
    mov dword [rel address_space_build_stage], 8
    ; Re-check the persistent validator/cookie pair at the exact API
    ; boundary; record the first request before the API's callback instrumentation.
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_validator]
    mov [rel address_space_ledger_validator_seen], rax
    lea rcx, [rel address_space_build_validate_mapping_owner]
    cmp rax, rcx
    jne .ledger_owner_context_error
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_cookie]
    mov [rel address_space_ledger_cookie_seen], rax
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context]
    cmp rax, rcx
    jne .ledger_owner_context_error
    mov rax, [rsp + 16 + PAGING_SPACE_MAP_REQUEST.physical_base]
    mov [rel address_space_ledger_pa_seen], rax
    mov eax, [rsp + 16 + PAGING_SPACE_MAP_REQUEST.owner_id]
    mov [rel address_space_ledger_owner_seen], eax
    mov eax, [rsp + 16 + PAGING_SPACE_MAP_REQUEST.map_flags]
    mov [rel address_space_ledger_flags_seen], eax
    mov dword [rel address_space_ledger_return_seen], 0xFFFFFFFF
    mov rdi, r14
    mov rsi, r15
    lea rdx, [rsp + 16]
    call paging_space_register_verified
    test eax, eax
    jnz .ledger_chunk_error
    ; Advance virtual/physical bases and remaining count by the registered chunk.
    mov rax, [rsp + 48]
    mov rdx, rax
    shl rdx, 12
    add [rsp + 16 + PAGING_SPACE_MAP_REQUEST.virtual_base], rdx
    add [rsp + 16 + PAGING_SPACE_MAP_REQUEST.physical_base], rdx
    sub [rsp + 56], rax
    jnz .ledger_chunk_loop
    xor eax, eax
    pop rdx
    ret
.ledger_chunk_error:
    mov [rel address_space_build_ledger_error], eax
    pop rdx
    ret
.boot_plan_mode_error:
    mov eax, BOOT_MAP_ERROR_PAGING
    jmp .boot_failed

.allocator_error:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.boot_error], BOOT_MAP_ERROR_CAPACITY
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
    jmp .return
.direct_failed:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.direct_error], eax
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_DIRECT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_DIRECT
    jmp .return
.boot_failed:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.boot_error], eax
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_BOOT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    jmp .return
.partial:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    jmp .return
.root_error:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_ROOT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ROOT
    jmp .return
.bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; Re-walk every boot-continuity 4-KiB identity page through the target root.
; The configured resolver must provide stable readable aliases for page tables.
; Read-only proof that the captured BSP continuation and descriptor-table
; storage are present in the prepared inactive root.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT *, RSI=BSP_TRANSITION_STATE *.
; EAX=ADDRESS_SPACE_BUILD_ERROR_*; no active paging or descriptor state changes.
GLOBAL address_space_build_verify_transition_state
address_space_build_verify_transition_state:
    test rdi, rdi
    jz .transition_input
    test rdi, 7
    jnz .transition_input
    test rsi, rsi
    jz .transition_input
    test rsi, 7
    jnz .transition_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov r12, rsi
    mov dword [rel address_space_activation_stage_record], 50

    ; The record is accepted only after the capture API's VALID-last publish.
    cmp dword [r12 + BSP_TRANSITION_STATE.flags], BSP_TRANSITION_STATE_FLAG_VALID
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.reserved], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.tail_reserved], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.gdtr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.gdtr_reserved + 4], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.idtr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.idtr_reserved + 4], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.tr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.tr_reserved + 4], 0
    jne .transition_bad_record

    ; The capture point is required to have IF=0. NMI/MCE are not masked by
    ; CLI and remain a separate transition-design requirement.
    test qword [r12 + BSP_TRANSITION_STATE.rflags], (1 << 9)
    jnz .transition_bad_record
    cmp qword [r12 + BSP_TRANSITION_STATE.rip], 0
    je .transition_bad_record
    mov rax, [r12 + BSP_TRANSITION_STATE.rsp]
    test rax, rax
    jz .transition_bad_record
    mov [rsp], rax              ; caller's current stack pointer
    mov dword [rel address_space_activation_stage_record], 51

    ; The descriptor image has seven slots: null, ring-0 CS/DS, ring-3 DS/CS,
    ; and a 16-byte TSS descriptor occupying the final two slots.
    cmp word [r12 + BSP_TRANSITION_STATE.gdtr_limit], BSP_GDT_BYTE_SIZE - 1
    jb .transition_bad_record
    mov dword [rel address_space_activation_stage_record], 71
    cmp word [r12 + BSP_TRANSITION_STATE.idtr_limit], 4095
    jne .transition_bad_record
    mov dword [rel address_space_activation_stage_record], 72
    cmp qword [r12 + BSP_TRANSITION_STATE.gdtr_base], 0
    je .transition_bad_record
    mov dword [rel address_space_activation_stage_record], 73
    cmp qword [r12 + BSP_TRANSITION_STATE.idtr_base], 0
    je .transition_bad_record
    mov dword [rel address_space_activation_stage_record], 74
    mov dword [rel address_space_activation_stage_record], 61

    ; Validate selector shape and bounds against the captured GDTR. The
    ; follow-on descriptor audit will inspect descriptor contents and TSS.
    movzx eax, word [r12 + BSP_TRANSITION_STATE.tr_selector]
    test eax, 7                  ; non-null GDT selector, RPL=0, TI=0
    jnz .transition_bad_record
    mov ecx, eax
    and ecx, 0xFFF8
    test ecx, ecx
    jz .transition_bad_record
    add ecx, 15                  ; 64-bit TSS descriptor occupies 16 bytes
    jc .transition_bad_record
    movzx edx, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    cmp ecx, edx
    ja .transition_bad_record
    mov dword [rel address_space_activation_stage_record], 62

%macro CHECK_TRANSITION_SELECTOR 2
    movzx eax, word [r12 + %1]
%if %2
    test eax, eax
    jz %%selector_done
%else
    test eax, eax
    jz .transition_bad_record
%endif
    test eax, 7                  ; this kernel uses ring-0 GDT selectors only
    jnz .transition_bad_record
    mov ecx, eax
    and ecx, 0xFFF8
    add ecx, 7
    jc .transition_bad_record
    movzx edx, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    cmp ecx, edx
    ja .transition_bad_record
%%selector_done:
%endmacro
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.cs_selector, 0
    mov dword [rel address_space_activation_stage_record], 63
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.ss_selector, 0
    mov dword [rel address_space_activation_stage_record], 64
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.ds_selector, 1
    mov dword [rel address_space_activation_stage_record], 65
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.es_selector, 1
    mov dword [rel address_space_activation_stage_record], 66
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.fs_selector, 1
    mov dword [rel address_space_activation_stage_record], 67
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.gs_selector, 1
    mov dword [rel address_space_activation_stage_record], 68
%undef CHECK_TRANSITION_SELECTOR
    mov dword [rel address_space_activation_stage_record], 52

    ; Require a complete sealed build and a distinct inactive candidate root.
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .transition_bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .transition_bad_context
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .transition_bad_context
    test rbp, 7
    jnz .transition_bad_context
    mov eax, [rbp + ADDRESS_SPACE_BUILD_INFO.flags]
    cmp eax, (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .transition_incomplete
    mov dword [rel address_space_activation_stage_record], 53

    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .transition_bad_context
    test r14, 7
    jnz .transition_bad_context
    cmp dword [r14 + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    jne .transition_bad_context
    cmp dword [r14 + PAGING_SPACE_CONTEXT.reserved], 0
    jne .transition_bad_context
    mov r13, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r13, r13
    jz .transition_bad_context
    test r13, 7
    jnz .transition_bad_context
    test dword [r13 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .transition_bad_context
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .transition_bad_context
    cmp rax, r13
    je .transition_active_root
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r13 + PAGING_INFO.root_physical]
    je .transition_active_root
    mov dword [rel address_space_activation_stage_record], 54

    ; The direct-map and boot-map contexts must be the same candidate root
    ; whose completed build seal is being verified.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    cmp [rax + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], r13
    jne .transition_bad_context
    mov r15, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test r15, r15
    jz .transition_bad_context
    test r15, 7
    jnz .transition_bad_context
    mov [rsp + 8], r15
    mov rdi, r15
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .transition_failed
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    cmp dword [rax + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .transition_bad_context
    cmp [rax + BOOT_MAP_CONTEXT.target_paging_info], r13
    jne .transition_bad_context
    mov dword [rel address_space_activation_stage_record], 55

    mov rdx, [r13 + PAGING_INFO.root_physical]
    cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .transition_incomplete
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    test rax, rax
    jz .transition_bad_context
    mov dword [rel address_space_activation_stage_record], 56

    ; Candidate translation of the return address (RIP) must be supervisor,
    ; read-only, executable identity-mapped text.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.rip]
    mov r8d, 1
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    mov r10, r15
    call address_space_transition_verify_range
    test eax, eax
    jnz .transition_failed
    mov dword [rel address_space_activation_stage_record], 57

    ; The 8-byte stack-top probe at the recorded caller RSP must be supervisor,
    ; writable, NX memory. RSP is the caller's stack pointer after the capture
    ; routine returns; it is not necessarily a saved return-address slot.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [rsp]
    mov r8d, 8
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    mov r10, r15
    call address_space_transition_verify_range
    test eax, eax
    jnz .transition_failed
    mov dword [rel address_space_activation_stage_record], 58

    ; GDTR and IDTR storage must remain resident, writable, supervisor and NX.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.gdtr_base]
    movzx r8d, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    inc r8
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    mov r10, r15
    call address_space_transition_verify_range
    test eax, eax
    jnz .transition_failed
    mov dword [rel address_space_activation_stage_record], 59

    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.idtr_base]
    mov r8d, 4096
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    mov r10, r15
    call address_space_transition_verify_range
    test eax, eax
    jnz .transition_failed
    mov dword [rel address_space_activation_stage_record], 60

    xor eax, eax
    jmp .transition_return
.transition_failed:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .transition_return
.transition_active_root:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
    jmp .transition_return
.transition_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .transition_return
.transition_bad_record:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .transition_return
.transition_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.transition_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.transition_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Internal range walker. RDI=target PAGING_INFO, RSI=table resolver,
; RDX=resolver cookie, RCX=virtual base, R8=byte length, R9D=policy.
; Every touched 4-KiB candidate leaf must be identity mapped, present,
; supervisor, WB PAT0, and satisfy the requested W^X permissions.
GLOBAL address_space_transition_verify_range
address_space_transition_verify_range:
    mov dword [rel address_space_activation_stage_record], 80
    ; R10=CACHE_POLICY_INFO *; PAT/MTRR policy is revalidated before each
    ; critical range walk, then every touched 4-KiB page is checked for WB.
    ; Require IF=0 for a bounded single-CPU continuity audit (NMI/MCE remain).
    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .transition_range_bad
    test r10, r10
    jz .transition_range_bad
    test r10, 7
    jnz .transition_range_bad
    test rdi, rdi
    jz .transition_range_bad
    test rdi, 7
    jnz .transition_range_bad
    test rsi, rsi
    jz .transition_range_bad
    test r8, r8
    jz .transition_range_bad
    test r9d, ~(ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE)
    jnz .transition_range_bad
    mov eax, r9d
    and eax, (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
    cmp eax, (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
    je .transition_range_bad
    mov eax, r9d
    and eax, (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
    cmp eax, (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
    je .transition_range_bad
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov dword [rel address_space_activation_stage_record], 81
    mov [rsp], r10              ; validated cache-policy snapshot
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14, r8
    mov r15d, r9d
    mov rax, r13
    add rax, r14
    jc .transition_range_error
    and r13, -4096
    add rax, 4095
    jc .transition_range_error
    and rax, -4096
    mov r14, rax
    cmp r13, r14
    jae .transition_range_error
    ; Recheck raw PAT/MTRR MSRs for every independently requested region.
    mov rdi, [rsp]
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .transition_range_error
    mov dword [rel address_space_activation_stage_record], 82
.transition_range_page:
    mov rdi, rbx
    mov rsi, r13
    mov rdx, rbp
    mov rcx, r12
    lea r8, [rsp + 8]
    call paging_walk_virtual
    test eax, eax
    jnz .transition_range_error
    mov dword [rel address_space_activation_stage_record], 83
    mov eax, [rsp + 8 + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .transition_range_error
    test eax, PAGING_RESULT_USER
    jnz .transition_range_error
    mov dword [rel address_space_activation_stage_record], 84
    mov rax, [rsp + 8 + PAGING_RESULT.physical_address]
    cmp rax, r13
    jne .transition_range_error
    mov dword [rel address_space_activation_stage_record], 85
    mov rax, [rsp + 8 + PAGING_RESULT.page_size]
    cmp rax, 0x1000
    je .transition_range_small_leaf
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE
    jz .transition_range_error
    cmp rax, 0x200000
    je .transition_range_large_leaf
    cmp rax, 0x40000000
    jne .transition_range_error
.transition_range_large_leaf:
    ; On 2-MiB/1-GiB leaves bit 7 is PS and bit 12 is PAT.
    test qword [rsp + 8 + PAGING_RESULT.leaf_entry], (1 << 3) | (1 << 4) | (1 << 8) | (1 << 12)
    jnz .transition_range_error
    jmp .transition_range_permissions
.transition_range_small_leaf:
    ; On 4-KiB leaves bit 7 is PAT.
    test qword [rsp + 8 + PAGING_RESULT.leaf_entry], (1 << 3) | (1 << 4) | (1 << 7) | (1 << 8)
    jnz .transition_range_error
.transition_range_permissions:
    mov dword [rel address_space_activation_stage_record], 86
    ; EAX held the leaf size after the size test; reload effective PTE flags.
    mov eax, [rsp + 8 + PAGING_RESULT.effective_flags]
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_WRITE
    jz .transition_range_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .transition_range_error
.transition_range_readonly:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY
    jz .transition_range_nx
    test eax, PAGING_RESULT_WRITABLE
    jnz .transition_range_error
.transition_range_nx:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_NX
    jz .transition_range_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .transition_range_error
.transition_range_exec:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_EXEC
    jz .transition_range_next_page
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .transition_range_error
.transition_range_next_page:
    mov dword [rel address_space_activation_stage_record], 87
    ; Every page used by a transition-critical range must resolve to effective
    ; WB under the live MTRR state and PAT[0]=WB, not merely a matching PTE PAT
    ; selector. Identity translation above makes R13 the physical page base.
    mov rdi, [rsp]
    mov rsi, r13
    mov edx, 0x1000
    call cache_policy_range_is_wb
    test eax, eax
    jnz .transition_range_error
    mov dword [rel address_space_activation_stage_record], 88
    add r13, 0x1000
    jc .transition_range_error
    cmp r13, r14
    jb .transition_range_page
    xor eax, eax
    jmp .transition_range_return
.transition_range_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
.transition_range_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.transition_range_bad:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Validate the captured CPU paging mode and segment bases against the
; freshly revalidated active PAGING_INFO and the sealed inactive candidate.
; This function is read-only: no CR writes, WRMSR, TLB invalidations, or
; descriptor changes are permitted.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT *, RSI=BSP_TRANSITION_STATE *.
; EAX=ADDRESS_SPACE_BUILD_ERROR_*.
GLOBAL address_space_build_verify_cpu_state
address_space_build_verify_cpu_state:
    test rdi, rdi
    jz .cpu_state_early_input
    test rdi, 7
    jnz .cpu_state_early_input
    test rsi, rsi
    jz .cpu_state_early_input
    test rsi, 7
    jnz .cpu_state_early_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi

    ; Require a fully published 144-byte record and a sealed completed build.
    cmp dword [r12 + BSP_TRANSITION_STATE.flags], BSP_TRANSITION_STATE_FLAG_VALID
    jne .cpu_state_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.reserved], 0
    jne .cpu_state_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.tail_reserved], 0
    jne .cpu_state_bad_record

    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .cpu_state_bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .cpu_state_bad_context
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .cpu_state_bad_context
    test rbp, 7
    jnz .cpu_state_bad_context
    cmp dword [rbp + ADDRESS_SPACE_BUILD_INFO.flags], (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .cpu_state_incomplete

    ; The paging-space pair validator re-reads live CR0/CR3/CR4/EFER,
    ; validates target/active mode compatibility, PCID-0 metadata, root
    ; ownership and the inactive-root relationship.
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r13, r13
    jz .cpu_state_bad_context
    test r13, 7
    jnz .cpu_state_bad_context
    mov rdi, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    test rdi, rdi
    jz .cpu_state_bad_context
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .cpu_state_stale

    mov r14, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov r15, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test r14, r14
    jz .cpu_state_bad_context
    test r15, r15
    jz .cpu_state_bad_context
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .cpu_state_bad_context
    test rax, 7
    jnz .cpu_state_bad_context
    cmp [rax + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], r14
    jne .cpu_state_bad_context
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test rax, rax
    jz .cpu_state_bad_context
    test rax, 7
    jnz .cpu_state_bad_context
    mov [rsp], rax
    mov rdi, rax
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .cpu_state_stale
    mov rax, [r14 + PAGING_INFO.root_physical]
    cmp rax, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .cpu_state_incomplete

    ; The snapshot must be exactly the same live CPU state that the pair
    ; validator just revalidated against the active PAGING_INFO. This audit
    ; requires IF=0, and does not claim to mask NMI/MCE.
    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .cpu_state_bad_mode
    test qword [r12 + BSP_TRANSITION_STATE.rflags], (1 << 9)
    jnz .cpu_state_bad_record
    mov rax, [r12 + BSP_TRANSITION_STATE.cr0]
    cmp rax, [r15 + PAGING_INFO.cr0]
    jne .cpu_state_stale
    mov rax, [r12 + BSP_TRANSITION_STATE.cr3]
    cmp rax, [r15 + PAGING_INFO.cr3_raw]
    jne .cpu_state_stale
    mov rax, [r12 + BSP_TRANSITION_STATE.cr4]
    cmp rax, [r15 + PAGING_INFO.cr4]
    jne .cpu_state_stale
    mov rax, [r12 + BSP_TRANSITION_STATE.efer]
    cmp rax, [r15 + PAGING_INFO.efer]
    jne .cpu_state_stale

    ; Long mode and this kernel's protection contract require PE, PG, WP,
    ; PAE, LME, LMA, and NXE. Pair validation already checks mode widths.
    mov eax, [r12 + BSP_TRANSITION_STATE.cr0]
    and eax, ((1 << 0) | (1 << 16) | (1 << 31))
    cmp eax, ((1 << 0) | (1 << 16) | (1 << 31))
    jne .cpu_state_bad_mode

    test qword [r12 + BSP_TRANSITION_STATE.cr4], (1 << 5)
    jz .cpu_state_bad_mode
    test qword [r12 + BSP_TRANSITION_STATE.efer], (1 << 8) | (1 << 10) | (1 << 11)
    jz .cpu_state_bad_mode
    mov rax, [r12 + BSP_TRANSITION_STATE.efer]
    and eax, ((1 << 8) | (1 << 10) | (1 << 11))
    cmp eax, ((1 << 8) | (1 << 10) | (1 << 11))
    jne .cpu_state_bad_mode
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_WRITE_PROTECT
    jz .cpu_state_bad_mode
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .cpu_state_bad_mode

    ; Check LA57 and PGE metadata against the captured CR4 controls.
    mov eax, [r14 + PAGING_INFO.level_count]
    cmp eax, 4
    je .cpu_state_four_level
    cmp eax, 5
    jne .cpu_state_bad_mode
    test qword [r12 + BSP_TRANSITION_STATE.cr4], (1 << 12)
    jz .cpu_state_bad_mode
    test dword [r14 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .cpu_state_bad_mode
    jmp .cpu_state_levels_done
.cpu_state_four_level:
    test qword [r12 + BSP_TRANSITION_STATE.cr4], (1 << 12)
    jnz .cpu_state_bad_mode
    test dword [r14 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .cpu_state_bad_mode
.cpu_state_levels_done:
    mov eax, [r12 + BSP_TRANSITION_STATE.cr4]
    shr eax, 7
    and eax, 1
    mov edx, [r14 + PAGING_INFO.flags]
    and edx, PAGING_FLAG_GLOBAL_PAGES
    shr edx, 5
    cmp eax, edx
    jne .cpu_state_bad_mode

    ; The CR3 root field must contain no physical-address bits beyond
    ; MAXPHYADDR, and its masked root must match the freshly captured active
    ; PAGING_INFO. The candidate root is deliberately different.
    mov ecx, [r15 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .cpu_state_bad_mode
    cmp ecx, 52
    ja .cpu_state_bad_mode
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov rax, [r12 + BSP_TRANSITION_STATE.cr3]
    mov rcx, rax
    and rcx, rdx
    cmp rcx, [r15 + PAGING_INFO.root_physical]
    jne .cpu_state_stale
    mov rax, [r12 + BSP_TRANSITION_STATE.cr3]
    mov ecx, [r15 + PAGING_INFO.physical_address_bits]
    shr rax, cl
    test rax, rax
    jnz .cpu_state_bad_mode

    ; PCID is supported only when CR4.PCIDE and PAGING_FLAG_PCID agree.
    ; The kernel currently reserves PCID 0 and never permits CR3 bit 63
    ; (no-flush) for its planned transition policy.
    mov eax, [r12 + BSP_TRANSITION_STATE.cr4]
    shr eax, 17
    and eax, 1
    mov edx, [r14 + PAGING_INFO.flags]
    and edx, PAGING_FLAG_PCID
    shr edx, 3
    cmp eax, edx
    jne .cpu_state_bad_mode
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    test rax, rax
    jz .cpu_state_bad_context
    test rax, 7
    jnz .cpu_state_bad_context
    cmp dword [rax + PAGING_SPACE_INFO.pcid], 0
    jne .cpu_state_bad_mode
    mov rax, [r12 + BSP_TRANSITION_STATE.cr3]
    bt rax, 63
    jc .cpu_state_bad_mode
    test eax, 0x7
    jnz .cpu_state_bad_mode
    test dword [r14 + PAGING_INFO.flags], PAGING_FLAG_PCID
    jz .cpu_state_cr3_no_pcid
    test eax, 0xFFF
    jnz .cpu_state_bad_mode
    jmp .cpu_state_cr3_done
.cpu_state_cr3_no_pcid:
    test eax, 0xFE0
    jnz .cpu_state_bad_mode
.cpu_state_cr3_done:

    ; The candidate and active snapshots must agree on every mode capability
    ; that changes page-table interpretation.
    mov eax, [r14 + PAGING_INFO.flags]
    xor eax, [r15 + PAGING_INFO.flags]
    test eax, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    jnz .cpu_state_bad_mode

    ; The three segment-base MSRs must still equal the M149 capture.
    mov ecx, 0xC0000100
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r12 + BSP_TRANSITION_STATE.fs_base]
    jne .cpu_state_stale

    mov ecx, 0xC0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r12 + BSP_TRANSITION_STATE.gs_base]
    jne .cpu_state_stale

    mov ecx, 0xC0000102
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r12 + BSP_TRANSITION_STATE.kernel_gs_base]
    jne .cpu_state_stale

    ; Every non-null base must remain in a supervisor identity-mapped NX
    ; leaf in the candidate root. The policy deliberately permits either
    ; writable or read-only data pages; this is a base-anchor check, not a
    ; closed-world proof of every access through the segment.
%macro VERIFY_CPU_SEGMENT_BASE 1
    mov rcx, [r12 + %1]
    test rcx, rcx
    jz %%base_done
    mov rdi, r14
    mov rsi, [r13 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov r8d, 1
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE
    mov r10, [rsp]
    call address_space_transition_verify_range
    test eax, eax
    jnz .cpu_state_mapping_error
%%base_done:
%endmacro
    VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.fs_base
    VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.gs_base
    VERIFY_CPU_SEGMENT_BASE BSP_TRANSITION_STATE.kernel_gs_base
%undef VERIFY_CPU_SEGMENT_BASE

    xor eax, eax
    jmp .cpu_state_return
.cpu_state_mapping_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .cpu_state_return
.cpu_state_stale:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_STALE
    jmp .cpu_state_return
.cpu_state_bad_mode:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_CPU_MODE
    jmp .cpu_state_return
.cpu_state_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .cpu_state_return
.cpu_state_bad_record:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .cpu_state_return
.cpu_state_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.cpu_state_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.cpu_state_early_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Verify the concrete GDT, TSS, IST stacks, and all IDT gates referenced
; by the live BSP descriptor state. This is read-only and requires the M147
; candidate-root range verifier to pass first.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT *, RSI=BSP_TRANSITION_STATE *.
; EAX=ADDRESS_SPACE_BUILD_ERROR_*.
GLOBAL address_space_build_verify_descriptor_state
address_space_build_verify_descriptor_state:
    test rdi, rdi
    jz .descriptor_early_input
    test rdi, 7
    jnz .descriptor_early_input
    test rsi, rsi
    jz .descriptor_early_input
    test rsi, 7
    jnz .descriptor_early_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov rbx, rdi
    mov r12, rsi
    mov dword [rel address_space_activation_stage_record], 40

    ; The captured descriptor snapshot must still match live CPU state.
    ; Require IF=0 and re-read GDTR/IDTR/TR and all segment selectors.
    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .descriptor_invalid
    sgdt [rsp + 64]
    sidt [rsp + 74]
    mov ax, [rsp + 64]
    cmp ax, [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    jne .descriptor_invalid
    mov rax, [rsp + 66]
    cmp rax, [r12 + BSP_TRANSITION_STATE.gdtr_base]
    jne .descriptor_invalid
    mov ax, [rsp + 74]
    cmp ax, [r12 + BSP_TRANSITION_STATE.idtr_limit]
    jne .descriptor_invalid
    mov rax, [rsp + 76]
    cmp rax, [r12 + BSP_TRANSITION_STATE.idtr_base]
    jne .descriptor_invalid
    str ax
    cmp ax, [r12 + BSP_TRANSITION_STATE.tr_selector]
    jne .descriptor_invalid
    mov ax, cs
    cmp ax, [r12 + BSP_TRANSITION_STATE.cs_selector]
    jne .descriptor_invalid
    mov ax, ss
    cmp ax, [r12 + BSP_TRANSITION_STATE.ss_selector]
    jne .descriptor_invalid
    mov ax, ds
    cmp ax, [r12 + BSP_TRANSITION_STATE.ds_selector]
    jne .descriptor_invalid
    mov ax, es
    cmp ax, [r12 + BSP_TRANSITION_STATE.es_selector]
    jne .descriptor_invalid
    mov ax, fs
    cmp ax, [r12 + BSP_TRANSITION_STATE.fs_selector]
    jne .descriptor_invalid
    mov ax, gs
    cmp ax, [r12 + BSP_TRANSITION_STATE.gs_selector]
    jne .descriptor_invalid

    ; First prove the candidate contains the live continuation, active stack
    ; return slot, and complete descriptor-table storage extents.
    mov rdi, rbx
    mov rsi, r12
    call address_space_build_verify_transition_state
    test eax, eax
    jnz .descriptor_return
    mov dword [rel address_space_activation_stage_record], 41

    ; Validate the paging-mode snapshot and mapped FS/GS base anchors before
    ; inspecting the descriptor bytes that rely on this CPU state.
    mov rdi, rbx
    mov rsi, r12
    call address_space_build_verify_cpu_state
    test eax, eax
    jnz .descriptor_return
    mov dword [rel address_space_activation_stage_record], 42

    ; Share the validated live cache-policy snapshot with all later GDT,
    ; TSS stack, and IDT handler range walks.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .descriptor_input
    test rax, 7
    jnz .descriptor_input
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test rax, rax
    jz .descriptor_input
    test rax, 7
    jnz .descriptor_input
    mov [rsp + 16], rax
    mov dword [rel address_space_activation_stage_record], 43

    ; This bootstrap GDT has exactly seven 8-byte slots: kernel/user code+data
    ; descriptors followed by the 16-byte TSS descriptor at selector 0x28.
    cmp word [r12 + BSP_TRANSITION_STATE.gdtr_limit], BSP_GDT_BYTE_SIZE - 1
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.idtr_limit], BSP_IDT_BYTE_SIZE - 1
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.cs_selector], BSP_KERNEL_CS_SELECTOR
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.ss_selector], BSP_KERNEL_DS_SELECTOR
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.ds_selector], BSP_KERNEL_DS_SELECTOR
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.es_selector], BSP_KERNEL_DS_SELECTOR
    jne .descriptor_invalid
    cmp word [r12 + BSP_TRANSITION_STATE.tr_selector], BSP_TSS_SELECTOR
    jne .descriptor_invalid
    mov ax, [r12 + BSP_TRANSITION_STATE.fs_selector]
    test ax, ax
    jz .descriptor_fs_valid
    cmp ax, BSP_KERNEL_DS_SELECTOR
    jne .descriptor_invalid
.descriptor_fs_valid:
    mov ax, [r12 + BSP_TRANSITION_STATE.gs_selector]
    test ax, ax
    jz .descriptor_gs_valid
    cmp ax, BSP_KERNEL_DS_SELECTOR
    jne .descriptor_invalid
.descriptor_gs_valid:
    mov dword [rel address_space_activation_stage_record], 100

    mov rbp, [r12 + BSP_TRANSITION_STATE.gdtr_base]
    mov r15, [r12 + BSP_TRANSITION_STATE.idtr_base]
    ; The null, flat code, and flat data descriptors must match the exact
    ; entries that arch_init_descriptors installs.
    cmp qword [rbp], 0
    jne .descriptor_invalid
    mov rax, BSP_GDT_CODE_DESCRIPTOR
    cmp [rbp + 8], rax
    jne .descriptor_invalid
    mov rax, BSP_GDT_DATA_DESCRIPTOR
    cmp [rbp + 16], rax
    jne .descriptor_invalid
    mov rax, BSP_GDT_USER_DATA_DESCRIPTOR
    cmp [rbp + BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET], rax
    jne .descriptor_invalid
    mov rax, BSP_GDT_USER_CODE_DESCRIPTOR
    cmp [rbp + BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET], rax
    jne .descriptor_invalid
    mov dword [rel address_space_activation_stage_record], 101

    ; Decode the TSS descriptor's 64-bit base and validate its type, limit,
    ; present bit, reserved fields, and canonical/aligned storage address.
    cmp word [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET], BSP_TSS_LIMIT
    jne .descriptor_invalid
    cmp byte [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 5], BSP_GDT_TSS_ACCESS_BUSY
    jne .descriptor_invalid
    cmp byte [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 6], 0
    jne .descriptor_invalid
    cmp dword [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 12], 0
    jne .descriptor_invalid
    mov dword [rel address_space_activation_stage_record], 102

    movzx eax, word [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 2]
    movzx edx, byte [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 4]
    shl rdx, 16
    or rax, rdx
    movzx edx, byte [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 7]
    shl rdx, 24
    or rax, rdx
    mov edx, [rbp + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 8]
    shl rdx, 32
    or rax, rdx
    mov r13, rax
    test r13, r13
    jz .descriptor_invalid
    test r13, 0xF
    jnz .descriptor_invalid
    mov dword [rel address_space_activation_stage_record], 103

    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .descriptor_input
    test r14, 7
    jnz .descriptor_input
    mov rdi, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, r13
    mov r8d, BSP_TSS_SIZE
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    mov r10, [rsp + 16]
    call address_space_transition_verify_range
    test eax, eax
    jnz .descriptor_failed
    mov dword [rel address_space_activation_stage_record], 104

    ; Validate fixed/reserved TSS fields and the I/O-map base. This bootstrap
    ; TSS has RSP0 plus IST1..IST3; IST4..IST7 and unused RSP fields are zero.
    cmp dword [r13], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_RSP1], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_RSP2], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_RESERVED1], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_IST4], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_IST5], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_IST6], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_IST7], 0
    jne .descriptor_invalid
    cmp qword [r13 + BSP_TSS_RESERVED2], 0
    jne .descriptor_invalid
    cmp word [r13 + BSP_TSS_RESERVED3], 0
    jne .descriptor_invalid
    cmp word [r13 + BSP_TSS_IO_MAP_BASE], BSP_TSS_SIZE
    jne .descriptor_invalid
    mov dword [rel address_space_activation_stage_record], 105

    ; Snapshot the four stack tops and require page-aligned, nonempty,
    ; mutually disjoint bootstrap stacks.
%macro CAPTURE_TSS_STACK_TOP 2
    mov rax, [r13 + %1]
    test rax, rax
    jz .descriptor_invalid
    test rax, 0xFFF
    jnz .descriptor_invalid
    mov [rsp + %2], rax
%endmacro
    CAPTURE_TSS_STACK_TOP BSP_TSS_RSP0, 32
    CAPTURE_TSS_STACK_TOP BSP_TSS_IST1, 40
    CAPTURE_TSS_STACK_TOP BSP_TSS_IST2, 48
    CAPTURE_TSS_STACK_TOP BSP_TSS_IST3, 56
%undef CAPTURE_TSS_STACK_TOP
    mov dword [rel address_space_activation_stage_record], 106

%macro CHECK_TSS_STACKS_DISJOINT 2
    mov rax, [rsp + %1]
    mov rdx, [rsp + %2]
    cmp rax, rdx
    ja %%first_higher
    sub rdx, rax
    cmp rdx, BSP_TSS_STACK_BYTES
    jb .descriptor_invalid
    jmp %%done
%%first_higher:
    sub rax, rdx
    cmp rax, BSP_TSS_STACK_BYTES
    jb .descriptor_invalid
%%done:
%endmacro
    CHECK_TSS_STACKS_DISJOINT 32, 40
    CHECK_TSS_STACKS_DISJOINT 32, 48
    CHECK_TSS_STACKS_DISJOINT 32, 56
    CHECK_TSS_STACKS_DISJOINT 40, 48
    CHECK_TSS_STACKS_DISJOINT 40, 56
    CHECK_TSS_STACKS_DISJOINT 48, 56
%undef CHECK_TSS_STACKS_DISJOINT
    mov dword [rel address_space_activation_stage_record], 107

    ; Every byte of RSP0, IST1, IST2, and IST3 stack storage must be present,
    ; supervisor, identity-mapped, writable, NX, WB/PAT0, and non-global.
%macro VERIFY_TSS_STACK 1
    mov rdi, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [rsp + %1]
    sub rcx, BSP_TSS_STACK_BYTES
    jc .descriptor_failed
    mov r8d, BSP_TSS_STACK_BYTES
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    mov r10, [rsp + 16]
    call address_space_transition_verify_range
    test eax, eax
    jnz .descriptor_failed
%endmacro
    VERIFY_TSS_STACK 32
    VERIFY_TSS_STACK 40
    VERIFY_TSS_STACK 48
    VERIFY_TSS_STACK 56
%undef VERIFY_TSS_STACK
    mov dword [rel address_space_activation_stage_record], 108

    ; Walk all 256 IDT gates. Only the fixed syscall gate has DPL3; all other
    ; entries are present ring-0 interrupt gates with the exact IST policy used
    ; by the bootstrap exception stubs and a mapped supervisor X/RO handler.
    mov qword [rsp + 24], 0
.descriptor_idt_loop:
    mov rax, [rsp + 24]
    cmp rax, BSP_IDT_ENTRY_COUNT
    jae .descriptor_ok
    mov rdx, rax
    shl rdx, 4
    lea r11, [r15 + rdx]
    cmp word [r11 + 2], BSP_KERNEL_CS_SELECTOR
    jne .descriptor_invalid
    ; Exactly vector 0x80 is callable from CPL3; every other gate remains DPL0.
    cmp qword [rsp + 24], BSP_USER_SYSCALL_VECTOR
    jne .descriptor_idt_kernel_gate
    cmp byte [r11 + 5], BSP_IDT_USER_GATE_ATTR
    jne .descriptor_invalid
    jmp .descriptor_idt_gate_attr_done
.descriptor_idt_kernel_gate:
    cmp byte [r11 + 5], BSP_IDT_INTERRUPT_GATE_ATTR
    jne .descriptor_invalid
.descriptor_idt_gate_attr_done:
    cmp dword [r11 + 12], 0
    jne .descriptor_invalid

    xor edx, edx
    cmp qword [rsp + 24], 2
    jne .descriptor_idt_ist8
    mov edx, 2
    jmp .descriptor_idt_ist_check
.descriptor_idt_ist8:
    cmp qword [rsp + 24], 8
    jne .descriptor_idt_ist18
    mov edx, 1
    jmp .descriptor_idt_ist_check
.descriptor_idt_ist18:
    cmp qword [rsp + 24], 18
    jne .descriptor_idt_ist_check
    mov edx, 3
.descriptor_idt_ist_check:
    cmp byte [r11 + 4], dl
    jne .descriptor_invalid

    ; Reconstruct the 64-bit interrupt handler offset from the three IDT
    ; offset fields and validate its executable identity-mapped text page.
    movzx eax, word [r11]
    movzx edx, word [r11 + 6]
    shl rdx, 16
    or rax, rdx
    mov edx, [r11 + 8]
    shl rdx, 32
    or rax, rdx
    test rax, rax
    jz .descriptor_invalid
    mov rdi, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, rax
    mov r8d, 1
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    mov r10, [rsp + 16]
    call address_space_transition_verify_range
    test eax, eax
    jnz .descriptor_failed

    inc qword [rsp + 24]
    jmp .descriptor_idt_loop

.descriptor_ok:
    mov dword [rel address_space_activation_stage_record], 109
    xor eax, eax
    jmp .descriptor_return
.descriptor_failed:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .descriptor_return
.descriptor_invalid:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .descriptor_return
.descriptor_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .descriptor_return
.descriptor_early_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret
.descriptor_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

GLOBAL address_space_build_verify_transition_preconditions
address_space_build_verify_transition_preconditions:
    test rdi, rdi
    jz .precond_early_input
    test rdi, 7
    jnz .precond_early_input
    test rsi, rsi
    jz .precond_early_input
    test rsi, 7
    jnz .precond_early_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 472
    mov rbx, rdi
    mov r12, rsi
    mov dword [rsp + 320], 0      ; global mutation lock held
    mov dword [rel address_space_activation_stage_record], 10

    ; A BSP-only, quiescent audit requires interrupts already disabled.
    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .precond_bad_mode

    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .precond_bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .precond_bad_context

    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .precond_bad_context
    test rbp, 7
    jnz .precond_bad_context
    mov [rsp + 16], rbp

    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r13, r13
    jz .precond_bad_context
    test r14, r14
    jz .precond_bad_context
    test r13, 7
    jnz .precond_bad_context
    test r14, 7
    jnz .precond_bad_context
    mov [rsp], r13
    mov [rsp + 8], r14
    mov rdi, r13
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .precond_stale
    mov dword [rel address_space_activation_stage_record], 11

    ; Take all mutable metadata snapshots under the shared mutation lock.
    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .precond_bad_mode
    call paging_global_lock_try_acquire
    test eax, eax
    jz .precond_lock_error
    mov dword [rsp + 320], 1
    mov dword [rel address_space_activation_stage_record], 12

    cmp dword [rbp + ADDRESS_SPACE_BUILD_INFO.flags], (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .precond_incomplete
    mov rax, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    test rax, 0xFFF
    jnz .precond_bad_context
    mov [rsp + 120], rax
    mov rax, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]
    test rax, rax
    jz .precond_bad_context
    mov [rsp + 112], rax

    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov [rsp + 360], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov [rsp + 368], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_owner_validator]
    mov [rsp + 376], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    mov [rsp + 384], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_validator]
    mov [rsp + 392], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_cookie]
    mov [rsp + 400], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.serialization_lock]
    mov [rsp + 408], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.flags]
    mov [rsp + 416], rax

    ; This verifier runs after the build seal and root registration but before
    ; paging_space_seal_for_activation. PCID 0 and flush-required are mandatory.
    mov eax, [r13 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .precond_stale
    cmp dword [r13 + PAGING_SPACE_INFO.pcid], 0
    jne .precond_bad_mode
    cmp qword [r13 + PAGING_SPACE_INFO.activation_generation], 0
    jne .precond_stale
    mov rax, [r13 + PAGING_SPACE_INFO.generation]
    test rax, rax
    jz .precond_stale
    mov [rsp + 64], rax
    mov rax, [r13 + PAGING_SPACE_INFO.activation_generation]
    mov [rsp + 72], rax
    mov eax, [r13 + PAGING_SPACE_INFO.flags]
    mov [rsp + 240], eax
    mov eax, [r13 + PAGING_SPACE_INFO.mapping_count]
    mov [rsp + 244], eax
    mov rax, [r13 + PAGING_SPACE_INFO.mappings_pointer]
    mov [rsp + 464], rax
    mov eax, [r13 + PAGING_SPACE_INFO.mapping_capacity]
    mov [rsp + 316], eax
    mov rax, [r13 + PAGING_SPACE_INFO.root_physical]
    cmp rax, [rsp + 120]
    jne .precond_incomplete
    mov [rsp + 128], rax

    mov r15, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    test r15, r15
    jz .precond_bad_context
    test rax, rax
    jz .precond_bad_context
    test r15, 7
    jnz .precond_bad_context
    test rax, 7
    jnz .precond_bad_context
    cmp r15, rax
    je .precond_active_root
    mov [rsp + 24], r15
    mov [rsp + 32], rax
    mov rdx, [r15 + PAGING_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_incomplete
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [rsp + 120]
    je .precond_active_root
    mov [rsp + 136], rdx

    ; Save both paging metadata records' mode fields to detect direct metadata
    ; rewrites even if a caller failed to advance a normal generation.
    mov eax, [r15 + PAGING_INFO.flags]
    mov [rsp + 144], eax
    mov eax, [r15 + PAGING_INFO.physical_address_bits]
    mov [rsp + 148], eax
    mov eax, [r15 + PAGING_INFO.virtual_address_bits]
    mov [rsp + 152], eax
    mov eax, [r15 + PAGING_INFO.level_count]
    mov [rsp + 156], eax
    mov rax, [r15 + PAGING_INFO.cr0]
    mov [rsp + 176], rax
    mov rax, [r15 + PAGING_INFO.cr3_raw]
    mov [rsp + 184], rax
    mov rax, [r15 + PAGING_INFO.cr4]
    mov [rsp + 192], rax
    mov rax, [r15 + PAGING_INFO.efer]
    mov [rsp + 200], rax

    mov rax, [rsp + 32]
    mov eax, [rax + PAGING_INFO.flags]
    mov [rsp + 160], eax
    mov rax, [rsp + 32]
    mov eax, [rax + PAGING_INFO.physical_address_bits]
    mov [rsp + 164], eax
    mov rax, [rsp + 32]
    mov eax, [rax + PAGING_INFO.virtual_address_bits]
    mov [rsp + 168], eax
    mov rax, [rsp + 32]
    mov eax, [rax + PAGING_INFO.level_count]
    mov [rsp + 172], eax
    mov rax, [rsp + 32]
    mov rax, [rax + PAGING_INFO.cr0]
    mov [rsp + 208], rax
    mov rax, [rsp + 32]
    mov rax, [rax + PAGING_INFO.cr3_raw]
    mov [rsp + 216], rax
    mov rax, [rsp + 32]
    mov rax, [rax + PAGING_INFO.cr4]
    mov [rsp + 224], rax
    mov rax, [rsp + 32]
    mov rax, [rax + PAGING_INFO.efer]
    mov [rsp + 232], rax

    ; Both mapping installers must retain the same target and allocator.
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test r15, r15
    jz .precond_bad_context
    test rbp, rbp
    jz .precond_bad_context
    test r15, 7
    jnz .precond_bad_context
    test rbp, 7
    jnz .precond_bad_context
    mov [rsp + 280], r15
    mov [rsp + 288], rbp
    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    cmp rax, [rsp + 24]
    jne .precond_bad_context
    mov rax, [rbp + BOOT_MAP_CONTEXT.target_paging_info]
    cmp rax, [rsp + 24]
    jne .precond_bad_context

    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rax, rax
    jz .precond_bad_allocator
    test rax, 7
    jnz .precond_bad_allocator
    cmp rax, [rbp + BOOT_MAP_CONTEXT.page_allocator_info]
    jne .precond_bad_allocator
    mov [rsp + 40], rax
    cmp dword [rax + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .precond_bad_allocator
    cmp dword [rax + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    jne .precond_bad_allocator
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.generation]
    test rcx, rcx
    jz .precond_bad_allocator
    cmp rcx, [rsp + 112]          ; sealed build generation == allocator generation
    jne .precond_bad_allocator
    mov [rsp + 80], rcx
    mov dword [rel address_space_activation_stage_record], 13
    mov eax, [rax + PAGE_ALLOCATOR_INFO.flags]
    mov [rsp + 324], eax
    mov rax, [rsp + 40]
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.total_pages]
    mov [rsp + 328], rcx
    mov rax, [rsp + 40]
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.free_pages]
    mov [rsp + 336], rcx
    mov rax, [rsp + 40]
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.owned_pages]
    mov [rsp + 344], rcx
    mov rax, [rsp + 40]
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    mov [rsp + 424], rcx
    mov rax, [rsp + 40]
    mov rcx, [rax + PAGE_ALLOCATOR_INFO.owners_pointer]
    mov [rsp + 432], rcx
    mov rax, [rsp + 40]
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.free_range_count]
    mov [rsp + 440], ecx
    mov rax, [rsp + 40]
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.free_range_capacity]
    mov [rsp + 444], ecx
    mov rax, [rsp + 40]
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rsp + 448], ecx
    mov rax, [rsp + 40]
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.owner_capacity]
    mov [rsp + 452], ecx

    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test rax, rax
    jz .precond_bad_cache
    test rax, 7
    jnz .precond_bad_cache
    mov [rsp + 56], rax
    mov rdi, rax
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .precond_stale
    mov dword [rel address_space_activation_stage_record], 14

    ; Capture the immutable install-result records and their root/generation
    ; identities. Direct-map allocator generation may precede boot-map's final
    ; commit generation; the boot-map baseline may precede the final build seal.
    mov r15, [rsp + 280]
    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .precond_bad_context
    test rax, 7
    jnz .precond_bad_context
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .precond_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .precond_incomplete
    mov [rsp + 296], rax
    ; Compare root and committed allocator generation without memory-to-memory.
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .precond_bad_allocator
    cmp rdx, [rsp + 80]
    ja .precond_bad_allocator
    mov [rsp + 352], rdx

    mov rbp, [rsp + 288]
    mov rax, [rbp + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .precond_bad_context
    test rax, 7
    jnz .precond_bad_context
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .precond_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .precond_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    cmp rdx, [rsp + 80]
    ja .precond_bad_allocator
    mov [rsp + 304], rax
    mov dword [rel address_space_activation_stage_record], 15

    ; Root inventory is mandatory and must be complete, sealed, and inactive
    ; for this candidate root. A lock protects generation/row snapshot reads.
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_set]
    test r15, r15
    jz .precond_bad_registry
    test r15, 7
    jnz .precond_bad_registry
    mov [rsp + 48], r15
    mov eax, [r15 + PAGING_ROOT_SET_INFO.flags]
    cmp eax, PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .precond_bad_registry

    mov rdi, [rsp + 48]
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .precond_registry_locked

    mov r15, [rsp + 48]
    mov rax, [r15 + PAGING_ROOT_SET_INFO.generation]
    test rax, rax
    jz .precond_registry_locked
    mov [rsp + 88], rax
    mov eax, [r15 + PAGING_ROOT_SET_INFO.count]
    test eax, eax
    jz .precond_registry_locked
    mov [rsp + 96], eax
    mov eax, [r15 + PAGING_ROOT_SET_INFO.capacity]
    mov [rsp + 100], eax
    mov rax, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    test rax, rax
    jz .precond_registry_locked
    mov [rsp + 104], rax
    mov eax, [r15 + PAGING_ROOT_SET_INFO.flags]
    mov [rsp + 312], eax
    call .precond_check_candidate_root
    test eax, eax
    jz .precond_registry_locked
    call paging_global_lock_release
    mov dword [rsp + 320], 0
    mov dword [rel address_space_activation_stage_record], 16

    ; Run the full M152 fatal exception-path audit. It composes the descriptor,
    ; CPU-mode, stack and handler-target checks, then verifies the exception
    ; entry/dispatcher, serial writer, diagnostic strings and state mappings.
    mov rdi, rbx
    mov rsi, r12
    mov dword [rel address_space_activation_stage_record], 17
    call address_space_build_verify_fault_path
    test eax, eax
    jnz .precond_return
    mov dword [rel address_space_activation_stage_record], 18

    ; Revalidate the active/candidate pair and live raw cache state after the
    ; long range walk, before taking the second metadata generation snapshot.
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    call paging_space_validate_pair
    test eax, eax
    jnz .precond_stale
    mov rdi, [rsp + 56]
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .precond_stale
    mov dword [rel address_space_activation_stage_record], 19

    pushfq
    pop rax
    test rax, (1 << 9)
    jnz .precond_bad_mode
    call paging_global_lock_try_acquire
    test eax, eax
    jz .precond_lock_error
    mov dword [rsp + 320], 1
    mov dword [rel address_space_activation_stage_record], 20
    mov rdi, [rsp + 48]
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .precond_registry_locked

    ; Root inventory header and candidate descriptor must be unchanged.
    mov r15, [rsp + 48]
    mov rax, [r15 + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [rsp + 88]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_ROOT_SET_INFO.count]
    cmp eax, [rsp + 96]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_ROOT_SET_INFO.capacity]
    cmp eax, [rsp + 100]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    cmp rax, [rsp + 104]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_ROOT_SET_INFO.flags]
    cmp eax, [rsp + 312]
    jne .precond_generation_locked
    call .precond_check_candidate_root
    test eax, eax
    jz .precond_registry_locked

    ; Address-space ledger generation and lifecycle state must be identical.
    mov r13, [rsp]
    mov eax, [r13 + PAGING_SPACE_INFO.flags]
    cmp eax, [rsp + 240]
    jne .precond_generation_locked
    mov rax, [r13 + PAGING_SPACE_INFO.generation]
    cmp rax, [rsp + 64]
    jne .precond_generation_locked
    mov rax, [r13 + PAGING_SPACE_INFO.activation_generation]
    cmp rax, [rsp + 72]
    jne .precond_generation_locked
    mov eax, [r13 + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [rsp + 244]
    jne .precond_generation_locked
    mov rax, [r13 + PAGING_SPACE_INFO.mappings_pointer]
    cmp rax, [rsp + 464]
    jne .precond_generation_locked
    mov eax, [r13 + PAGING_SPACE_INFO.mapping_capacity]
    cmp eax, [rsp + 316]
    jne .precond_generation_locked
    mov dword [rel address_space_activation_stage_record], 21
    mov rax, [r13 + PAGING_SPACE_INFO.root_physical]
    cmp rax, [rsp + 128]
    jne .precond_generation_locked
    cmp dword [r13 + PAGING_SPACE_INFO.pcid], 0
    jne .precond_generation_locked

    ; Allocator and build seal must also be unchanged.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp rax, [rsp + 16]
    jne .precond_generation_locked
    cmp dword [rax + ADDRESS_SPACE_BUILD_INFO.flags], (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .precond_generation_locked
    mov rdx, [rax + ADDRESS_SPACE_BUILD_INFO.sealed_generation]
    cmp rdx, [rsp + 112]
    jne .precond_generation_locked
    mov rdx, [rax + ADDRESS_SPACE_BUILD_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_generation_locked

    mov r15, [rsp + 40]
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.flags]
    cmp eax, [rsp + 324]
    jne .precond_generation_locked
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    jne .precond_bad_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + 80]
    jne .precond_generation_locked
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + 328]
    jne .precond_generation_locked
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_pages]
    cmp rax, [rsp + 336]
    jne .precond_generation_locked
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.owned_pages]
    cmp rax, [rsp + 344]
    jne .precond_generation_locked
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    cmp rax, [rsp + 424]
    jne .precond_generation_locked
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.owners_pointer]
    cmp rax, [rsp + 432]
    jne .precond_generation_locked
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rsp + 440]
    jne .precond_generation_locked
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    cmp eax, [rsp + 444]
    jne .precond_generation_locked
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rsp + 448]
    jne .precond_generation_locked
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.owner_capacity]
    cmp eax, [rsp + 452]
    jne .precond_generation_locked
    mov dword [rel address_space_activation_stage_record], 22

    ; The installer contexts/results and cache-policy pointer are immutable
    ; inputs to the audit. Refuse a context swap even if all generations match.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    cmp rax, [rsp + 280]
    jne .precond_generation_locked
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    cmp rax, [rsp + 288]
    jne .precond_generation_locked
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_set]
    cmp rax, [rsp + 48]
    jne .precond_generation_locked
    mov r15, [rsp + 280]
    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    cmp rax, [rsp + 40]
    jne .precond_generation_locked
    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    cmp rax, [rsp + 56]
    jne .precond_generation_locked
    mov rax, [r15 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    cmp rax, [rsp + 296]
    jne .precond_generation_locked
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_generation_locked
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    cmp rdx, [rsp + 352]
    jne .precond_generation_locked

    mov rbp, [rsp + 288]
    mov rax, [rbp + BOOT_MAP_CONTEXT.page_allocator_info]
    cmp rax, [rsp + 40]
    jne .precond_generation_locked
    mov rax, [rbp + BOOT_MAP_CONTEXT.target_paging_info]
    cmp rax, [rsp + 24]
    jne .precond_generation_locked
    mov rax, [rbp + BOOT_MAP_CONTEXT.cache_policy_info]
    cmp rax, [rsp + 56]
    jne .precond_generation_locked
    mov rax, [rbp + BOOT_MAP_CONTEXT.install_info]
    cmp rax, [rsp + 304]
    jne .precond_generation_locked
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [rsp + 120]
    jne .precond_generation_locked
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    cmp rdx, [rsp + 80]
    ja .precond_generation_locked

    ; Paging context and both PAGING_INFO records must still describe exactly
    ; the same active/candidate roots and mode metadata as the initial snapshot.
    mov r14, [rsp + 8]
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    cmp rax, [rsp + 24]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    cmp rax, [rsp + 32]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    cmp rax, [rsp + 360]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    cmp rax, [rsp + 368]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_owner_validator]
    cmp rax, [rsp + 376]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    cmp rax, [rsp + 384]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_validator]
    cmp rax, [rsp + 392]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_cookie]
    cmp rax, [rsp + 400]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.serialization_lock]
    cmp rax, [rsp + 408]
    jne .precond_generation_locked
    mov rax, [r14 + PAGING_SPACE_CONTEXT.flags]
    cmp rax, [rsp + 416]
    jne .precond_generation_locked
    mov dword [rel address_space_activation_stage_record], 23

    mov r15, [rsp + 24]
    mov eax, [r15 + PAGING_INFO.flags]
    cmp eax, [rsp + 144]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.physical_address_bits]
    cmp eax, [rsp + 148]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.virtual_address_bits]
    cmp eax, [rsp + 152]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.level_count]
    cmp eax, [rsp + 156]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.root_physical]
    cmp rax, [rsp + 120]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr0]
    cmp rax, [rsp + 176]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr3_raw]
    cmp rax, [rsp + 184]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr4]
    cmp rax, [rsp + 192]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.efer]
    cmp rax, [rsp + 200]
    jne .precond_generation_locked

    mov r15, [rsp + 32]
    mov eax, [r15 + PAGING_INFO.flags]
    cmp eax, [rsp + 160]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.physical_address_bits]
    cmp eax, [rsp + 164]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.virtual_address_bits]
    cmp eax, [rsp + 168]
    jne .precond_generation_locked
    mov eax, [r15 + PAGING_INFO.level_count]
    cmp eax, [rsp + 172]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.root_physical]
    cmp rax, [rsp + 136]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr0]
    cmp rax, [rsp + 208]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr3_raw]
    cmp rax, [rsp + 216]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.cr4]
    cmp rax, [rsp + 224]
    jne .precond_generation_locked
    mov rax, [r15 + PAGING_INFO.efer]
    cmp rax, [rsp + 232]
    jne .precond_generation_locked

    call paging_global_lock_release
    mov dword [rsp + 320], 0

    ; Final point-in-time CPU/cache freshness check after releasing metadata lock.
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    call paging_space_validate_pair
    test eax, eax
    jnz .precond_stale
    mov rdi, [rsp + 56]
    call cache_policy_verify_live_snapshot
    test eax, eax
    jnz .precond_stale
    mov dword [rel address_space_activation_stage_record], 24
    xor eax, eax
    jmp .precond_return

.precond_check_candidate_root:
    mov r14, [rsp + 112]
    mov ecx, [rsp + 104]
    xor r9d, r9d
    xor edx, edx
.precond_candidate_scan_loop:
    cmp edx, ecx
    jae .precond_candidate_scan_done
    mov rax, rdx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    mov r8, [rsp + 32]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.paging_info], r8
    jne .precond_candidate_scan_next
    inc r9d
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .precond_candidate_scan_bad
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .precond_candidate_scan_bad
    mov r8, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov r8, [r8 + PAGING_INFO.root_physical]
    cmp r8, [rsp + 128]
    jne .precond_candidate_scan_bad
.precond_candidate_scan_next:
    inc edx
    jmp .precond_candidate_scan_loop
.precond_candidate_scan_done:
    cmp r9d, 1
    jne .precond_candidate_scan_bad
    mov eax, 1
    ret
.precond_candidate_scan_bad:
    xor eax, eax
    ret

.precond_registry_locked:
    call paging_global_lock_release
    mov dword [rsp + 320], 0
    jmp .precond_bad_registry
.precond_generation_locked:
    call paging_global_lock_release
    mov dword [rsp + 320], 0
    jmp .precond_generation
.precond_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .precond_return
.precond_active_root:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
    jmp .precond_return
.precond_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .precond_return
.precond_bad_allocator:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
    jmp .precond_return
.precond_bad_cache:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE
    jmp .precond_return
.precond_bad_registry:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY
    jmp .precond_return
.precond_lock_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK
    jmp .precond_return
.precond_generation:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE
    jmp .precond_return
.precond_stale:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_STALE
    jmp .precond_return
.precond_bad_mode:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_CPU_MODE
    jmp .precond_return
.precond_return:
    cmp dword [rsp + 320], 0
    je .precond_restore
    call paging_global_lock_release
.precond_restore:
    add rsp, 472
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.precond_early_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Verify the actual fatal exception dependency chain against the candidate
; root. M148 first validates every IDT gate, all 3 IST stack extents, GDT/TSS
; contents, and the live descriptor registers. This routine then verifies the
; shared exception entry/dispatcher, bounded COM1 writer, fatal/CS messages, saved
; diagnostic slots, and serial-ready byte as explicit candidate mappings.
;
; RDI=ADDRESS_SPACE_BUILD_CONTEXT *, RSI=BSP_TRANSITION_STATE *.
; EAX=ADDRESS_SPACE_BUILD_ERROR_*.
GLOBAL address_space_build_verify_fault_path
address_space_build_verify_fault_path:
    test rdi, rdi
    jz .fault_early_input
    test rdi, 7
    jnz .fault_early_input
    test rsi, rsi
    jz .fault_early_input
    test rsi, 7
    jnz .fault_early_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov dword [rel address_space_activation_stage_record], 30

    ; Reuse the descriptor verifier: it proves all gate targets and TSS IST
    ; stacks are present, supervisor-only, identity mapped, and cache-valid.
    mov rdi, rbx
    mov rsi, r12
    call address_space_build_verify_descriptor_state
    test eax, eax
    jnz .fault_return
    mov dword [rel address_space_activation_stage_record], 31

    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r13, r13
    jz .fault_bad_context
    test r13, 7
    jnz .fault_bad_context
    mov r14, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r14, r14
    jz .fault_bad_context
    test r14, 7
    jnz .fault_bad_context
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .fault_bad_context
    test rax, 7
    jnz .fault_bad_context
    cmp [rax + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], r14
    jne .fault_bad_context
    mov r15, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test r15, r15
    jz .fault_bad_context
    test r15, 7
    jnz .fault_bad_context
    mov dword [rel address_space_activation_stage_record], 32

%macro VERIFY_FAULT_PATH_RANGE 3
    lea rcx, [rel %1]
    lea rax, [rel %2]
    cmp rax, rcx
    jbe .fault_bad_context
    mov r8, rax
    sub r8, rcx
    mov rdi, r14
    mov rsi, [r13 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov r9d, %3
    mov r10, r15
    call address_space_transition_verify_range
    test eax, eax
    jnz .fault_mapping_error
%endmacro

    ; The assembly entry/dispatcher and serial routine are supervisor R/X.
    VERIFY_FAULT_PATH_RANGE isr_common, isr_common_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    VERIFY_FAULT_PATH_RANGE kernel_exception_dispatch, kernel_exception_dispatch_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    VERIFY_FAULT_PATH_RANGE arch_serial_write, arch_serial_write_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC

    ; The fatal string is supervisor R/NX; diagnostic slots and serial-ready
    ; state are supervisor W/NX. All are kernel-owned linker-section storage.
    VERIFY_FAULT_PATH_RANGE exception_halt_message, exception_halt_message_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE exception_cs_diagnostic, exception_cs_diagnostic_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE nmi_exception_message, nmi_exception_message_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE mce_exception_message, mce_exception_message_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE double_fault_exception_message, double_fault_exception_message_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE double_fault_test_trigger, double_fault_test_trigger_end, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    VERIFY_FAULT_PATH_RANGE fault_diagnostics_start, fault_diagnostics_end, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    VERIFY_FAULT_PATH_RANGE serial_ready, serial_ready_end, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
%undef VERIFY_FAULT_PATH_RANGE
    mov dword [rel address_space_activation_stage_record], 33

    xor eax, eax
    jmp .fault_return
.fault_mapping_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .fault_return
.fault_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.fault_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.fault_early_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

GLOBAL address_space_build_verify_boot_mappings
address_space_build_verify_boot_mappings:
    test rdi, rdi
    jz .verify_input
    test rdi, 7
    jnz .verify_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov rbx, rdi
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test rbp, rbp
    jz .verify_bad
    test r12, r12
    jz .verify_bad
    test rbp, 7
    jnz .verify_bad
    test r12, 7
    jnz .verify_bad
    mov r13, [rbp + BOOT_MAP_CONTEXT.target_paging_info]
    test r13, r13
    jz .verify_bad
    test r13, 7
    jnz .verify_bad
    cmp r13, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    jne .verify_bad
    mov rax, [rbp + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .verify_bad
    test rax, 7
    jnz .verify_bad
    test dword [rax + BOOT_MAP_PLAN_INFO.flags], BOOT_MAP_FLAG_VALID
    jz .verify_bad
    mov r15d, [rax + BOOT_MAP_PLAN_INFO.range_count]
    test r15d, r15d
    jz .verify_bad
    cmp r15d, BOOT_MAP_MAX_RANGES
    ja .verify_bad
    cmp r15d, [rbp + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .verify_bad
    mov r14, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    test r14, r14
    jz .verify_bad
    test r14, 7
    jnz .verify_bad
    cmp r14, [rbp + BOOT_MAP_CONTEXT.ranges_pointer]
    jne .verify_bad
    mov [rsp + 16], r15
    mov [rsp + 24], r14
    mov qword [rsp + 0], 0
.verify_range:
    mov rax, [rsp + 0]
    cmp rax, [rsp + 16]
    jae .verify_ok
    imul rax, BOOT_MAP_RANGE_size
    add rax, [rsp + 24]
    mov [rsp + 32], rax
    mov rdx, [rax + BOOT_MAP_RANGE.base]
    mov [rsp + 48], rdx
    mov [rsp + 56], rdx
    mov rcx, [rax + BOOT_MAP_RANGE.length]
    test rcx, rcx
    jz .verify_bad
    test rdx, 0xFFF
    jnz .verify_bad
    test rcx, 0xFFF
    jnz .verify_bad
    shr rcx, 12
    mov [rsp + 8], rcx
    mov ecx, [rax + BOOT_MAP_RANGE.map_flags]
    test ecx, ~PAGING_MAP_FLAG_MASK
    jnz .verify_bad
    test ecx, (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_LARGE_2M)
    jnz .verify_bad
    mov [rsp + 40], ecx
.verify_page:
    cmp qword [rsp + 8], 0
    je .verify_next_range
    mov rdi, r13
    mov rsi, [rsp + 48]
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    test rdx, rdx
    jz .verify_bad
    mov rcx, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    lea r8, [rsp + 64]
    call paging_walk_virtual
    test eax, eax
    jnz .verify_failed
    mov rax, [rsp + 64 + PAGING_RESULT.physical_address]
    cmp rax, [rsp + 56]
    jne .verify_failed
    cmp qword [rsp + 64 + PAGING_RESULT.page_size], 0x1000
    jne .verify_failed
    mov eax, [rsp + 64 + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .verify_failed
    test eax, PAGING_RESULT_USER
    jnz .verify_failed
    test dword [rsp + 40], PAGING_MAP_FLAG_WRITE
    jz .verify_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .verify_failed
    jmp .verify_write_done
.verify_readonly:
    test eax, PAGING_RESULT_WRITABLE
    jnz .verify_failed
.verify_write_done:
    test dword [rsp + 40], PAGING_MAP_FLAG_NX
    jz .verify_executable
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .verify_failed
    jmp .verify_nx_done
.verify_executable:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .verify_failed
.verify_nx_done:
    mov rax, [rsp + 64 + PAGING_RESULT.leaf_entry]
    and eax, 0x18                 ; Hardware PWT/PCD bits.
    mov ecx, [rsp + 40]
    ; PAGING_MAP_FLAG_PWT and PAGING_MAP_FLAG_PCD map to leaf bits 3/4.
    shr ecx, 1                    ; Map PWT/PCD bits occupy bits 4/5.
    and ecx, 0x18
    cmp eax, ecx
    jne .verify_failed
    test qword [rsp + 64 + PAGING_RESULT.leaf_entry], (1 << 7) | (1 << 8)
    jnz .verify_failed            ; 4-KiB PAT and Global are not requested.
    add qword [rsp + 48], 0x1000
    jc .verify_failed
    add qword [rsp + 56], 0x1000
    jc .verify_failed
    dec qword [rsp + 8]
    jmp .verify_page
.verify_next_range:
    inc qword [rsp + 0]
    jmp .verify_range
.verify_ok:
    xor eax, eax
    jmp .verify_done
.verify_failed:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
.verify_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.verify_bad:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .verify_done
.verify_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Final read-only rewalk of allocator-RAM direct-map leaves. The installer
; verified each publication, but later page-table/cache drift must fail closed.
GLOBAL address_space_build_verify_direct_mappings
address_space_build_verify_direct_mappings:
    test rdi, rdi
    jz .dmv_input
    test rdi, 7
    jnz .dmv_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 184
    mov rbx, rdi
    mov dword [rel address_space_build_stage], 0x1770
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rbp, rbp
    jz .dmv_bad
    test rbp, 7
    jnz .dmv_bad
    mov rax, [rbp + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    test rax, rax
    jz .dmv_bad
    test rax, 7
    jnz .dmv_bad
    mov r13, [rbp + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    test r13, r13
    jz .dmv_bad
    test r13, 7
    jnz .dmv_bad
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r12, r12
    jz .dmv_bad
    test r12, 7
    jnz .dmv_bad
    cmp r13, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    jne .dmv_bad
    mov dword [rel address_space_build_stage], 0x1771
    mov rdx, [rbp + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rdx, rdx
    jz .dmv_bad
    test rdx, 7
    jnz .dmv_bad
    cmp dword [rdx + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .dmv_bad
    cmp dword [rdx + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .dmv_bad
    cmp dword [rdx + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .dmv_bad
    mov rax, [rdx + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rax, [rdx + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .dmv_fail
    mov rax, [rdx + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rax, [rdx + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .dmv_fail
    mov rax, [rdx + DIRECT_MAP_INSTALL_INFO.committed_bytes]
    mov rcx, [rbp + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    cmp rax, [rcx + DIRECT_MAP_INFO.total_bytes]
    jne .dmv_fail
    mov rax, [rdx + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rax, [r13 + PAGING_INFO.root_physical]
    jne .dmv_fail
    mov dword [rel address_space_build_stage], 0x1772

    mov rbp, [rbp + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    mov eax, [rbp + DIRECT_MAP_INFO.flags]
    and eax, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    cmp eax, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jne .dmv_bad
    cmp dword [rbp + DIRECT_MAP_INFO.reserved], 0
    jne .dmv_bad
    mov eax, [rbp + DIRECT_MAP_INFO.range_count]
    test eax, eax
    jz .dmv_bad
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .dmv_bad
    cmp eax, [rbp + DIRECT_MAP_INFO.range_capacity]
    ja .dmv_bad
    mov [rsp + 8], rax
    mov eax, [rbp + DIRECT_MAP_INFO.range_capacity]
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .dmv_bad
    mov r14, [rbp + DIRECT_MAP_INFO.ranges_pointer]
    test r14, r14
    jz .dmv_bad
    test r14, 7
    jnz .dmv_bad
    mov [rsp + 16], r14
    mov dword [rel address_space_build_stage], 0x1773
    mov eax, [rbp + DIRECT_MAP_INFO.range_capacity]
    imul rax, DIRECT_MAP_RANGE_size
    add rax, r14
    jc .dmv_bad
    mov qword [rsp + 0], 0
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    mov dword [rel address_space_build_stage], 0x1774
.dmv_range:
    mov rax, [rsp + 0]
    cmp rax, [rsp + 8]
    jae .dmv_done_ranges
    imul rax, DIRECT_MAP_RANGE_size
    add rax, [rsp + 16]
    mov [rsp + 88], rax
    mov r10, rax
    mov dword [rel address_space_build_stage], 0x1775
    mov rdx, [r10 + DIRECT_MAP_RANGE.physical_base]
    mov [rsp + 40], rdx
    test rdx, 0xFFF
    jnz .dmv_bad
    cmp rdx, [rsp + 24]
    jb .dmv_bad
    mov rcx, [r10 + DIRECT_MAP_RANGE.page_count]
    test rcx, rcx
    jz .dmv_bad
    mov eax, [r10 + DIRECT_MAP_RANGE.flags]
    cmp eax, DIRECT_MAP_RANGE_FLAG_VALID
    jne .dmv_bad
    cmp dword [r10 + DIRECT_MAP_RANGE.reserved], 0
    jne .dmv_bad
    mov rax, rcx
    shr rax, 52
    test rax, rax
    jnz .dmv_bad
    mov rax, rcx
    shl rax, 12
    mov [rsp + 48], rax
    add rax, rdx
    jc .dmv_bad
    mov [rsp + 24], rax
    mov rax, [rbp + DIRECT_MAP_INFO.virtual_base]
    add rax, rdx
    jc .dmv_bad
    cmp rax, [r10 + DIRECT_MAP_RANGE.virtual_base]
    jne .dmv_bad
    mov [rsp + 56], rax
    add rcx, [rsp + 32]
    jc .dmv_bad
    mov [rsp + 32], rcx
    mov dword [rel address_space_build_stage], 0x1776

    ; Re-read PAT/MTRR and prove effective WB over the whole physical extent.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov rdi, [rax + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    mov rsi, [rsp + 40]
    mov rdx, [rsp + 48]
    call cache_policy_range_is_wb
    test eax, eax
    jnz .dmv_fail
    mov dword [rel address_space_build_stage], 0x1777

    ; Compute the same 4-KiB prefix / 2-MiB interior / 4-KiB suffix split
    ; used by direct_map_install, then walk every published leaf.
    mov rax, [rsp + 40]
    and eax, 0x1FFFFF
    jz .dmv_prefix_zero
    mov edx, 0x200000
    sub rdx, rax
    shr rdx, 12
    jmp .dmv_prefix_ready
.dmv_prefix_zero:
    xor edx, edx
.dmv_prefix_ready:
    mov rax, [rsp + 48]
    shr rax, 12
    cmp rdx, rax
    jbe .dmv_prefix_clamp
    mov rdx, rax
.dmv_prefix_clamp:
    mov [rsp + 64], rdx
    mov rax, [rsp + 48]
    shr rax, 12
    sub rax, rdx
    mov rcx, rax
    shr rcx, 9
    mov [rsp + 72], rcx
    and eax, 0x1FF
    mov [rsp + 80], rax
.dmv_prefix:
    cmp qword [rsp + 64], 0
    je .dmv_large
    mov edx, 0x1000
    call .dmv_check_leaf
    test eax, eax
    jnz .dmv_fail
    dec qword [rsp + 64]
    jmp .dmv_prefix
.dmv_large:
    cmp qword [rsp + 72], 0
    je .dmv_suffix
    mov edx, 0x200000
    call .dmv_check_leaf
    test eax, eax
    jnz .dmv_fail
    dec qword [rsp + 72]
    jmp .dmv_large
.dmv_suffix:
    cmp qword [rsp + 80], 0
    je .dmv_next
    mov edx, 0x1000
    call .dmv_check_leaf
    test eax, eax
    jnz .dmv_fail
    dec qword [rsp + 80]
    jmp .dmv_suffix
.dmv_next:
    inc qword [rsp + 0]
    jmp .dmv_range
.dmv_done_ranges:
    mov dword [rel address_space_build_stage], 0x1778
    mov rax, [rbp + DIRECT_MAP_INFO.total_pages]
    cmp rax, [rsp + 32]
    jne .dmv_fail
    mov rcx, rax
    shr rcx, 52
    test rcx, rcx
    jnz .dmv_fail
    shl rax, 12
    cmp rax, [rbp + DIRECT_MAP_INFO.total_bytes]
    jne .dmv_fail
    xor eax, eax
    jmp .dmv_return
; R13=target PAGING_INFO, R12=space context, [rsp+40]=PA, [rsp+56]=VA,
; EDX=expected leaf size. Returns zero only for exact supervisor RW/NX,
; PAT-index-zero, Global=0 translation with the expected page size.
.dmv_check_leaf:
    sub rsp, 8
    mov [rsp + 112], rdx
    mov rdi, r13
    mov rsi, [rsp + 72]
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    test rdx, rdx
    jz .dmv_leaf_bad
    mov rcx, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    lea r8, [rsp + 128]
    call paging_walk_virtual
    test eax, eax
    jnz .dmv_leaf_bad
    mov rax, [rsp + 128 + PAGING_RESULT.physical_address]
    cmp rax, [rsp + 56]
    jne .dmv_leaf_bad
    mov rax, [rsp + 128 + PAGING_RESULT.page_size]
    cmp rax, [rsp + 112]
    jne .dmv_leaf_bad
    mov eax, [rsp + 128 + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .dmv_leaf_bad
    test dword [rsp + 128 + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .dmv_leaf_bad
    mov rax, [rsp + 128 + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 8))
    jnz .dmv_leaf_bad
    cmp qword [rsp + 112], 0x1000
    jne .dmv_leaf_large
    test rax, (1 << 7)
    jnz .dmv_leaf_bad
    jmp .dmv_leaf_ok
.dmv_leaf_large:
    test rax, (1 << 7)
    jz .dmv_leaf_bad
    test rax, (1 << 12)
    jnz .dmv_leaf_bad
.dmv_leaf_ok:
    mov rax, [rsp + 112]
    add [rsp + 56], rax
    add [rsp + 72], rax
    xor eax, eax
    add rsp, 8
    ret
.dmv_leaf_bad:
    mov eax, 1
    add rsp, 8
    ret
.dmv_fail:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .dmv_return
.dmv_bad:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.dmv_return:
    add rsp, 184
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.dmv_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret


; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; This final seal checks installer accounting and re-walks all boot mappings.
; Direct-map leaf permissions/cache selectors are independently checked by
; direct_map_install for each 4-KiB/2-MiB leaf before its success flag is set.
GLOBAL address_space_build_seal
address_space_build_seal:
    test rdi, rdi
    jz .seal_input
    test rdi, 7
    jnz .seal_input
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .seal_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .seal_context
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rax, rax
    jz .seal_context
    test rax, 7
    jnz .seal_context
    mov rdx, rax
    add rdx, ADDRESS_SPACE_BUILD_INFO_size
    jc .seal_context
    mov rdx, ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK
    cmp [rax + ADDRESS_SPACE_BUILD_INFO.flags], edx
    jne .seal_incomplete
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .seal_incomplete
    test rax, 7
    jnz .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_bytes]
    test rdx, rdx
    jz .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .seal_generation
    mov r8, rdx
    mov r9, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    mov rax, [r13 + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .seal_incomplete
    test rax, 7
    jnz .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.plan_error], 0
    jne .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.expected_pages]
    cmp rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_pages]
    jne .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_bytes]
    test rdx, rdx
    jz .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .seal_generation
    cmp rdx, r8
    jb .seal_generation
    mov r10, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp r10, r9
    jne .seal_incomplete
    mov r10, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    test r10, r10
    jz .seal_incomplete
    test r10, 7
    jnz .seal_incomplete
    cmp r10, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    jne .seal_incomplete
    cmp r9, [r10 + PAGING_INFO.root_physical]
    jne .seal_incomplete
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    test r10, r10
    jz .seal_incomplete
    test r10, 7
    jnz .seal_incomplete
    mov r11d, [r10 + PAGING_SPACE_INFO.flags]
    test r11d, PAGING_SPACE_FLAG_VALID
    jz .seal_incomplete
    cmp r9, [r10 + PAGING_SPACE_INFO.root_physical]
    jne .seal_incomplete
    cmp dword [r10 + PAGING_SPACE_INFO.mapping_count], 0
    je .seal_incomplete
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp r9, [r10 + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .seal_incomplete
    ; The boot-map generation is the installation baseline, not the final
    ; allocator seal. Later guarded mapping transactions may allocate tables.
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rax, rax
    jz .seal_generation
    test rax, 7
    jnz .seal_generation
    mov rcx, [r13 + BOOT_MAP_CONTEXT.page_allocator_info]
    cmp rax, rcx
    jne .seal_generation
    mov r14, [rax + PAGE_ALLOCATOR_INFO.generation]
    test r14, r14
    jz .seal_generation
    cmp r14, rdx
    jb .seal_generation
    mov rdi, rbx
    call address_space_build_verify_boot_mappings
    test eax, eax
    jnz .seal_verify_error
    mov rdi, rbx
    call address_space_build_verify_direct_mappings
    test eax, eax
    jnz .seal_verify_error

    ; Publish this fully verified inactive root into the sealed global root
    ; inventory. The descriptor scratch record and PAGING_SPACE_CONTEXT must
    ; remain caller-owned and disjoint until this call has copied the record.
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_set]
    test r10, r10
    jz .seal_root_registry_error
    test r10, 7
    jnz .seal_root_registry_error
    cmp dword [r10 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .seal_root_registry_error
    mov r11, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor]
    test r11, r11
    jz .seal_root_registry_error
    test r11, 7
    jnz .seal_root_registry_error
    mov rax, rbx
    add rax, ADDRESS_SPACE_BUILD_CONTEXT_size
    jc .seal_root_registry_error
    mov rcx, r11
    add rcx, PAGING_ROOT_DESCRIPTOR_size
    jc .seal_root_registry_error
    cmp r11, rax
    jae .seal_descriptor_context_disjoint
    cmp rbx, rcx
    jb .seal_root_registry_error
.seal_descriptor_context_disjoint:
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test rax, rax
    jz .seal_root_registry_error
    test rax, 7
    jnz .seal_root_registry_error
    mov rdx, rax
    add rdx, PAGING_SPACE_CONTEXT_size
    jc .seal_root_registry_error
    cmp r11, rdx
    jae .seal_descriptor_space_disjoint
    cmp rax, rcx
    jb .seal_root_registry_error
.seal_descriptor_space_disjoint:
    mov rdx, [rax + PAGING_SPACE_CONTEXT.target_paging_info]
    test rdx, rdx
    jz .seal_root_registry_error
    mov [r11 + PAGING_ROOT_DESCRIPTOR.paging_info], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_resolver]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_owner_validator]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_owner_cookie]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.owner_cookie], rdx
    mov dword [r11 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov dword [r11 + PAGING_ROOT_DESCRIPTOR.reserved], 0
    ; The M173 bootstrap already registered this inactive root. Reuse that
    ; descriptor only when every resolver/owner field exactly matches; a
    ; same-physical-root descriptor with different metadata remains an error.
    cmp dword [r10 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .seal_root_registry_error
    mov r8, [r10 + PAGING_ROOT_SET_INFO.roots_pointer]
    test r8, r8
    jz .seal_root_registry_error
    test r8, 7
    jnz .seal_root_registry_error
    mov ecx, [r10 + PAGING_ROOT_SET_INFO.count]
    cmp ecx, [r10 + PAGING_ROOT_SET_INFO.capacity]
    ja .seal_root_registry_error
    cmp dword [r10 + PAGING_ROOT_SET_INFO.capacity], PAGING_ROOT_SET_MAX_ROOTS
    ja .seal_root_registry_error
    cmp ecx, PAGING_ROOT_SET_MAX_ROOTS
    ja .seal_root_registry_error
    mov rax, [r11 + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov r9, [rax + PAGING_INFO.root_physical]
    xor edx, edx
.seal_root_existing_loop:
    cmp edx, ecx
    jae .seal_root_register_new
    mov rax, rdx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r8
    mov rcx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rcx, [r11 + PAGING_ROOT_DESCRIPTOR.paging_info]
    je .seal_root_existing_match
    test rcx, rcx
    jz .seal_root_registry_error
    test rcx, 7
    jnz .seal_root_registry_error
    cmp [rcx + PAGING_INFO.root_physical], r9
    je .seal_root_registry_error
    inc edx
    mov ecx, [r10 + PAGING_ROOT_SET_INFO.count]
    jmp .seal_root_existing_loop
.seal_root_existing_match:
    mov rdx, [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.table_resolver], rdx
    jne .seal_root_registry_error
    mov rdx, [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rdx
    jne .seal_root_registry_error
    mov rdx, [r11 + PAGING_ROOT_DESCRIPTOR.table_owner_validator]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rdx
    jne .seal_root_registry_error
    mov rdx, [r11 + PAGING_ROOT_DESCRIPTOR.owner_cookie]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.owner_cookie], rdx
    jne .seal_root_registry_error
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .seal_root_registry_error
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .seal_root_registry_error
    jmp .seal_root_registered
.seal_root_register_new:
    mov rdi, r10
    mov rsi, r11
    call paging_root_set_register_inactive
    test eax, eax
    jnz .seal_root_registry_error
.seal_root_registered:
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], r14
    or dword [r10 + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_SEALED
    xor eax, eax
    jmp .seal_return
.seal_verify_error:
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .seal_return
.seal_root_registry_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY
    jmp .seal_record_error
.seal_generation:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_GENERATION
    jmp .seal_record_error
.seal_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
.seal_record_error:
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .seal_return
.seal_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .seal_return
.seal_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret
.seal_return:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; Final activation-readiness gate. This seals paging-space metadata only; it
; does not load CR3, change control registers, or invalidate TLB entries.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; The caller must have IF=0, as required by the allocator and paging-space APIs.
GLOBAL address_space_build_prepare_activation
extern address_space_activation_stage_record
address_space_build_prepare_activation:
    test rdi, rdi
    jz .activation_input
    test rdi, 7
    jnz .activation_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    ; 144-byte live BSP transition snapshot plus allocator-generation scratch.
    ; After six callee-saved pushes, 152 bytes keeps RSP 16-byte aligned.
    sub rsp, 152
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .activation_no_record
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .activation_no_record

    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .activation_no_record
    test rbp, 7
    jnz .activation_no_record
    mov rax, rbp
    add rax, ADDRESS_SPACE_BUILD_INFO_size
    jc .activation_no_record
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.activation_report]
    test r12, r12
    jz .activation_no_record
    test r12, 7
    jnz .activation_no_record
    mov rax, r12
    add rax, ADDRESS_SPACE_ACTIVATION_REPORT_size
    jc .activation_no_record

    ; A previous successful call is idempotent only while all snapshots remain
    ; unchanged and the paging-space seal is still present.
    mov eax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags]
    cmp eax, (ADDRESS_SPACE_ACTIVATION_REPORT_VALID | ADDRESS_SPACE_ACTIVATION_REPORT_READY | ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE | ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE | ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED | ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED)
    je .activation_idempotent

    ; Reset report before evaluating this attempt.
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_VALID
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation], 0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], 0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    mov dword [rel address_space_activation_stage_record], 1

    ; The build seal, not a mere successful installer return, is required.
    mov eax, [rbp + ADDRESS_SPACE_BUILD_INFO.flags]
    cmp eax, (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .activation_incomplete

    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .activation_bad_context
    test r13, r13
    jz .activation_bad_context
    test r14, 7
    jnz .activation_bad_context
    test r13, 7
    jnz .activation_bad_context

    ; Verify this is a fresh PCID-0 candidate root with an explicit flush
    ; requirement. The actual active-root comparison is repeated by the seal.
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_VALID
    jz .activation_incomplete
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .activation_active_root
    test eax, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .activation_tlb_policy
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_tlb_policy
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .activation_bad_context
    test rax, 7
    jnz .activation_bad_context
    cmp rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    je .activation_active_root
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .activation_incomplete
    cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .activation_incomplete
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical], rdx
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE | ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED

    ; Both installers must reference exactly the same allocator. Its current
    ; generation must equal the final build seal; the boot-map commit generation
    ; is an earlier lower bound, not a prohibition on later guarded allocations.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .activation_bad_context
    test rax, 7
    jnz .activation_bad_context
    mov rdx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rdx, rdx
    jz .activation_bad_context
    test rdx, 7
    jnz .activation_bad_context
    mov rcx, [rax + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rcx, rcx
    jz .activation_allocator
    cmp rcx, [rdx + BOOT_MAP_CONTEXT.page_allocator_info]
    jne .activation_allocator
    test rcx, 7
    jnz .activation_allocator
    mov r15, rcx
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .activation_allocator
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .activation_allocator
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .activation_allocator
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity], 0
    je .activation_allocator
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.owner_capacity], 0
    je .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [r15 + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .activation_allocator
    cmp rax, [r15 + PAGE_ALLOCATOR_INFO.total_pages]
    jne .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .activation_allocator
    mov [rsp + 144], rax

    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .activation_allocator
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .activation_incomplete
    cmp qword [rax + DIRECT_MAP_INSTALL_INFO.committed_bytes], 0
    je .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .activation_allocator
    cmp rdx, [rsp + 144]
    ja .activation_allocator

    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov rax, [rax + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.plan_error], 0
    jne .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.expected_pages]
    cmp rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_pages]
    jne .activation_incomplete
    cmp qword [rax + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    je .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    cmp rdx, [rsp + 144]
    ja .activation_allocator
    mov rcx, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]
    cmp rcx, [rsp + 144]
    jne .activation_allocator
    mov rax, [rsp + 144]
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rax
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE

    ; Independent mapping rewalk is repeated at this final boundary.
    mov rdi, rbx
    call address_space_build_verify_direct_mappings
    test eax, eax
    jnz .activation_verify
    mov rdi, rbx
    call address_space_build_verify_boot_mappings
    test eax, eax
    jnz .activation_verify
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED
    mov dword [rel address_space_activation_stage_record], 3

    ; Capture the current BSP continuation and run the aggregate, generation-
    ; sealed descriptor/range/cache transition audit immediately before seal.
    ; The snapshot lives in this routine's aligned local stack frame; the
    ; verifier releases/reacquires the shared mutation lock and fails closed.
    mov rdi, rsp
    call arch_capture_transition_state
    test eax, eax
    jnz .activation_capture_error
    mov dword [rel address_space_activation_stage_record], 4
    mov rdi, rbx
    mov rsi, rsp
    call address_space_build_verify_transition_preconditions
    test eax, eax
    jnz .activation_record
    mov dword [rel address_space_activation_stage_record], 5

    ; The paging-space API acquires the shared lock, rechecks the active-root
    ; snapshot and page-table ownership, validates every ledger record, and
    ; atomically seals the metadata with PCID 0's flush-required policy.
    mov rdx, [r14 + PAGING_SPACE_INFO.generation]
    mov rdi, r14
    mov rsi, r13
    call paging_space_seal_for_activation
    test eax, eax
    jnz .activation_seal_error
    mov dword [rel address_space_activation_stage_record], 6
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .activation_stale
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_tlb_policy
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + 144]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.generation]
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation], rax
    mov rax, [r14 + PAGING_SPACE_INFO.activation_generation]
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation], rax
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_READY
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov dword [rbp + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov dword [rel address_space_activation_stage_record], 7
    xor eax, eax
    jmp .activation_return

.activation_idempotent:
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .activation_stale
    test r13, r13
    jz .activation_stale
    test r14, 7
    jnz .activation_stale
    test r13, 7
    jnz .activation_stale
    mov rdi, r14
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .activation_stale
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .activation_stale
    test rax, 7
    jnz .activation_stale
    mov rdx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rdx, rdx
    jz .activation_stale
    test rdx, 7
    jnz .activation_stale
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rax, rax
    jz .activation_stale
    cmp rax, [rdx + BOOT_MAP_CONTEXT.page_allocator_info]
    jne .activation_stale
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation]
    jne .activation_stale
    mov rdx, [r14 + PAGING_SPACE_INFO.flags]
    cmp edx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .activation_stale
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.generation]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.activation_generation]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.root_physical]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_stale
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .activation_stale
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rdx, rdx
    jz .activation_stale
    mov rcx, [rax + PAGING_INFO.root_physical]
    cmp rcx, [rdx + PAGING_INFO.root_physical]
    je .activation_stale
    cmp dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    jne .activation_stale
    cmp dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    jne .activation_stale
    xor eax, eax
    jmp .activation_return
.activation_capture_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .activation_record
.activation_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .activation_record
.activation_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .activation_record
.activation_allocator:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
    jmp .activation_record
.activation_active_root:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
    jmp .activation_record
.activation_tlb_policy:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY
    jmp .activation_record
.activation_verify:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .activation_record
.activation_seal_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVATION
    jmp .activation_record
.activation_stale:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_STALE
.activation_record:
    and dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ~ADDRESS_SPACE_ACTIVATION_REPORT_READY
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], eax
    mov [rbp + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .activation_return
.activation_no_record:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.activation_return:
    add rsp, 152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.activation_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret
