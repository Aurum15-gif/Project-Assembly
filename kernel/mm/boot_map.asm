; Project Assembly - build and verify boot-continuity mappings in an inactive root.
;
; This module adds identity mappings required by the executing kernel after a
; future address-space switch: page-separated kernel image sections, boot-info
; and UEFI map data, ACPI RAM descriptors, and the GOP framebuffer. Kernel and
; loader/ACPI RAM use WB PAT index zero. The framebuffer uses PAT index three,
; which is accepted only when the captured PAT entry is UC (PWT=PCD=1).
;
; Nothing here activates CR3, edits the active firmware root, changes PAT/MTRR,
; changes CR0/CR4/EFER, or performs TLB invalidation. A successful result means
; only that the inactive root contains all requested identity mappings and
; those mappings were independently walked and checked.
;
; ABI:
;   boot_map_plan_build(RDI=BOOT_MAP_CONTEXT *) is implemented in Rust.
;   boot_map_install(RDI=BOOT_MAP_CONTEXT *) remains in this NASM module.
;   EAX = BOOT_MAP_ERROR_* (zero on success).
;
; Native assembly/link and QEMU/OVMF testing are required before activation.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"
%include "include/cache_policy.inc"
%include "include/paging.inc"
%include "include/page_allocator.inc"
%include "include/direct_map_install.inc"
%include "include/boot_map.inc"

EXTERN paging_plan_map_4k
EXTERN paging_commit_map_full
EXTERN paging_walk_virtual

SECTION .text
GLOBAL boot_map_install

EXTERN boot_map_target_validate

%define BMINST_LOCK_HELD       0
%define BMINST_SAVED_VALIDATOR 8
%define BMINST_SAVED_COOKIE   16
%define BMINST_SAVED_OWNER    24
%define BMINST_RANGE_PTR      32
%define BMINST_PHYSICAL       40
%define BMINST_ERROR          48
%define BMINST_EDIT_CONTEXT   56
%define BMINST_PLAN_SCRATCH   64       ; 112 bytes
%define BMINST_RESULT         176      ; 32 bytes
%define BMINST_RANGE_BASE     216
%define BMINST_PLAN_INFO      224
%define BMINST_ALLOC_GEN      232

; Install identity mappings in an already direct-mapped, kernel-owned inactive
; root. This remains separate from the Rust boot-map plan builder: callers may
; inspect the plan without having any inactive root available.
;
; RDI=BOOT_MAP_CONTEXT *, EAX=BOOT_MAP_ERROR_*.
; The caller guarantees exclusive lifetime of all referenced metadata and no
; other CPU can activate or edit the target root during the complete call.
boot_map_install:
    test rdi, rdi
    jz .install_input
    test rdi, 7
    jnz .install_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 248                 ; aligned for all System V callbacks
    mov rbx, rdi
    xor ebp, ebp                 ; plan info until validated
    xor r13d, r13d               ; install info until validated
    mov qword [rsp + BMINST_LOCK_HELD], 0
    mov qword [rsp + BMINST_SAVED_VALIDATOR], 0
    mov qword [rsp + BMINST_SAVED_COOKIE], 0
    mov dword [rsp + BMINST_SAVED_OWNER], 0
    mov qword [rsp + BMINST_RANGE_PTR], 0
    mov qword [rsp + BMINST_PHYSICAL], 0
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_NONE
    mov qword [rsp + BMINST_EDIT_CONTEXT], 0
    mov qword [rsp + BMINST_RANGE_BASE], 0
    mov qword [rsp + BMINST_PLAN_INFO], 0
    mov qword [rsp + BMINST_ALLOC_GEN], 0

    cmp dword [rbx + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .install_context
    cmp qword [rbx + BOOT_MAP_CONTEXT.reserved], 0
    jne .install_context

    mov rbp, [rbx + BOOT_MAP_CONTEXT.plan_info]
    test rbp, rbp
    jz .install_context
    test rbp, 7
    jnz .install_context
    mov rax, [rbx + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    mov rdx, rax
    add rdx, BOOT_MAP_INSTALL_INFO_size
    jc .install_context
    mov r13, rax               ; only publish after pointer validation
    mov [rsp + BMINST_PLAN_INFO], rbp

    mov r14, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    test r14, r14
    jz .install_context
    test r14, 7
    jnz .install_context
    mov [rsp + BMINST_RANGE_BASE], r14

    mov r15, [rbx + BOOT_MAP_CONTEXT.target_paging_info]
    test r15, r15
    jz .install_context
    test r15, 7
    jnz .install_context
    mov rax, r15
    add rax, PAGING_INFO_size
    jc .install_context
    cmp dword [r15 + PAGING_INFO.flags], 0
    je .install_context
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .install_context

    mov eax, [rbp + BOOT_MAP_PLAN_INFO.flags]
    mov edx, eax
    and edx, ~BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED
    cmp edx, (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
    jne .install_plan
    test eax, ~(BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY | BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED)
    jnz .install_plan
    cmp dword [rbp + BOOT_MAP_PLAN_INFO.reserved], 0
    jne .install_plan
    mov eax, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    test eax, eax
    jz .install_plan
    cmp eax, BOOT_MAP_MAX_RANGES
    ja .install_plan
    cmp eax, [rbp + BOOT_MAP_PLAN_INFO.range_capacity]
    ja .install_plan
    cmp eax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .install_plan
    cmp r14, [rbp + BOOT_MAP_PLAN_INFO.ranges_pointer]
    jne .install_plan
    mov rax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    imul rax, BOOT_MAP_RANGE_size
    add rax, r14
    jc .install_context

    ; Require the same direct-map installation record/root. The RAM direct map
    ; is built first, then this installer adds identity aliases for boot state.
    mov rax, [rbx + BOOT_MAP_CONTEXT.direct_map_install_info]
    test rax, rax
    jz .install_direct_map
    test rax, 7
    jnz .install_direct_map
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .install_direct_map
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r15 + PAGING_INFO.root_physical]
    jne .install_direct_map

    ; Validate page-table edit and full-commit callback contexts.
    mov rax, [rbx + BOOT_MAP_CONTEXT.edit_context]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.reserved], 0
    jne .install_context
    cmp [rax + PAGING_EDIT_CONTEXT.paging_info], r15
    jne .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.table_resolver], 0
    je .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.resolver_cookie], 0
    je .install_context
    mov [rsp + BMINST_EDIT_CONTEXT], rax

    ; Save caller policy immediately after accepting the edit context. Every
    ; subsequent validation path may return through the common restoration
    ; epilogue, so the saved values must exist before any such failure branch.
    mov rcx, [rax + PAGING_EDIT_CONTEXT.target_validator]
    mov [rsp + BMINST_SAVED_VALIDATOR], rcx
    mov rcx, [rax + PAGING_EDIT_CONTEXT.target_cookie]
    mov [rsp + BMINST_SAVED_COOKIE], rcx
    mov ecx, [rax + PAGING_EDIT_CONTEXT.target_owner_id]
    mov [rsp + BMINST_SAVED_OWNER], ecx

    mov rdx, [rbx + BOOT_MAP_CONTEXT.commit_context]
    test rdx, rdx
    jz .install_context
    test rdx, 7
    jnz .install_context
    cmp dword [rdx + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.reserved], 0
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.reserved2], 0
    jne .install_context
    mov rcx, [rdx + PAGING_COMMIT_CONTEXT.mmio_registry]
    test rcx, rcx
    jz .install_context
    test rcx, 7
    jnz .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    jne .install_context
    mov rcx, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    test rcx, rcx
    jz .install_context
    test rcx, 7
    jnz .install_context
    cmp [rdx + PAGING_COMMIT_CONTEXT.cache_policy], rcx
    jne .install_context
    cmp [rdx + PAGING_COMMIT_CONTEXT.edit_context], rax
    jne .install_context
    cmp dword [rdx + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.active_paging_info], 0
    je .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.table_owner_validator], 0
    je .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.writable_alias_resolver], 0
    je .install_context

    mov rax, [rbx + BOOT_MAP_CONTEXT.table_alloc_context]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    jne .install_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], 0
    je .install_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.release_page], 0
    je .install_context

    ; Page allocator must have enough physical pages and owner records for the
    ; conservative complete-tree bound before the first PTE is published.
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .install_context
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.owner_count]
    mov edx, [rax + PAGE_ALLOCATOR_INFO.owner_capacity]
    cmp ecx, edx
    ja .install_capacity
    sub edx, ecx
    mov rcx, [rbp + BOOT_MAP_PLAN_INFO.table_pages]
    cmp rdx, rcx
    jb .install_capacity
    cmp [rax + PAGE_ALLOCATOR_INFO.free_pages], rcx
    jb .install_capacity

    ; IF must be clear while the address-space lock and allocator callbacks are
    ; used. The target remains inactive; the inner commit routine rechecks CR3.
    pushfq
    pop rax
    test rax, 0x200
    jnz .install_if
    mov r12, [rbx + BOOT_MAP_CONTEXT.install_lock]
    test r12, r12
    jz .install_context
    test r12, 7
    jnz .install_context
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [r12], rdx
    jne .install_locked
    mov qword [rsp + BMINST_LOCK_HELD], 1

    ; Caller policy is already saved; range-specific policy is temporary.

    mov rax, [rbp + BOOT_MAP_PLAN_INFO.total_pages]
    mov [r13 + BOOT_MAP_INSTALL_INFO.expected_pages], rax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    mov rax, [rbp + BOOT_MAP_PLAN_INFO.table_pages]
    mov [r13 + BOOT_MAP_INSTALL_INFO.estimated_table_pages], rax
    mov rax, [r15 + PAGING_INFO.root_physical]
    mov [r13 + BOOT_MAP_INSTALL_INFO.root_physical], rax
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], rax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.current_range], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.plan_error], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILDING)
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE

    xor r12d, r12d                 ; range index
.install_range_loop:
    cmp r12d, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    jae .install_success_checks
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    mov r14, [rsp + BMINST_RANGE_BASE]
    add r14, rax
    jc .install_overflow
    mov [rsp + BMINST_RANGE_PTR], r14
    mov rax, [r14 + BOOT_MAP_RANGE.base]
    mov [rsp + BMINST_PHYSICAL], rax
    mov [r13 + BOOT_MAP_INSTALL_INFO.current_range], r12d

    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    lea rcx, [rel boot_map_target_validate]
    mov [rax + PAGING_EDIT_CONTEXT.target_validator], rcx
    mov rcx, [rsp + BMINST_RANGE_PTR]
    mov [rax + PAGING_EDIT_CONTEXT.target_cookie], rcx
    mov ecx, [rcx + BOOT_MAP_RANGE.owner_id]
    mov [rax + PAGING_EDIT_CONTEXT.target_owner_id], ecx

.install_page_loop:
    mov r14, [rsp + BMINST_RANGE_PTR]
    mov rax, [rsp + BMINST_PHYSICAL]
    mov rcx, [r14 + BOOT_MAP_RANGE.base]
    add rcx, [r14 + BOOT_MAP_RANGE.length]
    jc .install_overflow
    cmp rax, rcx
    jae .install_next_range

    ; Plan and commit one 4-KiB identity leaf. Newly allocated tables are
    ; prepared/zeroed and verified by paging_commit_map_full before linkage.
    mov rdi, [rsp + BMINST_EDIT_CONTEXT]
    mov rsi, rax
    mov rdx, rax
    mov ecx, [r14 + BOOT_MAP_RANGE.map_flags]
    lea r8, [rsp + BMINST_PLAN_SCRATCH]
    call paging_plan_map_4k
    test eax, eax
    jnz .install_plan_failed

    mov rdi, [rbx + BOOT_MAP_CONTEXT.commit_context]
    lea rsi, [rsp + BMINST_PLAN_SCRATCH]
    mov rdx, [rbx + BOOT_MAP_CONTEXT.table_alloc_context]
    call paging_commit_map_full
    test eax, eax
    jnz .install_commit_failed

    inc qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages]
    add qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0x1000
    jc .install_overflow
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], rax

    ; Independently walk the new target translation using the trusted table
    ; resolver, then compare PA, size, supervisor/write/NX, and cache selector.
    mov rdi, r15
    mov rsi, [rsp + BMINST_PHYSICAL]
    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    mov rdx, [rax + PAGING_EDIT_CONTEXT.table_resolver]
    mov rcx, [rax + PAGING_EDIT_CONTEXT.resolver_cookie]
    lea r8, [rsp + BMINST_RESULT]
    call paging_walk_virtual
    test eax, eax
    jnz .install_verify_failed
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.physical_address]
    cmp rax, [rsp + BMINST_PHYSICAL]
    jne .install_verify_failed
    cmp qword [rsp + BMINST_RESULT + PAGING_RESULT.page_size], 0x1000
    jne .install_verify_failed
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .install_verify_failed
    test eax, PAGING_RESULT_USER
    jnz .install_verify_failed
    mov r14, [rsp + BMINST_RANGE_PTR]
    mov ecx, [r14 + BOOT_MAP_RANGE.map_flags]
    test ecx, PAGING_MAP_FLAG_WRITE
    jz .install_verify_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .install_verify_failed
    jmp .install_verify_write_done
.install_verify_readonly:
    test eax, PAGING_RESULT_WRITABLE
    jnz .install_verify_failed
.install_verify_write_done:
    test ecx, PAGING_MAP_FLAG_NX
    jz .install_verify_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .install_verify_failed
    jmp .install_verify_nx_done
.install_verify_exec:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .install_verify_failed
.install_verify_nx_done:
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.leaf_entry]
    test rax, (1 << 7) | (1 << 8) ; PAT and Global must remain clear.
    jnz .install_verify_failed
    test ecx, PAGING_MAP_FLAG_PWT
    jz .install_verify_no_pwt
    test rax, (1 << 3)
    jz .install_verify_failed
    jmp .install_verify_pcd
.install_verify_no_pwt:
    test rax, (1 << 3)
    jnz .install_verify_failed
.install_verify_pcd:
    test ecx, PAGING_MAP_FLAG_PCD
    jz .install_verify_no_pcd
    test rax, (1 << 4)
    jz .install_verify_failed
    jmp .install_verify_cache_done
.install_verify_no_pcd:
    test rax, (1 << 4)
    jnz .install_verify_failed
.install_verify_cache_done:
    add qword [rsp + BMINST_PHYSICAL], 0x1000
    jc .install_overflow
    jmp .install_page_loop

.install_next_range:
    inc r12d
    jmp .install_range_loop

.install_success_checks:
    mov rax, [r13 + BOOT_MAP_INSTALL_INFO.committed_pages]
    cmp rax, [r13 + BOOT_MAP_INSTALL_INFO.expected_pages]
    jne .install_verify_failed
    mov rax, [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes]
    cmp rax, [rbp + BOOT_MAP_PLAN_INFO.total_bytes]
    jne .install_verify_failed
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    xor eax, eax
    jmp .install_return

.install_plan_failed:
    mov [r13 + BOOT_MAP_INSTALL_INFO.plan_error], eax
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_PLAN
    jmp .install_record_failed_page
.install_commit_failed:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_COMMIT
    jmp .install_record_failed_page
.install_verify_failed:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_VERIFY
.install_record_failed_page:
    mov rax, [rsp + BMINST_PHYSICAL]
    mov [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], rax
    jmp .install_fail
.install_overflow:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_OVERFLOW
.install_fail:
    mov eax, [rsp + BMINST_ERROR]
    mov [r13 + BOOT_MAP_INSTALL_INFO.last_error], eax
    cmp qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    je .install_clean_fail
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_PARTIAL | BOOT_MAP_INSTALL_FLAG_FAILED)
    mov eax, BOOT_MAP_ERROR_PARTIAL
    jmp .install_return
.install_clean_fail:
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_FAILED)
    mov eax, [rsp + BMINST_ERROR]
    jmp .install_return

.install_input_error:
    mov eax, BOOT_MAP_ERROR_INPUT
    jmp .install_early
.install_plan:
    mov eax, BOOT_MAP_ERROR_PLAN
    jmp .install_early
.install_direct_map:
    mov eax, BOOT_MAP_ERROR_DIRECT_MAP
    jmp .install_early
.install_if:
    mov eax, BOOT_MAP_ERROR_IF_ENABLED
    jmp .install_early
.install_locked:
    mov eax, BOOT_MAP_ERROR_LOCKED
    jmp .install_early
.install_capacity:
    mov eax, BOOT_MAP_ERROR_CAPACITY
    jmp .install_early
.install_context:
    mov eax, BOOT_MAP_ERROR_CONTEXT
.install_early:
    mov [rsp + BMINST_ERROR], eax
    ; An install-info output is written only after pointer/alignment validation.
    test r13, r13
    jz .install_return
    mov [r13 + BOOT_MAP_INSTALL_INFO.last_error], eax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.root_physical], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.expected_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.estimated_table_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.current_range], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.plan_error], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_FAILED)
    jmp .install_return

.install_return:
    ; Restore the caller's target policy even on partial publication. A partial
    ; root remains FAILED and cannot be activated by the address-space manager.
    mov r11d, eax                ; preserve return status across pointer restores
    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    test rax, rax
    jz .install_restore_done
    mov rcx, [rsp + BMINST_SAVED_VALIDATOR]
    mov [rax + PAGING_EDIT_CONTEXT.target_validator], rcx
    mov rcx, [rsp + BMINST_SAVED_COOKIE]
    mov [rax + PAGING_EDIT_CONTEXT.target_cookie], rcx
    mov ecx, [rsp + BMINST_SAVED_OWNER]
    mov [rax + PAGING_EDIT_CONTEXT.target_owner_id], ecx
.install_restore_done:
    cmp qword [rsp + BMINST_LOCK_HELD], 0
    je .install_return_pop
    mov rax, [rbx + BOOT_MAP_CONTEXT.install_lock]
    mov qword [rax], 0
.install_return_pop:
    mov eax, r11d
    add rsp, 248
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.install_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret
 
