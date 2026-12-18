; Project Assembly - controlled inactive-root page-table commit backend.
;
; This first commit stage intentionally handles only a 4-KiB leaf whose full
; ancestor path already exists and whose PTE is zero. It refuses to modify the
; live CR3 root. The target page-table tree and its parent PT page must be
; kernel-owned and exclusive to that inactive tree.
;
; ABI (System V AMD64):
;   paging_commit_map_4k(RDI=PAGING_COMMIT_CONTEXT *, RSI=PAGING_EDIT_PLAN *)
;   EAX = PAGING_ERROR_* (zero on success)
;
; Required callbacks:
;   table_owner_validator(RDI=table page physical, RSI=owner ID,
;                         RDX=cookie) -> EAX exactly 1 on success.
;     It must prove the page is PAGE_OWNER_PAGE_TABLE, ordinary WB RAM under
;     platform policy, and exclusive to the requested inactive page-table
;     tree (not reachable as a page table from any active/other root). For the
;     root it must additionally prove this address space has never been loaded
;     into CR3, or that its next activation is guaranteed to flush every PCID
;     translation associated with it. Merely being inactive now is insufficient.
;   writable_alias_resolver(RDI=table page physical, RSI=cookie) -> RAX alias.
;     It must return a stable, canonical, aligned, supervisor-writable alias
;     in the *currently active* address space, with normal WB cache policy.
;     The backend independently walks that active address space and verifies
;     exact physical translation plus effective RW/supervisor permissions.
;
; The caller must have interrupts disabled. All page-table writers must use
; the shared global mutation lock; the context pointer is rejected unless it
; equals &paging_global_mutation_lock. Callbacks must not re-enter this backend. On success exactly one aligned PTE store is issued.
; There is no failure-capable operation after that store. No CR*, MSR, or TLB
; state is changed. Since the target root is inactive, no INVLPG is required.
;
; This is not the final general mapper: missing intermediate tables, active
; root edits, huge-page demotion, page-table allocation, unmapping, and SMP
; address-space activation remain outside this stage.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/page_allocator.inc"

EXTERN paging_plan_map_4k
EXTERN paging_global_mutation_lock
EXTERN paging_mapping_policy_validate
EXTERN paging_aperture_authorize_commit
EXTERN paging_walk_virtual
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_alias_guard_held_for_range

SECTION .text
GLOBAL paging_commit_map_4k

%define COMMIT_LOCAL_FRESH_PLAN    0
%define COMMIT_LOCAL_WALK_RESULT 112
%define COMMIT_LOCAL_LOCK_PTR     144
%define COMMIT_LOCAL_PARENT_PA    152
%define COMMIT_LOCAL_ALIAS        160
%define COMMIT_LOCAL_ACTIVE_INFO  168
%define COMMIT_LOCAL_LOCK_HELD    176
%define COMMIT_LOCAL_EDIT_VALID   180
%define COMMIT_LOCAL_PTE_SLOT     184
%define COMMIT_LOCAL_LEAF_ENTRY   192

paging_commit_map_4k:
    test rdi, rdi
    jz .commit_input
    test rsi, rsi
    jz .commit_input
    test rdi, 7
    jnz .commit_input
    test rsi, 7
    jnz .commit_input
    mov rax, rdi
    add rax, PAGING_COMMIT_CONTEXT_size
    jc .commit_input
    mov rax, rsi
    add rax, PAGING_EDIT_PLAN_size
    jc .commit_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200                 ; RSP 16-byte aligned for all callbacks.
    mov qword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
    mov dword [rsp + COMMIT_LOCAL_EDIT_VALID], 0

    mov rbx, rdi                 ; commit context
    mov rbp, rsi                 ; caller's immutable plan snapshot
    xor r12d, r12d               ; safe error reporting before context validation

    ; Context and callback validation.
    cmp dword [rbx + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .commit_context_error
    cmp dword [rbx + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .commit_context_error

    mov r12, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test r12, r12
    jz .commit_context_error
    test r12, 7
    jnz .commit_context_error
    mov rax, r12
    add rax, PAGING_EDIT_CONTEXT_size
    jc .commit_context_error
    mov rax, [r12 + PAGING_EDIT_CONTEXT.reserved]
    test rax, rax
    jz .commit_no_aperture_context
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.reserved]
    test rax, rax
    jz .commit_context_error
    test rax, 7
    jnz .commit_context_error
    add rax, PAGING_SPACE_INFO_size
    jc .commit_context_error
    jmp .commit_aperture_context_valid
.commit_no_aperture_context:
    cmp qword [rbx + PAGING_COMMIT_CONTEXT.reserved], 0
    jne .commit_context_error
.commit_aperture_context_valid:
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.active_paging_info]
    test rax, rax
    jz .commit_context_error
    test rax, 7
    jnz .commit_context_error
    add rax, PAGING_INFO_size
    jc .commit_context_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.active_paging_info]
    mov [rsp + COMMIT_LOCAL_ACTIVE_INFO], rax
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .commit_context_error

    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    test rax, rax
    jz .commit_context_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.writable_alias_resolver]
    test rax, rax
    jz .commit_context_error

    mov r13, [rbx + PAGING_COMMIT_CONTEXT.serialization_lock]
    test r13, r13
    jz .commit_context_error
    test r13, 7
    jnz .commit_context_error
    lea rax, [rel paging_global_mutation_lock]
    cmp r13, rax
    jne .commit_context_error
    mov [rsp + COMMIT_LOCAL_LOCK_PTR], r13

    ; The first commit stage accepts only a fresh, complete path to an empty
    ; PTE. It does not allocate missing intermediate tables.
    test dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_MISSING
    jnz .commit_unsupported
    cmp dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    jne .commit_unsupported
    cmp dword [rbp + PAGING_EDIT_PLAN.reserved], 0
    jne .commit_context_error
    cmp dword [rbp + PAGING_EDIT_PLAN.missing_level], 0
    jne .commit_unsupported
    ; This leaf-store backend is intentionally limited to 4-KiB PTEs.
    test dword [rbp + PAGING_EDIT_PLAN.map_flags], PAGING_MAP_FLAG_LARGE_2M
    jnz .commit_unsupported
    mov eax, [rbp + PAGING_EDIT_PLAN.level_count]
    cmp eax, 4
    je .commit_level_count_valid
    cmp eax, 5
    jne .commit_context_error
.commit_level_count_valid:
    mov r14, [rbp + PAGING_EDIT_PLAN.parent_table_physical]
    test r14, 0xFFF
    jnz .commit_context_error
    mov [rsp + COMMIT_LOCAL_PARENT_PA], r14

    ; Confirm the active paging snapshot still describes every live control
    ; state component used by the walker. This prevents stale LA57/NXE/PAE
    ; interpretation if another trusted subsystem changed CR0/CR4/EFER.
    mov rdx, [rsp + COMMIT_LOCAL_ACTIVE_INFO]
    cmp dword [rdx + PAGING_INFO.reserved], 0
    jne .commit_context_error
    mov rax, cr0
    cmp rax, [rdx + PAGING_INFO.cr0]
    jne .commit_stale
    mov rax, cr4
    cmp rax, [rdx + PAGING_INFO.cr4]
    jne .commit_stale
    mov ecx, 0xC0000080             ; IA32_EFER, read-only validation.
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rdx, [rsp + COMMIT_LOCAL_ACTIVE_INFO]
    cmp rax, [rdx + PAGING_INFO.efer]
    jne .commit_stale
    mov rax, cr3
    cmp rax, [rdx + PAGING_INFO.cr3_raw]
    jne .commit_stale
    mov ecx, [rdx + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .commit_context_error
    cmp ecx, 52
    ja .commit_context_error
    mov r8, 1
    shl r8, cl
    dec r8
    and r8, -4096
    and rax, r8
    cmp rax, [rdx + PAGING_INFO.root_physical]
    jne .commit_stale
    cmp rax, [rbp + PAGING_EDIT_PLAN.root_physical]
    je .commit_active_root

    ; This implementation does not disable interrupts. Requiring IF=0 prevents
    ; a same-CPU interrupt from re-entering and deadlocking on the tree lock.
    pushfq
    pop rax
    test rax, 0x200
    jnz .commit_if_enabled

    ; Non-blocking atomic lock acquisition. A busy lock may be borrowed only
    ; when the caller owns an exact alias-guard transaction for this leaf.
    call paging_global_lock_try_acquire
    test eax, eax
    jnz .commit_lock_acquired
    ; The guarded single-page wrapper may borrow only the exact active
    ; physical-page transaction. The helper also proves IF=0 and lock ownership.
    mov rdi, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov esi, 4096
    call paging_alias_guard_held_for_range
    cmp eax, 1
    jne .commit_locked
    mov dword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
    jmp .commit_lock_ready
.commit_lock_acquired:
    mov dword [rsp + COMMIT_LOCAL_LOCK_HELD], 1
.commit_lock_ready:

    ; Re-run the read-only preflight under the lock and compare the complete
    ; 112-byte plan. Any change to CR3, indices, permissions, parent table,
    ; owner, or selected PTE state invalidates this transaction.
    mov rdi, r12
    mov rsi, [rbp + PAGING_EDIT_PLAN.virtual_address]
    mov rdx, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov ecx, [rbp + PAGING_EDIT_PLAN.map_flags]
    lea r8, [rsp + COMMIT_LOCAL_FRESH_PLAN]
    call paging_plan_map_4k
    test eax, eax
    jnz .commit_stale
    mov dword [rsp + COMMIT_LOCAL_EDIT_VALID], 1

    mov rdi, rbp
    lea rsi, [rsp + COMMIT_LOCAL_FRESH_PLAN]
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    repe cmpsq
    jne .commit_stale

    ; Both the tree root and the only page that will be modified must be
    ; kernel-owned page-table memory exclusive to this inactive root.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rbp + PAGING_EDIT_PLAN.root_physical]
    mov esi, [rbx + PAGING_COMMIT_CONTEXT.table_owner_id]
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .commit_owner_error

    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rsp + COMMIT_LOCAL_PARENT_PA]
    mov esi, [rbx + PAGING_COMMIT_CONTEXT.table_owner_id]
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .commit_owner_error

    ; Obtain an active-address-space alias for the parent PT page.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.writable_alias_resolver]
    mov rdi, [rsp + COMMIT_LOCAL_PARENT_PA]
    mov rsi, [rbx + PAGING_COMMIT_CONTEXT.writable_cookie]
    call rax
    test rax, rax
    jz .commit_alias_error
    test rax, 0xFFF
    jnz .commit_alias_error
    mov r15, rax
    mov [rsp + COMMIT_LOCAL_ALIAS], rax

    ; Independently walk the currently active hierarchy to prove that this
    ; alias maps the exact parent page with effective supervisor RW permission.
    mov rax, [r12 + PAGING_EDIT_CONTEXT.table_resolver]
    test rax, rax
    jz .commit_context_error
    mov rdi, [rsp + COMMIT_LOCAL_ACTIVE_INFO]
    mov rsi, r15
    mov rdx, rax
    mov rcx, [r12 + PAGING_EDIT_CONTEXT.resolver_cookie]
    lea r8, [rsp + COMMIT_LOCAL_WALK_RESULT]
    call paging_walk_virtual
    test eax, eax
    jnz .commit_alias_error
    mov rax, [rsp + COMMIT_LOCAL_WALK_RESULT + PAGING_RESULT.physical_address]
    cmp rax, [rsp + COMMIT_LOCAL_PARENT_PA]
    jne .commit_alias_error
    mov rax, [rsp + COMMIT_LOCAL_WALK_RESULT + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .commit_alias_error
    test eax, PAGING_RESULT_WRITABLE
    jz .commit_alias_error
    test eax, PAGING_RESULT_USER
    jnz .commit_alias_error

    ; Recheck CR0/CR3/CR4/EFER after callbacks and immediately before the
    ; commit point. The target root remains distinct from this unchanged CR3.
    mov rdx, [rsp + COMMIT_LOCAL_ACTIVE_INFO]
    mov rax, cr0
    cmp rax, [rdx + PAGING_INFO.cr0]
    jne .commit_stale
    mov rax, cr4
    cmp rax, [rdx + PAGING_INFO.cr4]
    jne .commit_stale
    mov ecx, 0xC0000080
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rdx, [rsp + COMMIT_LOCAL_ACTIVE_INFO]
    cmp rax, [rdx + PAGING_INFO.efer]
    jne .commit_stale
    mov rax, cr3
    cmp rax, [rdx + PAGING_INFO.cr3_raw]
    jne .commit_stale

    ; Every page-table publication must prove it is disjoint from registered
    ; device resources, or carry the exact live UC resource handle.
    mov rdi, rbx
    mov rsi, rbp
    call paging_mapping_policy_validate
    test eax, eax
    jnz .commit_fail

    mov ecx, [rbp + PAGING_EDIT_PLAN.level_count]
    dec ecx
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rcx * 8]
    cmp rdx, 511
    ja .commit_context_error
    lea rdx, [r15 + rdx * 8]
    cmp qword [rdx], 0
    jne .commit_stale
    mov rax, [rbp + PAGING_EDIT_PLAN.leaf_entry]
    test rax, 1                  ; PTE.Present
    jz .commit_context_error

    ; Last live authority check after all callbacks and immediately before store.
    mov [rsp + COMMIT_LOCAL_PTE_SLOT], rdx
    mov [rsp + COMMIT_LOCAL_LEAF_ENTRY], rax
    mov rdi, rbx
    mov rsi, rbp
    call paging_aperture_authorize_commit
    test eax, eax
    jnz .commit_fail

    ; Commit point: one aligned 64-bit store into a private, inactive PT page.
    ; No callback or failure-capable operation follows this instruction.
    mov rdx, [rsp + COMMIT_LOCAL_PTE_SLOT]
    mov rax, [rsp + COMMIT_LOCAL_LEAF_ENTRY]
    mov [rdx], rax
    mfence
    or dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_COMMITTED

    cmp dword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
    je .commit_success_borrowed_lock
    call paging_global_lock_release
    mov dword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
.commit_success_borrowed_lock:
    mov rax, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    test rax, rax
    jz .commit_success_no_error_record
    mov dword [rax + PAGING_INFO.last_error], PAGING_ERROR_NONE
.commit_success_no_error_record:
    xor eax, eax
    jmp .commit_done

.commit_active_root:
    mov eax, PAGING_ERROR_COMMIT_ACTIVE_ROOT
    jmp .commit_fail
.commit_if_enabled:
    mov eax, PAGING_ERROR_COMMIT_IF_ENABLED
    jmp .commit_fail
.commit_locked:
    mov eax, PAGING_ERROR_COMMIT_LOCKED
    jmp .commit_fail
.commit_stale:
    mov eax, PAGING_ERROR_COMMIT_STALE
    jmp .commit_fail
.commit_owner_error:
    mov eax, PAGING_ERROR_COMMIT_OWNER
    jmp .commit_fail
.commit_alias_error:
    mov eax, PAGING_ERROR_COMMIT_ALIAS
    jmp .commit_fail
.commit_unsupported:
    mov eax, PAGING_ERROR_COMMIT_UNSUPPORTED
    jmp .commit_fail
.commit_context_error:
    mov eax, PAGING_ERROR_COMMIT_CONTEXT
.commit_fail:
    mov r11d, eax
    cmp dword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
    je .commit_record_error
    mov rax, [rsp + COMMIT_LOCAL_LOCK_PTR]
    call paging_global_lock_release
    mov dword [rsp + COMMIT_LOCAL_LOCK_HELD], 0
.commit_record_error:
    cmp dword [rsp + COMMIT_LOCAL_EDIT_VALID], 1
    jne .commit_return_error
    test r12, r12
    jz .commit_return_error
    mov rax, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    test rax, rax
    jz .commit_return_error
    mov [rax + PAGING_INFO.last_error], r11d
.commit_return_error:
    mov eax, r11d
.commit_done:
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.commit_input:
    mov eax, PAGING_ERROR_INPUT
    ret
