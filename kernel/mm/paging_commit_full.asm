; Project Assembly - transactional construction of 4-KiB and 2-MiB mappings.
;
; This backend operates only on an exclusive kernel-owned INACTIVE root. It
; allocates and zeroes every required intermediate page before linking any of
; them. All callbacks, ownership checks, alias walks, and final preflight checks
; complete before the first page-table link store. After that store, execution
; contains no callback or failure path. If preparation fails, every successfully
; allocated page is released in reverse order; a failed release is reported as
; a leak, never hidden as success.
;
; ABI (System V AMD64):
;   paging_commit_map_full (also exported as paging_commit_map_4k_full)
;                            RDI=PAGING_COMMIT_CONTEXT *, RSI=PAGING_EDIT_PLAN *,
;                            RDX=PAGING_TABLE_ALLOC_CONTEXT *)
;   paging_commit_map_4k_guarded (same registers; existing or missing-path 4-KiB)
;   EAX = PAGING_ERROR_* (zero on success).
;
; The guarded entry may borrow the global lock only if it is already owned and
; paging_alias_guard_held_for_range proves the exact physical 4-KiB leaf is
; covered by the active BEGIN tuple. On success it deliberately retains that
; borrowed lock after publishing the inactive-root PTE. The caller must then
; invoke paging_alias_guard_refresh_locked with operation 5 and the exact
; BEGIN tuple, followed by operation 2 END. A refresh failure after publication
; is fatal; the old manifest has been invalidated. The ordinary entry never
; borrows a lock unless this same exact range proof succeeds.
;
; Allocation callback:
;   RDI=PAGE_OWNER_PAGE_TABLE, RSI=cookie -> EAX=1, RDX=one fresh page base.
;   EAX=0 means no page was allocated. A successful return must be unique,
;   page-aligned, eligible normal WB RAM, and claimed under PAGE_OWNER_PAGE_TABLE.
; Release callback:
;   RDI=page base, RSI=PAGE_OWNER_PAGE_TABLE, RDX=cookie -> EAX=1 on release.
;   Failure leaves that page owned and therefore safely leaked/unlinked.
;
; The base commit context's ownership callback must prove the root and existing
; parent belong exclusively to this inactive tree. For each new table page it
; must prove an unlinked exclusive PAGE_OWNER_PAGE_TABLE claim. The writable alias
; callback must return a stable supervisor-WB writable alias in the active root.
; The module independently walks every alias and verifies physical translation,
; present, RW, supervisor permissions. Cache-type correctness remains the alias
; callback's platform-specific trust contract.
;
; The caller must have IF=0. The base serialization-lock pointer must equal
; paging_global_mutation_lock, shared by every current page-table writer.
; Allocation/release callbacks use their own allocator lock and must not
; re-enter this backend. This routine does not edit
; the live root, switch CR3, touch CR*, execute INVLPG, or register access windows.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/page_allocator.inc"

EXTERN paging_plan_map_4k
EXTERN paging_global_mutation_lock
EXTERN paging_walk_virtual
EXTERN paging_commit_map_4k
EXTERN paging_mapping_policy_validate
EXTERN paging_aperture_authorize_commit
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release
EXTERN paging_alias_guard_held_for_range

SECTION .text
GLOBAL paging_commit_map_full
GLOBAL paging_commit_map_4k_full
GLOBAL paging_commit_map_4k_guarded

%define FULL_LOCAL_FRESH_PLAN      0
%define FULL_LOCAL_WALK_RESULT   112
%define FULL_LOCAL_LOCK_PTR      144
%define FULL_LOCAL_PARENT_PA     152
%define FULL_LOCAL_PARENT_ALIAS  160
%define FULL_LOCAL_ACTIVE_INFO   168
%define FULL_LOCAL_LOCK_HELD     176
%define FULL_LOCAL_ALLOC_COUNT   180
%define FULL_LOCAL_TABLE_COUNT   184
%define FULL_LOCAL_MISSING_LEVEL 188
%define FULL_LOCAL_PHYS_ARRAY    192 ; four qwords
%define FULL_LOCAL_ALIAS_ARRAY   224 ; four qwords
%define FULL_LOCAL_START_INDEX   256
%define FULL_LOCAL_INDEX         260
%define FULL_LOCAL_ERROR         264
%define FULL_LOCAL_ROLLBACK_FAIL 268
%define FULL_LOCAL_DUP_INDEX     272
%define FULL_LOCAL_LEAF_LEVEL    276

; Internal helper:
;   RDI=physical page base, RSI=active virtual alias,
;   RDX=PAGING_COMMIT_CONTEXT *, RCX=active PAGING_INFO *,
;   R8=PAGING_RESULT * scratch.
; Returns EAX=0 only for an exact, present, supervisor, effective-RW mapping.
; The writable-alias callback separately guarantees the normal-WB cache policy.
paging_full_verify_writable_alias:
    push rbx
    sub rsp, 32                 ; aligned before paging_walk_virtual call
    mov rbx, rdi
    mov [rsp + 0], rsi
    mov [rsp + 8], rdx
    mov [rsp + 16], rcx
    mov [rsp + 24], r8

    test rsi, 0xFFF
    jnz .alias_bad
    mov rax, rsi
    add rax, 4095
    jc .alias_bad
    mov r9d, [rcx + PAGING_INFO.virtual_address_bits]
    cmp r9d, 48
    je .alias_width_ok
    cmp r9d, 57
    jne .alias_bad
.alias_width_ok:
    mov ecx, 64
    sub ecx, r9d
    mov rdx, rsi
    mov r10, rdx
    shl rdx, cl
    sar rdx, cl
    cmp rdx, r10
    jne .alias_bad
    mov rdx, rax
    mov r10, rdx
    shl rdx, cl
    sar rdx, cl
    cmp rdx, r10
    jne .alias_bad

    mov rdx, [rsp + 8]
    mov rdx, [rdx + PAGING_COMMIT_CONTEXT.edit_context]
    mov rdx, [rdx + PAGING_EDIT_CONTEXT.table_resolver]
    test rdx, rdx
    jz .alias_bad
    mov rcx, [rsp + 8]
    mov rcx, [rcx + PAGING_COMMIT_CONTEXT.edit_context]
    mov rcx, [rcx + PAGING_EDIT_CONTEXT.resolver_cookie]
    mov rdi, [rsp + 16]
    mov rsi, [rsp + 0]
    mov r8, [rsp + 24]
    call paging_walk_virtual
    test eax, eax
    jnz .alias_bad
    mov rax, [rsp + 24]
    mov rax, [rax + PAGING_RESULT.physical_address]
    cmp rax, rbx
    jne .alias_bad
    mov rax, [rsp + 24]
    mov rax, [rax + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .alias_bad
    test eax, PAGING_RESULT_WRITABLE
    jz .alias_bad
    test eax, PAGING_RESULT_USER
    jnz .alias_bad
    xor eax, eax
    jmp .alias_return
.alias_bad:
    mov eax, PAGING_ERROR_COMMIT_ALIAS
.alias_return:
    add rsp, 32
    pop rbx
    ret

; Internal helper: RDI=PAGING_INFO snapshot. Returns zero only when CR0/CR3/
; CR4/EFER still exactly match the captured active context and root metadata.
paging_full_check_active_snapshot:
    push rbx
    mov rbx, rdi
    test rbx, rbx
    jz .snapshot_bad
    test rbx, 7
    jnz .snapshot_bad
    cmp dword [rbx + PAGING_INFO.flags], 0
    je .snapshot_bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .snapshot_bad
    cmp dword [rbx + PAGING_INFO.reserved], 0
    jne .snapshot_bad
    mov ecx, [rbx + PAGING_INFO.level_count]
    cmp ecx, 4
    je .snapshot_four_level
    cmp ecx, 5
    jne .snapshot_bad
    cmp dword [rbx + PAGING_INFO.virtual_address_bits], 57
    jne .snapshot_bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .snapshot_bad
    jmp .snapshot_mode_valid
.snapshot_four_level:
    cmp dword [rbx + PAGING_INFO.virtual_address_bits], 48
    jne .snapshot_bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .snapshot_bad
.snapshot_mode_valid:
    mov rax, cr0
    cmp rax, [rbx + PAGING_INFO.cr0]
    jne .snapshot_stale
    mov rax, cr4
    cmp rax, [rbx + PAGING_INFO.cr4]
    jne .snapshot_stale
    mov ecx, 0xC0000080
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [rbx + PAGING_INFO.efer]
    jne .snapshot_stale
    mov rax, cr3
    cmp rax, [rbx + PAGING_INFO.cr3_raw]
    jne .snapshot_stale
    mov ecx, [rbx + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .snapshot_bad
    cmp ecx, 52
    ja .snapshot_bad
    mov r8, 1
    shl r8, cl
    dec r8
    and r8, -4096
    and rax, r8
    cmp rax, [rbx + PAGING_INFO.root_physical]
    jne .snapshot_stale
    xor eax, eax
    jmp .snapshot_return
.snapshot_stale:
    mov eax, PAGING_ERROR_COMMIT_STALE
    jmp .snapshot_return
.snapshot_bad:
    mov eax, PAGING_ERROR_COMMIT_CONTEXT
.snapshot_return:
    pop rbx
    ret

; Guarded variant for one 4-KiB leaf, whether its parent PT already exists
; or one or more intermediate tables are missing. It requires the caller to
; hold an exact alias-guard BEGIN for the physical page. The existing-parent
; path delegates to paging_commit_map_4k, which borrows only that exact guard;
; the missing-path backend performs the journaled allocation transaction.
; Both success paths retain the borrowed lock so the caller can rebuild the
; page-access registry, refresh the sealed root manifest, publish the lifecycle
; ledger, and only then END the guard. Post-publication failures are fatal.
paging_commit_map_4k_guarded:
    test rdi, rdi
    jz .guarded_input
    test rsi, rsi
    jz .guarded_input
    test rdx, rdx
    jz .guarded_input
    test rdi, 7
    jnz .guarded_input
    test rsi, 7
    jnz .guarded_input
    test rdx, 7
    jnz .guarded_input
    cmp dword [rsi + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    je .guarded_plan_supported
    cmp dword [rsi + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .guarded_unsupported
.guarded_plan_supported:
    test dword [rsi + PAGING_EDIT_PLAN.map_flags], PAGING_MAP_FLAG_LARGE_2M
    jnz .guarded_unsupported

    ; Do not let the wrapper silently become an ordinary lock-acquiring commit:
    ; prove the exact active BEGIN tuple before dispatching either backend.
    push rbx
    push rbp
    push r12
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov rdi, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov esi, 4096
    call paging_alias_guard_held_for_range
    cmp eax, 1
    jne .guarded_guard_missing
    mov rdi, rbx
    mov rsi, rbp
    mov rdx, r12
    pop r12
    pop rbp
    pop rbx
    jmp paging_commit_map_full
.guarded_guard_missing:
    pop r12
    pop rbp
    pop rbx
    mov eax, PAGING_ERROR_COMMIT_LOCKED
    ret
.guarded_input:
    mov eax, PAGING_ERROR_INPUT
    ret
.guarded_unsupported:
    mov eax, PAGING_ERROR_COMMIT_UNSUPPORTED
    ret

paging_commit_map_full:
paging_commit_map_4k_full:
    test rdi, rdi
    jz .full_input
    test rsi, rsi
    jz .full_input
    test rdx, rdx
    jz .full_input
    test rdi, 7
    jnz .full_input
    test rsi, 7
    jnz .full_input
    test rdx, 7
    jnz .full_input
    mov rax, rdi
    add rax, PAGING_COMMIT_CONTEXT_size
    jc .full_input
    mov rax, rsi
    add rax, PAGING_EDIT_PLAN_size
    jc .full_input
    mov rax, rdx
    add rax, PAGING_TABLE_ALLOC_CONTEXT_size
    jc .full_input

    ; Preserve the simple existing-path implementation unchanged.
    cmp dword [rsi + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    jne .full_missing_dispatch
    cmp dword [rsi + PAGING_EDIT_PLAN.missing_level], 0
    jne .full_missing_dispatch
    test dword [rsi + PAGING_EDIT_PLAN.map_flags], PAGING_MAP_FLAG_LARGE_2M
    jnz .full_missing_dispatch
    jmp paging_commit_map_4k
.full_missing_dispatch:
    cmp dword [rsi + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .full_unsupported_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 280                ; aligned at every external call
    mov qword [rsp + FULL_LOCAL_LOCK_HELD], 0
    mov qword [rsp + FULL_LOCAL_ALLOC_COUNT], 0
    mov qword [rsp + FULL_LOCAL_ROLLBACK_FAIL], 0

    mov rbx, rdi                ; base commit context
    mov rbp, rsi                ; immutable caller plan until successful commit
    mov r14, rdx                ; table allocation callback context
    xor r12d, r12d               ; safe error-record state until edit context validated

    ; Validate the extension callback ABI before invoking any callback.
    cmp dword [r14 + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    jne .full_context_error
    cmp dword [r14 + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0
    jne .full_context_error
    cmp qword [r14 + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], 0
    je .full_context_error
    cmp qword [r14 + PAGING_TABLE_ALLOC_CONTEXT.release_page], 0
    je .full_context_error

    ; Validate the shared base context and all callback/state pointers.
    cmp dword [rbx + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .full_context_error
    cmp dword [rbx + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .full_context_error
    mov r12, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test r12, r12
    jz .full_context_error
    test r12, 7
    jnz .full_context_error
    mov rax, r12
    add rax, PAGING_EDIT_CONTEXT_size
    jc .full_context_error
    cmp dword [r12 + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .full_context_error
    mov rax, [r12 + PAGING_EDIT_CONTEXT.reserved]
    test rax, rax
    jz .full_no_aperture_context
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.reserved]
    test rax, rax
    jz .full_context_error
    test rax, 7
    jnz .full_context_error
    add rax, PAGING_SPACE_INFO_size
    jc .full_context_error
    jmp .full_aperture_context_valid
.full_no_aperture_context:
    cmp qword [rbx + PAGING_COMMIT_CONTEXT.reserved], 0
    jne .full_context_error
.full_aperture_context_valid:
    mov rax, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    test rax, rax
    jz .full_context_error
    test rax, 7
    jnz .full_context_error
    add rax, PAGING_INFO_size
    jc .full_context_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.active_paging_info]
    test rax, rax
    jz .full_context_error
    test rax, 7
    jnz .full_context_error
    add rax, PAGING_INFO_size
    jc .full_context_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.active_paging_info]
    mov [rsp + FULL_LOCAL_ACTIVE_INFO], rax
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    test rax, rax
    jz .full_context_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.writable_alias_resolver]
    test rax, rax
    jz .full_context_error
    mov r13, [rbx + PAGING_COMMIT_CONTEXT.serialization_lock]
    test r13, r13
    jz .full_context_error
    test r13, 7
    jnz .full_context_error
    lea rax, [rel paging_global_mutation_lock]
    cmp r13, rax
    jne .full_context_error
    mov [rsp + FULL_LOCAL_LOCK_PTR], r13

    ; Validate plan dimensions and derive how many empty child tables are needed.
    cmp dword [rbp + PAGING_EDIT_PLAN.reserved], 0
    jne .full_context_error
    mov eax, [rbp + PAGING_EDIT_PLAN.level_count]
    cmp eax, 4
    je .full_level_count_ok
    cmp eax, 5
    jne .full_context_error
.full_level_count_ok:
    ; The requested leaf level is 1 for 4-KiB PTEs or 2 for 2-MiB PDEs.
    mov ecx, 1
    test dword [rbp + PAGING_EDIT_PLAN.map_flags], PAGING_MAP_FLAG_LARGE_2M
    jz .full_leaf_level_ready
    mov ecx, 2
.full_leaf_level_ready:
    mov [rsp + FULL_LOCAL_LEAF_LEVEL], ecx
    mov edx, [rbp + PAGING_EDIT_PLAN.missing_level]
    cmp edx, ecx
    jb .full_context_error
    cmp edx, eax
    ja .full_context_error
    mov [rsp + FULL_LOCAL_MISSING_LEVEL], edx
    sub edx, ecx
    cmp edx, 4
    ja .full_context_error
    mov [rsp + FULL_LOCAL_TABLE_COUNT], edx
    sub eax, [rsp + FULL_LOCAL_MISSING_LEVEL]
    mov [rsp + FULL_LOCAL_START_INDEX], eax
    cmp dword [rbp + PAGING_EDIT_PLAN.owner_id], 0
    je .full_context_error
    mov eax, [r12 + PAGING_EDIT_CONTEXT.target_owner_id]
    cmp eax, [rbp + PAGING_EDIT_PLAN.owner_id]
    jne .full_context_error
    mov rax, [rbp + PAGING_EDIT_PLAN.root_physical]
    test rax, 0xFFF
    jnz .full_context_error
    mov rax, [rbp + PAGING_EDIT_PLAN.parent_table_physical]
    test rax, 0xFFF
    jnz .full_context_error
    mov rax, [rbp + PAGING_EDIT_PLAN.physical_address]
    cmp dword [rsp + FULL_LOCAL_LEAF_LEVEL], 2
    jne .full_validate_4k_alignment
    test rax, 0x1FFFFF
    jnz .full_context_error
    mov rax, [rbp + PAGING_EDIT_PLAN.leaf_entry]
    mov rdx, rax
    and edx, 0x81
    cmp edx, 0x81
    jne .full_context_error
    jmp .full_leaf_entry_valid
.full_validate_4k_alignment:
    test rax, 0xFFF
    jnz .full_context_error
    mov rax, [rbp + PAGING_EDIT_PLAN.leaf_entry]
    test rax, 0x80
    jnz .full_context_error
    test rax, 1
    jz .full_context_error
.full_leaf_entry_valid:

    ; Every root-to-leaf index must be in [0,511].
    mov dword [rsp + FULL_LOCAL_INDEX], 0
.full_validate_indices:
    mov eax, [rsp + FULL_LOCAL_INDEX]
    cmp eax, [rbp + PAGING_EDIT_PLAN.level_count]
    jae .full_indices_done
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rax * 8]
    cmp rdx, 511
    ja .full_context_error
    inc dword [rsp + FULL_LOCAL_INDEX]
    jmp .full_validate_indices
.full_indices_done:

    ; The target root must be distinct from the active root, including PCID.
    mov rdi, [rsp + FULL_LOCAL_ACTIVE_INFO]
    call paging_full_check_active_snapshot
    test eax, eax
    jnz .full_fail
    mov rax, cr3
    mov rdx, [rbp + PAGING_EDIT_PLAN.root_physical]
    mov ecx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    mov r8, 1
    shl r8, cl
    dec r8
    and r8, -4096
    and rax, r8
    cmp rax, rdx
    je .full_active_root

    pushfq
    pop rax
    test rax, 0x200
    jnz .full_if_enabled

    ; Acquire the shared writer lock, or borrow it only when the caller owns
    ; the exact alias-guard transaction covering this physical 4-KiB leaf.
    call paging_global_lock_try_acquire
    test eax, eax
    jnz .full_lock_acquired
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .full_locked
    mov rdi, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov esi, 4096
    call paging_alias_guard_held_for_range
    cmp eax, 1
    jne .full_locked
    mov dword [rsp + FULL_LOCAL_LOCK_HELD], 0
    jmp .full_have_lock
.full_lock_acquired:
    mov dword [rsp + FULL_LOCAL_LOCK_HELD], 1
.full_have_lock:

    ; Regenerate and compare the complete 112-byte plan under the lock.
    mov rdi, r12
    mov rsi, [rbp + PAGING_EDIT_PLAN.virtual_address]
    mov rdx, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov ecx, [rbp + PAGING_EDIT_PLAN.map_flags]
    lea r8, [rsp + FULL_LOCAL_FRESH_PLAN]
    call paging_plan_map_4k
    test eax, eax
    jnz .full_stale
    mov rdi, rbp
    lea rsi, [rsp + FULL_LOCAL_FRESH_PLAN]
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    repe cmpsq
    jne .full_stale

    ; Root and existing parent must already belong to this private inactive tree.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rbp + PAGING_EDIT_PLAN.root_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rbp + PAGING_EDIT_PLAN.parent_table_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error
    mov rax, [rbp + PAGING_EDIT_PLAN.parent_table_physical]
    mov [rsp + FULL_LOCAL_PARENT_PA], rax

    ; Obtain and independently verify a writable alias for the existing parent.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.writable_alias_resolver]
    mov rdi, [rsp + FULL_LOCAL_PARENT_PA]
    mov rsi, [rbx + PAGING_COMMIT_CONTEXT.writable_cookie]
    call rax
    test rax, rax
    jz .full_alias_error
    mov [rsp + FULL_LOCAL_PARENT_ALIAS], rax
    mov rdi, [rsp + FULL_LOCAL_PARENT_PA]
    mov rsi, rax
    mov rdx, rbx
    mov rcx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    lea r8, [rsp + FULL_LOCAL_WALK_RESULT]
    call paging_full_verify_writable_alias
    test eax, eax
    jnz .full_alias_error

    ; Allocate/verify/zero every missing child table before modifying any link.
    mov dword [rsp + FULL_LOCAL_INDEX], 0
.full_allocate_loop:
    mov eax, [rsp + FULL_LOCAL_INDEX]
    cmp eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    jae .full_allocations_done
    mov rax, [r14 + PAGING_TABLE_ALLOC_CONTEXT.allocate_page]
    mov edi, PAGE_OWNER_PAGE_TABLE
    mov rsi, [r14 + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie]
    call rax
    cmp eax, 1
    jne .full_alloc_error
    mov r9, rdx                  ; allocated physical page

    ; An allocator callback must never return any page already in this tree or
    ; any page already returned earlier in this transaction.
    cmp r9, [rbp + PAGING_EDIT_PLAN.root_physical]
    je .full_alloc_contract_error
    cmp r9, [rsp + FULL_LOCAL_PARENT_PA]
    je .full_alloc_contract_error
    cmp r9, [rbp + PAGING_EDIT_PLAN.physical_address]
    je .full_alloc_contract_error
    mov dword [rsp + FULL_LOCAL_DUP_INDEX], 0
.full_check_duplicate:
    mov eax, [rsp + FULL_LOCAL_DUP_INDEX]
    cmp eax, [rsp + FULL_LOCAL_ALLOC_COUNT]
    jae .full_store_allocation
    cmp r9, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    je .full_alloc_contract_error
    inc dword [rsp + FULL_LOCAL_DUP_INDEX]
    jmp .full_check_duplicate
.full_store_allocation:
    mov eax, [rsp + FULL_LOCAL_ALLOC_COUNT]
    mov [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8], r9
    inc dword [rsp + FULL_LOCAL_ALLOC_COUNT]
    test r9, 0xFFF
    jnz .full_alloc_error
    mov rcx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    mov rax, r9
    shr rax, cl
    test rax, rax
    jnz .full_alloc_error

    ; The owner callback must establish an exclusive, unlinked table-page claim.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, r9
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error

    ; Verify a stable supervisor-WB writable alias before zeroing this table.
    mov ecx, [rsp + FULL_LOCAL_INDEX]
    mov rdi, [rsp + FULL_LOCAL_PHYS_ARRAY + rcx * 8]
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.writable_alias_resolver]
    mov rsi, [rbx + PAGING_COMMIT_CONTEXT.writable_cookie]
    call rax
    test rax, rax
    jz .full_alias_error
    mov ecx, [rsp + FULL_LOCAL_INDEX]
    mov [rsp + FULL_LOCAL_ALIAS_ARRAY + rcx * 8], rax
    mov rdi, [rsp + FULL_LOCAL_PHYS_ARRAY + rcx * 8]
    mov rsi, rax
    mov rdx, rbx
    mov rcx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    lea r8, [rsp + FULL_LOCAL_WALK_RESULT]
    call paging_full_verify_writable_alias
    test eax, eax
    jnz .full_alias_error

    ; New table is still unlinked and exclusively owned. Initialize all 512 PTEs.
    mov ecx, 512
    xor eax, eax
    mov edx, [rsp + FULL_LOCAL_INDEX]
    mov rdi, [rsp + FULL_LOCAL_ALIAS_ARRAY + rdx * 8]
    cld
    rep stosq
    inc dword [rsp + FULL_LOCAL_INDEX]
    jmp .full_allocate_loop

.full_allocations_done:
    ; Recheck active architectural state after all allocator/resolver callbacks.
    mov rdi, [rsp + FULL_LOCAL_ACTIVE_INFO]
    call paging_full_check_active_snapshot
    test eax, eax
    jnz .full_stale

    ; Replan once more after allocation and compare the entire original snapshot.
    mov rdi, r12
    mov rsi, [rbp + PAGING_EDIT_PLAN.virtual_address]
    mov rdx, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov ecx, [rbp + PAGING_EDIT_PLAN.map_flags]
    lea r8, [rsp + FULL_LOCAL_FRESH_PLAN]
    call paging_plan_map_4k
    test eax, eax
    jnz .full_stale
    mov rdi, rbp
    lea rsi, [rsp + FULL_LOCAL_FRESH_PLAN]
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    repe cmpsq
    jne .full_stale

    ; Revalidate owner records and every active writable alias immediately
    ; before publication. No callback occurs after the following checks.
    mov dword [rsp + FULL_LOCAL_INDEX], 0
; Existing root and parent ownership must still be valid after callbacks.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rbp + PAGING_EDIT_PLAN.root_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rsp + FULL_LOCAL_PARENT_PA]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error
    mov rdi, [rsp + FULL_LOCAL_PARENT_PA]
    mov rsi, [rsp + FULL_LOCAL_PARENT_ALIAS]
    mov rdx, rbx
    mov rcx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    lea r8, [rsp + FULL_LOCAL_WALK_RESULT]
    call paging_full_verify_writable_alias
    test eax, eax
    jnz .full_alias_error

.full_final_table_checks:
    mov eax, [rsp + FULL_LOCAL_INDEX]
    cmp eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    jae .full_final_alias_checks_done
    mov r9, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, r9
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .full_owner_error
    mov eax, [rsp + FULL_LOCAL_INDEX]
    mov rdi, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    mov rsi, [rsp + FULL_LOCAL_ALIAS_ARRAY + rax * 8]
    mov rdx, rbx
    mov rcx, [rsp + FULL_LOCAL_ACTIVE_INFO]
    lea r8, [rsp + FULL_LOCAL_WALK_RESULT]
    call paging_full_verify_writable_alias
    test eax, eax
    jnz .full_alias_error
    inc dword [rsp + FULL_LOCAL_INDEX]
    jmp .full_final_table_checks

.full_final_alias_checks_done:
    mov rdi, [rsp + FULL_LOCAL_ACTIVE_INFO]
    call paging_full_check_active_snapshot
    test eax, eax
    jnz .full_stale
    ; Check that every path slot is still zero. Child tables were zeroed above;
    ; these checks detect callback/concurrent corruption before any link store.
    mov dword [rsp + FULL_LOCAL_INDEX], 0
.full_check_link_slots:
    mov eax, [rsp + FULL_LOCAL_INDEX]
    cmp eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    jae .full_check_leaf_slot
    mov r8, [rsp + FULL_LOCAL_PARENT_ALIAS]
    test eax, eax
    jz .full_link_alias_ready
    dec eax
    mov r8, [rsp + FULL_LOCAL_ALIAS_ARRAY + rax * 8]
    inc eax
.full_link_alias_ready:
    mov ecx, [rsp + FULL_LOCAL_START_INDEX]
    add ecx, eax
    cmp ecx, [rbp + PAGING_EDIT_PLAN.level_count]
    jae .full_context_error
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rcx * 8]
    cmp rdx, 511
    ja .full_context_error
    cmp qword [r8 + rdx * 8], 0
    jne .full_stale
    inc dword [rsp + FULL_LOCAL_INDEX]
    jmp .full_check_link_slots
.full_check_leaf_slot:
    mov eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    test eax, eax
    jz .full_leaf_slot_parent_alias
    dec eax
    mov r8, [rsp + FULL_LOCAL_ALIAS_ARRAY + rax * 8]
    jmp .full_leaf_slot_alias_ready
.full_leaf_slot_parent_alias:
    mov r8, [rsp + FULL_LOCAL_PARENT_ALIAS]
.full_leaf_slot_alias_ready:
    mov ecx, [rbp + PAGING_EDIT_PLAN.level_count]
    sub ecx, [rsp + FULL_LOCAL_LEAF_LEVEL]
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rcx * 8]
    cmp rdx, 511
    ja .full_context_error
    cmp qword [r8 + rdx * 8], 0
    jne .full_stale

    ; Registry policy and a fresh live PAT[3]=UC proof must succeed before any
    ; parent link or leaf store is published. The global mutation lock remains
    ; held from this check through the final aligned stores.
    mov rdi, rbx
    mov rsi, rbp
    call paging_mapping_policy_validate
    test eax, eax
    jnz .full_fail
    ; Revalidate live aperture authority after every callback and before stores.
    mov rdi, rbx
    mov rsi, rbp
    call paging_aperture_authorize_commit
    test eax, eax
    jnz .full_fail

    ; Non-leaf entries must remain permissive so adjacent leaves can carry
    ; different W^X and user policies under the same page-table ancestors.
    ; RW=1 and US=1 permit the leaf to decide; NX=0 avoids propagating one
    ; sibling's NX restriction to executable siblings. Leaf PTEs retain the
    ; exact requested permissions, so supervisor/RO/NX isolation is unchanged.
    mov r11d, (1 | 2 | 4) ; Present | RW | US; NX deliberately clear.

    ; Commit point. Every allocation, zero, callback, validation, alias walk,
    ; active-state check, replan, and zero-slot check has completed. The root is
    ; inactive and exclusive. Only infallible aligned WB qword stores remain.
    mfence
    mov dword [rsp + FULL_LOCAL_INDEX], 0
.full_publish_links:
    mov eax, [rsp + FULL_LOCAL_INDEX]
    cmp eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    jae .full_publish_leaf
    mov r8, [rsp + FULL_LOCAL_PARENT_ALIAS]
    test eax, eax
    jz .full_publish_alias_ready
    dec eax
    mov r8, [rsp + FULL_LOCAL_ALIAS_ARRAY + rax * 8]
    mov eax, [rsp + FULL_LOCAL_INDEX]
.full_publish_alias_ready:
    mov ecx, [rsp + FULL_LOCAL_START_INDEX]
    add ecx, eax
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rcx * 8]
    mov rax, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    or rax, r11
    mov [r8 + rdx * 8], rax
    inc dword [rsp + FULL_LOCAL_INDEX]
    jmp .full_publish_links
.full_publish_leaf:
    mov eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    test eax, eax
    jz .full_publish_leaf_parent_alias
    dec eax
    mov r8, [rsp + FULL_LOCAL_ALIAS_ARRAY + rax * 8]
    jmp .full_publish_leaf_alias_ready
.full_publish_leaf_parent_alias:
    mov r8, [rsp + FULL_LOCAL_PARENT_ALIAS]
.full_publish_leaf_alias_ready:
    mov ecx, [rbp + PAGING_EDIT_PLAN.level_count]
    sub ecx, [rsp + FULL_LOCAL_LEAF_LEVEL]
    mov rdx, [rbp + PAGING_EDIT_PLAN.indices + rcx * 8]
    mov rax, [rbp + PAGING_EDIT_PLAN.leaf_entry]
    mov [r8 + rdx * 8], rax
    mfence

    ; Publish the completed plan for diagnostics; it is not reusable as a plan.
    ; If the leaf table already existed (2-MiB mapping at an existing PD),
    ; retain that parent address instead of indexing an empty allocation array.
    cmp dword [rsp + FULL_LOCAL_TABLE_COUNT], 0
    je .full_keep_existing_parent
    mov eax, [rsp + FULL_LOCAL_TABLE_COUNT]
    dec eax
    mov rax, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    mov [rbp + PAGING_EDIT_PLAN.parent_table_physical], rax
.full_keep_existing_parent:
    mov dword [rbp + PAGING_EDIT_PLAN.missing_level], 0
    mov dword [rbp + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_COMMITTED)

    cmp dword [rsp + FULL_LOCAL_LOCK_HELD], 1
    jne .full_success_lock_borrowed
    call paging_global_lock_release
    mov dword [rsp + FULL_LOCAL_LOCK_HELD], 0
.full_success_lock_borrowed:
    mov rax, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    mov dword [rax + PAGING_INFO.last_error], PAGING_ERROR_NONE
    xor eax, eax
    jmp .full_done

.full_active_root:
    mov eax, PAGING_ERROR_COMMIT_ACTIVE_ROOT
    jmp .full_fail
.full_if_enabled:
    mov eax, PAGING_ERROR_COMMIT_IF_ENABLED
    jmp .full_fail
.full_locked:
    mov eax, PAGING_ERROR_COMMIT_LOCKED
    jmp .full_fail
.full_stale:
    mov eax, PAGING_ERROR_COMMIT_STALE
    jmp .full_fail
.full_owner_error:
    mov eax, PAGING_ERROR_COMMIT_OWNER
    jmp .full_fail
.full_alias_error:
    mov eax, PAGING_ERROR_COMMIT_ALIAS
    jmp .full_fail
.full_alloc_error:
    mov eax, PAGING_ERROR_COMMIT_ALLOC
    jmp .full_fail
.full_alloc_contract_error:
    mov eax, PAGING_ERROR_COMMIT_TABLE
    jmp .full_fail
.full_context_error:
    mov eax, PAGING_ERROR_COMMIT_CONTEXT
.full_fail:
    mov [rsp + FULL_LOCAL_ERROR], eax
    ; No page-table link has been published. Release all unique allocations in
    ; reverse order. A failed release is retained as a safe unlinked leak.
.full_rollback_loop:
    cmp dword [rsp + FULL_LOCAL_ALLOC_COUNT], 0
    je .full_rollback_done
    dec dword [rsp + FULL_LOCAL_ALLOC_COUNT]
    mov eax, [rsp + FULL_LOCAL_ALLOC_COUNT]
    mov rdi, [rsp + FULL_LOCAL_PHYS_ARRAY + rax * 8]
    mov rsi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [r14 + PAGING_TABLE_ALLOC_CONTEXT.release_cookie]
    mov rax, [r14 + PAGING_TABLE_ALLOC_CONTEXT.release_page]
    call rax
    cmp eax, 1
    je .full_rollback_loop
    mov dword [rsp + FULL_LOCAL_ROLLBACK_FAIL], 1
    jmp .full_rollback_loop
.full_rollback_done:
    cmp dword [rsp + FULL_LOCAL_ROLLBACK_FAIL], 0
    je .full_unlock_failure
    mov dword [rsp + FULL_LOCAL_ERROR], PAGING_ERROR_COMMIT_ROLLBACK
.full_unlock_failure:
    cmp dword [rsp + FULL_LOCAL_LOCK_HELD], 0
    je .full_record_error
    mov rax, [rsp + FULL_LOCAL_LOCK_PTR]
    call paging_global_lock_release
    mov dword [rsp + FULL_LOCAL_LOCK_HELD], 0
.full_record_error:
    mov eax, [rsp + FULL_LOCAL_ERROR]
    test r12, r12
    jz .full_done
    mov rdx, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    test rdx, rdx
    jz .full_done
    mov [rdx + PAGING_INFO.last_error], eax
.full_done:
    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.full_unsupported_input:
    mov eax, PAGING_ERROR_COMMIT_UNSUPPORTED
    ret
.full_input:
    mov eax, PAGING_ERROR_INPUT
    ret
