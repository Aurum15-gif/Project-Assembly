; Project Assembly - bounded teardown orchestration for retired address spaces.
;
; This controller repeatedly removes the first ledger-backed 4-KiB leaf by
; calling the already-validated paging_space_unmap_page routine. Every child
; call owns/releases the global mutation lock itself; the controller only
; holds it while validating and snapshotting the next ledger row. When the
; ledger becomes empty it delegates to paging_root_set_finalize_retired.
;
; The controller does not recursively walk the tree, split huge leaves, remove
; untracked direct-map mappings, free mapped data pages, or release caller-owned
; metadata. The finalizer remains the final authority: any remaining root entry
; causes a RESIDUAL result and the root stays registered and allocated.
;
; RDI=PAGING_SPACE_TEARDOWN_CONTEXT * -> PAGING_TEARDOWN_STATUS_*.
; Requires IF=0 and the existing BSP-only global mutation-lock model.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_teardown.inc"

EXTERN paging_global_mutation_lock
EXTERN paging_space_ranges_disjoint
EXTERN paging_space_validate_pair
EXTERN paging_space_validate_ledger
EXTERN paging_root_set_validate_locked
EXTERN paging_space_unmap_page
EXTERN paging_root_set_finalize_retired
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release

SECTION .text
GLOBAL paging_space_teardown_step

%define TD_LOCAL_STEPS          0
%define TD_LOCAL_VA             8
%define TD_LOCAL_OWNER         16
%define TD_LOCAL_TARGET_INFO   24
%define TD_LOCAL_ACTIVE_INFO   32
%define TD_LOCAL_MAPPINGS      40
%define TD_LOCAL_MAP_BYTES     48
%define TD_LOCAL_ROOT_SET      56
%define TD_LOCAL_ROOTS         64
%define TD_LOCAL_ROOT_BYTES    72
%define TD_LOCAL_FRAME         88 ; entry RSP%16=8; saved regs + frame => aligned before calls

%macro TD_DISJOINT 4
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz .metadata_error
%endmacro

paging_space_teardown_step:
    test rdi, rdi
    jz .invalid_nostack
    test rdi, 7
    jnz .invalid_nostack
    mov rax, rdi
    add rax, PAGING_SPACE_TEARDOWN_CONTEXT_size
    jc .invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, TD_LOCAL_FRAME
    mov r12, rdi                    ; teardown context
    xor ebp, ebp                    ; lock not held
    mov qword [rsp + TD_LOCAL_STEPS], 0

    cmp dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.flags], PAGING_SPACE_TEARDOWN_CONTEXT_VALID
    jne .invalid
    cmp dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.reserved], 0
    jne .invalid
    mov eax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state]
    cmp eax, PAGING_TEARDOWN_STATE_COMPLETE
    je .already_complete
    cmp eax, PAGING_TEARDOWN_STATE_READY
    je .state_valid
    cmp eax, PAGING_TEARDOWN_STATE_IN_PROGRESS
    je .state_valid
    cmp eax, PAGING_TEARDOWN_STATE_BLOCKED
    jne .invalid
.state_valid:
    mov eax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.page_budget]
    test eax, eax
    jz .invalid
    cmp eax, PAGING_SPACE_TEARDOWN_MAX_PAGES_PER_STEP
    ja .invalid

    mov r13, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.space_info]
    mov r14, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.space_context]
    mov r15, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.unmap_context]
    mov rbx, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.finalize_context]
    test r13, r13
    jz .invalid
    test r14, r14
    jz .invalid
    test r15, r15
    jz .invalid
    test rbx, rbx
    jz .invalid
    test r13, 7
    jnz .invalid
    test r14, 7
    jnz .invalid
    test r15, 7
    jnz .invalid
    test rbx, 7
    jnz .invalid
    mov rax, r13
    add rax, PAGING_SPACE_INFO_size
    jc .invalid
    mov rax, r14
    add rax, PAGING_SPACE_CONTEXT_size
    jc .invalid
    mov rax, r15
    add rax, PAGING_SPACE_UNMAP_CONTEXT_size
    jc .invalid
    mov rax, rbx
    add rax, PAGING_ROOT_SET_FINALIZE_CONTEXT_size
    jc .invalid

    ; Child contexts must describe the same retired address space and root.
    cmp [r15 + PAGING_SPACE_UNMAP_CONTEXT.space_context], r14
    jne .metadata_error
    cmp dword [r15 + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    jne .metadata_error
    cmp dword [r15 + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0
    jne .metadata_error
    cmp qword [r15 + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], 0
    je .metadata_error
    cmp qword [r15 + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], 0
    je .metadata_error

    cmp dword [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.flags], PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
    jne .metadata_error
    cmp dword [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved], 0
    jne .metadata_error
    cmp [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info], r13
    jne .metadata_error
    cmp [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context], r14
    jne .metadata_error
    mov rax, [r13 + PAGING_SPACE_INFO.root_physical]
    cmp rax, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical]
    jne .metadata_error
    cmp qword [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page], 0
    je .metadata_error
    mov rax, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set]
    test rax, rax
    jz .metadata_error
    test rax, 7
    jnz .metadata_error
    mov [rsp + TD_LOCAL_ROOT_SET], rax

    ; Capture both PAGING_INFO records and require disjoint caller control data.
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .metadata_error
    test rax, 7
    jnz .metadata_error
    mov [rsp + TD_LOCAL_TARGET_INFO], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rax, rax
    jz .metadata_error
    test rax, 7
    jnz .metadata_error
    mov [rsp + TD_LOCAL_ACTIVE_INFO], rax

    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, r13, PAGING_SPACE_INFO_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, r14, PAGING_SPACE_CONTEXT_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, r15, PAGING_SPACE_UNMAP_CONTEXT_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, [rsp + TD_LOCAL_TARGET_INFO], PAGING_INFO_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, [rsp + TD_LOCAL_ACTIVE_INFO], PAGING_INFO_size
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, [rsp + TD_LOCAL_ROOT_SET], PAGING_ROOT_SET_INFO_size
    lea rax, [rel paging_global_mutation_lock]
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, rax, 8
    TD_DISJOINT r15, PAGING_SPACE_UNMAP_CONTEXT_size, rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size

    ; This controller is intentionally BSP-only. All child operations use the
    ; same global lock and require interrupts to remain disabled.
    pushfq
    pop rax
    test rax, 0x200
    jnz .locked_return
    lea rbp, [rel paging_global_mutation_lock]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked_return

    ; Validate the retired pair, complete ledger, sealed root set and backing
    ; array extents while the shared lock protects the snapshot.
    mov rdi, r13
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .state_error
    mov eax, [r13 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING)
    jne .state_error
    cmp dword [r13 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .leaked_error
    mov rdi, r13
    mov rsi, r14
    call paging_space_validate_ledger
    test eax, eax
    jnz .metadata_error

    mov rdi, [rsp + TD_LOCAL_ROOT_SET]
    call paging_root_set_validate_locked
    test eax, eax
    jz .metadata_error

    ; Validate extents of both mutable arrays after their owners are validated.
    mov rax, [r13 + PAGING_SPACE_INFO.mappings_pointer]
    mov [rsp + TD_LOCAL_MAPPINGS], rax
    mov eax, [r13 + PAGING_SPACE_INFO.mapping_capacity]
    imul rdx, rax, PAGING_SPACE_MAPPING_size
    jc .metadata_error
    mov [rsp + TD_LOCAL_MAP_BYTES], rdx
    add rdx, [rsp + TD_LOCAL_MAPPINGS]
    jc .metadata_error

    mov rax, [rsp + TD_LOCAL_ROOT_SET]
    mov rdx, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    test rdx, rdx
    jz .metadata_error
    test rdx, 7
    jnz .metadata_error
    mov [rsp + TD_LOCAL_ROOTS], rdx
    mov eax, [rax + PAGING_ROOT_SET_INFO.capacity]
    cmp eax, PAGING_ROOT_SET_MAX_ROOTS
    ja .metadata_error
    imul rdx, rax, PAGING_ROOT_DESCRIPTOR_size
    mov [rsp + TD_LOCAL_ROOT_BYTES], rdx
    add rdx, [rsp + TD_LOCAL_ROOTS]
    jc .metadata_error

    ; The controller's progress record must not alias either mutable array or
    ; any lifecycle structure that the finalizer/unmap child may compact.
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, [rsp + TD_LOCAL_MAPPINGS], [rsp + TD_LOCAL_MAP_BYTES]
    TD_DISJOINT r12, PAGING_SPACE_TEARDOWN_CONTEXT_size, [rsp + TD_LOCAL_ROOTS], [rsp + TD_LOCAL_ROOT_BYTES]
    TD_DISJOINT [rsp + TD_LOCAL_MAPPINGS], [rsp + TD_LOCAL_MAP_BYTES], [rsp + TD_LOCAL_ROOTS], [rsp + TD_LOCAL_ROOT_BYTES]
    TD_DISJOINT [rsp + TD_LOCAL_ROOTS], [rsp + TD_LOCAL_ROOT_BYTES], r15, PAGING_SPACE_UNMAP_CONTEXT_size

    cmp dword [r13 + PAGING_SPACE_INFO.mapping_count], 0
    je .ledger_empty

    ; Every ledger row is already globally validated and sorted. Snapshot the
    ; first page and owner; paging_space_unmap_page revalidates the exact row
    ; before its first PTE store after the controller releases the lock.
    mov rax, [rsp + TD_LOCAL_MAPPINGS]
    mov rcx, [rax + PAGING_SPACE_MAPPING.virtual_base]
    test rcx, 0xFFF
    jnz .metadata_error
    mov [rsp + TD_LOCAL_VA], rcx
    mov eax, [rax + PAGING_SPACE_MAPPING.owner_id]
    test eax, eax
    jz .metadata_error
    mov [rsp + TD_LOCAL_OWNER], rax
    mov rax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.pages_unmapped]
    cmp rax, -1
    je .overflow_error
    mov rax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.tables_reclaimed]
    cmp rax, -5
    ja .overflow_error
    jmp .snapshot_ready

.ledger_empty:
    ; The root finalizer checks all 512 root entries. This detects untracked
    ; leaves (notably the current 2-MiB RAM direct map) and refuses false success.
    call paging_global_lock_release
    xor ebp, ebp
    mov rdi, rbx
    call paging_root_set_finalize_retired
    test eax, eax
    jz .finalized
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], eax
    cmp eax, PAGING_ROOT_SET_STATUS_NOT_EMPTY
    je .residual_error
    cmp eax, PAGING_ROOT_SET_STATUS_LEAKED
    je .leaked_error_nolock
    jmp .finalize_error

.snapshot_ready:
    call paging_global_lock_release
    xor ebp, ebp
    ; One successful unmap is one bounded unit. The child performs all mapping,
    ; table ownership, writable-alias, and generation rechecks itself.
    mov rdi, r13
    mov rsi, r15
    mov rdx, [rsp + TD_LOCAL_VA]
    mov ecx, [rsp + TD_LOCAL_OWNER]
    call paging_space_unmap_page
    test eax, eax
    jnz .unmap_error

    inc qword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.pages_unmapped]
    mov eax, [r15 + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count]
    cmp eax, 4                     ; at most four non-root tables in 5-level paging
    ja .metadata_error_nolock
    add [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.tables_reclaimed], rax
    jc .overflow_error_nolock
    cmp dword [r15 + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .leaked_error_nolock
    cmp dword [r13 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .leaked_error_nolock

    inc qword [rsp + TD_LOCAL_STEPS]
    mov eax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.page_budget]
    cmp [rsp + TD_LOCAL_STEPS], rax
    jb .snapshot_next
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_IN_PROGRESS
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_IN_PROGRESS
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], 0
    mov eax, PAGING_TEARDOWN_STATUS_IN_PROGRESS
    jmp .return

.snapshot_next:
    ; Re-enter validation/snapshot for the next first ledger row. No caller can
    ; append new mappings while the root is RETIRING, and the BSP-only contract
    ; excludes concurrent AP mutation. The shared lock still protects the read.
    lea rbp, [rel paging_global_mutation_lock]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked_after_progress
    mov rdi, r13
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .state_error
    mov rdi, r13
    mov rsi, r14
    call paging_space_validate_ledger
    test eax, eax
    jnz .metadata_error
    mov rdi, [rsp + TD_LOCAL_ROOT_SET]
    call paging_root_set_validate_locked
    test eax, eax
    jz .metadata_error
    cmp dword [r13 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .leaked_error
    cmp dword [r13 + PAGING_SPACE_INFO.mapping_count], 0
    je .ledger_empty
    mov rax, [r13 + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, [rax + PAGING_SPACE_MAPPING.virtual_base]
    test rcx, 0xFFF
    jnz .metadata_error
    mov [rsp + TD_LOCAL_VA], rcx
    mov eax, [rax + PAGING_SPACE_MAPPING.owner_id]
    test eax, eax
    jz .metadata_error
    mov [rsp + TD_LOCAL_OWNER], rax
    mov rax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.pages_unmapped]
    cmp rax, -1
    je .overflow_error
    mov rax, [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.tables_reclaimed]
    cmp rax, -5
    ja .overflow_error
    jmp .snapshot_ready

.finalized:
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_COMPLETE
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_COMPLETE
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], 0
    mov eax, PAGING_TEARDOWN_STATUS_COMPLETE
    jmp .return

.unmap_error:
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    cmp eax, PAGING_SPACE_ERROR_UNMAP_POLICY
    je .unmap_unsupported
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_UNMAP
    mov eax, PAGING_TEARDOWN_STATUS_UNMAP
    jmp .return
.unmap_unsupported:
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_UNSUPPORTED
    mov eax, PAGING_TEARDOWN_STATUS_UNSUPPORTED
    jmp .return

.residual_error:
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_RESIDUAL
    mov eax, PAGING_TEARDOWN_STATUS_RESIDUAL
    jmp .return
.leaked_error:
    mov eax, PAGING_TEARDOWN_STATUS_LEAKED
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], PAGING_SPACE_ERROR_UNMAP_TABLE
    jmp .unlock_return
.leaked_error_nolock:
    mov eax, PAGING_TEARDOWN_STATUS_LEAKED
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], PAGING_SPACE_ERROR_UNMAP_TABLE
    jmp .return
.finalize_error:
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], PAGING_TEARDOWN_STATUS_FINALIZE
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    mov eax, PAGING_TEARDOWN_STATUS_FINALIZE
    jmp .return

.state_error:
    mov eax, PAGING_TEARDOWN_STATUS_STATE
    jmp .unlock_error
.metadata_error:
    mov eax, PAGING_TEARDOWN_STATUS_METADATA
    jmp .unlock_error
.overflow_error:
    mov eax, PAGING_TEARDOWN_STATUS_OVERFLOW
    jmp .unlock_error
.unlock_error:
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    test rbp, rbp
    jz .return
.unlock_return:
    call paging_global_lock_release
    xor ebp, ebp
    jmp .return

.metadata_error_nolock:
    mov eax, PAGING_TEARDOWN_STATUS_METADATA
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    jmp .return
.overflow_error_nolock:
    mov eax, PAGING_TEARDOWN_STATUS_OVERFLOW
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_BLOCKED
    jmp .return
.locked_after_progress:
    mov eax, PAGING_TEARDOWN_STATUS_LOCKED
    mov [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_status], eax
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.state], PAGING_TEARDOWN_STATE_IN_PROGRESS
    mov dword [r12 + PAGING_SPACE_TEARDOWN_CONTEXT.last_detail], 0
    jmp .return

.locked_return:
    mov eax, PAGING_TEARDOWN_STATUS_LOCKED
    jmp .return
.already_complete:
    mov eax, PAGING_TEARDOWN_STATUS_COMPLETE
    jmp .return
.invalid:
    mov eax, PAGING_TEARDOWN_STATUS_INVALID
    jmp .return
.return:
    add rsp, TD_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.invalid_nostack:
    mov eax, PAGING_TEARDOWN_STATUS_INVALID
    ret

SECTION .note.GNU-stack noalloc noexec nowrite progbits
