; Project Assembly - inactive address-space mapping lifecycle ledger.
;
; This layer records mappings only after walking every 4-KiB translation in an
; inactive, never-activated address space. Unregistration is deliberately a
; post-unmap operation: it succeeds only after the target walker proves every
; page is absent. It does not clear PTEs, reclaim page-table pages, load CR3,
; or perform TLB invalidation. Those hardware operations remain a separate
; commit backend with an explicit PCID/TLB contract.
;
; System V AMD64 ABI:
;   paging_space_init(RDI=SPACE_INFO *, RSI=mapping storage, EDX=capacity,
;                     RCX=SPACE_CONTEXT *) -> EAX=error
;   paging_space_register_verified(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                  RDX=SPACE_MAP_REQUEST *) -> EAX=error
;   paging_space_unregister_unmapped(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                    RDX=SPACE_MAP_REQUEST *) -> EAX=error
;   paging_space_seal_for_activation(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                    RDX=expected space generation) -> EAX=error
;
; The target table resolver is wrapped by paging_space_checked_table_resolver,
; which verifies PAGE_OWNER_PAGE_TABLE ownership for every table page before
; delegating the alias lookup. The target validator independently verifies
; every mapped physical page and its owner/policy.
;
; All mutations require IF=0 and a shared non-blocking serialization lock.
; Only PCID 0 is represented. The space must remain inactive until sealed;
; future activation must use a CR3 load that flushes non-global PCID-0 entries
; (CR3 bit 63 clear when PCIDE is enabled). This module does not activate it.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_guard.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_aperture.inc"
%include "include/page_allocator.inc"

EXTERN paging_guard_canonical_range
EXTERN paging_guard_ledger_range_absent
EXTERN paging_guard_registry_state
EXTERN paging_guard_registry_count
EXTERN paging_guard_registry_generation
EXTERN paging_guard_registry_rows
EXTERN paging_guard_registry_validate_internal
EXTERN paging_guard_check_range
EXTERN paging_guard_validate_registry
EXTERN paging_guard_forget_root
EXTERN paging_aperture_registry_validate_internal
EXTERN paging_aperture_check_range
EXTERN paging_aperture_reserve
EXTERN paging_aperture_release
EXTERN paging_aperture_root_has_reservation
EXTERN paging_aperture_authorize_plan
EXTERN paging_aperture_authorize_commit
EXTERN paging_aperture_verify
EXTERN paging_aperture_registry_state
EXTERN paging_aperture_registry_count
EXTERN paging_aperture_token_counter
EXTERN paging_aperture_registry_rows
EXTERN paging_guard_release
EXTERN paging_guard_reserve
EXTERN paging_walk_virtual
EXTERN paging_global_mutation_lock
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release
EXTERN paging_root_set_validate_locked
EXTERN paging_alias_manifest_validate
EXTERN paging_alias_manifest_find
EXTERN paging_alias_manifest_generation
EXTERN paging_alias_manifest_count
EXTERN paging_alias_manifest_hash
EXTERN paging_alias_guard_held_for_range

EXTERN paging_space_check_active_snapshot
EXTERN paging_space_validate_pair
EXTERN paging_space_checked_table_resolver
EXTERN paging_space_ranges_disjoint
EXTERN paging_space_init
EXTERN paging_space_validate_ledger
SECTION .text
GLOBAL paging_aperture_table_resolver


; paging_space_check_active_snapshot, paging_space_validate_pair,
; paging_space_checked_table_resolver and paging_space_ranges_disjoint are Rust
; (kernel/rust/src/mm/space_checks.rs).

; paging_space_init and paging_space_validate_ledger are Rust
; (kernel/rust/src/mm/space_ledger.rs).

; paging_space_register_verified, paging_space_unregister_unmapped and
; paging_space_seal_for_activation are Rust (kernel/rust/src/mm/space_ops.rs).

; Registry state/count/generation/rows are Rust statics in mm/guard_registry.rs.
SECTION .text

; paging_guard_canonical_range is implemented in Rust (kernel/rust/src/mm/guard_canonical.rs).

; EAX=1 for a structurally valid registry, zero for corruption/busy state.
; This helper preserves all callee-saved registers and does not take the lock.
; paging_guard_registry_validate_internal is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_check_range is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_ledger_range_absent is implemented in Rust (kernel/rust/src/mm/guard_ledger.rs).

; RDI=PAGING_SPACE_INFO *, RSI=PAGING_SPACE_CONTEXT *,
; RDX=PAGING_GUARD_RESERVATION *. Reserves one absent guard page and binds it
; to the immediately following AP stack extent. Exact re-registration is safe.
; paging_guard_reserve is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; Release is legal only after the guard and all associated stack PTEs are
; absent and the address-space mapping ledger validates under the same lock.
; paging_guard_release is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; Caller holds the global mutation lock and has already proved the root empty.
; This removes all policy rows for a permanently retiring/reclaimed root.
; paging_guard_validate_registry is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_forget_root is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; ---------------------------------------------------------------------------
; Sparse firmware page-table aperture reservation registry.
; Publication/removal require IF=0 and the shared mutation lock. Readers are
; lock-free and fail closed while the registry is in its mutation state.
; ---------------------------------------------------------------------------

; EAX=1 only for a structurally valid registry.
; paging_aperture_registry_validate_internal is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_check_range is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_reserve is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_release is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

SECTION .bss
; Aperture registry storage is owned by the Rust mm::aperture_registry module.


SECTION .text

; RDI=root PA. EAX=0 if clear, 1 if reserved, 2 if registry corrupt/busy.
; Root-set teardown calls this while holding the shared mutation lock.
; paging_aperture_root_has_reservation is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_authorize_plan is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_authorize_commit is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_verify is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

paging_aperture_table_resolver:
    test rdi, rdi
    jz .apresolver_bad_nostack
    test rsi, rsi
    jz .apresolver_bad_nostack
    test rsi, 7
    jnz .apresolver_bad_nostack
    ; The resolver shares the paging mutation lock contract: IF must be clear.
    pushfq
    pop rax
    test rax, 0x200
    jnz .apresolver_bad_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov qword [rsp], 0
    mov qword [rsp + 8], 0
    mov r12, rsi
    mov r13, rdi
    test r13, 0xFFF
    jnz .apresolver_bad
    cmp dword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.reserved], 0
    jne .apresolver_bad
    mov eax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.flags]
    cmp eax, PAGING_APERTURE_RESOLVER_VERIFYING
    je .apresolver_verifying
    cmp eax, PAGING_APERTURE_RESOLVER_BOUND
    jne .apresolver_bad
    ; BOUND lookups serialize against reservation release/compaction. Borrow
    ; only a lock positively owned by this CPU; otherwise acquire it ourselves.
    call paging_global_lock_is_owned
    cmp eax, 1
    je .apresolver_context_valid
    call paging_global_lock_try_acquire
    test eax, eax
    jz .apresolver_bad
    mov qword [rsp], 1
    jmp .apresolver_context_valid
.apresolver_verifying:
    ; VERIFYING is legal only inside the caller's atomic bind/scan transaction.
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .apresolver_bad
.apresolver_context_valid:
    mov rbx, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info]
    test rbx, rbx
    jz .apresolver_bad
    test rbx, 7
    jnz .apresolver_bad
    cmp qword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical], 0
    je .apresolver_bad
    cmp qword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation], 0
    je .apresolver_bad
    cmp qword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation], 0
    je .apresolver_bad
    cmp qword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation], 0
    je .apresolver_bad
    cmp qword [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.capability], 0
    je .apresolver_bad
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apresolver_bad
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    jne .apresolver_bad
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apresolver_bad
    cmp rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation]
    jne .apresolver_bad
    mov r15d, [rel paging_aperture_registry_count]
    xor r14d, r14d
.apresolver_find:
    cmp r14d, r15d
    jae .apresolver_bad
    mov eax, r14d
    imul rax, PAGING_APERTURE_ROW_size
    lea rbp, [rel paging_aperture_registry_rows]
    add rbp, rax
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical]
    cmp [rbp + PAGING_APERTURE_ROW.root_physical], rax
    jne .apresolver_next
    cmp [rbp + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apresolver_next
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.capability]
    cmp [rbp + PAGING_APERTURE_ROW.capability], rax
    jne .apresolver_next
    jmp .apresolver_found
.apresolver_next:
    inc r14d
    jmp .apresolver_find
.apresolver_found:
    cmp dword [rbp + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation]
    cmp [rbp + PAGING_APERTURE_ROW.root_generation], rax
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    cmp [rbp + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation]
    cmp [rbp + PAGING_APERTURE_ROW.manifest_generation], rax
    jne .apresolver_bad
    lea rax, [rel paging_alias_manifest_hash]
    cmp [rbp + PAGING_APERTURE_ROW.manifest_hash], rax
    jne .apresolver_bad
    mov eax, [rel paging_alias_manifest_count]
    cmp [rbp + PAGING_APERTURE_ROW.manifest_count], eax
    jne .apresolver_bad
    mov rdi, r13
    call paging_alias_manifest_find
    cmp eax, 1
    jne .apresolver_bad
    mov rax, rdx
    shl rax, 12
    add rax, [rbp + PAGING_APERTURE_ROW.virtual_base]
    jc .apresolver_bad
    cmp rax, [rbp + PAGING_APERTURE_ROW.virtual_end]
    jae .apresolver_bad
    mov [rsp + 8], rax
    ; Recheck registry and generations before returning the borrowed VA.
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apresolver_bad
    ; Re-find the row because an unrelated reservation may have compacted the
    ; registry between the first lookup and this final consistency check.
    mov r15d, [rel paging_aperture_registry_count]
    xor r14d, r14d
.apresolver_recheck:
    cmp r14d, r15d
    jae .apresolver_bad
    mov eax, r14d
    imul rax, PAGING_APERTURE_ROW_size
    lea rbp, [rel paging_aperture_registry_rows]
    add rbp, rax
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical]
    cmp [rbp + PAGING_APERTURE_ROW.root_physical], rax
    jne .apresolver_recheck_next
    cmp [rbp + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apresolver_recheck_next
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.capability]
    cmp [rbp + PAGING_APERTURE_ROW.capability], rax
    je .apresolver_rechecked
.apresolver_recheck_next:
    inc r14d
    jmp .apresolver_recheck
.apresolver_rechecked:
    cmp dword [rbp + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation]
    cmp [rbp + PAGING_APERTURE_ROW.root_generation], rax
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    cmp [rbp + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apresolver_bad
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation]
    cmp [rbp + PAGING_APERTURE_ROW.manifest_generation], rax
    jne .apresolver_bad
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    jne .apresolver_bad
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apresolver_bad
    mov rax, [rsp + 8]
    jmp .apresolver_done
.apresolver_bad:
    xor eax, eax
.apresolver_done:
    cmp qword [rsp], 1
    jne .apresolver_unlock_done
    call paging_global_lock_release
.apresolver_unlock_done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.apresolver_bad_nostack:
    xor eax, eax
    ret
