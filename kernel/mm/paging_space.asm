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
%include "include/cache_policy.inc"
%include "include/page_allocator.inc"

EXTERN paging_walk_virtual
EXTERN paging_global_mutation_lock
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_global_lock_is_owned
EXTERN paging_root_set_validate_locked
EXTERN paging_validate_uefi_table_owner
EXTERN paging_alias_manifest_validate
EXTERN paging_alias_guard_callback
EXTERN paging_alias_manifest_find
EXTERN cache_policy_range_is_wb
EXTERN paging_alias_manifest_generation
EXTERN paging_alias_manifest_count
EXTERN paging_alias_manifest_hash
EXTERN paging_alias_manifest_ready
EXTERN address_space_ledger_validator_seen
EXTERN address_space_ledger_cookie_seen
EXTERN address_space_ledger_pa_seen
EXTERN address_space_ledger_owner_seen
EXTERN address_space_ledger_flags_seen
EXTERN address_space_ledger_return_seen

SECTION .text
GLOBAL paging_space_init
GLOBAL paging_space_register_verified
GLOBAL paging_space_unregister_unmapped
GLOBAL paging_space_seal_for_activation
GLOBAL paging_space_checked_table_resolver
GLOBAL paging_space_validate_pair
GLOBAL paging_space_validate_ledger
GLOBAL paging_space_check_active_snapshot
GLOBAL paging_space_ranges_disjoint
GLOBAL paging_guard_reserve
GLOBAL paging_guard_release
GLOBAL paging_guard_check_range
GLOBAL paging_guard_validate_registry
GLOBAL paging_guard_forget_root
GLOBAL paging_aperture_reserve
GLOBAL paging_aperture_release
GLOBAL paging_aperture_check_range
GLOBAL paging_aperture_root_has_reservation
GLOBAL paging_aperture_authorize_plan
GLOBAL paging_aperture_authorize_commit
GLOBAL paging_aperture_verify
GLOBAL paging_aperture_root_activation_ready
GLOBAL paging_aperture_table_resolver
GLOBAL paging_aperture_bind_root_resolver

%define SPACE_LOCAL_VA_END       0
%define SPACE_LOCAL_PA_END       8
%define SPACE_LOCAL_PAGE_COUNT  16
%define SPACE_LOCAL_VA          24
%define SPACE_LOCAL_PA          32
%define SPACE_LOCAL_MAPS        40
%define SPACE_LOCAL_COUNT       48
%define SPACE_LOCAL_CAPACITY    56
%define SPACE_LOCAL_INSERT      64
%define SPACE_LOCAL_INDEX       72
%define SPACE_LOCAL_WALK        80 ; 32 bytes
%define SPACE_LOCAL_TARGET      112
%define SPACE_LOCAL_RESOLVER    120
%define SPACE_LOCAL_COOKIE      128
%define SPACE_LOCAL_OWNER_CB    136
%define SPACE_LOCAL_OWNER_COOKIE 144
%define SPACE_LOCAL_LOCK        152
%define SPACE_LOCAL_REQUEST     224
%define SPACE_LOCAL_OWNER       168
%define SPACE_LOCAL_MAP_FLAGS   172
%define SPACE_LOCAL_PREV_END    176
%define SPACE_LOCAL_REC_END     184
%define SPACE_LOCAL_ERROR       192
%define SPACE_LOCAL_LOOP        200
%define SPACE_LOCAL_EXPECTED    208
%define SPACE_LOCAL_FRAME       328

; RDI=address, RSI=byte length, EDX=canonical width (48 or 57).
; EAX=1 when both endpoints are canonical and remain in one canonical half.
paging_space_canonical_range:
    push rcx
    push rdx
    push r8
    push r9
    push r10
    mov r10d, edx
    test rsi, rsi
    jz .bad
    cmp r10d, 48
    je .width_ok
    cmp r10d, 57
    jne .bad
.width_ok:
    mov rax, rsi
    dec rax
    add rax, rdi
    jc .bad
    mov r8, rax                    ; inclusive last byte
    mov r9, rdi                    ; first byte
    mov ecx, 64
    sub ecx, r10d
    mov rax, r9
    mov rdx, rax
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .bad
    mov rax, r8
    mov rdx, rax
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .bad
    mov ecx, r10d
    dec ecx
    mov rax, r9
    shr rax, cl
    and eax, 1
    mov rdx, r8
    shr rdx, cl
    and edx, 1
    cmp eax, edx
    jne .bad
    mov eax, 1
    jmp .return
.bad:
    xor eax, eax
.return:
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    ret

; RDI=PAGING_INFO *. Returns PAGING_SPACE_ERROR_* (zero when live CR state
; still matches a structurally valid captured snapshot).
paging_space_check_active_snapshot:
    push rbx
    mov rbx, rdi
    test rbx, rbx
    jz .bad
    test rbx, 7
    jnz .bad
    mov rax, rbx
    add rax, PAGING_INFO_size
    jc .bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .bad
    cmp dword [rbx + PAGING_INFO.reserved], 0
    jne .bad
    mov ecx, [rbx + PAGING_INFO.level_count]
    cmp ecx, 4
    je .four
    cmp ecx, 5
    jne .bad
    cmp dword [rbx + PAGING_INFO.virtual_address_bits], 57
    jne .bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .bad
    jmp .mode_ok
.four:
    cmp dword [rbx + PAGING_INFO.virtual_address_bits], 48
    jne .bad
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .bad
.mode_ok:
    mov ecx, [rbx + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .bad
    cmp ecx, 52
    ja .bad
    mov rax, cr0
    cmp rax, [rbx + PAGING_INFO.cr0]
    jne .stale
    mov rax, cr4
    cmp rax, [rbx + PAGING_INFO.cr4]
    jne .stale
    mov ecx, 0xC0000080
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [rbx + PAGING_INFO.efer]
    jne .stale
    mov rax, cr3
    cmp rax, [rbx + PAGING_INFO.cr3_raw]
    jne .stale
    mov ecx, [rbx + PAGING_INFO.physical_address_bits]
    mov r8, 1
    shl r8, cl
    dec r8
    and r8, -4096
    and rax, r8
    cmp rax, [rbx + PAGING_INFO.root_physical]
    jne .stale
    xor eax, eax
    jmp .done
.stale:
    mov eax, PAGING_SPACE_ERROR_STALE
    jmp .done
.bad:
    mov eax, PAGING_SPACE_ERROR_CONTEXT
.done:
    pop rbx
    ret

; RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *. Revalidates the target root metadata,
; currently-active architectural snapshot, and root ownership. Returns error.
paging_space_validate_pair:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    test rbx, rbx
    jz .bad
    test rbp, rbp
    jz .bad
    test rbx, 7
    jnz .bad
    test rbp, 7
    jnz .bad
    mov rax, rbx
    add rax, PAGING_SPACE_INFO_size
    jc .bad
    mov rax, rbp
    add rax, PAGING_SPACE_CONTEXT_size
    jc .bad
    cmp dword [rbx + PAGING_SPACE_INFO.flags], 0
    je .bad
    mov eax, [rbx + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_DESTROYED
    jnz .bad
    test eax, ~(PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING)
    jnz .bad
    test eax, PAGING_SPACE_FLAG_VALID
    jz .bad
    ; table_page_release_failures is a monotonic diagnostic counter. Any
    ; nonzero value blocks retired-root finalization but does not corrupt the pair.
    cmp dword [rbx + PAGING_SPACE_INFO.pcid], 0
    jne .bad
    cmp qword [rbx + PAGING_SPACE_INFO.generation], 0
    je .bad
    cmp dword [rbp + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    jne .bad
    cmp dword [rbp + PAGING_SPACE_CONTEXT.reserved], 0
    jne .bad
    mov r12, [rbp + PAGING_SPACE_CONTEXT.target_paging_info]
    test r12, r12
    jz .bad
    test r12, 7
    jnz .bad
    mov rax, r12
    add rax, PAGING_INFO_size
    jc .bad
    mov r13, [rbp + PAGING_SPACE_CONTEXT.active_paging_info]
    test r13, r13
    jz .bad
    test r13, 7
    jnz .bad
    mov rax, r13
    add rax, PAGING_INFO_size
    jc .bad
    cmp qword [rbp + PAGING_SPACE_CONTEXT.table_resolver], 0
    je .bad
    cmp qword [rbp + PAGING_SPACE_CONTEXT.table_owner_validator], 0
    je .bad
    cmp qword [rbp + PAGING_SPACE_CONTEXT.target_validator], 0
    je .bad
    lea rax, [rel paging_global_mutation_lock]
    cmp [rbp + PAGING_SPACE_CONTEXT.serialization_lock], rax
    jne .bad
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .bad
    cmp dword [r12 + PAGING_INFO.reserved], 0
    jne .bad
    mov rax, [r12 + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .bad
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .bad
    cmp ecx, 52
    ja .bad
    mov rdx, 1
    shl rdx, cl
    cmp rax, rdx
    jae .bad
    cmp rax, [rbx + PAGING_SPACE_INFO.root_physical]
    jne .bad
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, [rbx + PAGING_SPACE_INFO.level_count]
    jne .bad
    cmp eax, [r13 + PAGING_INFO.level_count]
    jne .bad
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    cmp eax, [rbx + PAGING_SPACE_INFO.physical_address_bits]
    jne .bad
    cmp eax, [r13 + PAGING_INFO.physical_address_bits]
    jne .bad
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
    cmp eax, [r13 + PAGING_INFO.virtual_address_bits]
    jne .bad
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    cmp eax, [r13 + PAGING_INFO.physical_address_bits]
    jne .bad
    mov rax, [r12 + PAGING_INFO.cr0]
    cmp rax, [r13 + PAGING_INFO.cr0]
    jne .bad
    mov rax, [r12 + PAGING_INFO.cr4]
    cmp rax, [r13 + PAGING_INFO.cr4]
    jne .bad
    mov rax, [r12 + PAGING_INFO.efer]
    cmp rax, [r13 + PAGING_INFO.efer]
    jne .bad
    mov eax, [r12 + PAGING_INFO.flags]
    xor eax, [r13 + PAGING_INFO.flags]
    test eax, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PAGE_1G)
    jnz .bad
    mov rdi, r13
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .done
    mov rax, [r12 + PAGING_INFO.root_physical]
    cmp rax, [r13 + PAGING_INFO.root_physical]
    je .active
    mov rax, [rbp + PAGING_SPACE_CONTEXT.table_owner_validator]
    mov rdi, [r12 + PAGING_INFO.root_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rbp + PAGING_SPACE_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .owner
    xor eax, eax
    jmp .done
.active:
    mov eax, PAGING_SPACE_ERROR_ACTIVE_ROOT
    jmp .done
.owner:
    mov eax, PAGING_SPACE_ERROR_OWNER
    jmp .done
.bad:
    mov eax, PAGING_SPACE_ERROR_CONTEXT
.done:
    add rsp, 8
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=table PA, RSI=PAGING_SPACE_CONTEXT *. Validates ownership before
; delegating the read-only table alias resolver. Returns alias in RAX or zero.
paging_space_checked_table_resolver:
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    test r12, r12
    jz .bad
    mov rax, [r12 + PAGING_SPACE_CONTEXT.table_owner_validator]
    test rax, rax
    jz .bad
    mov rdi, rbx
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .bad
    mov rax, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdi, rbx
    mov rsi, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    call rax
    jmp .done
.bad:
    xor eax, eax
.done:
    add rsp, 8
    pop r12
    pop rbx
    ret

; RDI=start A, RSI=length A, RDX=start B, RCX=length B.
; Returns EAX=1 only when both half-open ranges are nonempty, nonwrapping,
; and disjoint. Invalid/overflowing ranges fail closed with EAX=0.
paging_space_ranges_disjoint:
    test rsi, rsi
    jz .no
    test rcx, rcx
    jz .no
    mov rax, rdi
    add rax, rsi
    jc .no
    mov r8, rdx
    add r8, rcx
    jc .no
    cmp rdi, r8
    jae .yes
    cmp rdx, rax
    jae .yes
.no:
    xor eax, eax
    ret
.yes:
    mov eax, 1
    ret

; Initialize the metadata for a newly-created, inactive address space.
paging_space_init:
    test rdi, rdi
    jz .input
    test rsi, rsi
    jz .input
    test rcx, rcx
    jz .input
    test rdi, 7
    jnz .input
    test rsi, 7
    jnz .input
    test rcx, 7
    jnz .input
    mov rax, rdi
    add rax, PAGING_SPACE_INFO_size
    jc .input
    mov rax, rcx
    add rax, PAGING_SPACE_CONTEXT_size
    jc .input
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 40
    mov rbx, rdi
    mov rbp, rsi
    mov r12d, edx
    mov r13, rcx
    mov rdi, rbx
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    cmp dword [r13 + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    jne .context
    cmp dword [r13 + PAGING_SPACE_CONTEXT.reserved], 0
    jne .context
    test r12d, r12d
    jz .context
    cmp r12d, PAGING_SPACE_MAX_MAPPINGS
    ja .context
    mov rax, r12
    imul rax, PAGING_SPACE_MAPPING_size
    add rax, rbp
    jc .context
    mov [rsp + 16], rax          ; exclusive mapping-storage end
    ; The array must not alias any metadata structure that initialization
    ; will read or write, otherwise the zeroing pass could corrupt its inputs.
    mov rax, rbx
    add rax, PAGING_SPACE_INFO_size
    jc .context
    cmp rbp, rax
    jae .storage_disjoint_space
    cmp rbx, [rsp + 16]
    jb .context
.storage_disjoint_space:
    mov rax, r13
    add rax, PAGING_SPACE_CONTEXT_size
    jc .context
    cmp rbp, rax
    jae .storage_disjoint_context
    cmp r13, [rsp + 16]
    jb .context
.storage_disjoint_context:
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .context
    test rax, 7
    jnz .context
    mov rdx, rax
    add rdx, PAGING_INFO_size
    jc .context
    mov [rsp + 24], rax
    mov rdi, rbx
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, rax
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    mov rdi, r13
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, [rsp + 24]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    mov rdx, [rsp + 24]
    add rdx, PAGING_INFO_size
    cmp rbp, rdx
    jae .storage_disjoint_target
    mov rax, [rsp + 24]
    cmp rax, [rsp + 16]
    jb .context
.storage_disjoint_target:
    mov rax, [rsp + 24]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .context
    cmp dword [rax + PAGING_INFO.reserved], 0
    jne .context
    mov rdx, [rax + PAGING_INFO.root_physical]
    test rdx, 0xFFF
    jnz .context
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .context
    cmp ecx, 52
    ja .context
    mov r8, 1
    shl r8, cl
    cmp rdx, r8
    jae .context
    mov [rbx + PAGING_SPACE_INFO.root_physical], rdx
    mov edx, [rax + PAGING_INFO.level_count]
    mov [rbx + PAGING_SPACE_INFO.level_count], edx
    mov rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rax, rax
    jz .context
    test rax, 7
    jnz .context
    mov rdx, rax
    add rdx, PAGING_INFO_size
    jc .context
    mov [rsp + 32], rax
    mov rdi, rbx
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, rax
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    mov rdi, r13
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, [rsp + 32]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    mov rdi, [rsp + 24]
    mov esi, PAGING_INFO_size
    mov rdx, [rsp + 32]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context
    mov rax, [rsp + 32]
    mov rdx, rax
    add rdx, PAGING_INFO_size
    cmp rbp, rdx
    jae .storage_disjoint_active
    cmp rax, [rsp + 16]
    jb .context
.storage_disjoint_active:
    mov rdx, [rsp + 24]
    mov rax, [rsp + 32]
    mov ecx, [rdx + PAGING_INFO.level_count]
    cmp ecx, [rax + PAGING_INFO.level_count]
    jne .context
    mov ecx, [rdx + PAGING_INFO.virtual_address_bits]
    cmp ecx, [rax + PAGING_INFO.virtual_address_bits]
    jne .context
    mov ecx, [rdx + PAGING_INFO.physical_address_bits]
    cmp ecx, [rax + PAGING_INFO.physical_address_bits]
    jne .context
    mov ecx, [rdx + PAGING_INFO.flags]
    xor ecx, [rax + PAGING_INFO.flags]
    test ecx, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PAGE_1G)
    jnz .context
    mov rdi, rbp
    mov rsi, [rsp + 16]
    sub rsi, rbp
    mov rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    mov edx, [rax + PAGING_INFO.virtual_address_bits]
    call paging_space_canonical_range
    test eax, eax
    jz .context
    cmp qword [r13 + PAGING_SPACE_CONTEXT.table_resolver], 0
    je .context
    cmp qword [r13 + PAGING_SPACE_CONTEXT.table_owner_validator], 0
    je .context
    cmp qword [r13 + PAGING_SPACE_CONTEXT.target_validator], 0
    je .context
    lea rdx, [rel paging_global_mutation_lock]
    cmp [r13 + PAGING_SPACE_CONTEXT.serialization_lock], rdx
    jne .context
    mov [rsp + 8], rdx
    ; A space begins with PCID 0 and may not alias the current CR3 root.
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdx, [rax + PAGING_INFO.root_physical]
    mov rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    cmp rdx, [rax + PAGING_INFO.root_physical]
    je .active
    ; Confirm architecture state and current active snapshot.
    mov rdi, rax
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .context
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    mov rcx, [rax + PAGING_INFO.cr0]
    cmp rcx, [rdx + PAGING_INFO.cr0]
    jne .context
    mov rcx, [rax + PAGING_INFO.cr4]
    cmp rcx, [rdx + PAGING_INFO.cr4]
    jne .context
    mov rcx, [rax + PAGING_INFO.efer]
    cmp rcx, [rdx + PAGING_INFO.efer]
    jne .context
    pushfq
    pop rdx
    test rdx, 0x200
    jnz .if_enabled
    mov rdi, [rax + PAGING_INFO.root_physical]
    mov rax, [r13 + PAGING_SPACE_CONTEXT.table_owner_validator]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .owner
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .context
    ; IF must be clear while the shared metadata lock is acquired.
    pushfq
    pop rax
    test rax, 0x200
    jnz .if_enabled
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked
    mov rdi, rbp
    mov eax, r12d
    imul ecx, eax, PAGING_SPACE_MAPPING_size / 8
    xor eax, eax
    cld
    rep stosq
    mov [rbx + PAGING_SPACE_INFO.mappings_pointer], rbp
    mov [rbx + PAGING_SPACE_INFO.mapping_capacity], r12d
    mov dword [rbx + PAGING_SPACE_INFO.mapping_count], 0
    mov dword [rbx + PAGING_SPACE_INFO.pcid], 0
    mov qword [rbx + PAGING_SPACE_INFO.generation], 1
    mov qword [rbx + PAGING_SPACE_INFO.activation_generation], 0
    mov dword [rbx + PAGING_SPACE_INFO.table_page_release_failures], 0
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov eax, [rax + PAGING_INFO.physical_address_bits]
    mov [rbx + PAGING_SPACE_INFO.physical_address_bits], eax
    mov dword [rbx + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    mov dword [rbx + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    mov rdi, [rsp + 8]
    mov qword [rdi], 0
    xor eax, eax
    jmp .done
.active:
    mov eax, PAGING_SPACE_ERROR_ACTIVE_ROOT
    jmp .fail
.owner:
    mov eax, PAGING_SPACE_ERROR_OWNER
    jmp .fail
.if_enabled:
    mov eax, PAGING_SPACE_ERROR_IF_ENABLED
    jmp .done
.locked:
    mov eax, PAGING_SPACE_ERROR_LOCKED
    jmp .done
.context:
    mov eax, PAGING_SPACE_ERROR_CONTEXT
.fail:
    mov dword [rbx + PAGING_SPACE_INFO.flags], 0
    mov [rbx + PAGING_SPACE_INFO.last_error], eax
.done:
    add rsp, 40
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.input:
    mov eax, PAGING_SPACE_ERROR_INPUT
    ret

; Verify the metadata array is bounded, canonical, disjoint from all control
; records, sorted, and well formed. RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *.
; Returns EAX=0 or PAGING_SPACE_ERROR_LEDGER.
paging_space_validate_ledger:
    push rbx
    push rbp
    push r12
    sub rsp, 32
    mov rbx, rdi
    mov eax, [rbx + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [rbx + PAGING_SPACE_INFO.mapping_capacity]
    ja .bad
    cmp eax, PAGING_SPACE_MAX_MAPPINGS
    ja .bad
    mov [rsp], rax
    mov eax, [rbx + PAGING_SPACE_INFO.mapping_capacity]
    test eax, eax
    jz .bad
    cmp eax, PAGING_SPACE_MAX_MAPPINGS
    ja .bad
    mov [rsp + 8], rax
    test rsi, rsi
    jz .bad
    test rsi, 7
    jnz .bad
    mov rax, rsi
    add rax, PAGING_SPACE_CONTEXT_size
    jc .bad
    mov [rsp + 24], rsi
    mov r12, [rbx + PAGING_SPACE_INFO.mappings_pointer]
    test r12, r12
    jz .bad
    test r12, 7
    jnz .bad
    mov rax, [rsp + 8]
    imul rax, PAGING_SPACE_MAPPING_size
    add rax, r12
    jc .bad

    ; The complete mapping-storage array must be canonical and must not alias
    ; the address-space info, caller context, or either paging-info record.
    mov rdi, r12
    mov rsi, [rsp + 8]
    imul rsi, PAGING_SPACE_MAPPING_size
    mov edx, [rbx + PAGING_SPACE_INFO.level_count]
    cmp edx, 4
    je .storage_canon48
    cmp edx, 5
    jne .bad
    mov edx, 57
    jmp .storage_canon
.storage_canon48:
    mov edx, 48
.storage_canon:
    call paging_space_canonical_range
    test eax, eax
    jz .bad

    mov rdi, rbx
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r12
    mov rcx, [rsp + 8]
    imul rcx, PAGING_SPACE_MAPPING_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .bad
    mov rdi, [rsp + 24]
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, r12
    mov rcx, [rsp + 8]
    imul rcx, PAGING_SPACE_MAPPING_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .bad
    mov rax, [rsp + 24]
    mov rdx, [rax + PAGING_SPACE_CONTEXT.target_paging_info]
    test rdx, rdx
    jz .bad
    mov rdi, rdx
    mov esi, PAGING_INFO_size
    mov rdx, r12
    mov rcx, [rsp + 8]
    imul rcx, PAGING_SPACE_MAPPING_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .bad
    mov rax, [rsp + 24]
    mov rdx, [rax + PAGING_SPACE_CONTEXT.active_paging_info]
    test rdx, rdx
    jz .bad
    mov rdi, rdx
    mov esi, PAGING_INFO_size
    mov rdx, r12
    mov rcx, [rsp + 8]
    imul rcx, PAGING_SPACE_MAPPING_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .bad

    mov qword [rsp + 16], 0      ; previous virtual end
    xor ebp, ebp
.scan:
    cmp rbp, [rsp]
    jae .ok
    mov rdi, rbp
    imul rdi, PAGING_SPACE_MAPPING_size
    add rdi, r12
    mov r8, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    mov r9, [rdi + PAGING_SPACE_MAPPING.physical_base]
    mov r10, [rdi + PAGING_SPACE_MAPPING.page_count]
    test r10, r10
    jz .bad
    cmp r10, PAGING_SPACE_MAX_PAGES_PER_MAP
    ja .bad
    test r8, 0xFFF
    jnz .bad
    test r9, 0xFFF
    jnz .bad
    cmp dword [rdi + PAGING_SPACE_MAPPING.owner_id], 0
    je .bad
    cmp dword [rdi + PAGING_SPACE_MAPPING.map_flags], PAGING_SPACE_MAP_MASK
    ja .bad
    cmp dword [rdi + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .bad
    cmp dword [rdi + PAGING_SPACE_MAPPING.reserved], 0
    jne .bad
    mov rax, r10
    shl rax, 12
    add rax, r8
    jc .bad
    mov rax, r10
    shl rax, 12
    add rax, r9
    jc .bad
    dec rax
    mov ecx, [rbx + PAGING_SPACE_INFO.physical_address_bits]
    cmp ecx, 32
    jb .bad
    cmp ecx, 52
    ja .bad
    shr rax, cl
    jnz .bad
    mov r11, rdi                  ; retain record pointer across canonical helper
    mov rdi, r8
    mov rsi, r10
    shl rsi, 12
    mov eax, [rbx + PAGING_SPACE_INFO.level_count]
    cmp eax, 4
    je .canon48
    mov edx, 57
    jmp .canon
.canon48:
    mov edx, 48
.canon:
    call paging_space_canonical_range
    test eax, eax
    jz .bad
    cmp r8, [rsp + 16]
    jb .bad
    mov rax, [r11 + PAGING_SPACE_MAPPING.page_count]
    shl rax, 12
    add rax, [r11 + PAGING_SPACE_MAPPING.virtual_base]
    mov [rsp + 16], rax
    inc rbp
    jmp .scan
.ok:
    xor eax, eax
    jmp .done
.bad:
    mov eax, PAGING_SPACE_ERROR_LEDGER
.done:
    add rsp, 32
    pop r12
    pop rbp
    pop rbx
    ret

; Register one mapping only after a full target-root walk and per-page owner
; validation. Request is one contiguous, aligned extent of 4-KiB leaves.
paging_space_register_verified:
    test rdi, rdi
    jz .input
    test rsi, rsi
    jz .input
    test rdx, rdx
    jz .input
    test rdi, 7
    jnz .input
    test rsi, 7
    jnz .input
    test rdx, 7
    jnz .input
    mov rax, rdx
    add rax, PAGING_SPACE_MAP_REQUEST_size
    jc .input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, SPACE_LOCAL_FRAME
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword [rsp + SPACE_LOCAL_LOCK], 0
    mov dword [rsp + SPACE_LOCAL_ERROR], PAGING_SPACE_ERROR_CONTEXT
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .sealed
    pushfq
    pop rax
    test rax, 0x200
    jnz .if_enabled
    mov rbx, [r13 + PAGING_SPACE_CONTEXT.serialization_lock]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked
    mov [rsp + SPACE_LOCAL_LOCK], rbx
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .sealed
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .fail_code
    mov r15, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    mov [rsp + SPACE_LOCAL_COUNT], rax
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_capacity]
    mov [rsp + SPACE_LOCAL_CAPACITY], rax
    cmp eax, [rsp + SPACE_LOCAL_COUNT]
    jbe .capacity
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.virtual_base]
    mov [rsp + SPACE_LOCAL_REQUEST + 0], rax
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.physical_base]
    mov [rsp + SPACE_LOCAL_REQUEST + 8], rax
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.page_count]
    mov [rsp + SPACE_LOCAL_REQUEST + 16], rax
    mov eax, [r14 + PAGING_SPACE_MAP_REQUEST.owner_id]
    mov [rsp + SPACE_LOCAL_REQUEST + 24], eax
    mov eax, [r14 + PAGING_SPACE_MAP_REQUEST.map_flags]
    mov [rsp + SPACE_LOCAL_REQUEST + 28], eax
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 0]
    mov [rsp + SPACE_LOCAL_VA], rax
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 8]
    mov [rsp + SPACE_LOCAL_PA], rax
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 16]
    mov [rsp + SPACE_LOCAL_PAGE_COUNT], rax
    mov eax, [rsp + SPACE_LOCAL_REQUEST + 24]
    mov [rsp + SPACE_LOCAL_OWNER], eax
    mov eax, [rsp + SPACE_LOCAL_REQUEST + 28]
    mov [rsp + SPACE_LOCAL_MAP_FLAGS], eax
    mov eax, [rsp + SPACE_LOCAL_MAP_FLAGS]
    test eax, ~PAGING_SPACE_MAP_MASK
    jnz .input_locked
    cmp qword [rsp + SPACE_LOCAL_PAGE_COUNT], 0
    je .input_locked
    cmp qword [rsp + SPACE_LOCAL_PAGE_COUNT], PAGING_SPACE_MAX_PAGES_PER_MAP
    ja .capacity
    cmp dword [rsp + SPACE_LOCAL_OWNER], 0
    je .input_locked
    mov rax, [rsp + SPACE_LOCAL_VA]
    test rax, 0xFFF
    jnz .input_locked
    mov rdx, [rsp + SPACE_LOCAL_PA]
    test rdx, 0xFFF
    jnz .input_locked
    mov rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    shl rax, 12
    add rax, [rsp + SPACE_LOCAL_VA]
    jc .overflow
    mov [rsp + SPACE_LOCAL_VA_END], rax
    mov rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    shl rax, 12
    add rax, [rsp + SPACE_LOCAL_PA]
    jc .overflow
    mov [rsp + SPACE_LOCAL_PA_END], rax
    mov rdi, [rsp + SPACE_LOCAL_VA]
    mov rsi, [rsp + SPACE_LOCAL_PAGE_COUNT]
    shl rsi, 12
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov edx, [rax + PAGING_INFO.virtual_address_bits]
    call paging_space_canonical_range
    test eax, eax
    jz .input_locked
    mov rax, [rsp + SPACE_LOCAL_PA_END]
    dec rax
    mov rcx, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    shr rax, cl
    jnz .overflow

    ; The lifecycle ledger is a second enforcement boundary: even a custom
    ; mapper that bypasses paging_plan_map_4k cannot ledger a guard-page leaf.
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdi, [rdi + PAGING_INFO.root_physical]
    mov rsi, [rsp + SPACE_LOCAL_VA]
    mov rdx, [rsp + SPACE_LOCAL_PAGE_COUNT]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_guard_check_range
    test eax, eax
    jnz .guard_reserved

    ; The lifecycle ledger independently excludes the full sparse aperture,
    ; including slots intentionally left unmapped.
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdi, [rdi + PAGING_INFO.root_physical]
    mov rsi, [rsp + SPACE_LOCAL_VA]
    mov rdx, [rsp + SPACE_LOCAL_PAGE_COUNT]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_aperture_check_range
    test eax, eax
    jnz .guard_reserved

    ; Validate and find the insertion point in the sorted virtual ledger.
    mov qword [rsp + SPACE_LOCAL_INSERT], -1
    mov qword [rsp + SPACE_LOCAL_PREV_END], 0
    xor ecx, ecx
.scan_existing:
    cmp rcx, [rsp + SPACE_LOCAL_COUNT]
    jae .scan_existing_done
    mov eax, ecx
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    mov r9, [rdi + PAGING_SPACE_MAPPING.page_count]
    mov rax, r9
    shl rax, 12
    add rax, r8
    jc .ledger_error
    cmp r8, [rsp + SPACE_LOCAL_PREV_END]
    jb .ledger_error
    mov [rsp + SPACE_LOCAL_PREV_END], rax
    cmp rax, [rsp + SPACE_LOCAL_VA]
    jbe .existing_next
    cmp r8, [rsp + SPACE_LOCAL_VA_END]
    jae .record_insert_candidate
    jmp .mapping_conflict
.record_insert_candidate:
    cmp qword [rsp + SPACE_LOCAL_INSERT], -1
    jne .existing_next
    mov [rsp + SPACE_LOCAL_INSERT], rcx
.existing_next:
    inc rcx
    jmp .scan_existing
.scan_existing_done:
    cmp qword [rsp + SPACE_LOCAL_INSERT], -1
    jne .insert_index_ready
    mov rax, [rsp + SPACE_LOCAL_COUNT]
    mov [rsp + SPACE_LOCAL_INSERT], rax
.insert_index_ready:
    cmp qword [r12 + PAGING_SPACE_INFO.generation], -1
    je .overflow

    ; Verify every physical page and every target-root 4-KiB translation.
    mov rax, [rsp + SPACE_LOCAL_VA]
    mov [rsp + SPACE_LOCAL_VA], rax
    mov rax, [rsp + SPACE_LOCAL_PA]
    mov [rsp + SPACE_LOCAL_PA], rax
    mov qword [rsp + SPACE_LOCAL_LOOP], 0
.verify_pages:
    mov rax, [rsp + SPACE_LOCAL_LOOP]
    cmp rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    jae .verified_all
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_validator]
    mov [rel address_space_ledger_validator_seen], rax
    mov rdi, [rsp + SPACE_LOCAL_PA]
    mov [rel address_space_ledger_pa_seen], rdi
    mov esi, [rsp + SPACE_LOCAL_OWNER]
    mov [rel address_space_ledger_owner_seen], esi
    mov edx, [rsp + SPACE_LOCAL_MAP_FLAGS]
    mov [rel address_space_ledger_flags_seen], edx
    mov rcx, [r13 + PAGING_SPACE_CONTEXT.target_cookie]
    mov [rel address_space_ledger_cookie_seen], rcx
    call rax
    mov [rel address_space_ledger_return_seen], eax
    cmp eax, 1
    jne .owner_error
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [rsp + SPACE_LOCAL_VA]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + SPACE_LOCAL_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .mapping_error
    cmp qword [rsp + SPACE_LOCAL_WALK + PAGING_RESULT.page_size], 4096
    jne .mapping_error
    test qword [rsp + SPACE_LOCAL_WALK + PAGING_RESULT.leaf_entry], (1 << 8)
    jnz .mapping_error
    mov rax, [rsp + SPACE_LOCAL_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + SPACE_LOCAL_PA]
    jne .mapping_error
    mov eax, [rsp + SPACE_LOCAL_WALK + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .mapping_error
    test dword [rsp + SPACE_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_WRITE
    jz .verify_ro
    test eax, PAGING_RESULT_WRITABLE
    jz .mapping_error
    jmp .verify_user
.verify_ro:
    test eax, PAGING_RESULT_WRITABLE
    jnz .mapping_error
.verify_user:
    test dword [rsp + SPACE_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_USER
    jz .verify_supervisor
    test eax, PAGING_RESULT_USER
    jz .mapping_error
    jmp .verify_nx
.verify_supervisor:
    test eax, PAGING_RESULT_USER
    jnz .mapping_error
.verify_nx:
    test dword [rsp + SPACE_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_NX
    jz .verify_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .mapping_error
    jmp .verify_advance
.verify_exec:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .mapping_error
.verify_advance:
    add qword [rsp + SPACE_LOCAL_VA], 4096
    add qword [rsp + SPACE_LOCAL_PA], 4096
    inc qword [rsp + SPACE_LOCAL_LOOP]
    jmp .verify_pages
.verified_all:
    ; Callbacks may have changed the active context or address-space metadata.
    ; Revalidate while holding the shared lock immediately before mutation.
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .sealed
    ; Shift the sorted tail backward, then install one fully verified record.
    mov eax, [rsp + SPACE_LOCAL_COUNT]
    sub eax, [rsp + SPACE_LOCAL_INSERT]
    jz .insert_done_shift
    imul ecx, eax, PAGING_SPACE_MAPPING_size / 8
    mov rax, [rsp + SPACE_LOCAL_INSERT]
    imul rax, PAGING_SPACE_MAPPING_size
    lea rsi, [r15 + rax]
    mov rdi, rsi
    mov eax, ecx
    shl rax, 3
    add rsi, rax
    sub rsi, 8
    add rdi, rax
    add rdi, PAGING_SPACE_MAPPING_size
    sub rdi, 8
    std
    rep movsq
    cld
.insert_done_shift:
    mov rax, [rsp + SPACE_LOCAL_INSERT]
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdi, [r15 + rax]
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 0]
    mov [rdi + PAGING_SPACE_MAPPING.virtual_base], rax
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 8]
    mov [rdi + PAGING_SPACE_MAPPING.physical_base], rax
    mov rax, [rsp + SPACE_LOCAL_REQUEST + 16]
    mov [rdi + PAGING_SPACE_MAPPING.page_count], rax
    mov eax, [rsp + SPACE_LOCAL_REQUEST + 24]
    mov [rdi + PAGING_SPACE_MAPPING.owner_id], eax
    mov eax, [rsp + SPACE_LOCAL_REQUEST + 28]
    mov [rdi + PAGING_SPACE_MAPPING.map_flags], eax
    mov dword [rdi + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    mov dword [rdi + PAGING_SPACE_MAPPING.reserved], 0
    inc dword [r12 + PAGING_SPACE_INFO.mapping_count]
    inc qword [r12 + PAGING_SPACE_INFO.generation]
    mov dword [r12 + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    xor eax, eax
    jmp .unlock
.guard_reserved:
    mov eax, PAGING_SPACE_ERROR_GUARD
    jmp .fail_code
.mapping_conflict:
    mov eax, PAGING_SPACE_ERROR_MAPPING
    jmp .fail_code
.owner_error:
    mov eax, PAGING_SPACE_ERROR_OWNER
    jmp .fail_code
.mapping_error:
    mov eax, PAGING_SPACE_ERROR_MAPPING
    jmp .fail_code
.ledger_error:
    mov eax, PAGING_SPACE_ERROR_LEDGER
    jmp .fail_code
.capacity:
    mov eax, PAGING_SPACE_ERROR_CAPACITY
    jmp .fail_code
.overflow:
    mov eax, PAGING_SPACE_ERROR_OVERFLOW
    jmp .fail_code
.input_locked:
    mov eax, PAGING_SPACE_ERROR_INPUT
    jmp .fail_code
.sealed:
    test dword [r12 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_RETIRING
    jz .sealed_error
    mov eax, PAGING_SPACE_ERROR_RETIRING
    jmp .fail_code
.sealed_error:
    mov eax, PAGING_SPACE_ERROR_SEALED
    jmp .fail_code
.if_enabled:
    mov eax, PAGING_SPACE_ERROR_IF_ENABLED
    jmp .unlock
.locked:
    mov eax, PAGING_SPACE_ERROR_LOCKED
    jmp .unlock
.fail_code:
    mov [rsp + SPACE_LOCAL_ERROR], eax
    cmp qword [rsp + SPACE_LOCAL_LOCK], 0
    je .unlock
    mov [r12 + PAGING_SPACE_INFO.last_error], eax
.unlock:
    mov rbx, [rsp + SPACE_LOCAL_LOCK]
    test rbx, rbx
    jz .return
    call paging_global_lock_release
.return:
    add rsp, SPACE_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.input:
    mov eax, PAGING_SPACE_ERROR_INPUT
    ret

; Remove a ledger record only after the caller has cleared its PTEs. Every
; page is re-walked and must return NOT_PRESENT before metadata is changed.
; This API does not itself unmap or reclaim a table page.
paging_space_unregister_unmapped:
    test rdi, rdi
    jz .input
    test rsi, rsi
    jz .input
    test rdx, rdx
    jz .input
    test rdi, 7
    jnz .input
    test rsi, 7
    jnz .input
    test rdx, 7
    jnz .input
    mov rax, rdx
    add rax, PAGING_SPACE_MAP_REQUEST_size
    jc .input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, SPACE_LOCAL_FRAME
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword [rsp + SPACE_LOCAL_LOCK], 0
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed
    pushfq
    pop rax
    test rax, 0x200
    jnz .if_enabled
    mov rbx, [r13 + PAGING_SPACE_CONTEXT.serialization_lock]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked
    mov [rsp + SPACE_LOCAL_LOCK], rbx
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .fail_code
    mov r15, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    mov [rsp + SPACE_LOCAL_COUNT], rax
    ; Request must exactly identify one whole ledger extent.
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.virtual_base]
    mov [rsp + SPACE_LOCAL_VA], rax
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.physical_base]
    mov [rsp + SPACE_LOCAL_PA], rax
    mov rax, [r14 + PAGING_SPACE_MAP_REQUEST.page_count]
    mov [rsp + SPACE_LOCAL_PAGE_COUNT], rax
    mov eax, [r14 + PAGING_SPACE_MAP_REQUEST.owner_id]
    mov [rsp + SPACE_LOCAL_OWNER], eax
    mov eax, [r14 + PAGING_SPACE_MAP_REQUEST.map_flags]
    mov [rsp + SPACE_LOCAL_MAP_FLAGS], eax
    mov qword [rsp + SPACE_LOCAL_INSERT], -1
    xor ecx, ecx
.find_record:
    cmp rcx, [rsp + SPACE_LOCAL_COUNT]
    jae .not_found
    mov eax, ecx
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdi, [r15 + rax]
    mov rax, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    cmp rax, [rsp + SPACE_LOCAL_VA]
    jne .find_next
    mov rax, [rdi + PAGING_SPACE_MAPPING.physical_base]
    cmp rax, [rsp + SPACE_LOCAL_PA]
    jne .find_next
    mov rax, [rdi + PAGING_SPACE_MAPPING.page_count]
    cmp rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    jne .find_next
    mov eax, [rdi + PAGING_SPACE_MAPPING.owner_id]
    cmp eax, [rsp + SPACE_LOCAL_OWNER]
    jne .find_next
    mov eax, [rdi + PAGING_SPACE_MAPPING.map_flags]
    cmp eax, [rsp + SPACE_LOCAL_MAP_FLAGS]
    jne .find_next
    mov [rsp + SPACE_LOCAL_INSERT], rcx
    jmp .found_record
.find_next:
    inc rcx
    jmp .find_record
.not_found:
    mov eax, PAGING_SPACE_ERROR_MAPPING
    jmp .fail_code
.found_record:
    mov rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    test rax, rax
    jz .input_locked
    cmp rax, PAGING_SPACE_MAX_PAGES_PER_MAP
    ja .input_locked
    mov rax, [rsp + SPACE_LOCAL_VA]
    test rax, 0xFFF
    jnz .input_locked
    mov rax, [rsp + SPACE_LOCAL_PA]
    test rax, 0xFFF
    jnz .input_locked
    mov qword [rsp + SPACE_LOCAL_LOOP], 0
    mov rax, [rsp + SPACE_LOCAL_VA]
    mov [rsp + SPACE_LOCAL_VA_END], rax
    mov rax, [rsp + SPACE_LOCAL_PA]
    mov [rsp + SPACE_LOCAL_PA_END], rax
.verify_absent:
    mov rax, [rsp + SPACE_LOCAL_LOOP]
    cmp rax, [rsp + SPACE_LOCAL_PAGE_COUNT]
    jae .all_absent
    ; The page must still be owned by the ledger owner until cleanup is complete.
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_validator]
    mov rdi, [rsp + SPACE_LOCAL_PA_END]
    mov esi, [rsp + SPACE_LOCAL_OWNER]
    mov edx, [rsp + SPACE_LOCAL_MAP_FLAGS]
    mov rcx, [r13 + PAGING_SPACE_CONTEXT.target_cookie]
    call rax
    cmp eax, 1
    jne .owner_error
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [rsp + SPACE_LOCAL_VA_END]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + SPACE_LOCAL_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .still_present
    add qword [rsp + SPACE_LOCAL_VA_END], 4096
    add qword [rsp + SPACE_LOCAL_PA_END], 4096
    inc qword [rsp + SPACE_LOCAL_LOOP]
    jmp .verify_absent
.all_absent:
    ; Ensure no callback changed the active root/context before forgetting the
    ; record. The shared lock serializes all address-space mapping operations.
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed
    cmp qword [r12 + PAGING_SPACE_INFO.generation], -1
    je .overflow
    ; Remove the exact row by shifting the tail forward over it.
    mov eax, [rsp + SPACE_LOCAL_COUNT]
    mov rcx, [rsp + SPACE_LOCAL_INSERT]
    inc rcx
    cmp rcx, rax
    jae .remove_done_shift
    sub rax, rcx                  ; number of records after removed row
    imul rcx, rax, PAGING_SPACE_MAPPING_size / 8
    mov rax, [rsp + SPACE_LOCAL_INSERT]
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdi, [r15 + rax]          ; destination is removed row
    add rax, PAGING_SPACE_MAPPING_size
    lea rsi, [r15 + rax]          ; source begins at next row
    cld
    rep movsq
.remove_done_shift:
    dec dword [r12 + PAGING_SPACE_INFO.mapping_count]
    inc qword [r12 + PAGING_SPACE_INFO.generation]
    mov dword [r12 + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    xor eax, eax
    jmp .unlock
.still_present:
    mov eax, PAGING_SPACE_ERROR_NOT_ABSENT
    jmp .fail_code
.owner_error:
    mov eax, PAGING_SPACE_ERROR_OWNER
    jmp .fail_code
.overflow:
    mov eax, PAGING_SPACE_ERROR_OVERFLOW
    jmp .fail_code
.input_locked:
    mov eax, PAGING_SPACE_ERROR_INPUT
    jmp .fail_code
.sealed:
    mov eax, PAGING_SPACE_ERROR_SEALED
    jmp .fail_code
.if_enabled:
    mov eax, PAGING_SPACE_ERROR_IF_ENABLED
    jmp .unlock
.locked:
    mov eax, PAGING_SPACE_ERROR_LOCKED
    jmp .unlock
.fail_code:
    mov [rsp + SPACE_LOCAL_ERROR], eax
    cmp qword [rsp + SPACE_LOCAL_LOCK], 0
    je .unlock
    mov [r12 + PAGING_SPACE_INFO.last_error], eax
.unlock:
    mov rbx, [rsp + SPACE_LOCAL_LOCK]
    test rbx, rbx
    jz .return
    call paging_global_lock_release
.return:
    add rsp, SPACE_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.input:
    mov eax, PAGING_SPACE_ERROR_INPUT
    ret

; Irreversibly seal this inactive PCID-0 root against further mapping changes.
; A future activation routine must flush PCID-0 translations before loading
; CR3 (bit 63 clear with PCIDE=1); this function does not flush or activate.
paging_space_seal_for_activation:
    test rdi, rdi
    jz .input
    test rsi, rsi
    jz .input
    test rdi, 7
    jnz .input
    test rsi, 7
    jnz .input
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 24
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov rdi, rbx
    mov rsi, rbp
    call paging_space_validate_pair
    test eax, eax
    jnz .done
    mov eax, [rbx + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .sealed
    cmp qword [rbx + PAGING_SPACE_INFO.generation], r12
    jne .stale
    pushfq
    pop rax
    test rax, 0x200
    jnz .if_enabled
    mov r13, [rbp + PAGING_SPACE_CONTEXT.serialization_lock]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked
    ; Recheck generation, root ownership, and live active-root snapshot while
    ; serialized. The owner callback must not acquire this same lock or alter
    ; architectural paging state; the live snapshot is checked again after it.
    cmp qword [rbx + PAGING_SPACE_INFO.generation], r12
    jne .unlock_stale
    mov rdi, rbx
    mov rsi, rbp
    call paging_space_validate_pair
    test eax, eax
    jnz .unlock_record
    mov rax, [rbp + PAGING_SPACE_CONTEXT.active_paging_info]
    mov rdi, rax
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .unlock_record
    mov rax, [rbp + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [rbx + PAGING_SPACE_INFO.root_physical]
    jne .unlock_context
    mov rax, [rbp + PAGING_SPACE_CONTEXT.active_paging_info]
    cmp rdx, [rax + PAGING_INFO.root_physical]
    je .unlock_context
    test dword [rbx + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .unlock_context
    mov rdi, rbx
    mov rsi, rbp
    call paging_space_validate_ledger
    test eax, eax
    jnz .unlock_record
    mov rax, [rbx + PAGING_SPACE_INFO.activation_generation]
    cmp rax, -1
    je .unlock_overflow
    inc rax
    mov [rbx + PAGING_SPACE_INFO.activation_generation], rax
    mov dword [rbx + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    mov dword [rbx + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    xor eax, eax
    jmp .unlock
.unlock_stale:
    mov eax, PAGING_SPACE_ERROR_STALE
    jmp .unlock_record
.unlock_context:
    mov eax, PAGING_SPACE_ERROR_CONTEXT
    jmp .unlock_record
.unlock_overflow:
    mov eax, PAGING_SPACE_ERROR_OVERFLOW
.unlock_record:
    mov [rbx + PAGING_SPACE_INFO.last_error], eax
.unlock:
    call paging_global_lock_release
    jmp .done
.sealed:
    mov eax, PAGING_SPACE_ERROR_SEALED
    jmp .done
.stale:
    mov eax, PAGING_SPACE_ERROR_STALE
    jmp .done
.if_enabled:
    mov eax, PAGING_SPACE_ERROR_IF_ENABLED
    jmp .done
.locked:
    mov eax, PAGING_SPACE_ERROR_LOCKED
    jmp .done
.record:
    mov [rbx + PAGING_SPACE_INFO.last_error], eax
.done:
    add rsp, 24
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.input:
    mov eax, PAGING_SPACE_ERROR_INPUT
    ret


; Virtual AP stack guard registry. Rows are mutated only under the shared
; page-table lock. State 2 is a fail-closed publication barrier for lockless
; planners: they reject the registry until a mutation publishes state 1 again.
SECTION .bss
align 16
paging_guard_registry_state:      resd 1 ; 0=empty, 1=valid, 2=mutation in progress
paging_guard_registry_count:      resd 1
paging_guard_registry_generation: resq 1
paging_guard_registry_rows:       resb (PAGING_GUARD_MAX_RANGES * PAGING_GUARD_RANGE_size)
SECTION .text

; RDI=base, RSI=nonzero byte length, EDX=48/57 canonical width.
; EAX=1 only when both endpoints are canonical and remain in one half.
paging_guard_canonical_range:
    push rbx
    push rcx
    push rdx
    push r8
    push r9
    push r10
    mov r10d, edx
    test rsi, rsi
    jz .canonical_bad
    cmp r10d, 48
    je .canonical_width_ok
    cmp r10d, 57
    jne .canonical_bad
.canonical_width_ok:
    mov rax, rsi
    dec rax
    add rax, rdi
    jc .canonical_bad
    mov r8, rax
    mov r9, rdi
    mov ecx, 64
    sub ecx, r10d
    mov rax, r9
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .canonical_bad
    mov rax, r8
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .canonical_bad
    shr r9, 63
    shr r8, 63
    cmp r9, r8
    jne .canonical_bad
    mov eax, 1
    jmp .canonical_done
.canonical_bad:
    xor eax, eax
.canonical_done:
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rbx
    ret

; EAX=1 for a structurally valid registry, zero for corruption/busy state.
; This helper preserves all callee-saved registers and does not take the lock.
paging_guard_registry_validate_internal:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov eax, [rel paging_guard_registry_state]
    test eax, eax
    jnz .registry_initialized
    cmp dword [rel paging_guard_registry_count], 0
    jne .registry_invalid
    cmp qword [rel paging_guard_registry_generation], 0
    jne .registry_invalid
    mov eax, 1
    jmp .registry_done
.registry_initialized:
    cmp eax, PAGING_GUARD_REGISTRY_VALID
    jne .registry_invalid
    mov ebx, [rel paging_guard_registry_count]
    cmp ebx, PAGING_GUARD_MAX_RANGES
    ja .registry_invalid
    cmp qword [rel paging_guard_registry_generation], 0
    je .registry_invalid
    xor r12d, r12d
.registry_row_loop:
    cmp r12d, ebx
    jae .registry_valid
    mov eax, r12d
    imul rax, PAGING_GUARD_RANGE_size
    lea r13, [rel paging_guard_registry_rows]
    add r13, rax
    mov rax, [r13 + PAGING_GUARD_RANGE.root_physical]
    test rax, rax
    jz .registry_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .registry_invalid
    mov rax, [r13 + PAGING_GUARD_RANGE.guard_virtual_base]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .registry_invalid
    mov rdx, [r13 + PAGING_GUARD_RANGE.stack_virtual_base]
    test rdx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .registry_invalid
    mov rcx, rax
    add rcx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .registry_invalid
    cmp rcx, rdx
    jne .registry_invalid
    mov rax, [r13 + PAGING_GUARD_RANGE.stack_page_count]
    test rax, rax
    jz .registry_invalid
    cmp rax, 16
    ja .registry_invalid
    inc rax
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdi, [r13 + PAGING_GUARD_RANGE.guard_virtual_base]
    mov rsi, rax
    mov edx, [r13 + PAGING_GUARD_RANGE.virtual_address_bits]
    call paging_guard_canonical_range
    test eax, eax
    jz .registry_invalid
    cmp qword [r13 + PAGING_GUARD_RANGE.launch_generation], 0
    je .registry_invalid
    cmp dword [r13 + PAGING_GUARD_RANGE.owner_id], PAGING_GUARD_OWNER_AP_STACK
    jne .registry_invalid
    mov eax, [r13 + PAGING_GUARD_RANGE.virtual_address_bits]
    cmp eax, 48
    je .registry_bits_valid
    cmp eax, 57
    jne .registry_invalid
.registry_bits_valid:
    cmp dword [r13 + PAGING_GUARD_RANGE.flags], PAGING_GUARD_RESERVATION_VALID
    jne .registry_invalid
    cmp dword [r13 + PAGING_GUARD_RANGE.reserved], 0
    jne .registry_invalid
    cmp dword [r13 + PAGING_GUARD_RANGE.reserved2], 0
    jne .registry_invalid

    ; Same-root guard+stack intervals must be pairwise disjoint.
    mov r14d, r12d
    inc r14d
.registry_pair_loop:
    cmp r14d, ebx
    jae .registry_next_row
    mov eax, r14d
    imul rax, PAGING_GUARD_RANGE_size
    lea r15, [rel paging_guard_registry_rows]
    add r15, rax
    mov rax, [r13 + PAGING_GUARD_RANGE.root_physical]
    cmp rax, [r15 + PAGING_GUARD_RANGE.root_physical]
    jne .registry_pair_next
    mov r8, [r13 + PAGING_GUARD_RANGE.guard_virtual_base]
    mov r9, [r13 + PAGING_GUARD_RANGE.stack_page_count]
    inc r9
    shl r9, PAGE_ALLOCATOR_PAGE_SHIFT
    add r9, r8
    jc .registry_invalid
    mov r10, [r15 + PAGING_GUARD_RANGE.guard_virtual_base]
    mov r11, [r15 + PAGING_GUARD_RANGE.stack_page_count]
    inc r11
    shl r11, PAGE_ALLOCATOR_PAGE_SHIFT
    add r11, r10
    jc .registry_invalid
    cmp r8, r11
    jae .registry_pair_next
    cmp r10, r9
    jb .registry_invalid
.registry_pair_next:
    inc r14d
    jmp .registry_pair_loop
.registry_next_row:
    inc r12d
    jmp .registry_row_loop
.registry_valid:
    mov eax, 1
    jmp .registry_done
.registry_invalid:
    xor eax, eax
.registry_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=root physical, RSI=page-aligned VA, RDX=nonzero byte span.
; Returns zero if clear, PAGING_ERROR_GUARD_RESERVED if blocked, or
; PAGING_ERROR_GUARD_REGISTRY if the reservation table is invalid/changing.
paging_guard_check_range:
    test rdi, rdi
    jz .check_registry_error
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .check_registry_error
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .check_registry_error
    test rdx, rdx
    jz .check_registry_error
    mov rax, rsi
    add rax, rdx
    jc .check_registry_error
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov rbp, rax
    call paging_guard_registry_validate_internal
    test eax, eax
    jz .check_corrupt
    cmp dword [rel paging_guard_registry_state], 0
    je .check_clear
    xor ebx, ebx
.check_loop:
    cmp ebx, [rel paging_guard_registry_count]
    jae .check_clear
    mov eax, ebx
    imul rax, PAGING_GUARD_RANGE_size
    lea rdx, [rel paging_guard_registry_rows]
    add rdx, rax
    cmp [rdx + PAGING_GUARD_RANGE.root_physical], r12
    jne .check_next
    mov rax, [rdx + PAGING_GUARD_RANGE.guard_virtual_base]
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .check_corrupt
    cmp [rdx + PAGING_GUARD_RANGE.guard_virtual_base], rbp
    jae .check_next
    cmp r13, rax
    jae .check_next
    mov eax, PAGING_ERROR_GUARD_RESERVED
    jmp .check_return
.check_next:
    inc ebx
    jmp .check_loop
.check_clear:
    xor eax, eax
    jmp .check_return
.check_corrupt:
    mov eax, PAGING_ERROR_GUARD_REGISTRY
.check_return:
    add rsp, 8
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.check_registry_error:
    mov eax, PAGING_ERROR_GUARD_REGISTRY
    ret

; RDI=PAGING_SPACE_INFO *, RSI=virtual base, RDX=byte length.
; EAX=1 only when no lifecycle-ledger row overlaps the complete interval.
; Caller has already structurally validated the ledger and serializes mutation.
paging_guard_ledger_range_absent:
    test rdi, rdi
    jz .ledger_range_bad
    test rdx, rdx
    jz .ledger_range_bad
    mov r8, rsi
    mov r9, rdx
    add r9, r8
    jc .ledger_range_bad
    mov r10d, [rdi + PAGING_SPACE_INFO.mapping_count]
    mov r11, [rdi + PAGING_SPACE_INFO.mappings_pointer]
    xor esi, esi
.ledger_range_loop:
    cmp esi, r10d
    jae .ledger_range_clear
    mov eax, esi
    imul rax, PAGING_SPACE_MAPPING_size
    add rax, r11
    mov rcx, [rax + PAGING_SPACE_MAPPING.virtual_base]
    mov rdx, [rax + PAGING_SPACE_MAPPING.page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rcx
    jc .ledger_range_bad
    cmp rcx, r9
    jae .ledger_range_next
    cmp r8, rdx
    jb .ledger_range_bad
.ledger_range_next:
    inc esi
    jmp .ledger_range_loop
.ledger_range_clear:
    mov eax, 1
    ret
.ledger_range_bad:
    xor eax, eax
    ret

; RDI=PAGING_SPACE_INFO *, RSI=PAGING_SPACE_CONTEXT *,
; RDX=PAGING_GUARD_RESERVATION *. Reserves one absent guard page and binds it
; to the immediately following AP stack extent. Exact re-registration is safe.
paging_guard_reserve:
    test rdi, rdi
    jz .reserve_invalid_nostack
    test rsi, rsi
    jz .reserve_invalid_nostack
    test rdx, rdx
    jz .reserve_invalid_nostack
    test rdi, 7
    jnz .reserve_invalid_nostack
    test rsi, 7
    jnz .reserve_invalid_nostack
    test rdx, 7
    jnz .reserve_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov dword [rsp + 0], 0       ; lock held
    mov dword [rsp + 4], PAGING_GUARD_STATUS_INVALID
    mov qword [rsp + 8], 0      ; exact existing row
    mov qword [rsp + 16], 0     ; scan index
    mov qword [rsp + 24], 0     ; new interval end
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    test rax, rax
    jz .reserve_return
    cmp rax, 16
    ja .reserve_return
    cmp dword [r14 + PAGING_GUARD_RESERVATION.owner_id], PAGING_GUARD_OWNER_AP_STACK
    jne .reserve_return
    cmp dword [r14 + PAGING_GUARD_RESERVATION.flags], PAGING_GUARD_RESERVATION_VALID
    jne .reserve_return
    cmp dword [r14 + PAGING_GUARD_RESERVATION.reserved], 0
    jne .reserve_return
    cmp dword [r14 + PAGING_GUARD_RESERVATION.reserved2], 0
    jne .reserve_return
    cmp qword [r14 + PAGING_GUARD_RESERVATION.launch_generation], 0
    je .reserve_return
    mov rbx, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    test rbx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .reserve_return
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .reserve_return
    cmp rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    jne .reserve_return
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .reserve_return
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rax
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rbx
    jc .reserve_return
    mov [rsp + 24], rax
    mov rdi, rbx
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rsi
    shl rsi, PAGE_ALLOCATOR_PAGE_SHIFT
    mov edx, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    call paging_guard_canonical_range
    test eax, eax
    jz .reserve_return

    mov r15, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r15, r15
    jz .reserve_return
    test r15, 7
    jnz .reserve_return
    cmp dword [r15 + PAGING_INFO.flags], 0
    je .reserve_return
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .reserve_return
    mov eax, [r15 + PAGING_INFO.virtual_address_bits]
    cmp eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    jne .reserve_return
    mov rax, [r15 + PAGING_INFO.root_physical]
    test rax, rax
    jz .reserve_return
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .reserve_return
    mov eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    cmp eax, 48
    je .reserve_width_valid
    cmp eax, 57
    jne .reserve_return
.reserve_width_valid:
    ; AP stack reservations must not claim any part of a sparse aperture.
    mov rdi, [r15 + PAGING_INFO.root_physical]
    mov rsi, rbx
    mov rdx, [rsp + 24]
    sub rdx, rbx
    call paging_aperture_check_range
    test eax, eax
    jnz .reserve_conflict
    pushfq
    pop rax
    test rax, 0x200
    jnz .reserve_lock_error
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .reserve_state
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .reserve_state
    call paging_global_lock_try_acquire
    test eax, eax
    jz .reserve_lock_error
    mov dword [rsp + 0], 1

    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .reserve_state
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .reserve_state
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .reserve_ledger_error
    call paging_guard_registry_validate_internal
    test eax, eax
    jz .reserve_registry_error
    ; Recheck under the shared lock to close the read-side reservation race.
    mov rdi, [r15 + PAGING_INFO.root_physical]
    mov rsi, rbx
    mov rdx, [rsp + 24]
    sub rdx, rbx
    call paging_aperture_check_range
    test eax, eax
    jnz .reserve_conflict

.reserve_scan:
    mov rax, [rsp + 16]
    cmp eax, [rel paging_guard_registry_count]
    jae .reserve_scan_done
    imul rax, PAGING_GUARD_RANGE_size
    lea rbx, [rel paging_guard_registry_rows]
    add rbx, rax
    mov rax, [r15 + PAGING_INFO.root_physical]
    cmp rax, [rbx + PAGING_GUARD_RANGE.root_physical]
    jne .reserve_scan_next
    mov rax, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    cmp rax, [rbx + PAGING_GUARD_RANGE.guard_virtual_base]
    jne .reserve_overlap_test
    ; Same root+guard page must match all AP launch/extent identity fields.
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    cmp rax, [rbx + PAGING_GUARD_RANGE.stack_virtual_base]
    jne .reserve_conflict
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    cmp rax, [rbx + PAGING_GUARD_RANGE.stack_page_count]
    jne .reserve_conflict
    mov rax, [r14 + PAGING_GUARD_RESERVATION.launch_generation]
    cmp rax, [rbx + PAGING_GUARD_RANGE.launch_generation]
    jne .reserve_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.apic_id]
    cmp eax, [rbx + PAGING_GUARD_RANGE.apic_id]
    jne .reserve_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.owner_id]
    cmp eax, [rbx + PAGING_GUARD_RANGE.owner_id]
    jne .reserve_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    cmp eax, [rbx + PAGING_GUARD_RANGE.virtual_address_bits]
    jne .reserve_conflict
    mov qword [rsp + 8], 1
    jmp .reserve_scan_done
.reserve_overlap_test:
    ; Existing interval end is guard + (guard page + stack extent).
    mov rax, [rbx + PAGING_GUARD_RANGE.stack_page_count]
    inc rax
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rbx + PAGING_GUARD_RANGE.guard_virtual_base]
    jc .reserve_registry_error
    mov rdx, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    cmp rdx, rax
    jae .reserve_scan_next
    mov rdx, [rbx + PAGING_GUARD_RANGE.guard_virtual_base]
    cmp rdx, [rsp + 24]
    jb .reserve_conflict
.reserve_scan_next:
    inc qword [rsp + 16]
    jmp .reserve_scan
.reserve_scan_done:
    ; Existing ledger integrity plus this walk proves the reserved guard page
    ; itself is absent. A pre-existing translation is never adopted.
    mov rdi, r15
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + 48]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .reserve_mapped_error
    cmp qword [rsp + 8], 1
    je .reserve_success
    ; A new reservation cannot overlap even a stale ledger row, independently
    ; of the absent-PTE checks below.
    mov rdi, r12
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    mov rdx, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rdx
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_guard_ledger_range_absent
    test eax, eax
    jz .reserve_ledger_error
    ; A new reservation also requires every stack destination to be absent.
    mov qword [rsp + 32], 0
.reserve_stack_absent:
    mov rax, [rsp + 32]
    cmp rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    jae .reserve_insert
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    jc .reserve_registry_error
    mov rdi, r15
    mov rsi, rax
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + 48]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .reserve_mapped_error
    inc qword [rsp + 32]
    jmp .reserve_stack_absent
.reserve_insert:
    cmp dword [rel paging_guard_registry_count], PAGING_GUARD_MAX_RANGES
    jae .reserve_capacity
    cmp qword [rel paging_guard_registry_generation], -1
    je .reserve_generation
    mov dword [rel paging_guard_registry_state], 2
    mfence
    mov eax, [rel paging_guard_registry_count]
    imul rax, PAGING_GUARD_RANGE_size
    lea rbx, [rel paging_guard_registry_rows]
    add rbx, rax
    mov rax, [r15 + PAGING_INFO.root_physical]
    mov [rbx + PAGING_GUARD_RANGE.root_physical], rax
    mov rax, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    mov [rbx + PAGING_GUARD_RANGE.guard_virtual_base], rax
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    mov [rbx + PAGING_GUARD_RANGE.stack_virtual_base], rax
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    mov [rbx + PAGING_GUARD_RANGE.stack_page_count], rax
    mov rax, [r14 + PAGING_GUARD_RESERVATION.launch_generation]
    mov [rbx + PAGING_GUARD_RANGE.launch_generation], rax
    mov eax, [r14 + PAGING_GUARD_RESERVATION.apic_id]
    mov [rbx + PAGING_GUARD_RANGE.apic_id], eax
    mov eax, [r14 + PAGING_GUARD_RESERVATION.owner_id]
    mov [rbx + PAGING_GUARD_RANGE.owner_id], eax
    mov eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    mov [rbx + PAGING_GUARD_RANGE.virtual_address_bits], eax
    mov dword [rbx + PAGING_GUARD_RANGE.flags], PAGING_GUARD_RESERVATION_VALID
    mov dword [rbx + PAGING_GUARD_RANGE.reserved], 0
    mov dword [rbx + PAGING_GUARD_RANGE.reserved2], 0
    mfence
    inc dword [rel paging_guard_registry_count]
    inc qword [rel paging_guard_registry_generation]
    mov dword [rel paging_guard_registry_state], PAGING_GUARD_REGISTRY_VALID
.reserve_success:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_OK
    jmp .reserve_unlock
.reserve_state:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_STATE
    jmp .reserve_unlock
.reserve_lock_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_LOCK
    jmp .reserve_unlock
.reserve_ledger_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_LEDGER
    jmp .reserve_unlock
.reserve_registry_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_REGISTRY
    jmp .reserve_unlock
.reserve_mapped_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_MAPPED
    jmp .reserve_unlock
.reserve_capacity:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_CAPACITY
    jmp .reserve_unlock
.reserve_generation:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_GENERATION
    jmp .reserve_unlock
.reserve_conflict:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_CONFLICT
.reserve_unlock:
    cmp dword [rsp + 0], 0
    je .reserve_return
    call paging_global_lock_release
.reserve_return:
    mov eax, [rsp + 4]
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.reserve_invalid_nostack:
    mov eax, PAGING_GUARD_STATUS_INVALID
    ret

; Release is legal only after the guard and all associated stack PTEs are
; absent and the address-space mapping ledger validates under the same lock.
paging_guard_release:
    test rdi, rdi
    jz .release_invalid_nostack
    test rsi, rsi
    jz .release_invalid_nostack
    test rdx, rdx
    jz .release_invalid_nostack
    test rdi, 7
    jnz .release_invalid_nostack
    test rsi, 7
    jnz .release_invalid_nostack
    test rdx, 7
    jnz .release_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov dword [rsp + 0], 0
    mov dword [rsp + 4], PAGING_GUARD_STATUS_INVALID
    mov qword [rsp + 8], -1   ; exact row index
    mov qword [rsp + 16], 0   ; scan index
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    test rax, rax
    jz .release_unlock
    cmp rax, 16
    ja .release_unlock
    cmp dword [r14 + PAGING_GUARD_RESERVATION.owner_id], PAGING_GUARD_OWNER_AP_STACK
    jne .release_unlock
    cmp dword [r14 + PAGING_GUARD_RESERVATION.flags], PAGING_GUARD_RESERVATION_VALID
    jne .release_unlock
    cmp dword [r14 + PAGING_GUARD_RESERVATION.reserved], 0
    jne .release_unlock
    cmp dword [r14 + PAGING_GUARD_RESERVATION.reserved2], 0
    jne .release_unlock
    cmp qword [r14 + PAGING_GUARD_RESERVATION.launch_generation], 0
    je .release_unlock
    mov rax, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .release_unlock
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .release_unlock
    cmp rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    jne .release_unlock
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rax
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    jc .release_unlock
    mov rdi, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rsi
    shl rsi, PAGE_ALLOCATOR_PAGE_SHIFT
    mov edx, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    call paging_guard_canonical_range
    test eax, eax
    jz .release_unlock
    mov r15, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r15, r15
    jz .release_unlock
    test r15, 7
    jnz .release_unlock
    cmp dword [r15 + PAGING_INFO.virtual_address_bits], 48
    je .release_bits48
    cmp dword [r15 + PAGING_INFO.virtual_address_bits], 57
    jne .release_unlock
.release_bits48:
    mov eax, [r15 + PAGING_INFO.virtual_address_bits]
    cmp eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    jne .release_unlock
    pushfq
    pop rax
    test rax, 0x200
    jnz .release_lock_error
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .release_state
    call paging_global_lock_try_acquire
    test eax, eax
    jz .release_lock_error
    mov dword [rsp + 0], 1
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .release_state
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .release_state
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .release_ledger_error
    call paging_guard_registry_validate_internal
    test eax, eax
    jz .release_registry_error
.release_find:
    mov rax, [rsp + 16]
    cmp eax, [rel paging_guard_registry_count]
    jae .release_found
    imul rax, PAGING_GUARD_RANGE_size
    lea rbx, [rel paging_guard_registry_rows]
    add rbx, rax
    mov rax, [r15 + PAGING_INFO.root_physical]
    cmp rax, [rbx + PAGING_GUARD_RANGE.root_physical]
    jne .release_find_next
    mov rax, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    cmp rax, [rbx + PAGING_GUARD_RANGE.guard_virtual_base]
    jne .release_find_next
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    cmp rax, [rbx + PAGING_GUARD_RANGE.stack_virtual_base]
    jne .release_conflict
    mov rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    cmp rax, [rbx + PAGING_GUARD_RANGE.stack_page_count]
    jne .release_conflict
    mov rax, [r14 + PAGING_GUARD_RESERVATION.launch_generation]
    cmp rax, [rbx + PAGING_GUARD_RANGE.launch_generation]
    jne .release_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.apic_id]
    cmp eax, [rbx + PAGING_GUARD_RANGE.apic_id]
    jne .release_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.owner_id]
    cmp eax, [rbx + PAGING_GUARD_RANGE.owner_id]
    jne .release_conflict
    mov eax, [r14 + PAGING_GUARD_RESERVATION.virtual_address_bits]
    cmp eax, [rbx + PAGING_GUARD_RANGE.virtual_address_bits]
    jne .release_conflict
    mov rax, [rsp + 16]
    mov [rsp + 8], rax
    jmp .release_found
.release_find_next:
    inc qword [rsp + 16]
    jmp .release_find
.release_found:
    cmp qword [rsp + 8], -1
    je .release_conflict
    ; No guard or stack virtual interval may remain represented in the
    ; lifecycle ledger, even if a malformed rollback cleared its PTEs only.
    mov rdi, r12
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    mov rdx, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    inc rdx
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_guard_ledger_range_absent
    test eax, eax
    jz .release_ledger_error
    ; Guard PTE and every 4-KiB stack leaf must be absent.
    mov rdi, r15
    mov rsi, [r14 + PAGING_GUARD_RESERVATION.guard_virtual_base]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + 48]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .release_mapped
    mov qword [rsp + 24], 0
.release_stack_loop:
    mov rax, [rsp + 24]
    cmp rax, [r14 + PAGING_GUARD_RESERVATION.stack_page_count]
    jae .release_remove
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [r14 + PAGING_GUARD_RESERVATION.stack_virtual_base]
    jc .release_registry_error
    mov rdi, r15
    mov rsi, rax
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r13
    lea r8, [rsp + 48]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .release_mapped
    inc qword [rsp + 24]
    jmp .release_stack_loop
.release_remove:
    cmp qword [rel paging_guard_registry_generation], -1
    je .release_registry_error
    mov dword [rel paging_guard_registry_state], 2
    mfence
    mov eax, [rel paging_guard_registry_count]
    dec eax
    mov ecx, [rsp + 8]
    cmp ecx, eax
    je .release_no_copy
    imul rax, PAGING_GUARD_RANGE_size
    lea rsi, [rel paging_guard_registry_rows]
    add rsi, rax
    mov eax, [rsp + 8]
    imul rax, PAGING_GUARD_RANGE_size
    lea rdi, [rel paging_guard_registry_rows]
    add rdi, rax
    mov ecx, PAGING_GUARD_RANGE_size / 8
    cld
    rep movsq
.release_no_copy:
    dec dword [rel paging_guard_registry_count]
    inc qword [rel paging_guard_registry_generation]
    mov eax, [rel paging_guard_registry_count]
    imul rax, PAGING_GUARD_RANGE_size
    lea rdi, [rel paging_guard_registry_rows]
    add rdi, rax
    xor eax, eax
    mov ecx, PAGING_GUARD_RANGE_size / 8
    rep stosq
    mfence
    mov dword [rel paging_guard_registry_state], PAGING_GUARD_REGISTRY_VALID
    mov dword [rsp + 4], PAGING_GUARD_STATUS_OK
    jmp .release_unlock
.release_state:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_STATE
    jmp .release_unlock
.release_lock_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_LOCK
    jmp .release_unlock
.release_ledger_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_LEDGER
    jmp .release_unlock
.release_registry_error:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_REGISTRY
    jmp .release_unlock
.release_mapped:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_MAPPED
    jmp .release_unlock
.release_conflict:
    mov dword [rsp + 4], PAGING_GUARD_STATUS_CONFLICT
.release_unlock:
    cmp dword [rsp + 0], 0
    je .release_return
    call paging_global_lock_release
.release_return:
    mov eax, [rsp + 4]
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.release_invalid_nostack:
    mov eax, PAGING_GUARD_STATUS_INVALID
    ret

; Caller holds the global mutation lock and has already proved the root empty.
; This removes all policy rows for a permanently retiring/reclaimed root.
paging_guard_validate_registry:
    jmp paging_guard_registry_validate_internal

paging_guard_forget_root:
    test rdi, rdi
    jz .forget_bad
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .forget_bad
    push rdi                       ; align call and preserve root identity
    call paging_global_lock_is_owned
    pop rdi
    test eax, eax
    jz .forget_bad
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    call paging_guard_registry_validate_internal
    test eax, eax
    jz .forget_done_bad
    ; Count rows first so generation overflow cannot occur mid-compaction.
    xor r14d, r14d
    xor r13d, r13d
.forget_count_loop:
    cmp r13d, [rel paging_guard_registry_count]
    jae .forget_count_done
    mov eax, r13d
    imul rax, PAGING_GUARD_RANGE_size
    lea rbx, [rel paging_guard_registry_rows]
    add rbx, rax
    cmp [rbx + PAGING_GUARD_RANGE.root_physical], r12
    jne .forget_count_next
    inc r14d
.forget_count_next:
    inc r13d
    jmp .forget_count_loop
.forget_count_done:
    test r14d, r14d
    jz .forget_done_good
    mov rax, [rel paging_guard_registry_generation]
    mov rdx, -1
    sub rdx, r14
    cmp rax, rdx
    ja .forget_done_bad
    mov dword [rel paging_guard_registry_state], 2
    mfence
    xor r13d, r13d
.forget_remove_loop:
    cmp r13d, [rel paging_guard_registry_count]
    jae .forget_done_good_publish
    mov eax, r13d
    imul rax, PAGING_GUARD_RANGE_size
    lea rbx, [rel paging_guard_registry_rows]
    add rbx, rax
    cmp [rbx + PAGING_GUARD_RANGE.root_physical], r12
    jne .forget_remove_next
    mov eax, [rel paging_guard_registry_count]
    dec eax
    imul rax, PAGING_GUARD_RANGE_size
    lea r15, [rel paging_guard_registry_rows]
    add r15, rax
    cmp rbx, r15
    je .forget_no_copy
    mov rsi, r15
    mov rdi, rbx
    mov ecx, PAGING_GUARD_RANGE_size / 8
    cld
    rep movsq
.forget_no_copy:
    dec dword [rel paging_guard_registry_count]
    inc qword [rel paging_guard_registry_generation]
    mov eax, [rel paging_guard_registry_count]
    imul rax, PAGING_GUARD_RANGE_size
    lea rdi, [rel paging_guard_registry_rows]
    add rdi, rax
    xor eax, eax
    mov ecx, PAGING_GUARD_RANGE_size / 8
    rep stosq
    jmp .forget_remove_loop
.forget_remove_next:
    inc r13d
    jmp .forget_remove_loop
.forget_done_good_publish:
    mfence
    mov dword [rel paging_guard_registry_state], PAGING_GUARD_REGISTRY_VALID
.forget_done_good:
    mov eax, 1
    jmp .forget_done
.forget_done_bad:
    xor eax, eax
.forget_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.forget_bad:
    xor eax, eax
    ret


; ---------------------------------------------------------------------------
; Sparse firmware page-table aperture reservation registry.
; Publication/removal require IF=0 and the shared mutation lock. Readers are
; lock-free and fail closed while the registry is in its mutation state.
; ---------------------------------------------------------------------------

; EAX=1 only for a structurally valid registry.
; Common validator is callable from lockless readers: never dereference sidecar
; pointers or invoke callbacks here. Until the lock-held deep validator and its
; lifecycle call-site split exist, every live sidecar must remain all-zero.
paging_aperture_registry_validate_internal:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov eax, [rel paging_aperture_registry_state]
    test eax, eax
    jnz .apreg_initialized
    cmp dword [rel paging_aperture_registry_count], 0
    jne .apreg_invalid
    mov eax, 1
    jmp .apreg_done
.apreg_initialized:
    cmp eax, PAGING_APERTURE_REGISTRY_VALID
    jne .apreg_invalid
    mov ebx, [rel paging_aperture_registry_count]
    cmp ebx, PAGING_APERTURE_MAX_RESERVATIONS
    ja .apreg_invalid
    xor r12d, r12d
.apreg_row:
    cmp r12d, ebx
    jae .apreg_valid
    mov eax, r12d
    imul rax, PAGING_APERTURE_ROW_size
    lea r13, [rel paging_aperture_registry_rows]
    add r13, rax
    ; Until construction authority is wired, every live row must have an
    ; entirely zero sidecar. Nonzero metadata is never silently trusted.
    mov eax, r12d
    imul rax, PAGING_APERTURE_BUILD_SIDECAR_size
    lea r15, [rel paging_aperture_build_sidecars]
    add r15, rax
    mov r14d, PAGING_APERTURE_BUILD_SIDECAR_size / 8
.apreg_sidecar_zero:
    cmp qword [r15], 0
    jne .apreg_invalid
    add r15, 8
    dec r14d
    jnz .apreg_sidecar_zero
    mov rax, [r13 + PAGING_APERTURE_ROW.root_set_pointer]
    test rax, rax
    jz .apreg_invalid
    test rax, 7
    jnz .apreg_invalid
    mov rax, [r13 + PAGING_APERTURE_ROW.root_physical]
    test rax, rax
    jz .apreg_invalid
    test rax, 0xFFF
    jnz .apreg_invalid
    cmp qword [r13 + PAGING_APERTURE_ROW.root_generation], 0
    je .apreg_invalid
    mov rax, [r13 + PAGING_APERTURE_ROW.root_set_generation]
    test rax, rax
    jz .apreg_invalid
    cmp rax, [r13 + PAGING_APERTURE_ROW.manifest_generation]
    jne .apreg_invalid
    lea rax, [rel paging_alias_manifest_hash]
    cmp rax, [r13 + PAGING_APERTURE_ROW.manifest_hash]
    jne .apreg_invalid
    mov rax, [r13 + PAGING_APERTURE_ROW.virtual_base]
    test rax, (PAGING_APERTURE_SIZE - 1)
    jnz .apreg_invalid
    mov rdx, rax
    add rdx, PAGING_APERTURE_SIZE
    jc .apreg_invalid
    cmp rdx, [r13 + PAGING_APERTURE_ROW.virtual_end]
    jne .apreg_invalid
    mov eax, [r13 + PAGING_APERTURE_ROW.virtual_address_bits]
    cmp eax, 48
    je .apreg_canonical_width
    cmp eax, 57
    jne .apreg_invalid
.apreg_canonical_width:
    mov edx, eax
    mov rdi, [r13 + PAGING_APERTURE_ROW.virtual_base]
    mov esi, PAGING_APERTURE_SIZE
    call paging_guard_canonical_range
    test eax, eax
    jz .apreg_invalid
    mov rax, [r13 + PAGING_APERTURE_ROW.capability]
    test rax, rax
    jz .apreg_invalid
    cmp rax, [rel paging_aperture_token_counter]
    ja .apreg_invalid
    mov eax, [r13 + PAGING_APERTURE_ROW.manifest_count]
    test eax, eax
    jz .apreg_invalid
    cmp eax, PAGING_ALIAS_MANIFEST_MAX_TABLES
    ja .apreg_invalid
    mov eax, [r13 + PAGING_APERTURE_ROW.flags]
    cmp eax, PAGING_APERTURE_ROW_RESERVED
    je .apreg_row_state_valid
    cmp eax, PAGING_APERTURE_ROW_BUILDING
    je .apreg_row_state_valid
    cmp eax, PAGING_APERTURE_ROW_VERIFIED
    je .apreg_row_state_valid
    cmp eax, PAGING_APERTURE_ROW_FAILED
    jne .apreg_invalid
.apreg_row_state_valid:
    cmp dword [r13 + PAGING_APERTURE_ROW.reserved], 0
    jne .apreg_invalid
    ; A stale row still reserves its interval. Never allow same-root overlap.
    xor r14d, r14d
.apreg_prior:
    cmp r14d, r12d
    jae .apreg_next
    mov eax, r14d
    imul rax, PAGING_APERTURE_ROW_size
    lea r15, [rel paging_aperture_registry_rows]
    add r15, rax
    mov rax, [r15 + PAGING_APERTURE_ROW.capability]
    cmp rax, [r13 + PAGING_APERTURE_ROW.capability]
    je .apreg_invalid
    mov rax, [r15 + PAGING_APERTURE_ROW.root_physical]
    cmp rax, [r13 + PAGING_APERTURE_ROW.root_physical]
    jne .apreg_prior_next
    mov rax, [r13 + PAGING_APERTURE_ROW.virtual_base]
    cmp rax, [r15 + PAGING_APERTURE_ROW.virtual_end]
    jae .apreg_prior_next
    mov rax, [r15 + PAGING_APERTURE_ROW.virtual_base]
    cmp rax, [r13 + PAGING_APERTURE_ROW.virtual_end]
    jb .apreg_invalid
.apreg_prior_next:
    inc r14d
    jmp .apreg_prior
.apreg_next:
    inc r12d
    jmp .apreg_row
.apreg_valid:
    mov eax, 1
    jmp .apreg_done
.apreg_invalid:
    xor eax, eax
.apreg_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=root PA, RSI=VA, RDX=nonzero byte length. EAX=0 only when clear.
paging_aperture_check_range:
    test rdi, rdi
    jz .apcheck_bad
    test rdi, 0xFFF
    jnz .apcheck_bad
    test rdx, rdx
    jz .apcheck_bad
    mov rax, rsi
    add rax, rdx
    jc .apcheck_bad
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rax
    mov eax, [rel paging_aperture_registry_state]
    test eax, eax
    jnz .apcheck_initialized
    cmp dword [rel paging_aperture_registry_count], 0
    jne .apcheck_registry_error
    xor eax, eax
    jmp .apcheck_done
.apcheck_initialized:
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apcheck_registry_error
    xor ecx, ecx
.apcheck_loop:
    cmp ecx, [rel paging_aperture_registry_count]
    jae .apcheck_clear
    mov eax, ecx
    imul rax, PAGING_APERTURE_ROW_size
    lea rdx, [rel paging_aperture_registry_rows]
    add rdx, rax
    cmp [rdx + PAGING_APERTURE_ROW.root_physical], rbx
    jne .apcheck_next
    mov rax, [rdx + PAGING_APERTURE_ROW.virtual_base]
    cmp r13, rax
    jbe .apcheck_next
    mov rax, [rdx + PAGING_APERTURE_ROW.virtual_end]
    cmp r12, rax
    jae .apcheck_next
    mov eax, PAGING_APERTURE_ERROR_RESERVED
    jmp .apcheck_done
.apcheck_next:
    inc ecx
    jmp .apcheck_loop
.apcheck_clear:
    xor eax, eax
    jmp .apcheck_done
.apcheck_registry_error:
    mov eax, PAGING_APERTURE_ERROR_REGISTRY
.apcheck_done:
    pop r13
    pop r12
    pop rbx
    ret
.apcheck_bad:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    ret

; RDI=root set, RSI=space info, RDX=space context, RCX=aperture base.
; Returns EAX=status, RDX=opaque token on success.
paging_aperture_reserve:
    test rdi, rdi
    jz .apreserve_input_nostack
    test rsi, rsi
    jz .apreserve_input_nostack
    test rdx, rdx
    jz .apreserve_input_nostack
    test rdi, 7
    jnz .apreserve_input_nostack
    test rsi, 7
    jnz .apreserve_input_nostack
    test rdx, 7
    jnz .apreserve_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    mov qword [rsp], 0
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_CONTEXT
    test r13, (PAGING_APERTURE_SIZE - 1)
    jnz .apreserve_range
    pushfq
    pop rax
    test rax, 0x200
    jnz .apreserve_if
    call paging_global_lock_try_acquire
    test eax, eax
    jz .apreserve_locked
    mov qword [rsp], 1
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apreserve_rootset
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .apreserve_context
    mov eax, [rbp + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_SEALED
    jz .apreserve_context
    test eax, (PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .apreserve_context
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_ledger
    test eax, eax
    jnz .apreserve_context
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apreserve_rootset
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    mov [rsp + 56], rax
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apreserve_manifest
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .apreserve_manifest
    mov [rsp + 64], rdx
    mov eax, [rel paging_alias_manifest_count]
    test eax, eax
    jz .apreserve_manifest
    cmp eax, PAGING_ALIAS_MANIFEST_MAX_TABLES
    ja .apreserve_manifest
    mov [rsp + 72], rax
    mov rax, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov [rsp + 40], rax
    mov rax, [rbp + PAGING_SPACE_INFO.root_physical]
    mov [rsp + 32], rax
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    mov [rsp + 48], rax
    ; The candidate must be an inactive descriptor in the sealed root set.
    mov r14d, [rbx + PAGING_ROOT_SET_INFO.count]
    mov r15, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    xor ecx, ecx
.apreserve_root_loop:
    cmp ecx, r14d
    jae .apreserve_rootset
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea rdx, [r15 + rax]
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [rsp + 40]
    jne .apreserve_root_next
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apreserve_rootset
    jmp .apreserve_root_found
.apreserve_root_next:
    inc ecx
    jmp .apreserve_root_loop
.apreserve_root_found:
    mov rdi, [rsp + 32]
    mov rsi, r13
    mov edx, PAGING_APERTURE_SIZE
    mov rax, [rsp + 40]
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    call paging_guard_canonical_range
    test eax, eax
    jz .apreserve_range
    mov rdi, [rsp + 32]
    mov rsi, r13
    mov edx, PAGING_APERTURE_SIZE
    call paging_guard_check_range
    test eax, eax
    jnz .apreserve_reserved
    mov rdi, [rsp + 32]
    mov rsi, r13
    mov edx, PAGING_APERTURE_SIZE
    call paging_aperture_check_range
    test eax, eax
    jnz .apreserve_reserved
    ; Existing ledger rows may not intersect even the sparse holes.
    mov r15, [rbp + PAGING_SPACE_INFO.mappings_pointer]
    mov r14d, [rbp + PAGING_SPACE_INFO.mapping_count]
    xor ecx, ecx
.apreserve_ledger_loop:
    cmp ecx, r14d
    jae .apreserve_ledger_done
    mov eax, ecx
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdx, [r15 + rax]
    mov rdi, r13
    mov esi, PAGING_APERTURE_SIZE
    mov rcx, [rdx + PAGING_SPACE_MAPPING.virtual_base]
    mov rax, [rdx + PAGING_SPACE_MAPPING.page_count]
    shl rax, 12
    mov rdx, rax
    call paging_space_ranges_disjoint
    test eax, eax
    jz .apreserve_reserved
    inc ecx
    jmp .apreserve_ledger_loop
.apreserve_ledger_done:
    ; All 65,536 slots, including holes, must be absent before publication.
    mov qword [rsp + 80], 0
.apreserve_walk_loop:
    mov rax, [rsp + 80]
    cmp rax, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jae .apreserve_walk_done
    shl rax, 12
    add rax, r13
    mov rdi, [rsp + 40]
    mov rsi, rax
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r12
    lea r8, [rsp + 88]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .apreserve_mapped
    inc qword [rsp + 80]
    jmp .apreserve_walk_loop
.apreserve_walk_done:
    ; Revalidate the sealed identities after all read-only walks.
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apreserve_rootset
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [rsp + 56]
    jne .apreserve_stale
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .apreserve_stale
    mov eax, [rel paging_aperture_registry_count]
    cmp eax, PAGING_APERTURE_MAX_RESERVATIONS
    jae .apreserve_capacity
    ; A reusable row slot must never inherit stale construction authority.
    imul rax, PAGING_APERTURE_BUILD_SIDECAR_size
    lea r15, [rel paging_aperture_build_sidecars]
    add r15, rax
    mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8
.apreserve_sidecar_zero:
    cmp qword [r15], 0
    jne .apreserve_registry
    add r15, 8
    dec ecx
    jnz .apreserve_sidecar_zero
    mov rax, [rel paging_aperture_token_counter]
    cmp rax, -1
    je .apreserve_capacity
    inc rax
    test rax, rax
    jz .apreserve_capacity
    mov [rel paging_aperture_token_counter], rax
    mov [rsp + 112], rax
    mov dword [rel paging_aperture_registry_state], 2
    mfence
    mov ecx, [rel paging_aperture_registry_count]
    imul rcx, PAGING_APERTURE_ROW_size
    lea r15, [rel paging_aperture_registry_rows]
    add r15, rcx
    mov rax, [rsp + 32]
    mov [r15 + PAGING_APERTURE_ROW.root_physical], rax
    mov rax, [rsp + 48]
    mov [r15 + PAGING_APERTURE_ROW.root_generation], rax
    mov rax, [rsp + 56]
    mov [r15 + PAGING_APERTURE_ROW.root_set_generation], rax
    mov [r15 + PAGING_APERTURE_ROW.manifest_generation], rax
    mov rax, [rsp + 64]
    mov [r15 + PAGING_APERTURE_ROW.manifest_fingerprint], rax
    lea rax, [rel paging_alias_manifest_hash]
    mov [r15 + PAGING_APERTURE_ROW.manifest_hash], rax
    mov [r15 + PAGING_APERTURE_ROW.virtual_base], r13
    mov rax, r13
    add rax, PAGING_APERTURE_SIZE
    mov [r15 + PAGING_APERTURE_ROW.virtual_end], rax
    mov rax, [rsp + 112]
    mov [r15 + PAGING_APERTURE_ROW.capability], rax
    mov eax, [rsp + 72]
    mov [r15 + PAGING_APERTURE_ROW.manifest_count], eax
    mov rax, [rsp + 40]
    mov eax, [rax + PAGING_INFO.virtual_address_bits]
    mov [r15 + PAGING_APERTURE_ROW.virtual_address_bits], eax
    mov [r15 + PAGING_APERTURE_ROW.root_set_pointer], rbx
    mov dword [r15 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_RESERVED
    mov dword [r15 + PAGING_APERTURE_ROW.reserved], 0
    inc dword [rel paging_aperture_registry_count]
    mfence
    mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID
    xor eax, eax
    mov rdx, [rsp + 112]
    jmp .apreserve_done
.apreserve_mapped:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_MAPPED
    jmp .apreserve_fail
.apreserve_reserved:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_RESERVED
    jmp .apreserve_fail
.apreserve_rootset:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_ROOT_SET
    jmp .apreserve_fail
.apreserve_manifest:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_MANIFEST
    jmp .apreserve_fail
.apreserve_range:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_RANGE
    jmp .apreserve_fail
.apreserve_capacity:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_CAPACITY
    jmp .apreserve_fail
.apreserve_stale:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_STALE
    jmp .apreserve_fail
.apreserve_context:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_CONTEXT
    jmp .apreserve_fail
.apreserve_registry:
    mov dword [rsp + 112], PAGING_APERTURE_ERROR_REGISTRY
.apreserve_fail:
    mov eax, [rsp + 112]
    xor edx, edx
    jmp .apreserve_done
.apreserve_if:
    mov eax, PAGING_APERTURE_ERROR_IF_ENABLED
    xor edx, edx
    jmp .apreserve_done
.apreserve_locked:
    mov eax, PAGING_APERTURE_ERROR_LOCKED
    xor edx, edx
.apreserve_done:
    cmp qword [rsp], 0
    je .apreserve_unlock_done
    call paging_global_lock_release
.apreserve_unlock_done:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.apreserve_input_nostack:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    xor edx, edx
    ret

; RDI=root set, RSI=space info, RDX=space context, RCX=exact capability.
; Release is allowed only for an inactive root whose complete aperture is empty.
paging_aperture_release:
    test rdi, rdi
    jz .aprelease_input_nostack
    test rsi, rsi
    jz .aprelease_input_nostack
    test rdx, rdx
    jz .aprelease_input_nostack
    test rcx, rcx
    jz .aprelease_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov qword [rsp], 0
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    pushfq
    pop rax
    test rax, 0x200
    jnz .aprelease_if
    call paging_global_lock_try_acquire
    test eax, eax
    jz .aprelease_locked
    mov qword [rsp], 1
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .aprelease_rootset
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .aprelease_context
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_ledger
    test eax, eax
    jnz .aprelease_context
    ; The root must still be an inactive member of the validated root set.
    mov rax, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov [rsp + 72], rax
    mov r14d, [rbx + PAGING_ROOT_SET_INFO.count]
    mov r15, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    xor ecx, ecx
.aprelease_root_loop:
    cmp ecx, r14d
    jae .aprelease_rootset
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea rdx, [r15 + rax]
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [rsp + 72]
    jne .aprelease_root_next
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .aprelease_rootset
    jmp .aprelease_root_found
.aprelease_root_next:
    inc ecx
    jmp .aprelease_root_loop
.aprelease_root_found:
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .aprelease_registry
    mov r14d, [rel paging_aperture_registry_count]
    xor r15d, r15d
.aprelease_find:
    cmp r15d, r14d
    jae .aprelease_stale
    mov eax, r15d
    imul rax, PAGING_APERTURE_ROW_size
    lea rdx, [rel paging_aperture_registry_rows]
    add rdx, rax
    mov rax, [rbp + PAGING_SPACE_INFO.root_physical]
    cmp [rdx + PAGING_APERTURE_ROW.root_physical], rax
    jne .aprelease_next
    cmp [rdx + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .aprelease_next
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    cmp [rdx + PAGING_APERTURE_ROW.root_generation], rax
    jne .aprelease_next
    cmp [rdx + PAGING_APERTURE_ROW.capability], r13
    je .aprelease_found
.aprelease_next:
    inc r15d
    jmp .aprelease_find
.aprelease_found:
    mov [rsp + 80], r15d
    mov [rsp + 8], rdx
    mov rax, [rdx + PAGING_APERTURE_ROW.virtual_base]
    mov [rsp + 16], rax
    ; A ledger row, even if stale, prevents release until explicitly removed.
    mov r15, [rbp + PAGING_SPACE_INFO.mappings_pointer]
    mov r14d, [rbp + PAGING_SPACE_INFO.mapping_count]
    xor ecx, ecx
.aprelease_ledger:
    cmp ecx, r14d
    jae .aprelease_ledger_done
    mov eax, ecx
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdx, [r15 + rax]
    mov rdi, [rsp + 16]
    mov esi, PAGING_APERTURE_SIZE
    mov rcx, [rdx + PAGING_SPACE_MAPPING.virtual_base]
    mov rax, [rdx + PAGING_SPACE_MAPPING.page_count]
    shl rax, 12
    mov rdx, rax
    call paging_space_ranges_disjoint
    test eax, eax
    jz .aprelease_reserved
    inc ecx
    jmp .aprelease_ledger
.aprelease_ledger_done:
    mov qword [rsp + 24], 0
.aprelease_walk:
    mov rax, [rsp + 24]
    cmp rax, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jae .aprelease_walk_done
    shl rax, 12
    add rax, [rsp + 16]
    mov rdi, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, rax
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r12
    lea r8, [rsp + 32]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .aprelease_mapped
    inc qword [rsp + 24]
    jmp .aprelease_walk
.aprelease_walk_done:
    mov dword [rel paging_aperture_registry_state], 2
    mfence
    mov rdx, [rsp + 8]
    mov eax, [rel paging_aperture_registry_count]
    dec eax
    imul rax, PAGING_APERTURE_ROW_size
    lea r15, [rel paging_aperture_registry_rows]
    add r15, rax
    cmp rdx, r15
    je .aprelease_no_copy
    mov rsi, r15
    mov rdi, rdx
    mov ecx, PAGING_APERTURE_ROW_size / 8
    cld
    rep movsq
.aprelease_no_copy:
    ; Keep the parallel sidecar index in lockstep with row compaction. Sidecars
    ; are required to be zero in this scaffold; copy and clear the full ABI.
    mov eax, [rsp + 80]
    mov ecx, [rel paging_aperture_registry_count]
    dec ecx
    cmp eax, ecx
    je .aprelease_sidecar_no_copy
    imul rax, PAGING_APERTURE_BUILD_SIDECAR_size
    lea rdi, [rel paging_aperture_build_sidecars]
    add rdi, rax
    mov eax, ecx
    imul rax, PAGING_APERTURE_BUILD_SIDECAR_size
    lea rsi, [rel paging_aperture_build_sidecars]
    add rsi, rax
    mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8
    cld
    rep movsq
.aprelease_sidecar_no_copy:
    mov eax, [rel paging_aperture_registry_count]
    dec eax
    imul rax, PAGING_APERTURE_BUILD_SIDECAR_size
    lea rdi, [rel paging_aperture_build_sidecars]
    add rdi, rax
    xor eax, eax
    mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8
    cld
    rep stosq
    dec dword [rel paging_aperture_registry_count]
    mov eax, [rel paging_aperture_registry_count]
    imul rax, PAGING_APERTURE_ROW_size
    lea rdi, [rel paging_aperture_registry_rows]
    add rdi, rax
    xor eax, eax
    mov ecx, PAGING_APERTURE_ROW_size / 8
    rep stosq
    mfence
    cmp dword [rel paging_aperture_registry_count], 0
    jne .aprelease_publish_valid
    mov dword [rel paging_aperture_registry_state], 0
    jmp .aprelease_success
.aprelease_publish_valid:
    mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID
.aprelease_success:
    xor eax, eax
    jmp .aprelease_done
.aprelease_mapped:
    mov eax, PAGING_APERTURE_ERROR_MAPPED
    jmp .aprelease_done
.aprelease_registry:
    mov eax, PAGING_APERTURE_ERROR_REGISTRY
    jmp .aprelease_done
.aprelease_stale:
    mov eax, PAGING_APERTURE_ERROR_STALE
    jmp .aprelease_done
.aprelease_rootset:
    mov eax, PAGING_APERTURE_ERROR_ROOT_SET
    jmp .aprelease_done
.aprelease_context:
    mov eax, PAGING_APERTURE_ERROR_CONTEXT
    jmp .aprelease_done
.aprelease_reserved:
    mov eax, PAGING_APERTURE_ERROR_RESERVED
    jmp .aprelease_done
.aprelease_if:
    mov eax, PAGING_APERTURE_ERROR_IF_ENABLED
    jmp .aprelease_done
.aprelease_locked:
    mov eax, PAGING_APERTURE_ERROR_LOCKED
.aprelease_done:
    cmp qword [rsp], 0
    je .aprelease_unlock_done
    call paging_global_lock_release
.aprelease_unlock_done:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.aprelease_input_nostack:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    ret

SECTION .bss
alignb 64
paging_aperture_registry_state: resd 1 ; 0=empty, 1=valid, 2=mutation in progress
paging_aperture_registry_count: resd 1
paging_aperture_token_counter: resq 1
alignb 64
paging_aperture_registry_rows:
    resb (PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_ROW_size)
alignb 64
paging_aperture_build_sidecars:
    resb (PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size) ; zero until lifecycle code is wired


SECTION .text

; RDI=root PA. EAX=0 if clear, 1 if reserved, 2 if registry corrupt/busy.
; Root-set teardown calls this while holding the shared mutation lock.
paging_aperture_root_has_reservation:
    test rdi, rdi
    jz .aproot_bad
    test rdi, 0xFFF
    jnz .aproot_bad
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .aproot_corrupt
    xor r12d, r12d
.aproot_loop:
    cmp r12d, [rel paging_aperture_registry_count]
    jae .aproot_clear
    mov eax, r12d
    imul rax, PAGING_APERTURE_ROW_size
    lea rdx, [rel paging_aperture_registry_rows]
    add rdx, rax
    cmp [rdx + PAGING_APERTURE_ROW.root_physical], rbx
    je .aproot_reserved
    inc r12d
    jmp .aproot_loop
.aproot_clear:
    xor eax, eax
    jmp .aproot_done
.aproot_reserved:
    mov eax, 1
    jmp .aproot_done
.aproot_corrupt:
    mov eax, 2
.aproot_done:
    add rsp, 8
    pop r12
    pop rbx
    ret
.aproot_bad:
    mov eax, 2
    ret

SECTION .text


; RDI=PAGING_EDIT_CONTEXT*, RSI=VA, RDX=PA, ECX=map flags, R8=byte length.
; Only the exact manifest PA at its deterministic sparse slot is authorized.
paging_aperture_authorize_plan:
    test rdi, rdi
    jz .applan_bad
    test rdi, 7
    jnz .applan_bad
    cmp r8, PAGE_ALLOCATOR_PAGE_SIZE
    jne .applan_bad
    cmp ecx, PAGING_MAP_FLAG_NX
    jne .applan_bad
    cmp dword [rdi + PAGING_EDIT_CONTEXT.target_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .applan_bad
    test rsi, 0xFFF
    jnz .applan_bad
    test rdx, 0xFFF
    jnz .applan_bad
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13d, ecx
    mov rax, [rbx + PAGING_EDIT_CONTEXT.reserved]
    test rax, rax
    jz .applan_bad_frame
    mov [rsp + 0], rax
    mov rax, [rbx + PAGING_EDIT_CONTEXT.paging_info]
    test rax, rax
    jz .applan_bad_frame
    mov r14, [rax + PAGING_INFO.root_physical]
    test r14, r14
    jz .applan_bad_frame
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .applan_bad_frame
    mov r15d, [rel paging_aperture_registry_count]
    xor r9d, r9d
.applan_find:
    cmp r9d, r15d
    jae .applan_bad_frame
    mov eax, r9d
    imul rax, PAGING_APERTURE_ROW_size
    lea r10, [rel paging_aperture_registry_rows]
    add r10, rax
    cmp [r10 + PAGING_APERTURE_ROW.root_physical], r14
    jne .applan_next
    mov rax, [r10 + PAGING_APERTURE_ROW.capability]
    cmp rax, [rsp + 0]
    je .applan_row_found
.applan_next:
    inc r9d
    jmp .applan_find
.applan_row_found:
    mov eax, [r10 + PAGING_APERTURE_ROW.flags]
    cmp eax, PAGING_APERTURE_ROW_RESERVED
    je .applan_state_ok
    cmp eax, PAGING_APERTURE_ROW_BUILDING
    jne .applan_bad_frame
.applan_state_ok:
    mov rax, [rbx + PAGING_EDIT_CONTEXT.paging_info]
    mov eax, [rax + PAGING_INFO.virtual_address_bits]
    cmp eax, [r10 + PAGING_APERTURE_ROW.virtual_address_bits]
    jne .applan_bad_frame
    mov rax, [r10 + PAGING_APERTURE_ROW.manifest_generation]
    cmp rax, [rel paging_alias_manifest_generation]
    jne .applan_bad_frame
    lea rax, [rel paging_alias_manifest_hash]
    cmp rax, [r10 + PAGING_APERTURE_ROW.manifest_hash]
    jne .applan_bad_frame
    mov eax, [rel paging_alias_manifest_count]
    cmp eax, [r10 + PAGING_APERTURE_ROW.manifest_count]
    jne .applan_bad_frame
    mov rax, [r10 + PAGING_APERTURE_ROW.virtual_base]
    cmp rbp, rax
    jb .applan_bad_frame
    mov rdx, [r10 + PAGING_APERTURE_ROW.virtual_end]
    cmp rbp, rdx
    jae .applan_bad_frame
    mov rdx, rbp
    sub rdx, rax
    shr rdx, 12
    cmp rdx, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jae .applan_bad_frame
    mov [rsp + 8], rdx
    mov rdi, r12
    call paging_alias_manifest_find
    cmp eax, 1
    jne .applan_bad_frame
    cmp edx, [rsp + 8]
    jne .applan_bad_frame
    xor eax, eax
    jmp .applan_done
.applan_bad_frame:
    mov eax, PAGING_APERTURE_ERROR_RESERVED
.applan_done:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.applan_bad:
    mov eax, PAGING_APERTURE_ERROR_RESERVED
    ret

; RDI=PAGING_COMMIT_CONTEXT*, RSI=immutable plan. Called under IF=0/shared lock
; after all callbacks and immediately before the first PTE/link store.
paging_aperture_authorize_commit:
    test rdi, rdi
    jz .apcommit_bad_nostack
    test rsi, rsi
    jz .apcommit_bad_nostack
    test rdi, 7
    jnz .apcommit_bad_nostack
    test rsi, 7
    jnz .apcommit_bad_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov rbx, rdi
    mov rbp, rsi
    mov r12, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test r12, r12
    jz .apcommit_bad
    mov r13, [r12 + PAGING_EDIT_CONTEXT.reserved]
    mov r14, [rbx + PAGING_COMMIT_CONTEXT.reserved]
    test r13, r13
    jnz .apcommit_has_capability
    test r14, r14
    jnz .apcommit_bad
    xor eax, eax
    jmp .apcommit_done
.apcommit_has_capability:
    test r14, r14
    jz .apcommit_bad
    test r14, 7
    jnz .apcommit_bad
    mov rax, r14
    add rax, PAGING_SPACE_INFO_size
    jc .apcommit_bad
    pushfq
    pop rax
    test rax, 0x200
    jnz .apcommit_bad
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .apcommit_bad
    mov rdi, [rbp + PAGING_EDIT_PLAN.root_physical]
    test rdi, rdi
    jz .apcommit_bad
    mov [rsp + 0], rdi
    mov rax, [r14 + PAGING_SPACE_INFO.root_physical]
    cmp rax, rdi
    jne .apcommit_bad
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_VALID
    jz .apcommit_bad
    test eax, PAGING_SPACE_FLAG_SEALED
    jz .apcommit_bad
    test eax, (PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .apcommit_bad
    mov rax, [r14 + PAGING_SPACE_INFO.generation]
    mov [rsp + 8], rax
    ; Find the exact root/token row and retain its address across validation.
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apcommit_bad
    mov rdi, [rsp + 0]
    mov r15d, [rel paging_aperture_registry_count]
    xor r9d, r9d
.apcommit_find:
    cmp r9d, r15d
    jae .apcommit_bad
    mov eax, r9d
    imul rax, PAGING_APERTURE_ROW_size
    lea r10, [rel paging_aperture_registry_rows]
    add r10, rax
    cmp [r10 + PAGING_APERTURE_ROW.root_physical], rdi
    jne .apcommit_next
    cmp [r10 + PAGING_APERTURE_ROW.capability], r13
    je .apcommit_row_found
.apcommit_next:
    inc r9d
    jmp .apcommit_find
.apcommit_row_found:
    mov [rsp + 16], r10
    ; Compare the row against the current space generation.
    mov rax, [rsp + 8]
    cmp [r10 + PAGING_APERTURE_ROW.root_generation], rax
    jne .apcommit_bad
    cmp qword [r10 + PAGING_APERTURE_ROW.root_set_pointer], 0
    je .apcommit_bad
    mov rdi, [r10 + PAGING_APERTURE_ROW.root_set_pointer]
    mov [rsp + 24], rdi
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apcommit_bad
    mov r10, [rsp + 16]
    mov rax, [rsp + 24]
    cmp [r10 + PAGING_APERTURE_ROW.root_set_pointer], rax
    jne .apcommit_bad
    mov rax, [rax + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [r10 + PAGING_APERTURE_ROW.root_set_generation]
    jne .apcommit_bad
    cmp rax, [r10 + PAGING_APERTURE_ROW.manifest_generation]
    jne .apcommit_bad
    ; The sealed descriptor must still identify this exact inactive paging info.
    mov rax, [r12 + PAGING_EDIT_CONTEXT.paging_info]
    mov [rsp + 32], rax
    mov rdi, [rsp + 24]
    mov r15d, [rdi + PAGING_ROOT_SET_INFO.count]
    mov rdi, [rdi + PAGING_ROOT_SET_INFO.roots_pointer]
    xor ecx, ecx
.apcommit_root_loop:
    cmp ecx, r15d
    jae .apcommit_bad
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea rdx, [rdi + rax]
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [rsp + 32]
    jne .apcommit_root_next
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apcommit_bad
    jmp .apcommit_root_found
.apcommit_root_next:
    inc ecx
    jmp .apcommit_root_loop
.apcommit_root_found:
    ; Full manifest integrity is rechecked once, before RESERVED -> BUILDING.
    ; Subsequent slots use the immutable generation/hash identity plus exact
    ; PA->slot lookup; the complete aperture verifier rechecks the fingerprint.
    mov r10, [rsp + 16]
    mov eax, [r10 + PAGING_APERTURE_ROW.flags]
    cmp eax, PAGING_APERTURE_ROW_RESERVED
    jne .apcommit_manifest_identity
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .apcommit_bad
    mov r10, [rsp + 16]
    cmp rdx, [r10 + PAGING_APERTURE_ROW.manifest_fingerprint]
    jne .apcommit_bad
.apcommit_manifest_identity:
    mov r10, [rsp + 16]
    mov rax, [rel paging_alias_manifest_generation]
    cmp rax, [r10 + PAGING_APERTURE_ROW.manifest_generation]
    jne .apcommit_bad
    lea rax, [rel paging_alias_manifest_hash]
    cmp rax, [r10 + PAGING_APERTURE_ROW.manifest_hash]
    jne .apcommit_bad
    mov eax, [rel paging_alias_manifest_count]
    cmp eax, [r10 + PAGING_APERTURE_ROW.manifest_count]
    jne .apcommit_bad
    ; Recheck exact PA->slot mapping and strict RO/supervisor/NX/WB policy.
    mov rdi, r12
    mov rsi, [rbp + PAGING_EDIT_PLAN.virtual_address]
    mov rdx, [rbp + PAGING_EDIT_PLAN.physical_address]
    mov ecx, [rbp + PAGING_EDIT_PLAN.map_flags]
    mov r8d, PAGE_ALLOCATOR_PAGE_SIZE
    call paging_aperture_authorize_plan
    test eax, eax
    jnz .apcommit_bad
    ; First authorized PTE commit moves RESERVED -> BUILDING. VERIFIED is
    ; terminal for further mapping and cannot be reopened with this token.
    mov r10, [rsp + 16]
    mov eax, [r10 + PAGING_APERTURE_ROW.flags]
    cmp eax, PAGING_APERTURE_ROW_RESERVED
    je .apcommit_begin_build
    cmp eax, PAGING_APERTURE_ROW_BUILDING
    jne .apcommit_bad
    xor eax, eax
    jmp .apcommit_done
.apcommit_begin_build:
    mov dword [rel paging_aperture_registry_state], 2
    mfence
    mov dword [r10 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_BUILDING
    mfence
    mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID
    xor eax, eax
    jmp .apcommit_done
.apcommit_bad:
    mov eax, PAGING_APERTURE_ERROR_STALE
.apcommit_done:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.apcommit_bad_nostack:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    ret

SECTION .text


; RDI=root set, RSI=space info, RDX=space context, RCX=exact capability,
; R8=CACHE_POLICY_INFO. Verify every slot under the shared mutation lock.
; Any failure after row identity is established permanently marks it FAILED.
paging_aperture_verify:
    test rdi, rdi
    jz .apverify_input_nostack
    test rsi, rsi
    jz .apverify_input_nostack
    test rdx, rdx
    jz .apverify_input_nostack
    test rcx, rcx
    jz .apverify_input_nostack
    test r8, r8
    jz .apverify_input_nostack
    test rdi, 7
    jnz .apverify_input_nostack
    test rsi, 7
    jnz .apverify_input_nostack
    test rdx, 7
    jnz .apverify_input_nostack
    test r8, 7
    jnz .apverify_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 152
    mov qword [rsp + 0], 0
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_VERIFY
    mov qword [rsp + 16], 0
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14, r8
    pushfq
    pop rax
    test rax, 0x200
    jnz .apverify_if
    call paging_global_lock_try_acquire
    test eax, eax
    jz .apverify_locked
    mov qword [rsp + 0], 1
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apverify_state
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .apverify_context
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_ledger
    test eax, eax
    jnz .apverify_context
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apverify_state
    mov eax, [rbp + PAGING_SPACE_INFO.flags]
    and eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    jne .apverify_state
    mov eax, [rbp + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .apverify_state
    mov rax, [rbp + PAGING_SPACE_INFO.root_physical]
    mov [rsp + 24], rax
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    mov [rsp + 32], rax
    mov rax, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .apverify_context
    mov [rsp + 40], rax
    cmp qword [rax + PAGING_INFO.root_physical], 0
    je .apverify_context
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [rsp + 24]
    jne .apverify_context
    mov eax, [rax + PAGING_INFO.virtual_address_bits]
    cmp eax, 48
    je .apverify_width_ok
    cmp eax, 57
    jne .apverify_context
.apverify_width_ok:
    cmp dword [r14 + CACHE_POLICY_INFO.physical_address_bits], 0
    je .apverify_context
    mov eax, [r14 + CACHE_POLICY_INFO.physical_address_bits]
    mov rdx, [rsp + 40]
    cmp eax, [rdx + PAGING_INFO.physical_address_bits]
    jne .apverify_context
    mov [rsp + 48], r14
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    mov [rsp + 56], rax

    ; The exact target snapshot must be one inactive descriptor in this set.
    mov r15d, [rbx + PAGING_ROOT_SET_INFO.count]
    mov rdi, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    xor ecx, ecx
.apverify_root_loop:
    cmp ecx, r15d
    jae .apverify_state
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea rdx, [rdi + rax]
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [rsp + 40]
    jne .apverify_root_next
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apverify_state
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.table_resolver]
    cmp rax, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    jne .apverify_context
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.resolver_cookie]
    cmp rax, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    jne .apverify_context
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.table_owner_validator]
    cmp rax, [r12 + PAGING_SPACE_CONTEXT.table_owner_validator]
    jne .apverify_context
    mov rax, [rdx + PAGING_ROOT_DESCRIPTOR.owner_cookie]
    cmp rax, [r12 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    jne .apverify_context
    jmp .apverify_root_found
.apverify_root_next:
    inc ecx
    jmp .apverify_root_loop
.apverify_root_found:
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .apverify_manifest
    mov [rsp + 64], rdx
    mov rax, [rel paging_alias_manifest_generation]
    cmp rax, [rsp + 56]
    jne .apverify_stale
    lea rax, [rel paging_alias_manifest_hash]
    mov [rsp + 72], rax
    mov eax, [rel paging_alias_manifest_count]
    mov [rsp + 80], eax

    ; Locate and bind the exact root/token reservation.
    mov r15d, [rel paging_aperture_registry_count]
    xor r9d, r9d
.apverify_find:
    cmp r9d, r15d
    jae .apverify_stale
    mov eax, r9d
    imul rax, PAGING_APERTURE_ROW_size
    lea r10, [rel paging_aperture_registry_rows]
    add r10, rax
    mov rax, [rsp + 24]
    cmp [r10 + PAGING_APERTURE_ROW.root_physical], rax
    jne .apverify_next
    cmp [r10 + PAGING_APERTURE_ROW.capability], r13
    jne .apverify_next
    mov [rsp + 16], r10
    jmp .apverify_row_found
.apverify_next:
    inc r9d
    jmp .apverify_find
.apverify_row_found:
    mov r10, [rsp + 16]
    cmp [r10 + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apverify_stale
    mov rax, [rsp + 32]
    cmp [r10 + PAGING_APERTURE_ROW.root_generation], rax
    jne .apverify_stale
    mov rax, [rsp + 56]
    cmp [r10 + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apverify_stale
    cmp [r10 + PAGING_APERTURE_ROW.manifest_generation], rax
    jne .apverify_stale
    mov rax, [rsp + 72]
    cmp [r10 + PAGING_APERTURE_ROW.manifest_hash], rax
    jne .apverify_manifest
    mov eax, [rsp + 80]
    cmp eax, [r10 + PAGING_APERTURE_ROW.manifest_count]
    jne .apverify_manifest
    mov rax, [rsp + 64]
    cmp [r10 + PAGING_APERTURE_ROW.manifest_fingerprint], rax
    jne .apverify_manifest
    mov rax, [rsp + 40]
    mov eax, [rax + PAGING_INFO.virtual_address_bits]
    cmp eax, [r10 + PAGING_APERTURE_ROW.virtual_address_bits]
    jne .apverify_stale
    cmp dword [r10 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_BUILDING
    jne .apverify_state

    mov dword [rsp + 84], 0 ; slot index
    mov dword [rsp + 88], 0 ; occupied translations verified
    mov dword [rsp + 92], 0 ; empty slots verified absent
.apverify_slot_loop:
    cmp dword [rsp + 84], PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jae .apverify_slots_done
    mov eax, [rsp + 84]
    mov rdx, rax
    shl rdx, 12
    mov r10, [rsp + 16]
    add rdx, [r10 + PAGING_APERTURE_ROW.virtual_base]
    jc .apverify_manifest
    mov [rsp + 96], rdx
    mov eax, [rsp + 84]
    lea r10, [rel paging_alias_manifest_hash]
    mov rax, [r10 + rax * 8]
    test rax, rax
    jz .apverify_hole
    dec rax
    test rax, 0xFFF
    jnz .apverify_manifest
    mov [rsp + 104], rax
.apverify_walk:
    ; Keep the checked resolver in this proof path: every intermediate table
    ; page is independently validated against the exact table-owner callback.
    mov rdi, [rsp + 40]
    mov rsi, [rsp + 96]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r12
    lea r8, [rsp + 112]
    call paging_walk_virtual
    cmp qword [rsp + 104], 0
    je .apverify_expect_hole
    test eax, eax
    jnz .apverify_manifest
    mov rax, [rsp + 112 + PAGING_RESULT.physical_address]
    cmp rax, [rsp + 104]
    jne .apverify_manifest
    cmp qword [rsp + 112 + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .apverify_manifest
    mov rax, [rsp + 112 + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 7)) ; leaf PWT, PCD, PAT must select index 0
    jnz .apverify_manifest
    mov eax, [rsp + 112 + PAGING_RESULT.effective_flags]
    ; PWT/PCD at any paging level and PAT at the leaf affect the effective
    ; cache index. The walk reports their accumulated state independently.
    test eax, (PAGING_RESULT_WRITE_THROUGH | PAGING_RESULT_CACHE_DISABLE | PAGING_RESULT_PAT)
    jnz .apverify_manifest
    test eax, PAGING_RESULT_PRESENT
    jz .apverify_manifest
    test eax, PAGING_RESULT_WRITABLE
    jnz .apverify_manifest
    test eax, PAGING_RESULT_USER
    jnz .apverify_manifest
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .apverify_manifest
    mov rdi, [rsp + 48]
    mov rsi, [rsp + 104]
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call cache_policy_range_is_wb
    test eax, eax
    jnz .apverify_manifest
    inc dword [rsp + 88]
    jmp .apverify_slot_next
.apverify_expect_hole:
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .apverify_manifest
    inc dword [rsp + 92]
    jmp .apverify_slot_next
.apverify_hole:
    mov qword [rsp + 104], 0
    jmp .apverify_walk
.apverify_slot_next:
    inc dword [rsp + 84]
    jmp .apverify_slot_loop
.apverify_slots_done:
    mov eax, [rsp + 88]
    cmp eax, [rsp + 80]
    jne .apverify_manifest
    mov eax, [rsp + 92]
    mov ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    sub ecx, [rsp + 80]
    cmp eax, ecx
    jne .apverify_manifest
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .apverify_manifest
    mov r10, [rsp + 16]
    cmp rdx, [r10 + PAGING_APERTURE_ROW.manifest_fingerprint]
    jne .apverify_manifest
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [rsp + 56]
    jne .apverify_stale
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    cmp rax, [rsp + 32]
    jne .apverify_stale

    mov dword [rel paging_aperture_registry_state], 2
    mfence
    mov r10, [rsp + 16]
    mov dword [r10 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    mfence
    mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID
    mov rax, [rsp + 40]
    mov dword [rax + PAGING_INFO.last_error], PAGING_ERROR_NONE
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_NONE
    jmp .apverify_return
.apverify_manifest:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_VERIFY
    jmp .apverify_fail_row
.apverify_stale:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_STALE
    jmp .apverify_fail_row
.apverify_state:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_STATE
    jmp .apverify_fail_row
.apverify_context:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_CONTEXT
    jmp .apverify_fail_row
.apverify_fail_row:
    mov r10, [rsp + 16]
    test r10, r10
    jz .apverify_return
    mov dword [rel paging_aperture_registry_state], 2
    mfence
    mov dword [r10 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_FAILED
    mfence
    mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID
    jmp .apverify_return
.apverify_locked:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_LOCKED
    jmp .apverify_return
.apverify_if:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_IF_ENABLED
    jmp .apverify_return
.apverify_return:
    cmp qword [rsp + 0], 0
    je .apverify_return_unlocked
    call paging_global_lock_release
.apverify_return_unlocked:
    mov eax, [rsp + 8]
    add rsp, 152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.apverify_input_nostack:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    ret

; RDI=root set, RSI=root PA, RDX=optional PAGING_SPACE_INFO *.
; Caller holds IF=0 and the shared mutation lock. EAX=1 only when every row
; is bound to this exact root set/generation and VERIFIED.
paging_aperture_root_activation_ready:
    test rdi, rdi
    jz .apready_bad
    test rsi, rsi
    jz .apready_bad
    test rdi, 7
    jnz .apready_bad
    test rsi, 0xFFF
    jnz .apready_bad
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    pushfq
    pop rax
    test rax, 0x200
    jnz .apready_bad_frame
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .apready_bad_frame
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apready_bad_frame
    mov r14d, [rel paging_aperture_registry_count]
    xor r15d, r15d
.apready_loop:
    cmp r15d, r14d
    jae .apready_yes
    mov eax, r15d
    imul rax, PAGING_APERTURE_ROW_size
    lea rdx, [rel paging_aperture_registry_rows]
    add rdx, rax
    cmp [rdx + PAGING_APERTURE_ROW.root_physical], r12
    jne .apready_next
    cmp [rdx + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apready_bad_frame
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp [rdx + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apready_bad_frame
    test r13, r13
    jz .apready_space_ok
    mov rax, [r13 + PAGING_SPACE_INFO.generation]
    cmp [rdx + PAGING_APERTURE_ROW.root_generation], rax
    jne .apready_bad_frame
.apready_space_ok:
    cmp dword [rdx + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    jne .apready_bad_frame
.apready_next:
    inc r15d
    jmp .apready_loop
.apready_yes:
    mov eax, 1
    jmp .apready_done
.apready_bad_frame:
    xor eax, eax
.apready_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.apready_bad:
    xor eax, eax
    ret
SECTION .text


; RDI=aligned page-table PA, RSI=PAGING_APERTURE_RESOLVER_CONTEXT *.
; Returns the exact sparse aperture VA, or zero on any stale/unverified state.
paging_aperture_table_resolver:
    test rdi, rdi
    jz .apresolver_bad_nostack
    test rsi, rsi
    jz .apresolver_bad_nostack
    test rsi, 7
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
    ; Every resolver path requires IF=0, including a borrowed owned lock.
    pushfq
    pop rax
    test rax, 0x200
    jnz .apresolver_bad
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
    ; Never acquire the shared mutation lock with interrupts enabled.
    pushfq
    pop rax
    test rax, 0x200
    jnz .apresolver_bad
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
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.space_info]
    test rax, rax
    jz .apresolver_bad
    test rax, 7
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
    ; The live space may be either the sealed inactive candidate or the
    ; activated kernel root. Retirement/destruction always invalidates it.
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.space_info]
    mov edx, [rax + PAGING_SPACE_INFO.flags]
    mov ecx, edx
    and ecx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    cmp ecx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    jne .apresolver_bad
    test edx, (PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .apresolver_bad
    mov rdx, [rax + PAGING_SPACE_INFO.root_physical]
    cmp rdx, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical]
    jne .apresolver_bad
    mov rdx, [rax + PAGING_SPACE_INFO.generation]
    cmp rdx, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation]
    jne .apresolver_bad
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apresolver_bad
    ; Find the unique descriptor for this root and prove the callback/cookie
    ; pair is exactly this resolver context, not merely a matching root PA.
    mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.count]
.apresolver_descriptor:
    test ecx, ecx
    jz .apresolver_bad
    mov r8, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical]
    cmp [r8 + PAGING_INFO.root_physical], rax
    jne .apresolver_descriptor_next
    lea r9, [rel paging_aperture_table_resolver]
    cmp [rdx + PAGING_ROOT_DESCRIPTOR.table_resolver], r9
    jne .apresolver_bad
    cmp [rdx + PAGING_ROOT_DESCRIPTOR.resolver_cookie], r12
    jne .apresolver_bad
    mov eax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.flags]
    cmp eax, PAGING_APERTURE_RESOLVER_VERIFYING
    je .apresolver_require_inactive
    mov rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.space_info]
    mov eax, [rax + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_EVER_ACTIVATED
    jz .apresolver_require_inactive
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    jne .apresolver_bad
    mov rdi, r8
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .apresolver_bad
    jmp .apresolver_descriptor_valid
.apresolver_require_inactive:
    cmp dword [rdx + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apresolver_bad
.apresolver_descriptor_valid:
    jmp .apresolver_root_valid
.apresolver_descriptor_next:
    add rdx, PAGING_ROOT_DESCRIPTOR_size
    dec ecx
    jmp .apresolver_descriptor
.apresolver_root_valid:
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    jne .apresolver_bad
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apresolver_bad
    cmp rax, [r12 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation]
    jne .apresolver_bad
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apresolver_bad
    ; Recheck the immutable inventory/manifest tuple after registry validation.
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


; Validate the exact BOUND aperture tuple immediately before CR3 activation.
; RDI=root set, RSI=candidate root PA, RDX=space info. Caller owns mutation lock,
; IF=0. EAX=1 only for the exact inactive candidate and VERIFIED reservation.
GLOBAL paging_aperture_validate_activation_locked
paging_aperture_validate_activation_locked:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .apact_invalid
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apact_invalid
    cmp dword [r12 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .apact_invalid
    cmp [r12 + PAGING_SPACE_INFO.root_physical], rbp
    jne .apact_invalid
    mov r13, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov r14d, [rbx + PAGING_ROOT_SET_INFO.count]
    xor r15d, r15d
.apact_find_descriptor:
    test r14d, r14d
    jz .apact_invalid
    cmp dword [r13 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apact_next_descriptor
    mov rax, [r13 + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp [rax + PAGING_INFO.root_physical], rbp
    je .apact_descriptor_found
.apact_next_descriptor:
    add r13, PAGING_ROOT_DESCRIPTOR_size
    dec r14d
    jmp .apact_find_descriptor
.apact_descriptor_found:
    lea rax, [rel paging_aperture_table_resolver]
    cmp [r13 + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    jne .apact_invalid
    cmp qword [r13 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .apact_invalid
    cmp qword [r13 + PAGING_ROOT_DESCRIPTOR.owner_cookie], 0
    je .apact_invalid
    lea rax, [rel paging_validate_uefi_table_owner]
    cmp [r13 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rax
    je .apact_invalid
    mov r14, [r13 + PAGING_ROOT_DESCRIPTOR.resolver_cookie]
    test r14, r14
    jz .apact_invalid
    test r14, 7
    jnz .apact_invalid
    cmp dword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.flags], PAGING_APERTURE_RESOLVER_BOUND
    jne .apact_invalid
    cmp [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info], rbx
    jne .apact_invalid
    cmp [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.space_info], r12
    jne .apact_invalid
    cmp [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical], rbp
    jne .apact_invalid
    mov rax, [r12 + PAGING_SPACE_INFO.generation]
    cmp [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation], rax
    jne .apact_invalid
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation], rax
    jne .apact_invalid
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apact_invalid
    cmp rax, [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation]
    jne .apact_invalid
    cmp qword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.capability], 0
    je .apact_invalid
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apact_invalid
    mov r15d, [rel paging_aperture_registry_count]
    lea r13, [rel paging_aperture_registry_rows]
.apact_find_row:
    test r15d, r15d
    jz .apact_invalid
    cmp [r13 + PAGING_APERTURE_ROW.root_physical], rbp
    jne .apact_next_row
    cmp [r13 + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apact_next_row
    mov rax, [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.capability]
    cmp [r13 + PAGING_APERTURE_ROW.capability], rax
    jne .apact_next_row
    cmp dword [r13 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    jne .apact_invalid
    mov rax, [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation]
    cmp [r13 + PAGING_APERTURE_ROW.root_generation], rax
    jne .apact_invalid
    mov rax, [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation]
    cmp [r13 + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apact_invalid
    cmp [r13 + PAGING_APERTURE_ROW.manifest_generation], rax
    jne .apact_invalid
    lea rax, [rel paging_alias_manifest_hash]
    cmp [r13 + PAGING_APERTURE_ROW.manifest_hash], rax
    jne .apact_invalid
    mov eax, [rel paging_alias_manifest_count]
    cmp [r13 + PAGING_APERTURE_ROW.manifest_count], eax
    jne .apact_invalid
    mov eax, 1
    jmp .apact_done
.apact_next_row:
    add r13, PAGING_APERTURE_ROW_size
    dec r15d
    jmp .apact_find_row
.apact_invalid:
    xor eax, eax
.apact_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; Bind a verified aperture resolver into the inactive root descriptor.
; RDI=root set, RSI=SPACE_INFO *, RDX=SPACE_CONTEXT *, RCX=capability,
; R8=caller-owned 64-byte resolver context, R9=CACHE_POLICY_INFO *,
; stack arg 7=PAGING_ALIAS_GUARD_CONTEXT *.
; -> EAX=PAGING_APERTURE_ERROR_*.
;
; The aperture must already be RESERVED and successfully verified. This routine
; revalidates the live space/root/manifest tuple under the global lock, publishes
; a provisional VERIFYING cookie, and replaces only the descriptor's resolver/
; cookie pair. It then runs alias-guard operation 4 against the full sealed root
; inventory while the same lock remains owned. Only a successful scan publishes
; BOUND; every failure restores the original resolver/cookie pair. The owner
; validator remains unchanged. Root-set generation is not advanced because the
; inventory topology and page-table contents are unchanged by callback binding.
paging_aperture_bind_root_resolver:
    test rdi, rdi
    jz .apbind_input_nostack
    test rsi, rsi
    jz .apbind_input_nostack
    test rdx, rdx
    jz .apbind_input_nostack
    test rcx, rcx
    jz .apbind_input_nostack
    test r8, r8
    jz .apbind_input_nostack
    mov r10, [rsp + 8]          ; seventh argument: alias-guard context
    test r9, r9                 ; sixth argument: live cache-policy snapshot
    jz .apbind_input_nostack
    test r10, r10
    jz .apbind_input_nostack
    test r9, 7
    jnz .apbind_input_nostack
    test r10, 7
    jnz .apbind_input_nostack
    ; Validate the complete guard record range before dereferencing root_set.
    mov rax, r10
    add rax, PAGING_ALIAS_GUARD_CONTEXT_size
    jc .apbind_input_nostack
    test rdi, 7
    jnz .apbind_input_nostack
    test rsi, 7
    jnz .apbind_input_nostack
    test rdx, 7
    jnz .apbind_input_nostack
    test r8, 7
    jnz .apbind_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov qword [rsp], 0
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_CONTEXT
    mov qword [rsp + 16], 0       ; matched root descriptor
    mov qword [rsp + 24], 0       ; old resolver
    mov qword [rsp + 32], 0       ; old resolver cookie
    mov qword [rsp + 40], 0       ; matched aperture row
    mov [rsp + 80], r9           ; cache-policy snapshot
    mov [rsp + 88], r10          ; alias-guard context
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14, r8
    ; Operation 4 must audit the exact root set being rebound, not a
    ; different inventory supplied through the mutable guard context.
    mov rax, [r10 + PAGING_ALIAS_GUARD_CONTEXT.root_set]
    cmp rax, rbx
    ; This check precedes lock acquisition; never enter the locked release path.
    jne .apbind_fail_nolock
    mov rax, r14
    add rax, PAGING_APERTURE_RESOLVER_CONTEXT_size
    jc .apbind_fail_nolock
    pushfq
    pop rax
    test rax, 0x200
    jnz .apbind_if
    call paging_global_lock_try_acquire
    test eax, eax
    jz .apbind_locked
    mov qword [rsp], 1

    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apbind_rootset
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .apbind_stale
    mov eax, [rbp + PAGING_SPACE_INFO.flags]
    mov edx, eax
    and edx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    cmp edx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED)
    jne .apbind_stale
    test eax, (PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .apbind_stale

    mov rax, [rbp + PAGING_SPACE_INFO.root_physical]
    test rax, rax
    jz .apbind_stale
    mov [rsp + 48], rax
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    test rax, rax
    jz .apbind_stale
    mov [rsp + 56], rax
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    test rax, rax
    jz .apbind_stale
    cmp rax, [rel paging_alias_manifest_generation]
    jne .apbind_manifest
    mov [rsp + 64], rax
    call paging_aperture_registry_validate_internal
    test eax, eax
    jz .apbind_stale
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .apbind_manifest
    mov [rsp + 72], rdx

    ; Locate the exact verified reservation for this root-set, space, and token.
    xor r9d, r9d
    mov r10d, [rel paging_aperture_registry_count]
.apbind_row_loop:
    cmp r9d, r10d
    jae .apbind_stale
    mov eax, r9d
    imul rax, PAGING_APERTURE_ROW_size
    lea r11, [rel paging_aperture_registry_rows]
    add r11, rax
    mov rax, [rsp + 48]
    cmp [r11 + PAGING_APERTURE_ROW.root_physical], rax
    jne .apbind_row_next
    cmp [r11 + PAGING_APERTURE_ROW.root_set_pointer], rbx
    jne .apbind_row_next
    cmp [r11 + PAGING_APERTURE_ROW.capability], r13
    jne .apbind_row_next
    mov [rsp + 40], r11
    jmp .apbind_row_found
.apbind_row_next:
    inc r9d
    jmp .apbind_row_loop
.apbind_row_found:
    mov r11, [rsp + 40]
    cmp dword [r11 + PAGING_APERTURE_ROW.flags], PAGING_APERTURE_ROW_VERIFIED
    jne .apbind_stale
    mov rax, [rsp + 56]
    cmp [r11 + PAGING_APERTURE_ROW.root_generation], rax
    jne .apbind_stale
    mov rax, [rsp + 64]
    cmp [r11 + PAGING_APERTURE_ROW.root_set_generation], rax
    jne .apbind_stale
    cmp [r11 + PAGING_APERTURE_ROW.manifest_generation], rax
    jne .apbind_stale
    mov rax, [rsp + 72]
    cmp [r11 + PAGING_APERTURE_ROW.manifest_fingerprint], rax
    jne .apbind_manifest

    ; Find the unique registered inactive descriptor for this target space.
    mov r15, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    xor r9d, r9d
    mov r10d, [rbx + PAGING_ROOT_SET_INFO.count]
.apbind_descriptor_loop:
    cmp r9d, r10d
    jae .apbind_rootset
    mov eax, r9d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea r11, [r15 + rax]
    mov rax, [r11 + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    jne .apbind_descriptor_next
    cmp dword [r11 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .apbind_stale
    cmp qword [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], 0
    je .apbind_context
    cmp qword [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], 0
    je .apbind_context
    cmp qword [r11 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .apbind_context
    cmp qword [r11 + PAGING_ROOT_DESCRIPTOR.owner_cookie], 0
    je .apbind_context
    ; The descriptor and space context must agree on the pre-bind callbacks.
    mov rax, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    cmp [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    jne .apbind_context
    mov rax, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    cmp [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rax
    jne .apbind_context
    mov rax, [r12 + PAGING_SPACE_CONTEXT.table_owner_validator]
    cmp [r11 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rax
    jne .apbind_context
    mov rax, [r12 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    cmp [r11 + PAGING_ROOT_DESCRIPTOR.owner_cookie], rax
    jne .apbind_context
    mov [rsp + 16], r11
    jmp .apbind_descriptor_found
.apbind_descriptor_next:
    inc r9d
    jmp .apbind_descriptor_loop
.apbind_descriptor_found:
    ; Caller-owned context must not alias any live identity or registry storage.
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, rbx
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, rbp
    mov ecx, PAGING_SPACE_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, r12
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_aperture_registry_rows]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_ROW_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_aperture_build_sidecars]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_alias_manifest_hash]
    mov ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS * 8
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_aperture_registry_state]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_alias_manifest_ready]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    lea rdx, [rel paging_global_mutation_lock]
    mov ecx, 80
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, [rsp + 80]
    mov ecx, CACHE_POLICY_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, r14
    mov esi, PAGING_APERTURE_RESOLVER_CONTEXT_size
    mov rdx, [rsp + 88]
    mov ecx, PAGING_ALIAS_GUARD_CONTEXT_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context

    ; The guard context is mutable output from operation 4. Keep it disjoint
    ; from every address-space and aperture object it could otherwise corrupt.
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    mov rdx, rbp
    mov ecx, PAGING_SPACE_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    mov rdx, r12
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    mov rdx, rbx
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_aperture_registry_rows]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_ROW_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_aperture_build_sidecars]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_alias_manifest_hash]
    mov ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS * 8
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_aperture_registry_state]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_alias_manifest_ready]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 88]
    mov esi, PAGING_ALIAS_GUARD_CONTEXT_size
    lea rdx, [rel paging_global_mutation_lock]
    mov ecx, 80
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context

    ; The cache snapshot is read-only, but it must still be an independent
    ; caller record rather than an alias of mutable address-space/registry data.
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, rbp
    mov ecx, PAGING_SPACE_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, r12
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, rbx
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_aperture_registry_rows]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_ROW_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_aperture_build_sidecars]
    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_alias_manifest_hash]
    mov ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS * 8
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_aperture_registry_state]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_alias_manifest_ready]
    mov ecx, 16
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    lea rdx, [rel paging_global_mutation_lock]
    mov ecx, 80
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
    ; Operation 4 reads the cache snapshot while mutating the guard record.
    ; They must not alias each other.
    mov rdi, [rsp + 80]
    mov esi, CACHE_POLICY_INFO_size
    mov rdx, [rsp + 88]
    mov ecx, PAGING_ALIAS_GUARD_CONTEXT_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context

    ; Populate the entire immutable cookie before publishing it in the descriptor.
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info], rbx
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.space_info], rbp
    mov rax, [rsp + 48]
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_physical], rax
    mov rax, [rsp + 56]
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_generation], rax
    mov rax, [rsp + 64]
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation], rax
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation], rax
    mov [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.capability], r13
    mov dword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.reserved], 0
    ; The descriptor is temporarily published with a VERIFYING cookie. The
    ; full operation-4 inventory scan below runs under this same owned lock.
    mov dword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.flags], PAGING_APERTURE_RESOLVER_VERIFYING
    mfence

    mov r11, [rsp + 16]
    mov rax, [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver]
    mov [rsp + 24], rax
    mov rax, [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie]
    mov [rsp + 32], rax
    lea rax, [rel paging_aperture_table_resolver]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    mov [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], r14
    mfence

    ; Operation 4 verifies every registered root against the existing sealed
    ; manifest. It borrows the lock already owned by this transaction, and
    ; therefore exercises the provisional VERIFYING resolver cookie atomically.
    mov edi, 4
    xor esi, esi
    xor edx, edx
    mov rcx, [rsp + 80]
    mov r8, [rsp + 88]
    call paging_alias_guard_callback
    cmp eax, 1
    jne .apbind_scan_failed

    mov dword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.flags], PAGING_APERTURE_RESOLVER_BOUND
    mfence
    mov rdi, rbx
    call paging_root_set_validate_locked
    cmp eax, 1
    jne .apbind_root_rollback
    mov eax, PAGING_APERTURE_ERROR_NONE
    jmp .apbind_release

.apbind_scan_failed:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_VERIFY
    jmp .apbind_rollback_common
.apbind_root_rollback:
    mov dword [rsp + 8], PAGING_APERTURE_ERROR_ROOT_SET
.apbind_rollback_common:
    mov r11, [rsp + 16]
    mov rax, [rsp + 24]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    mov rax, [rsp + 32]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rax
    mov dword [r14 + PAGING_APERTURE_RESOLVER_CONTEXT.flags], 0
    mfence
    mov eax, [rsp + 8]
    jmp .apbind_release
.apbind_manifest:
    mov eax, PAGING_APERTURE_ERROR_MANIFEST
    jmp .apbind_release
.apbind_row_loop_unused:
    jmp .apbind_release
.apbind_rootset:
    mov eax, PAGING_APERTURE_ERROR_ROOT_SET
    jmp .apbind_release
.apbind_stale:
    mov eax, PAGING_APERTURE_ERROR_STALE
    jmp .apbind_release
.apbind_context:
    mov eax, PAGING_APERTURE_ERROR_CONTEXT
    jmp .apbind_release
.apbind_if:
    mov eax, PAGING_APERTURE_ERROR_IF_ENABLED
    jmp .apbind_return
.apbind_locked:
    mov eax, PAGING_APERTURE_ERROR_LOCKED
    jmp .apbind_return
.apbind_fail_nolock:
    mov eax, PAGING_APERTURE_ERROR_CONTEXT
    jmp .apbind_return
.apbind_input_nostack:
    mov eax, PAGING_APERTURE_ERROR_INPUT
    ret
.apbind_release:
    mov [rsp + 8], eax
    call paging_global_lock_release
    mov eax, [rsp + 8]
.apbind_return:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
