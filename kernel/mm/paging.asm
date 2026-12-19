; Project Assembly - read-only x86-64 mapping planner. Paging capture and
; the walker are Rust (kernel/rust/src/mm/walk.rs).
;
; Resolver ABI (System V AMD64): RDI=physical table-page base, RSI=cookie;
; RAX=canonical, page-aligned virtual alias of the complete readable 4 KiB
; table page, or zero on failure. The resolver must independently guarantee
; that the returned alias is a stable, supervisor-readable, non-MMIO mapping.
;
; This module does not modify CR0/CR3/CR4/EFER, page tables, or TLB state.
; It cannot prove the resolver's mapping; the resolver is a trusted backend.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/paging.inc"
%include "include/paging_guard.inc"
%include "include/paging_aperture.inc"
%include "include/page_allocator.inc"
%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"

SECTION .text
EXTERN paging_guard_check_range
EXTERN paging_aperture_check_range
EXTERN paging_aperture_authorize_plan

; paging_resolve_uefi_identity (uefi_resolver.rs), paging_capture_context and
; paging_walk_virtual (walk.rs) are Rust in kernel/rust/src/mm/.

; Build a read-only preflight for mapping one 4-KiB page.
;
; ABI (System V AMD64):
;   RDI = PAGING_EDIT_CONTEXT *
;   RSI = canonical, 4-KiB-aligned virtual address
;   RDX = 4-KiB-aligned physical target page
;   ECX = PAGING_MAP_FLAG_* permissions
;   R8  = PAGING_EDIT_PLAN * output
;   EAX = PAGING_ERROR_* (zero on success)
;
; The target validator is a mandatory policy callback:
;   RDI=physical page, RSI=owner ID, EDX=map flags, RCX=target cookie;
;   EAX=1 only when the page is owned by that owner and eligible for mapping.
; The table resolver is the existing read-only resolver contract. This routine
; never allocates pages, writes a PTE, changes CR*, or invalidates a TLB entry.
;
; A successful plan is only a snapshot/preflight. A future commit backend must
; revalidate CR3, table entries, target ownership, writable aliases, effective
; cache type, serialization, and TLB/PCID/global-page requirements before edits.
GLOBAL paging_plan_map
GLOBAL paging_plan_map_4k
paging_plan_map:
paging_plan_map_4k:
    test rdi, rdi
    jz .plan_input
    test r8, r8
    jz .plan_input
    test rdi, 7
    jnz .plan_input
    mov rax, rdi
    add rax, PAGING_EDIT_CONTEXT_size
    jc .plan_input
    test r8, 7
    jnz .plan_input
    mov rax, r8
    add rax, PAGING_EDIT_PLAN_size
    jc .plan_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104                 ; Aligned; leaf-level local is separate from entry scratch.
    mov qword [rsp + 72], 0      ; Safe error path until paging_info is validated.

    mov rbx, rdi                 ; edit context
    mov rbp, r8                  ; output plan
    mov r14d, ecx                ; preserve requested flags before clearing
    ; Clear caller-visible output before any later validation can fail.
    mov rdi, rbp
    xor eax, eax
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    rep stosq
    mov r12, rsi                 ; virtual page
    mov r13, rdx                 ; physical target page

    ; Validate context and all callback pointers before following them.
    cmp dword [rbx + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .plan_context_error
    mov rdi, [rbx + PAGING_EDIT_CONTEXT.paging_info]
    test rdi, rdi
    jz .plan_context_error
    test rdi, 7
    jnz .plan_context_error
    mov rax, rdi
    add rax, PAGING_INFO_size
    jc .plan_context_error
    mov [rsp + 72], rdi           ; captured paging context
    cmp dword [rdi + PAGING_INFO.flags], 0
    je .plan_context_error
    test dword [rdi + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .plan_context_error

    mov r15, [rbx + PAGING_EDIT_CONTEXT.table_resolver]
    test r15, r15
    jz .plan_context_error
    mov rax, [rbx + PAGING_EDIT_CONTEXT.resolver_cookie]
    mov [rsp + 24], rax
    mov rax, [rbx + PAGING_EDIT_CONTEXT.target_validator]
    test rax, rax
    jz .plan_context_error
    mov [rsp + 8], rax
    mov rax, [rbx + PAGING_EDIT_CONTEXT.target_cookie]
    mov [rsp + 16], rax
    mov eax, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    test eax, eax
    jz .plan_context_error

    ; The mapper supports 4-KiB leaves or explicit 2-MiB PDE leaves.
    ; Cache-control, global, PAT, and software bits are never caller-selectable.
    test r14d, ~PAGING_MAP_FLAG_MASK
    jnz .plan_input_error
    ; This first cache-control extension intentionally exposes only PAT index
    ; zero (PWT=PCD=0, WB) and index three (PWT=PCD=1, UC when PAT[3]=UC).
    ; Partial PWT/PCD combinations and the PAT bit remain unavailable.
    mov eax, r14d
    and eax, PAGING_MAP_FLAG_CACHE_MASK
    cmp eax, 0
    je .plan_cache_flags_valid
    cmp eax, PAGING_MAP_FLAG_CACHE_MASK
    jne .plan_input_error
.plan_cache_flags_valid:
    test r14d, PAGING_MAP_FLAG_LARGE_2M
    jz .plan_4k_alignment
    mov dword [rsp + 88], 2
    test r12, 0x1FFFFF
    jnz .plan_alignment_error
    test r13, 0x1FFFFF
    jnz .plan_alignment_error
    jmp .plan_alignment_valid
.plan_4k_alignment:
    mov dword [rsp + 88], 1
    test r12, 0xFFF
    jnz .plan_alignment_error
    test r13, 0xFFF
    jnz .plan_alignment_error
.plan_alignment_valid:

    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    cmp ecx, 4
    je .plan_four_level
    cmp ecx, 5
    jne .plan_context_error
    cmp dword [rax + PAGING_INFO.virtual_address_bits], 57
    jne .plan_context_error
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .plan_context_error
    jmp .plan_levels_valid
.plan_four_level:
    cmp dword [rax + PAGING_INFO.virtual_address_bits], 48
    jne .plan_context_error
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .plan_context_error
.plan_levels_valid:
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .plan_context_error
    cmp ecx, 52
    ja .plan_context_error
    mov [rsp + 52], ecx
    mov rdx, [rax + PAGING_INFO.root_physical]
    test rdx, 0xFFF
    jnz .plan_alignment_error
    mov ecx, [rsp + 52]
    mov rax, 1
    shl rax, cl
    dec rax
    cmp rdx, rax
    ja .plan_context_error
    mov [rsp + 80], rdx           ; root snapshot
    mov [rsp], rdx               ; current table physical address
    mov rax, [rsp + 72]
    cmp dword [rax + PAGING_INFO.reserved], 0
    jne .plan_context_error
    ; The raw CR3 root bits must agree with the separately captured root, and
    ; all physical-address bits above MAXPHYADDR must be clear.
    mov ecx, [rsp + 52]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    not rdx
    mov rax, [rax + PAGING_INFO.cr3_raw]
    and rax, rdx
    and rax, -4096
    jnz .plan_context_error
    mov rax, [rsp + 72]
    mov rax, [rax + PAGING_INFO.cr3_raw]
    and rax, -4096
    cmp rax, [rsp + 80]
    jne .plan_context_error

    ; Check canonicality by sign-extending the configured linear-address width.
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    mov edx, 64
    sub edx, ecx
    mov ecx, edx
    mov rax, r12
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .plan_noncanonical

    ; Physical target must fit MAXPHYADDR, not merely the 52-bit PTE field.
    mov ecx, [rsp + 52]
    mov rax, r13
    shr rax, cl
    test rax, rax
    jnz .plan_context_error

    ; NX is legal only when the captured EFER.NXE state is active.
    test r14d, PAGING_MAP_FLAG_NX
    jz .plan_nx_policy_valid
    mov rax, [rsp + 72]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .plan_context_error
.plan_nx_policy_valid:

    ; Every planned 4-KiB or 2-MiB leaf is checked against the global virtual
    ; guard registry. The commit backend re-runs this planner while holding the
    ; shared mutation lock, so a concurrent reservation cannot race a commit.
    mov rdi, [rsp + 80]            ; target root physical snapshot
    mov rsi, r12                   ; requested virtual base
    cmp dword [rsp + 88], 2
    jne .plan_guard_4k
    mov edx, 0x200000
    jmp .plan_guard_check
.plan_guard_4k:
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
.plan_guard_check:
    call paging_guard_check_range
    test eax, eax
    jnz .plan_guard_error

    ; Ordinary plans cannot overlap any root-scoped aperture reservation,
    ; including the deliberately unmapped sparse hash slots.
    mov rdi, [rsp + 80]
    mov rsi, r12
    cmp dword [rsp + 88], 2
    jne .plan_aperture_4k
    mov edx, 0x200000
    jmp .plan_aperture_check
.plan_aperture_4k:
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
.plan_aperture_check:
    call paging_aperture_check_range
    test eax, eax
    jz .plan_aperture_clear
    cmp eax, PAGING_APERTURE_ERROR_RESERVED
    jne .plan_guard_error
    ; A capability authorizes only the exact 4-KiB RO/S/NX/WB manifest slot.
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov ecx, r14d
    cmp dword [rsp + 88], 2
    jne .plan_aperture_authorize_4k
    mov r8d, 0x200000
    jmp .plan_aperture_authorize
.plan_aperture_authorize_4k:
    mov r8d, PAGE_ALLOCATOR_PAGE_SIZE
.plan_aperture_authorize:
    call paging_aperture_authorize_plan
    test eax, eax
    jnz .plan_guard_error
    jmp .plan_aperture_done
.plan_aperture_clear:
    cmp qword [rbx + PAGING_EDIT_CONTEXT.reserved], 0
    jne .plan_context_error
.plan_aperture_done:

    ; The policy callback must validate ownership and mapping eligibility for
    ; the exact target page. No page-table state has been read or changed yet.
    mov rax, [rsp + 8]
    mov rdi, r13
    mov esi, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    mov edx, r14d
    mov rcx, [rsp + 16]
    call rax
    cmp eax, 1
    jne .plan_target_error

    ; Clear and populate the bounded output snapshot.
    mov rdi, rbp
    xor eax, eax
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    rep stosq
    mov [rbp + PAGING_EDIT_PLAN.virtual_address], r12
    mov [rbp + PAGING_EDIT_PLAN.physical_address], r13
    mov rax, [rsp + 72]
    mov eax, [rax + PAGING_INFO.level_count]
    mov [rbp + PAGING_EDIT_PLAN.level_count], eax
    mov [rbp + PAGING_EDIT_PLAN.map_flags], r14d
    mov eax, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    mov [rbp + PAGING_EDIT_PLAN.owner_id], eax
    mov rax, [rsp + 80]
    mov [rbp + PAGING_EDIT_PLAN.root_physical], rax
    mov rax, [rsp + 72]
    mov rax, [rax + PAGING_INFO.cr3_raw]
    mov [rbp + PAGING_EDIT_PLAN.cr3_raw], rax

    ; Compose the requested leaf using only supported policy bits.
    mov rax, r13
    or rax, 1
    test r14d, PAGING_MAP_FLAG_LARGE_2M
    jz .plan_leaf_size_ready
    or rax, 0x80             ; PS=1 denotes a 2-MiB PDE leaf
.plan_leaf_size_ready:
    test r14d, PAGING_MAP_FLAG_WRITE
    jz .plan_leaf_no_write
    or rax, 2
.plan_leaf_no_write:
    test r14d, PAGING_MAP_FLAG_USER
    jz .plan_leaf_no_user
    or rax, 4
.plan_leaf_no_user:
    test r14d, PAGING_MAP_FLAG_PWT
    jz .plan_leaf_no_pwt
    or rax, (1 << 3)
.plan_leaf_no_pwt:
    test r14d, PAGING_MAP_FLAG_PCD
    jz .plan_leaf_no_pcd
    or rax, (1 << 4)
.plan_leaf_no_pcd:
    test r14d, PAGING_MAP_FLAG_NX
    jz .plan_leaf_done
    bts rax, 63
.plan_leaf_done:
    mov [rbp + PAGING_EDIT_PLAN.leaf_entry], rax

    ; Existing ancestors begin with permissive RW/US state; every present
    ; ancestor can only remove rights. NX is accumulated separately.
    mov dword [rsp + 32], 3       ; bit0=write allowed, bit1=user allowed
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    mov [rsp + 36], ecx
    mov dword [rsp + 40], 0       ; output index ordinal

    ; Precompute every root-to-leaf index before walking. If the first absent
    ; parent is high in the tree, the plan still carries lower-level indices.
.plan_precompute_indices:
    mov eax, [rsp + 36]
    test eax, eax
    jz .plan_indices_ready
    dec eax
    imul eax, 9
    add eax, 12
    mov [rsp + 48], eax
    mov rax, r12
    mov ecx, [rsp + 48]
    shr rax, cl
    and eax, 0x1FF
    mov ecx, [rsp + 40]
    shl rcx, 3
    lea rdx, [rbp + PAGING_EDIT_PLAN.indices]
    add rdx, rcx
    mov [rdx], rax
    dec dword [rsp + 36]
    inc dword [rsp + 40]
    jmp .plan_precompute_indices
.plan_indices_ready:
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    mov [rsp + 36], ecx
    mov dword [rsp + 40], 0

.plan_walk_level:
    mov eax, [rsp + 36]
    test eax, eax
    jz .plan_context_error
    mov ecx, eax
    dec ecx
    imul ecx, 9
    add ecx, 12
    mov [rsp + 48], ecx

    mov rax, r12
    shr rax, cl
    and eax, 0x1FF
    mov [rsp + 44], eax
    mov ecx, [rsp + 40]
    shl rcx, 3
    lea rdx, [rbp + PAGING_EDIT_PLAN.indices]
    add rdx, rcx
    mov eax, [rsp + 44]
    mov [rdx], rax

    ; Resolve this whole table page through the trusted read-only callback.
    mov rdi, [rsp]
    mov rsi, [rsp + 24]
    call r15
    test rax, rax
    jz .plan_resolver_error
    test rax, 0xFFF
    jnz .plan_resolver_error
    mov [rsp + 56], rax

    ; Both ends of the complete table page must be canonical.
    mov rdx, [rsp + 72]
    mov ecx, [rdx + PAGING_INFO.virtual_address_bits]
    mov eax, 64
    sub eax, ecx
    mov ecx, eax
    mov rdx, [rsp + 56]
    mov rax, rdx
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .plan_resolver_error
    add rdx, 4095
    jc .plan_resolver_error
    mov rax, rdx
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .plan_resolver_error

    mov eax, [rsp + 44]
    mov rdx, [rsp + 56]
    mov r10, [rdx + rax * 8]
    mov [rsp + 64], r10
    test r10, 1
    jnz .plan_present_entry

    ; Do not overwrite nonzero software or reserved metadata in a non-present
    ; slot. A zero slot is a clean point where a later commit may add tables.
    test r10, r10
    jnz .plan_reserved_error
    mov eax, [rsp + 36]
    cmp eax, [rsp + 88]
    je .plan_leaf_slot_available
    mov rdx, [rsp]
    mov [rbp + PAGING_EDIT_PLAN.parent_table_physical], rdx
    mov [rbp + PAGING_EDIT_PLAN.missing_level], eax
    jmp .plan_check_parent_permissions

.plan_leaf_slot_available:
    mov rdx, [rsp]
    mov [rbp + PAGING_EDIT_PLAN.parent_table_physical], rdx
    ; 4-KiB PTE slots need no new table here. A 2-MiB request deliberately
    ; enters the full commit path with missing_level=2 and zero new tables.
    cmp dword [rsp + 88], 2
    jne .plan_check_parent_permissions
    mov dword [rbp + PAGING_EDIT_PLAN.missing_level], 2
    jmp .plan_check_parent_permissions

.plan_present_entry:
    ; Reject reserved high bits and NX use without EFER.NXE.
    bt r10, 63
    jnc .plan_entry_nx_valid
    mov rax, [rsp + 72]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .plan_reserved_error
    or dword [rsp + 32], 4       ; one existing ancestor is NX
.plan_entry_nx_valid:
    mov rax, 0x7FF0000000000000  ; bits 52..62 are reserved in non-leaf entries
    test r10, rax
    jnz .plan_reserved_error

    ; Reject physical address bits above MAXPHYADDR.
    mov ecx, [rsp + 52]
    mov rax, 1
    shl rax, cl
    dec rax
    mov r11, 0x000FFFFFFFFFF000
    and rax, r11
    not rax
    mov rdx, r10
    and rdx, r11
    test rdx, rax
    jnz .plan_reserved_error

    ; A present requested leaf is always a conflict. A 2-MiB request also
    ; rejects an existing PT pointer rather than attempting huge-page demotion.
    mov eax, [rsp + 36]
    cmp eax, [rsp + 88]
    je .plan_conflict_error

    ; Dirty and Global are reserved in the non-leaf entries traversed here.
    test r10, ((1 << 6) | (1 << 8))
    jnz .plan_reserved_error

    ; Existing large-page ancestors are never demoted by this planner.
    test r10, 0x80
    jz .plan_nonleaf_size_valid
    cmp eax, 2
    je .plan_huge_conflict
    cmp eax, 3
    je .plan_huge_conflict
    jmp .plan_reserved_error
.plan_huge_conflict:
    mov eax, PAGING_ERROR_UNSUPPORTED
    jmp .plan_fail
.plan_nonleaf_size_valid:
    test r10, 2
    jnz .plan_parent_write_valid
    and dword [rsp + 32], ~1
.plan_parent_write_valid:
    test r10, 4
    jnz .plan_parent_user_valid
    and dword [rsp + 32], ~2
.plan_parent_user_valid:

    ; Continue through the child table named by this non-leaf entry.
    mov rax, 0x000FFFFFFFFFF000
    and r10, rax
    mov [rsp], r10
    dec dword [rsp + 36]
    inc dword [rsp + 40]
    jmp .plan_walk_level

.plan_check_parent_permissions:
    mov eax, [rsp + 32]
    test r14d, PAGING_MAP_FLAG_WRITE
    jz .plan_parent_write_ok
    test eax, 1
    jz .plan_permission_error
.plan_parent_write_ok:
    test r14d, PAGING_MAP_FLAG_USER
    jz .plan_parent_user_ok
    test eax, 2
    jz .plan_permission_error
.plan_parent_user_ok:
    test r14d, PAGING_MAP_FLAG_NX
    jnz .plan_parent_exec_ok
    test eax, 4
    jnz .plan_permission_error
.plan_parent_exec_ok:
    mov dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    test dword [rbp + PAGING_EDIT_PLAN.missing_level], -1
    jz .plan_success
    or dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_MISSING
.plan_success:
    mov rax, [rsp + 72]
    mov dword [rax + PAGING_INFO.last_error], PAGING_ERROR_NONE
    xor eax, eax
    jmp .plan_done

.plan_input_error:
    mov eax, PAGING_ERROR_INPUT
    jmp .plan_fail
.plan_alignment_error:
    mov eax, PAGING_ERROR_ALIGNMENT
    jmp .plan_fail
.plan_noncanonical:
    mov eax, PAGING_ERROR_NONCANONICAL
    jmp .plan_fail
.plan_resolver_error:
    mov eax, PAGING_ERROR_RESOLVER
    jmp .plan_fail
.plan_reserved_error:
    mov eax, PAGING_ERROR_RESERVED
    jmp .plan_fail
.plan_conflict_error:
    mov eax, PAGING_ERROR_MAP_CONFLICT
    jmp .plan_fail
.plan_permission_error:
    mov eax, PAGING_ERROR_MAP_PERMISSION
    jmp .plan_fail
.plan_target_error:
    mov eax, PAGING_ERROR_MAP_TARGET
    jmp .plan_fail
.plan_guard_error:
    ; Preserve the exact fail-closed guard/registry error from the checker.
    jmp .plan_fail
.plan_context_error:
    mov eax, PAGING_ERROR_MAP_CONTEXT
.plan_fail:
    mov rdx, [rsp + 72]
    test rdx, rdx
    jz .plan_done
    mov [rdx + PAGING_INFO.last_error], eax
.plan_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.plan_input:
    mov eax, PAGING_ERROR_INPUT
    ret
