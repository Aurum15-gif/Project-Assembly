; Project Assembly - bounded, exhaustive page-table alias guard.
;
; paging_alias_guard_callback(RDI=operation, RSI=physical base, RDX=length,
;                             RCX=CACHE_POLICY_INFO *, R8=GUARD_CONTEXT *)
;   operation 1 (BEGIN): validate and scan every root while holding the global
;       page-table mutation lock; return EAX=1 and retain the lock only if no
;       present 4-KiB/2-MiB/1-GiB leaf overlaps the target physical interval.
;   operation 2 (END): verify the exact active guard transaction and release
;       the lock; return EAX=1 only after release.
;   operation 3 (VALIDATE/SEAL): scan the READY root inventory without a target
;       interval, then seal it COMPLETE|SEALED and release the lock.
;   operation 4 (VERIFY MANIFEST): scan every root against the existing sealed
;       manifest without clearing/rebuilding it. May borrow the lock only when
;       the current CPU is its verified owner; otherwise acquires it normally.
;
; The root inventory must be sealed and complete. Its active root must include
; the inherited UEFI/firmware mappings. The root manager must update that set
; only while holding paging_global_mutation_lock. Each root resolver must
; provide a stable read-only alias of each table page; each owner validator
; must reject non-table/device pages and untrusted shared/cyclic tables.
;
; This module does not map, unmap, dereference ECAM, or access PCI registers.
; Mapping/unmapping backends must use the exported global lock and consult the
; MMIO registry before publishing any new alias. That registry enforcement is
; a separate integration gate; until it is complete, ECAM mapping stays off.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/page_allocator.inc"
%include "include/cache_policy.inc"

EXTERN cache_policy_range_is_mtrr_uc
EXTERN paging_space_check_active_snapshot
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release

GLOBAL paging_alias_guard_callback
GLOBAL paging_alias_guard_refresh_locked
GLOBAL paging_global_mutation_lock
GLOBAL paging_alias_scan_table
GLOBAL paging_alias_guard_held_for_range
GLOBAL paging_alias_manifest_ready
GLOBAL paging_alias_manifest_count
GLOBAL paging_alias_manifest_generation
GLOBAL paging_alias_manifest_hash
GLOBAL paging_alias_manifest_find
GLOBAL paging_alias_manifest_validate

%define AG_LOCAL_BASE       0
%define AG_LOCAL_END        8
%define AG_LOCAL_CACHE     16
%define AG_LOCAL_CONTEXT   24
%define AG_LOCAL_ROOTSET   32
%define AG_LOCAL_ROOTS     40
%define AG_LOCAL_COUNT     48
%define AG_LOCAL_INDEX     52
%define AG_LOCAL_ACTIVE    56
%define AG_LOCAL_STATUS    60
%define AG_LOCAL_STATE     64
%define AG_LOCAL_ROOTS_END 184
%define AG_LOCAL_ROOTSET_END 192
%define AG_LOCAL_ROOT_GEN  200
%define AG_LOCAL_MODE      208 ; 0=range guard, 1=initial build, 2=verify, 3=guarded refresh
%define AG_LOCAL_LOCK_ACQUIRED 212
%define AG_LOCAL_FRAME    216

; PAGING_ALIAS_SCAN_STATE, private stack record:
;   +0 target base, +8 target end, +16 PAGING_INFO *, +24 resolver,
;   +32 resolver cookie, +40 owner validator, +48 owner cookie,
;   +56 visited tables, +60 visit limit, +64 reserved, +72 reserved,
;   +80 ancestor table physical addresses indexed by (level-1).
%define AG_STATE_BASE       0
%define AG_STATE_END        8
%define AG_STATE_INFO      16
%define AG_STATE_RESOLVER  24
%define AG_STATE_RES_COOKIE 32
%define AG_STATE_OWNER     40
%define AG_STATE_OWNER_COOKIE 48
%define AG_STATE_VISITS    56
%define AG_STATE_LIMIT     60
%define AG_STATE_MANIFEST  64
%define AG_STATE_TOLERATE  72 ; 1: skip overlaps (firmware root, MTRR-UC target)
%define AG_STATE_ANCESTORS 80

SECTION .text

paging_alias_guard_refresh_locked:
paging_alias_guard_callback:
    cmp rdi, 2
    je paging_alias_guard_end
    cmp rdi, 1
    je .begin_range
    cmp rdi, 3
    je .begin_validate_roots
    cmp rdi, 4
    je .begin_verify_manifest
    cmp rdi, 5
    je .begin_refresh_locked
    jmp .callback_fail
.callback_fail:
    xor eax, eax
    ret
.begin_range:
    mov r11d, 0
    jmp .begin_common
.begin_validate_roots:
    ; Rebuild the sealed manifest from the complete root inventory.
    test rsi, rsi
    jnz .callback_fail
    test rdx, rdx
    jnz .callback_fail
    mov r11d, 1
    jmp .begin_common
.begin_verify_manifest:
    ; Validate against the existing sealed manifest without clearing or adding entries.
    test rsi, rsi
    jnz .callback_fail
    test rdx, rdx
    jnz .callback_fail
    mov r11d, 2
    jmp .begin_common
.begin_refresh_locked:
    ; Refresh is legal only within the exact active range transaction.
    test rsi, rsi
    jz .callback_fail
    test rdx, rdx
    jz .callback_fail
    mov r11d, 3
.begin_common:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, AG_LOCAL_FRAME       ; aligned before all nested calls

    mov [rsp + AG_LOCAL_MODE], r11d
    mov r12, rsi                  ; target physical base, zero in validate-only mode
    mov r13, rdx                  ; target byte length, zero in validate-only mode
    mov r14, rcx                  ; cache-policy snapshot
    mov r15, r8                   ; guard context
    mov qword [rsp + AG_LOCAL_CONTEXT], 0
    mov dword [rsp + AG_LOCAL_LOCK_ACQUIRED], 0
    mov qword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_INPUT
    cmp dword [rsp + AG_LOCAL_MODE], 1
    je .begin_invalidate_manifest
    cmp dword [rsp + AG_LOCAL_MODE], 3
    jne .begin_manifest_invalidate_done
.begin_invalidate_manifest:
    ; A failed refresh after a page-table publication must never leave the
    ; previous, now-stale manifest advertised as ready.
    mov dword [rel paging_alias_manifest_ready], 0
    mov qword [rel paging_alias_manifest_generation], 0
.begin_manifest_invalidate_done:

    ; Validate scalar envelope and immutable input records before taking lock.
    cmp dword [rsp + AG_LOCAL_MODE], 0
    je .begin_validate_range
    cmp dword [rsp + AG_LOCAL_MODE], 3
    jne .begin_range_done
.begin_validate_range:
    test r12, r12
    jz .begin_fail
    test r13, r13
    jz .begin_fail
    test r12, 0xFFF
    jnz .begin_fail
    test r13, 0xFFF
    jnz .begin_fail
    add r13, r12
    jc .begin_fail
.begin_range_done:
    test r14, r14
    jz .begin_fail
    test r14, 7
    jnz .begin_fail
    test r15, r15
    jz .begin_fail
    test r15, 7
    jnz .begin_fail
    mov rax, r15
    add rax, PAGING_ALIAS_GUARD_CONTEXT_size
    jc .begin_fail
    mov [rsp + AG_LOCAL_CONTEXT], r15
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .begin_fail
    ; Other known cache flags may be present; require the mandatory subset.
    mov eax, [r14 + CACHE_POLICY_INFO.flags]
    and eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    cmp eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    jne .begin_fail
    cmp dword [r14 + CACHE_POLICY_INFO.reserved0], 0
    jne .begin_fail
    mov ecx, [r14 + CACHE_POLICY_INFO.physical_address_bits]
    cmp ecx, 32
    jb .begin_fail
    cmp ecx, 52
    ja .begin_fail
    mov rax, 1
    shl rax, cl
    cmp r13, rax                 ; end may equal 2^MAXPHYADDR
    ja .begin_fail
    mov rax, cr0
    cmp rax, [r14 + CACHE_POLICY_INFO.cr0_snapshot]
    jne .begin_fail
    mov ecx, 0x277               ; Live IA32_PAT must still match the snapshot.
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r14 + CACHE_POLICY_INFO.pat_msr]
    jne .begin_fail

    cmp dword [r15 + PAGING_ALIAS_GUARD_CONTEXT.flags], PAGING_ALIAS_GUARD_CONTEXT_VALID
    jne .begin_fail
    cmp qword [r15 + PAGING_ALIAS_GUARD_CONTEXT.reserved], 0
    jne .begin_fail
    mov eax, [r15 + PAGING_ALIAS_GUARD_CONTEXT.visit_limit]
    test eax, eax
    jz .begin_fail
    cmp eax, PAGING_ALIAS_GUARD_MAX_TABLES
    ja .begin_fail
    mov rax, [r15 + PAGING_ALIAS_GUARD_CONTEXT.root_set]
    test rax, rax
    jz .begin_fail
    test rax, 7
    jnz .begin_fail
    mov [rsp + AG_LOCAL_ROOTSET], rax
    mov rdx, rax
    add rdx, PAGING_ROOT_SET_INFO_size
    jc .begin_fail
    ; Context/cache/header overlap is checked again under the global lock.
    mov [rsp + AG_LOCAL_ROOTSET_END], rdx
    cmp dword [rsp + AG_LOCAL_MODE], 3
    jne .begin_store_scan_range
    mov qword [rsp + AG_LOCAL_BASE], 0
    mov qword [rsp + AG_LOCAL_END], 0
    jmp .begin_scan_range_stored
.begin_store_scan_range:
    mov [rsp + AG_LOCAL_BASE], r12
    mov [rsp + AG_LOCAL_END], r13
.begin_scan_range_stored:
    mov [rsp + AG_LOCAL_CACHE], r14
    mov [rsp + AG_LOCAL_CONTEXT], r15

    ; The guard is non-blocking and requires IF=0; callers may not deadlock if
    ; an interrupt handler attempts a nested page-table mutation.
    pushfq
    pop rax
    test rax, 0x200
    jnz .begin_fail
    cmp dword [rsp + AG_LOCAL_MODE], 2
    je .begin_check_borrowed_lock
    cmp dword [rsp + AG_LOCAL_MODE], 3
    jne .begin_try_lock
.begin_check_borrowed_lock:
    ; Modes 2 and 3 may borrow only the current lock owner. Mode 3 additionally
    ; validates the active range tuple before rebuilding the sealed manifest.
    call paging_global_lock_is_owned
    cmp eax, 1
    je .begin_borrowed_lock
    cmp dword [rsp + AG_LOCAL_MODE], 3
    je .begin_fail                 ; refresh must never acquire a new lock
.begin_try_lock:
    call paging_global_lock_try_acquire
    test eax, eax
    jz .begin_locked
    mov dword [rsp + AG_LOCAL_LOCK_ACQUIRED], 1
    jmp .begin_have_lock
.begin_borrowed_lock:
    mov dword [rsp + AG_LOCAL_LOCK_ACQUIRED], 0
.begin_have_lock:
    cmp dword [rsp + AG_LOCAL_MODE], 3
    je .refresh_require_active_guard
    cmp qword [rel paging_alias_guard_active], 0
    jne .root_set_fail
    jmp .guard_state_valid
.refresh_require_active_guard:
    cmp qword [rel paging_alias_guard_active], 1
    jne .root_set_fail
    mov rdi, r12
    mov rsi, r13
    sub rsi, r12
    call paging_alias_guard_held_for_range
    cmp eax, 1
    jne .root_set_fail
    mov rax, [rsp + AG_LOCAL_CACHE]
    cmp rax, [rel paging_alias_guard_cache]
    jne .root_set_fail
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    cmp rax, [rel paging_alias_guard_context]
    jne .root_set_fail
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    cmp rax, [rel paging_alias_guard_root_set]
    jne .root_set_fail
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    cmp rdx, [rel paging_alias_guard_generation]
    jne .root_set_fail
    mov rdx, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    cmp rdx, [rel paging_alias_guard_roots_pointer]
    jne .root_set_fail
    mov edx, [rax + PAGING_ROOT_SET_INFO.count]
    cmp edx, [rel paging_alias_guard_root_count]
    jne .root_set_fail
    mov edx, [rax + PAGING_ROOT_SET_INFO.capacity]
    cmp edx, [rel paging_alias_guard_root_capacity]
    jne .root_set_fail
.guard_state_valid:

    ; Revalidate the sealed root inventory while serialized.
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    cmp dword [rsp + AG_LOCAL_MODE], 1
    je .root_set_require_unsealed
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .root_set_fail
    jmp .root_set_flags_ok
.root_set_require_unsealed:
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAG_READY
    jne .root_set_fail
    jmp .root_set_flags_ok
.root_set_require_sealed:
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .root_set_fail
.root_set_flags_ok:
    cmp dword [rax + PAGING_ROOT_SET_INFO.reserved0], 0
    jne .root_set_fail
    cmp qword [rax + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .root_set_fail
    mov ecx, [rax + PAGING_ROOT_SET_INFO.count]
    test ecx, ecx
    jz .root_set_fail
    cmp ecx, PAGING_ROOT_SET_MAX_ROOTS
    ja .root_set_fail
    cmp dword [rax + PAGING_ROOT_SET_INFO.capacity], PAGING_ROOT_SET_MAX_ROOTS
    ja .root_set_fail
    cmp ecx, [rax + PAGING_ROOT_SET_INFO.capacity]
    ja .root_set_fail
    mov [rsp + AG_LOCAL_COUNT], ecx
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    test rdx, rdx
    jz .root_set_fail
    mov [rsp + AG_LOCAL_ROOT_GEN], rdx
    mov rdx, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    test rdx, rdx
    jz .root_set_fail
    test rdx, 7
    jnz .root_set_fail
    mov r8d, [rax + PAGING_ROOT_SET_INFO.capacity]
    imul r8, r8, PAGING_ROOT_DESCRIPTOR_size
    add r8, rdx
    jc .root_set_fail
    mov [rsp + AG_LOCAL_ROOTS], rdx
    mov [rsp + AG_LOCAL_ROOTS_END], r8
    ; Header and descriptor storage must not alias each other or the two
    ; caller records used throughout this callback.
    cmp rdx, [rsp + AG_LOCAL_ROOTSET_END]
    jae .root_set_header_disjoint
    cmp r8, [rsp + AG_LOCAL_ROOTSET]
    jbe .root_set_header_disjoint
    jmp .root_set_fail
.root_set_header_disjoint:
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov rcx, rax
    add rcx, PAGING_ALIAS_GUARD_CONTEXT_size
    jc .root_set_fail
    cmp [rsp + AG_LOCAL_ROOTS], rcx
    jae .root_context_disjoint
    cmp [rsp + AG_LOCAL_ROOTS_END], rax
    jbe .root_context_disjoint
    jmp .root_set_fail
.root_context_disjoint:
    mov rax, [rsp + AG_LOCAL_CACHE]
    mov rcx, rax
    add rcx, CACHE_POLICY_INFO_size
    jc .root_set_fail
    cmp [rsp + AG_LOCAL_ROOTS], rcx
    jae .root_cache_disjoint
    cmp [rsp + AG_LOCAL_ROOTS_END], rax
    jbe .root_cache_disjoint
    jmp .root_set_fail
.root_cache_disjoint:
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    add rax, PAGING_ALIAS_GUARD_CONTEXT_size
    cmp [rsp + AG_LOCAL_CACHE], rax
    jae .context_cache_disjoint
    mov rdx, [rsp + AG_LOCAL_CACHE]
    add rdx, CACHE_POLICY_INFO_size
    jc .root_set_fail
    cmp rdx, [rsp + AG_LOCAL_CONTEXT]
    jbe .context_cache_disjoint
    jmp .root_set_fail
.context_cache_disjoint:
    ; Root-set header must also be disjoint from both caller records.
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    mov rdx, [rsp + AG_LOCAL_ROOTSET_END]
    mov rcx, [rsp + AG_LOCAL_CONTEXT]
    add rcx, PAGING_ALIAS_GUARD_CONTEXT_size
    jc .root_set_fail
    cmp rax, rcx
    jae .root_header_context_disjoint
    cmp rdx, [rsp + AG_LOCAL_CONTEXT]
    jbe .root_header_context_disjoint
    jmp .root_set_fail
.root_header_context_disjoint:
    mov rcx, [rsp + AG_LOCAL_CACHE]
    add rcx, CACHE_POLICY_INFO_size
    jc .root_set_fail
    cmp rax, rcx
    jae .root_header_cache_disjoint
    cmp rdx, [rsp + AG_LOCAL_CACHE]
    jbe .root_header_cache_disjoint
    jmp .root_set_fail
.root_header_cache_disjoint:
    cmp dword [rsp + AG_LOCAL_MODE], 1
    je .manifest_reset
    cmp dword [rsp + AG_LOCAL_MODE], 3
    jne .manifest_reset_done
.manifest_reset:
    mov dword [rel paging_alias_manifest_ready], 0
    mov dword [rel paging_alias_manifest_count], 0
    mov qword [rel paging_alias_manifest_generation], 0
    lea rdi, [rel paging_alias_manifest_hash]
    xor eax, eax
    mov ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    cld
    rep stosq
.manifest_reset_done:
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], PAGING_ALIAS_ERROR_NONE
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], -1
    mov qword [rax + PAGING_ALIAS_GUARD_CONTEXT.tables_scanned], 0

    mov dword [rsp + AG_LOCAL_INDEX], 0
    mov dword [rsp + AG_LOCAL_ACTIVE], 0
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_ROOT
.root_loop:
    mov eax, [rsp + AG_LOCAL_INDEX]
    cmp eax, [rsp + AG_LOCAL_COUNT]
    jae .root_loop_done
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, [rsp + AG_LOCAL_ROOTS]
    mov rbp, rax                  ; current root descriptor
    cmp dword [rbp + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .root_fail
    mov eax, [rbp + PAGING_ROOT_DESCRIPTOR.flags]
    test eax, ~PAGING_ROOT_FLAG_MASK
    jnz .root_fail
    test eax, PAGING_ROOT_FLAG_VALID
    jz .root_fail
    test eax, PAGING_ROOT_FLAG_ACTIVE
    jnz .root_active
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    je .root_flags_ok
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE | PAGING_ROOT_FLAG_RETIRING)
    jne .root_fail
    jmp .root_flags_ok
.root_active:
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    je .root_active_count
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    jne .root_fail
.root_active_count:
    inc dword [rsp + AG_LOCAL_ACTIVE]
.root_flags_ok:
    mov rax, [rbp + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rax, rax
    jz .root_fail
    test rax, 7
    jnz .root_fail
    mov rdx, rax
    add rdx, PAGING_INFO_size
    jc .root_fail
    mov rdi, [rsp + AG_LOCAL_ROOTSET]
    add rdi, PAGING_ROOT_SET_INFO_size
    cmp rax, rdi
    jae .root_info_header_disjoint
    cmp rdx, [rsp + AG_LOCAL_ROOTSET]
    jbe .root_info_header_disjoint
    jmp .root_fail
.root_info_header_disjoint:
    mov rdi, [rsp + AG_LOCAL_ROOTS]
    mov esi, [rsp + AG_LOCAL_COUNT]   ; dword count; INDEX shares the next dword
    imul rsi, PAGING_ROOT_DESCRIPTOR_size
    add rdi, rsi                 ; exact populated descriptor-array end
    jc .root_fail
    cmp rax, rdi
    jae .root_info_array_disjoint
    cmp rdx, [rsp + AG_LOCAL_ROOTS]
    jbe .root_info_array_disjoint
    jmp .root_fail
.root_info_array_disjoint:
    mov rdi, [rsp + AG_LOCAL_CONTEXT]
    add rdi, PAGING_ALIAS_GUARD_CONTEXT_size
    jc .root_fail
    cmp rax, rdi
    jae .root_info_context_disjoint
    cmp rdx, [rsp + AG_LOCAL_CONTEXT]
    jbe .root_info_context_disjoint
    jmp .root_fail
.root_info_context_disjoint:
    mov rdi, [rsp + AG_LOCAL_CACHE]
    add rdi, CACHE_POLICY_INFO_size
    jc .root_fail
    cmp rax, rdi
    jae .root_info_cache_disjoint
    cmp rdx, [rsp + AG_LOCAL_CACHE]
    jbe .root_info_cache_disjoint
    jmp .root_fail
.root_info_cache_disjoint:
    ; Every PAGING_INFO record must be a distinct non-overlapping object.
    mov ecx, [rsp + AG_LOCAL_INDEX]
    test ecx, ecx
    jz .root_info_unique
    xor edx, edx
.root_info_unique_loop:
    cmp edx, ecx
    jae .root_info_unique
    mov r8, rdx
    imul r8, PAGING_ROOT_DESCRIPTOR_size
    add r8, [rsp + AG_LOCAL_ROOTS]
    mov r8, [r8 + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov r9, r8
    add r9, PAGING_INFO_size
    jc .root_fail
    cmp rax, r9
    jae .root_info_pair_next
    mov rsi, rax
    add rsi, PAGING_INFO_size
    jc .root_fail
    cmp r8, rsi
    jae .root_info_pair_next
    jmp .root_fail
.root_info_pair_next:
    inc edx
    jmp .root_info_unique_loop
.root_info_unique:
    mov r12, rax                  ; paging info pointer for this descriptor
    cmp dword [r12 + PAGING_INFO.flags], 0
    je .root_fail
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .root_fail
    cmp dword [r12 + PAGING_INFO.reserved], 0
    jne .root_fail
    mov eax, [r12 + PAGING_INFO.flags]
    test eax, ~(PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jnz .root_fail
    mov rax, cr0
    cmp rax, [r12 + PAGING_INFO.cr0]
    jne .root_fail
    mov rax, cr4
    cmp rax, [r12 + PAGING_INFO.cr4]
    jne .root_fail
    mov ecx, 0xC0000080
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r12 + PAGING_INFO.efer]
    jne .root_fail
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .root_fail
    cmp ecx, 52
    ja .root_fail
    cmp ecx, [r14 + CACHE_POLICY_INFO.physical_address_bits]
    jne .root_fail
    mov rax, [r12 + PAGING_INFO.cr3_raw]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rax, rdx
    cmp rax, [r12 + PAGING_INFO.root_physical]
    jne .root_fail
    cmp dword [r12 + PAGING_INFO.level_count], 4
    je .root_mode_four
    cmp dword [r12 + PAGING_INFO.level_count], 5
    jne .root_fail
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 57
    jne .root_fail
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .root_fail
    bt qword [r12 + PAGING_INFO.cr4], 12 ; CR4.LA57 must match the root depth.
    jnc .root_fail
    jmp .root_mode_ok
.root_mode_four:
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 48
    jne .root_fail
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .root_fail
    bt qword [r12 + PAGING_INFO.cr4], 12
    jc .root_fail
.root_mode_ok:
    ; Long-mode page walking requires CR4.PAE and EFER.LMA.  The NXE
    ; metadata bit must agree with the live (snapshot-equal) EFER.NXE bit.
    bt qword [r12 + PAGING_INFO.cr4], 5
    jnc .root_fail
    bt qword [r12 + PAGING_INFO.efer], 10
    jnc .root_fail
    bt qword [r12 + PAGING_INFO.efer], 11
    setc al
    mov edx, [r12 + PAGING_INFO.flags]
    and edx, PAGING_FLAG_NXE
    setnz dl
    cmp al, dl
    jne .root_fail

    mov rax, [r12 + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .root_fail
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    cmp rax, rdx
    jae .root_fail
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.table_resolver], 0
    je .root_fail
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .root_fail

    ; Reject duplicate root physical addresses, even if metadata pointers differ.
    mov ecx, [rsp + AG_LOCAL_INDEX]
    test ecx, ecx
    jz .root_unique
    xor edx, edx
.root_unique_loop:
    cmp edx, ecx
    jae .root_unique
    mov r8, rdx
    imul r8, PAGING_ROOT_DESCRIPTOR_size
    add r8, [rsp + AG_LOCAL_ROOTS]
    mov r8, [r8 + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, [r8 + PAGING_INFO.root_physical]
    je .root_fail
    inc edx
    jmp .root_unique_loop
.root_unique:
    ; Every root is walked in full. The active root is also checked against live
    ; CR0/CR3/CR4/EFER so UEFI-inherited aliases cannot be silently omitted.
    mov eax, [rbp + PAGING_ROOT_DESCRIPTOR.flags]
    test eax, PAGING_ROOT_FLAG_ACTIVE
    jz .root_scan
    mov rdi, r12
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .active_root_fail
.root_scan:
    mov rax, [rsp + AG_LOCAL_BASE]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_BASE], rax
    mov rax, [rsp + AG_LOCAL_END]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_END], rax
    mov [rsp + AG_LOCAL_STATE + AG_STATE_INFO], r12
    mov rax, [rbp + PAGING_ROOT_DESCRIPTOR.table_resolver]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_RESOLVER], rax
    mov rax, [rbp + PAGING_ROOT_DESCRIPTOR.resolver_cookie]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_RES_COOKIE], rax
    mov rax, [rbp + PAGING_ROOT_DESCRIPTOR.table_owner_validator]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_OWNER], rax
    mov rax, [rbp + PAGING_ROOT_DESCRIPTOR.owner_cookie]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_OWNER_COOKIE], rax
    mov eax, [rsp + AG_LOCAL_MODE]
    cmp eax, 3
    jne .scan_manifest_mode_ready
    mov eax, 1                    ; refresh scans rebuild, not verify, the manifest
.scan_manifest_mode_ready:
    mov [rsp + AG_LOCAL_STATE + AG_STATE_MANIFEST], rax
    ; The firmware identity map covers all of low physical memory, including
    ; MMIO such as the xAPIC page. Such an inherited alias is harmless when
    ; MTRRs make the whole target interval UC: every PAT type then resolves to
    ; UC, so no cached alias can exist. The firmware root is retired at the
    ; kernel-root handoff. Kernel-owned and inactive roots stay strict.
    mov dword [rsp + AG_LOCAL_STATE + AG_STATE_TOLERATE], 0
    cmp dword [rbp + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    jne .scan_tolerance_ready
    mov rsi, [rsp + AG_LOCAL_BASE]
    mov rdx, [rsp + AG_LOCAL_END]
    sub rdx, rsi
    jbe .scan_tolerance_ready     ; validate-only modes carry no target
    mov rdi, [rsp + AG_LOCAL_CACHE]
    call cache_policy_range_is_mtrr_uc
    test eax, eax
    jnz .scan_tolerance_ready
    mov dword [rsp + AG_LOCAL_STATE + AG_STATE_TOLERATE], 1
.scan_tolerance_ready:
    ; Zero all path-history slots before scanning a different root.
    mov qword [rsp + AG_LOCAL_STATE + AG_STATE_ANCESTORS + 0], 0
    mov qword [rsp + AG_LOCAL_STATE + AG_STATE_ANCESTORS + 8], 0
    mov qword [rsp + AG_LOCAL_STATE + AG_STATE_ANCESTORS + 16], 0
    mov qword [rsp + AG_LOCAL_STATE + AG_STATE_ANCESTORS + 24], 0
    mov qword [rsp + AG_LOCAL_STATE + AG_STATE_ANCESTORS + 32], 0
    mov dword [rsp + AG_LOCAL_STATE + AG_STATE_VISITS], 0
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov eax, [rax + PAGING_ALIAS_GUARD_CONTEXT.visit_limit]
    mov [rsp + AG_LOCAL_STATE + AG_STATE_LIMIT], eax
    lea rdi, [rsp + AG_LOCAL_STATE]
    mov rsi, [r12 + PAGING_INFO.root_physical]
    mov edx, [r12 + PAGING_INFO.level_count]
    call paging_alias_scan_table
    test eax, eax
    jnz .scan_failed
    mov eax, [rsp + AG_LOCAL_STATE + AG_STATE_VISITS]
    mov rdx, [rsp + AG_LOCAL_CONTEXT]
    add [rdx + PAGING_ALIAS_GUARD_CONTEXT.tables_scanned], rax
    jc .root_fail
    mov eax, [rsp + AG_LOCAL_INDEX]
    inc eax
    mov [rsp + AG_LOCAL_INDEX], eax
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    mov r12, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rax, [rsp + AG_LOCAL_CACHE]
    mov r14, rax
    jmp .root_loop

.root_loop_done:
    cmp dword [rsp + AG_LOCAL_ACTIVE], 1
    jne .active_root_fail
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    cmp rdx, [rsp + AG_LOCAL_ROOT_GEN]
    jne .root_set_fail
    cmp dword [rsp + AG_LOCAL_MODE], 1
    je .inventory_validation_success
    cmp dword [rsp + AG_LOCAL_MODE], 2
    je .manifest_verify_success
    cmp dword [rsp + AG_LOCAL_MODE], 3
    je .manifest_refresh_success

    ; Publish the exact transaction tuple while retaining the global lock.
    mov rax, [rsp + AG_LOCAL_BASE]
    mov [rel paging_alias_guard_base], rax
    mov rax, [rsp + AG_LOCAL_END]
    mov [rel paging_alias_guard_end_value], rax
    mov rax, [rsp + AG_LOCAL_CACHE]
    mov [rel paging_alias_guard_cache], rax
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov [rel paging_alias_guard_context], rax
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    mov [rel paging_alias_guard_root_set], rax
    mov rax, [rax + PAGING_ROOT_SET_INFO.generation]
    mov [rel paging_alias_guard_generation], rax
    cmp dword [rsp + AG_LOCAL_MODE], 1
    je .inventory_validation_success
    mov rdx, [rsp + AG_LOCAL_ROOTSET]
    mov rax, [rdx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov [rel paging_alias_guard_roots_pointer], rax
    mov eax, [rdx + PAGING_ROOT_SET_INFO.count]
    mov [rel paging_alias_guard_root_count], eax
    mov eax, [rdx + PAGING_ROOT_SET_INFO.capacity]
    mov [rel paging_alias_guard_root_capacity], eax
    mov qword [rel paging_alias_guard_active], 1
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], PAGING_ALIAS_ERROR_NONE
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], -1
    mov eax, 1                    ; callback success is exactly one
    jmp .begin_return


.manifest_refresh_success:
    ; The caller still owns the original BEGIN transaction and global lock.
    ; Only replace the sealed manifest after the complete root-set walk passed.
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .root_set_fail
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    cmp rdx, [rsp + AG_LOCAL_ROOT_GEN]
    jne .root_set_fail
    mov [rel paging_alias_manifest_generation], rdx
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .manifest_refresh_invalid
    mov dword [rel paging_alias_manifest_ready], 1
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], PAGING_ALIAS_ERROR_NONE
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], -1
    mov eax, 1
    jmp .begin_return

.manifest_refresh_invalid:
    mov dword [rel paging_alias_manifest_ready], 0
    mov qword [rel paging_alias_manifest_generation], 0
    jmp .manifest_verify_fail

.manifest_verify_fail:
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_MANIFEST
    jmp .release_lock_failure
.manifest_verify_success:
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    cmp rdx, [rsp + AG_LOCAL_ROOT_GEN]
    jne .root_set_fail
    cmp rdx, [rel paging_alias_manifest_generation]
    jne .manifest_verify_fail
    call paging_alias_manifest_validate
    cmp eax, 1
    jne .manifest_verify_fail
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .root_set_fail
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], PAGING_ALIAS_ERROR_NONE
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], -1
    cmp dword [rsp + AG_LOCAL_LOCK_ACQUIRED], 1
    jne .manifest_verify_no_release
    call paging_global_lock_release
.manifest_verify_no_release:
    mov eax, 1
    jmp .begin_return

.inventory_validation_success:
    ; Seal only after every root, table page, and present entry passed the full
    ; bounded scan while the global mutation lock was held.
    mov rax, [rsp + AG_LOCAL_ROOTSET]
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAG_READY
    jne .root_set_fail
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    test rdx, rdx
    jz .root_set_fail
    mov [rel paging_alias_manifest_generation], rdx
    mov dword [rel paging_alias_manifest_ready], 1
    mov dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    call paging_global_lock_release
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], PAGING_ALIAS_ERROR_NONE
    mov dword [rax + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], -1
    mov eax, 1
    jmp .begin_return

.scan_failed:
    cmp eax, 1
    jne .scan_not_alias
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_ALIAS_FOUND
    jmp .scan_failure_record
.scan_not_alias:
    cmp eax, 3
    jne .scan_not_budget
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_BUDGET
    jmp .scan_failure_record
.scan_not_budget:
    cmp eax, 6
    jne .scan_not_manifest
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_MANIFEST
    jmp .scan_failure_record
.scan_not_manifest:
    cmp eax, 4
    jne .scan_not_owner
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_OWNER
    jmp .scan_failure_record
.scan_not_owner:
    cmp eax, 5
    jne .scan_malformed
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_RESOLVER
    jmp .scan_failure_record
.scan_malformed:
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_MALFORMED_TABLE
.scan_failure_record:
    mov eax, [rsp + AG_LOCAL_INDEX]
    mov rdx, [rsp + AG_LOCAL_CONTEXT]
    mov [rdx + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], eax
    jmp .release_lock_failure
.active_root_fail:
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_ACTIVE_ROOT
    jmp .release_lock_failure
.root_fail:
    mov eax, [rsp + AG_LOCAL_INDEX]
    mov rdx, [rsp + AG_LOCAL_CONTEXT]
    mov [rdx + PAGING_ALIAS_GUARD_CONTEXT.last_root_index], eax
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_ROOT
    jmp .release_lock_failure
.root_set_fail:
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_ROOT_SET
    jmp .release_lock_failure
.begin_locked:
    mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_LOCKED
    jmp .begin_fail
.release_lock_failure:
    mov rax, [rsp + AG_LOCAL_CONTEXT]
    mov edx, [rsp + AG_LOCAL_STATUS]
    mov [rax + PAGING_ALIAS_GUARD_CONTEXT.last_error], edx
    cmp dword [rsp + AG_LOCAL_LOCK_ACQUIRED], 1
    jne .begin_fail
    call paging_global_lock_release
.begin_fail:
    mov eax, [rsp + AG_LOCAL_STATUS]
    mov rdx, [rsp + AG_LOCAL_CONTEXT]
    test rdx, rdx
    jz .begin_fail_no_context
    mov [rdx + PAGING_ALIAS_GUARD_CONTEXT.last_error], eax
.begin_fail_no_context:
    xor eax, eax
.begin_return:
    add rsp, AG_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Read-only proof for registry claim/release callers. Returns EAX=1 only when
; interrupts are disabled, the global mutation lock is held, and the active
; BEGIN transaction covers this exact physical half-open interval.
; RDI=physical base, RSI=byte length.
paging_alias_guard_held_for_range:
    push rbx
    test rdi, rdi
    jz .held_no
    test rsi, rsi
    jz .held_no
    test rdi, 0xFFF
    jnz .held_no
    test rsi, 0xFFF
    jnz .held_no
    mov rax, rdi
    add rax, rsi
    jc .held_no
    mov rbx, rax
    pushfq
    pop rcx
    test rcx, 0x200
    jnz .held_no
    call paging_global_lock_is_owned
    test eax, eax
    jz .held_no
    cmp qword [rel paging_alias_guard_active], 1
    jne .held_no
    cmp rdi, [rel paging_alias_guard_base]
    jne .held_no
    cmp rbx, [rel paging_alias_guard_end_value]
    jne .held_no
    mov eax, 1
    jmp .held_return
.held_no:
    xor eax, eax
.held_return:
    pop rbx
    ret

; END is intentionally conservative: a mismatched release request leaves the
; lock held for explicit recovery rather than accidentally exposing a gap.
paging_alias_guard_end:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8                   ; aligned before no calls (keeps frame simple)
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov rbx, r8
    test r12, r12
    jz .end_fail
    test r13, r13
    jz .end_fail
    add r13, r12
    jc .end_fail
    pushfq
    pop rax
    test rax, 0x200
    jnz .end_fail
    call paging_global_lock_is_owned
    test eax, eax
    jz .end_fail
    cmp qword [rel paging_alias_guard_active], 1
    jne .end_fail
    cmp r12, [rel paging_alias_guard_base]
    jne .end_fail
    cmp r13, [rel paging_alias_guard_end_value]
    jne .end_fail
    cmp r14, [rel paging_alias_guard_cache]
    jne .end_fail
    cmp rbx, [rel paging_alias_guard_context]
    jne .end_fail
    test rbx, rbx
    jz .end_fail
    cmp dword [rbx + PAGING_ALIAS_GUARD_CONTEXT.flags], PAGING_ALIAS_GUARD_CONTEXT_VALID
    jne .end_fail
    cmp qword [rbx + PAGING_ALIAS_GUARD_CONTEXT.reserved], 0
    jne .end_fail
    mov rax, [rbx + PAGING_ALIAS_GUARD_CONTEXT.root_set]
    cmp rax, [rel paging_alias_guard_root_set]
    jne .end_fail
    cmp dword [rax + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .end_fail
    cmp dword [rax + PAGING_ROOT_SET_INFO.reserved0], 0
    jne .end_fail
    cmp qword [rax + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .end_fail
    mov edx, [rax + PAGING_ROOT_SET_INFO.count]
    cmp edx, [rel paging_alias_guard_root_count]
    jne .end_fail
    mov edx, [rax + PAGING_ROOT_SET_INFO.capacity]
    cmp edx, [rel paging_alias_guard_root_capacity]
    jne .end_fail
    mov rdx, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    cmp rdx, [rel paging_alias_guard_roots_pointer]
    jne .end_fail
    cmp qword [rax + PAGING_ROOT_SET_INFO.generation], 0
    je .end_fail
    mov rdx, [rel paging_alias_guard_generation]
    cmp [rax + PAGING_ROOT_SET_INFO.generation], rdx
    jne .end_fail

    mov qword [rel paging_alias_guard_active], 0
    mov qword [rel paging_alias_guard_base], 0
    mov qword [rel paging_alias_guard_end_value], 0
    mov qword [rel paging_alias_guard_cache], 0
    mov qword [rel paging_alias_guard_context], 0
    mov qword [rel paging_alias_guard_root_set], 0
    mov qword [rel paging_alias_guard_generation], 0
    mov qword [rel paging_alias_guard_roots_pointer], 0
    mov dword [rel paging_alias_guard_root_count], 0
    mov dword [rel paging_alias_guard_root_capacity], 0
    call paging_global_lock_release
    mov eax, 1
    jmp .end_return
.end_fail:
    xor eax, eax
.end_return:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Recursive exhaustive walker. RDI=private scan state, RSI=table physical,
; EDX=level (top level is 4 or 5). EAX: 0 clean, 1 alias found, 2 malformed,
; 3 visit budget exceeded. The recursion depth is bounded by x86 paging (5).
paging_alias_scan_table:
    push rbx
    push r12
    push r13
    push r14
    push r15                  ; RSP is 16-byte aligned before nested calls
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    cmp r14d, 1
    jb .scan_bad
    cmp r14d, 5
    ja .scan_bad
    test r13, 0xFFF
    jnz .scan_bad
    mov rax, [r12 + AG_STATE_INFO]
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    mov rax, r13
    add rax, 4096
    jc .scan_bad
    cmp rax, rdx
    ja .scan_bad

    ; Reject a cycle along the current path while allowing legitimate shared
    ; subtrees reached through different virtual prefixes.
    ; Compare only true ancestors (levels above this node). The current
    ; level slot may contain a stale sibling from a previous branch.
    mov ecx, r14d
    inc ecx
.scan_ancestor_loop:
    cmp ecx, 6
    jae .scan_ancestor_done
    mov eax, ecx
    dec eax
    mov rax, [r12 + AG_STATE_ANCESTORS + rax * 8]
    cmp rax, r13
    je .scan_bad
    inc ecx
    jmp .scan_ancestor_loop
.scan_ancestor_done:
    mov eax, r14d
    dec eax
    mov [r12 + AG_STATE_ANCESTORS + rax * 8], r13
    mov eax, [r12 + AG_STATE_VISITS]
    cmp eax, [r12 + AG_STATE_LIMIT]
    jae .scan_budget
    inc eax
    mov [r12 + AG_STATE_VISITS], eax

    ; Mode 1 rebuilds the manifest; mode 2 verifies against it without mutation.
    cmp qword [r12 + AG_STATE_MANIFEST], 1
    je .manifest_record_add
    cmp qword [r12 + AG_STATE_MANIFEST], 2
    je .manifest_record_verify
    jmp .manifest_record_done
.manifest_record_add:
    mov rdi, r13
    call paging_alias_manifest_add
    test eax, eax
    jnz .scan_manifest
    jmp .manifest_record_done
.manifest_record_verify:
    mov rdi, r13
    call paging_alias_manifest_find
    cmp eax, 1
    jne .scan_manifest
.manifest_record_done:
    ; Validate that this is a page-table-owned physical page before resolving
    ; its stable read-only virtual alias.
    mov rax, [r12 + AG_STATE_OWNER]
    mov rdi, r13
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [r12 + AG_STATE_OWNER_COOKIE]
    call rax
    cmp eax, 1
    jne .scan_owner
    mov rax, [r12 + AG_STATE_RESOLVER]
    mov rdi, r13
    mov rsi, [r12 + AG_STATE_RES_COOKIE]
    call rax
    test rax, rax
    jz .scan_resolver
    test rax, 0xFFF
    jnz .scan_resolver
    mov rbx, rax
    ; The resolver's complete 4-KiB alias must be canonical.
    mov rax, [r12 + AG_STATE_INFO]
    mov ecx, 64
    sub ecx, [rax + PAGING_INFO.virtual_address_bits]
    mov rax, rbx
    mov rdx, rax
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .scan_resolver
    mov rax, rbx
    add rax, 4095
    jc .scan_resolver
    mov rdx, rax
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .scan_resolver

    xor r15d, r15d
.scan_entry_loop:
    mov r10, [rbx + r15 * 8]
    test r10, 1
    jz .scan_next_entry
    ; NX is reserved unless the captured root had EFER.NXE set.
    bt r10, 63
    jnc .scan_nx_ok
    mov rax, [r12 + AG_STATE_INFO]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .scan_bad
.scan_nx_ok:
    ; Reject address bits above MAXPHYADDR in every present entry.
    mov rax, [r12 + AG_STATE_INFO]
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    mov rax, 1
    shl rax, cl
    dec rax
    and rax, -4096
    mov r11, 0x000FFFFFFFFFF000
    mov rdx, r10
    and rdx, r11
    not rax
    and rdx, rax
    jnz .scan_bad

    cmp r14d, 1
    je .scan_leaf
    test r10, 0x80
    jz .scan_nonleaf
    cmp r14d, 2
    je .scan_leaf
    cmp r14d, 3
    jne .scan_bad
    mov rax, [r12 + AG_STATE_INFO]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_PAGE_1G
    jz .scan_bad
    jmp .scan_leaf
.scan_nonleaf:
    mov rax, 1
    mov rcx, [r12 + AG_STATE_INFO]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    shl rax, cl
    dec rax
    and rax, -4096
    and rax, r10
    test rax, rax
    jz .scan_bad
    mov rdi, r12
    mov rsi, rax
    mov edx, r14d
    dec edx
    call paging_alias_scan_table
    test eax, eax
    jnz .scan_return
    jmp .scan_next_entry
.scan_leaf:
    ; Leaf size is 4 KiB at level 1, 2 MiB at level 2, or 1 GiB at level 3.
    mov ecx, r14d
    dec ecx
    imul ecx, 9
    add ecx, 12
    mov rax, 1
    shl rax, cl
    mov r8, rax                   ; leaf size
    cmp r14d, 1
    je .scan_leaf_size_ok
    mov rdx, rax
    dec rdx
    and rdx, -8192               ; reserved alignment bits 13..shift-1
    test r10, rdx
    jnz .scan_bad
.scan_leaf_size_ok:
    mov rax, 1
    mov rcx, [r12 + AG_STATE_INFO]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    shl rax, cl
    dec rax
    and rax, -4096
    and rax, r10                 ; masked leaf physical base before huge align
    mov rcx, r8
    dec rcx
    not rcx
    and rax, rcx
    mov r11, rax                 ; leaf physical base
    add rax, r8
    jc .scan_bad
    mov rcx, [r12 + AG_STATE_INFO]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    cmp rax, rdx
    ja .scan_bad
    ; Any mapping of even one byte in the protected interval is an alias.
    cmp r11, [r12 + AG_STATE_END]
    jae .scan_next_entry
    cmp rax, [r12 + AG_STATE_BASE]
    jbe .scan_next_entry
    cmp dword [r12 + AG_STATE_TOLERATE], 1
    je .scan_next_entry
    mov eax, 1
    jmp .scan_return
.scan_next_entry:
    inc r15d
    cmp r15d, 512
    jb .scan_entry_loop
    xor eax, eax
    jmp .scan_return
.scan_manifest:
    mov eax, 6
    jmp .scan_return
.scan_owner:
    mov eax, 4
    jmp .scan_return
.scan_resolver:
    mov eax, 5
    jmp .scan_return
.scan_budget:
    mov eax, 3
    jmp .scan_return
.scan_bad:
    mov eax, 2
.scan_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Add one aligned physical table page to the bounded firmware manifest.
; RDI=table PA -> EAX=0 success (including duplicate), 1 capacity failure.
; Hash entries store PA+1 so zero remains the empty-slot sentinel.
paging_alias_manifest_add:
    push rbx
    push r12
    mov r12, rdi
    test r12, 0xFFF
    jnz .manifest_add_fail
    mov rax, r12
    shr rax, 12
    imul rax, rax, 0x7F4A7C15
    and eax, (PAGING_ALIAS_MANIFEST_HASH_SLOTS - 1)
    lea r8, [rel paging_alias_manifest_hash]
    xor ecx, ecx
.manifest_add_probe:
    mov rdx, [r8 + rax * 8]
    test rdx, rdx
    jz .manifest_add_insert
    lea rbx, [r12 + 1]
    cmp rdx, rbx
    je .manifest_add_ok
    inc eax
    and eax, (PAGING_ALIAS_MANIFEST_HASH_SLOTS - 1)
    inc ecx
    cmp ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jb .manifest_add_probe
    jmp .manifest_add_fail
.manifest_add_insert:
    mov ebx, [rel paging_alias_manifest_count]
    cmp ebx, PAGING_ALIAS_MANIFEST_MAX_TABLES
    jae .manifest_add_fail
    inc ebx
    mov [rel paging_alias_manifest_count], ebx
    lea rdx, [r12 + 1]
    mov [r8 + rax * 8], rdx
.manifest_add_ok:
    xor eax, eax
    pop r12
    pop rbx
    ret
.manifest_add_fail:
    mov eax, 1
    pop r12
    pop rbx
    ret


; Read-only lookup in the sealed firmware table manifest.
; RDI=aligned physical table page -> EAX=1 and EDX=exact hash slot on hit;
; EAX=0 and EDX=0 on miss, malformed state, or unpublished manifest.
; The manifest is immutable while ready; callers that use the result for a
; mapping transaction must also hold paging_global_mutation_lock.
paging_alias_manifest_find:
    push rbx
    push r12
    mov r12, rdi
    sub rsp, 8                    ; align the borrowed-lock state check call
    cmp dword [rel paging_alias_manifest_ready], 1
    je .manifest_find_state_ready
    ; During an unpublished rebuild, only the current global-lock owner may
    ; inspect the table. Other callers still observe an unavailable manifest.
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .manifest_find_fail
.manifest_find_state_ready:
    cmp qword [rel paging_alias_manifest_generation], 0
    je .manifest_find_fail
    mov ebx, [rel paging_alias_manifest_count]
    cmp ebx, 1
    jb .manifest_find_fail
    cmp ebx, PAGING_ALIAS_MANIFEST_MAX_TABLES
    ja .manifest_find_fail
    test r12, 0xFFF
    jnz .manifest_find_fail
    test r12, r12
    jz .manifest_find_fail
    mov rax, r12
    shr rax, 12
    imul rax, rax, 0x7F4A7C15
    and eax, (PAGING_ALIAS_MANIFEST_HASH_SLOTS - 1)
    lea r8, [rel paging_alias_manifest_hash]
    xor ecx, ecx
.manifest_find_probe:
    mov rdx, [r8 + rax * 8]
    test rdx, rdx
    jz .manifest_find_fail
    lea rbx, [r12 + 1]
    cmp rdx, rbx
    je .manifest_find_hit
    inc eax
    and eax, (PAGING_ALIAS_MANIFEST_HASH_SLOTS - 1)
    inc ecx
    cmp ecx, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jb .manifest_find_probe
.manifest_find_fail:
    xor eax, eax
    xor edx, edx
    jmp .manifest_find_return
.manifest_find_hit:
    mov edx, eax
    mov eax, 1
.manifest_find_return:
    add rsp, 8
    pop r12
    pop rbx
    ret


; Validate the complete immutable manifest and return its deterministic
; FNV-1a fingerprint. RAX=1/RDX=fingerprint on success; RAX=0/RDX=0 on
; corruption or unpublished state. Caller must hold the global mutation lock.
paging_alias_manifest_validate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    cmp dword [rel paging_alias_manifest_ready], 1
    je .manifest_validate_state_ready
    ; A freshly rebuilt manifest remains unpublished until its full integrity
    ; pass succeeds. Only the current global-lock owner may validate that state.
    call paging_global_lock_is_owned
    cmp eax, 1
    jne .manifest_validate_fail
.manifest_validate_state_ready:
    cmp qword [rel paging_alias_manifest_generation], 0
    je .manifest_validate_fail
    mov r14d, [rel paging_alias_manifest_count]
    cmp r14d, 1
    jb .manifest_validate_fail
    cmp r14d, PAGING_ALIAS_MANIFEST_MAX_TABLES
    ja .manifest_validate_fail
    lea r13, [rel paging_alias_manifest_hash]
    xor r12d, r12d
    xor ebx, ebx
    mov r15, 0xCBF29CE484222325
.manifest_validate_loop:
    mov r10, [r13 + r12 * 8]
    mov rax, r12
    xor r15, rax
    xor r15, r10
    mov rax, 0x100000001B3
    imul r15, rax
    test r10, r10
    jz .manifest_validate_next
    cmp r10, 1
    jbe .manifest_validate_fail
    lea rdi, [r10 - 1]
    call paging_alias_manifest_find
    test eax, eax
    jz .manifest_validate_fail
    cmp edx, r12d
    jne .manifest_validate_fail
    inc ebx
    cmp ebx, PAGING_ALIAS_MANIFEST_MAX_TABLES
    ja .manifest_validate_fail
.manifest_validate_next:
    inc r12d
    cmp r12d, PAGING_ALIAS_MANIFEST_HASH_SLOTS
    jb .manifest_validate_loop
    cmp ebx, r14d
    jne .manifest_validate_fail
    mov eax, 1
    mov rdx, r15
    jmp .manifest_validate_return
.manifest_validate_fail:
    xor eax, eax
    xor edx, edx
.manifest_validate_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

SECTION .bss
alignb 64
paging_global_mutation_lock:
    resq 1
paging_alias_guard_active:   resq 1
paging_alias_guard_base:     resq 1
paging_alias_guard_end_value: resq 1
paging_alias_guard_cache:    resq 1
paging_alias_guard_context:  resq 1
paging_alias_guard_root_set: resq 1
paging_alias_guard_generation: resq 1
paging_alias_guard_roots_pointer: resq 1
paging_alias_guard_root_count: resd 1
paging_alias_guard_root_capacity: resd 1
alignb 64
paging_alias_manifest_ready:
    resd 1
paging_alias_manifest_count:
    resd 1
align 8
paging_alias_manifest_generation:
    resq 1
alignb 64
paging_alias_manifest_hash:
    resq PAGING_ALIAS_MANIFEST_HASH_SLOTS
