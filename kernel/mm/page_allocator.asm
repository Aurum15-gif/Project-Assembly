; Project Assembly - bounded physical page allocator metadata.
;
; The allocator stores free extents and a range-granular ownership ledger in
; kernel BSS. All inputs are validated page-address metadata. No function in
; this module dereferences a physical page, zeroes page contents, or modifies
; virtual mappings, page tables, CR3, or TLB state.
;
; System V AMD64 ABI:
;   page_allocator_init(
;       RDI = valid MEMORY_USABLE_INFO,
;       RSI = PAGE_ALLOCATOR_INFO output,
;       RDX = PAGE_FREE_RANGE storage,
;       ECX = free-range capacity,
;       R8  = PAGE_OWNER_RANGE storage,
;       R9D = owner-record capacity)
;     EAX = 1 on success, 0 on failure.
;
;   page_allocator_claim(
;       RDI = initialized PAGE_ALLOCATOR_INFO,
;       RSI = physical base address,
;       RDX = page count,
;       ECX = nonzero owner ID)
;     EAX = 1 on success, 0 on failure.
;
; A claim must fit wholly within one free extent. It splits that extent when
; needed and appends one owner record. The caller must serialize metadata
; mutations; the current kernel is single-CPU with interrupts disabled.

BITS 64
DEFAULT REL

%include "include/memory_info.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/cache_policy.inc"
%include "include/direct_map.inc"
%include "include/direct_map_install.inc"

EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_global_mutation_lock
EXTERN paging_smp_reclamation_allowed
EXTERN page_access_init
EXTERN page_access_register_verified
EXTERN page_access_zero_owned
EXTERN page_access_owner_contains
EXTERN paging_walk_virtual
EXTERN paging_resolve_uefi_identity
EXTERN cache_policy_range_is_wb
EXTERN direct_map_plan_address
EXTERN direct_map_resolve_table
EXTERN paging_root_set_register_inactive
EXTERN paging_root_set_unregister_inactive
EXTERN paging_root_set_validate_locked
EXTERN paging_space_init
EXTERN paging_space_checked_table_resolver
EXTERN paging_space_register_verified
EXTERN paging_commit_map_full
EXTERN paging_plan_map_4k
EXTERN paging_space_unmap_page

GLOBAL page_allocator_init
GLOBAL page_allocator_claim
GLOBAL page_allocator_allocate
GLOBAL page_allocator_validate_table_owner
GLOBAL page_allocator_validate_table_owner_claim
GLOBAL page_allocator_validate_mapping_owner
GLOBAL page_allocator_mapping_resolve_writable_alias
GLOBAL page_allocator_mapping_resolve_direct_alias
GLOBAL page_allocator_mapping_table_allocate
GLOBAL page_allocator_mapping_table_release
GLOBAL page_allocator_mapping_resolve_direct_alias_one
GLOBAL page_allocator_process_root_release
GLOBAL page_allocator_validate_mapping_owner_claim
GLOBAL page_allocator_mapping_refresh_access
GLOBAL page_allocator_inactive_mapping_data_base
GLOBAL page_allocator_inactive_root_smoke

SECTION .text

%define INIT_LOCAL_LAST_END       0
%define INIT_LOCAL_TOTAL_PAGES    8
%define INIT_LOCAL_INDEX          16
%define INIT_LOCAL_LENGTH         24

page_allocator_init:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    cld

    mov r12, rdi                    ; usable plan
    mov rbx, rsi                    ; allocator info
    mov rbp, rdx                    ; free-range storage
    mov r10d, ecx                   ; free-range capacity
    mov r14, r8                     ; owner ledger storage
    mov r11d, r9d                   ; owner capacity

    ; Validate the output record before it can be used for diagnostics.
    test rbx, rbx
    jz .init_fail_no_info
    test rbx, 7
    jnz .init_fail_no_info
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .init_fail_no_info

    test r12, r12
    jz .init_fail_input
    test r12, 7
    jnz .init_fail_input
    mov rax, [r12 + MEMORY_USABLE_INFO.flags]
    cmp eax, MEMORY_USABLE_FLAG_VALID
    jne .init_fail_input

    test rbp, rbp
    jz .init_fail_input
    test rbp, 7
    jnz .init_fail_input
    test r14, r14
    jz .init_fail_input
    test r14, 7
    jnz .init_fail_input
    test r10d, r10d
    jz .init_fail_capacity
    cmp r10d, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .init_fail_capacity
    test r11d, r11d
    jz .init_fail_capacity
    cmp r11d, PAGE_ALLOCATOR_MAX_OWNERS
    ja .init_fail_capacity

    mov r13d, [r12 + MEMORY_USABLE_INFO.output_count]
    cmp r13d, [r12 + MEMORY_USABLE_INFO.ranges_capacity]
    ja .init_fail_input
    cmp r13d, r10d
    ja .init_fail_capacity
    cmp r13d, MEMORY_USABLE_MAX_RANGES
    ja .init_fail_input
    mov r15, [r12 + MEMORY_USABLE_INFO.ranges_pointer]
    test r15, r15
    jz .init_fail_input
    test r15, 7
    jnz .init_fail_input

    ; Check all three caller-owned storage extents before writing to them.
    mov rax, r13
    shl rax, 4
    add rax, r15
    jc .init_fail_overflow
    mov rax, r10
    shl rax, 4
    add rax, rbp
    jc .init_fail_overflow
    mov rax, r11
    imul rax, PAGE_OWNER_RANGE_size
    add rax, r14
    jc .init_fail_overflow

    ; Validate canonical, sorted, page-aligned, non-overlapping input extents
    ; and calculate their aggregate page count before touching output arrays.
    mov qword [rsp + INIT_LOCAL_LAST_END], 0
    mov qword [rsp + INIT_LOCAL_TOTAL_PAGES], 0
    mov dword [rsp + INIT_LOCAL_INDEX], 0
.init_validate_loop:
    mov eax, [rsp + INIT_LOCAL_INDEX]
    cmp eax, r13d
    jae .init_validate_done
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov rax, [rdi + MEMORY_USABLE_RANGE.base]
    mov rcx, [rdi + MEMORY_USABLE_RANGE.length]
    test rcx, rcx
    jz .init_fail_input
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_fail_input
    test rcx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_fail_input
    mov rdx, rax
    add rdx, rcx
    jc .init_fail_overflow
    mov r8, [rsp + INIT_LOCAL_LAST_END]
    cmp rax, r8
    jb .init_fail_input
    ; The planner merges adjacent intervals; reject a non-canonical adjacent
    ; input so the allocator begins from a single representation per extent.
    cmp dword [rsp + INIT_LOCAL_INDEX], 0
    je .init_first_extent
    cmp rax, r8
    je .init_fail_input
.init_first_extent:
    mov [rsp + INIT_LOCAL_LAST_END], rdx
    shr rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add [rsp + INIT_LOCAL_TOTAL_PAGES], rcx
    jc .init_fail_overflow
    inc dword [rsp + INIT_LOCAL_INDEX]
    jmp .init_validate_loop

.init_validate_done:
    mov rax, [rsp + INIT_LOCAL_TOTAL_PAGES]
    cmp rax, [r12 + MEMORY_USABLE_INFO.page_count]
    jne .init_fail_input
    mov rcx, rax
    shr rcx, 52
    test rcx, rcx
    jnz .init_fail_overflow
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rax, [r12 + MEMORY_USABLE_INFO.usable_bytes]
    jne .init_fail_input

    ; Only now initialize the output summary, free extents, and empty owner
    ; table. A zero-range plan is a valid, initialized empty allocator.
    mov rdi, rbx
    xor eax, eax
    mov ecx, PAGE_ALLOCATOR_INFO_size / 8
    cld
    rep stosq
    mov [rbx + PAGE_ALLOCATOR_INFO.free_range_count], r13d
    mov [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity], r10d
    mov [rbx + PAGE_ALLOCATOR_INFO.owner_capacity], r11d
    mov rax, [rsp + INIT_LOCAL_TOTAL_PAGES]
    mov [rbx + PAGE_ALLOCATOR_INFO.total_pages], rax
    mov [rbx + PAGE_ALLOCATOR_INFO.free_pages], rax
    mov [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer], rbp
    mov [rbx + PAGE_ALLOCATOR_INFO.owners_pointer], r14

    mov dword [rsp + INIT_LOCAL_INDEX], 0
.init_copy_loop:
    mov eax, [rsp + INIT_LOCAL_INDEX]
    cmp eax, r13d
    jae .init_clear_owner_table
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov rsi, [rdi + MEMORY_USABLE_RANGE.base]
    mov rdx, [rdi + MEMORY_USABLE_RANGE.length]
    shr rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    mov eax, [rsp + INIT_LOCAL_INDEX]
    shl rax, 4
    lea rdi, [rbp + rax]
    mov [rdi + PAGE_FREE_RANGE.base], rsi
    mov [rdi + PAGE_FREE_RANGE.page_count], rdx
    inc dword [rsp + INIT_LOCAL_INDEX]
    jmp .init_copy_loop

.init_clear_owner_table:
    mov rdi, r14
    mov ecx, r11d
    imul rcx, PAGE_OWNER_RANGE_size / 8
    xor eax, eax
    cld
    rep stosq
    mov dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    mov qword [rbx + PAGE_ALLOCATOR_INFO.generation], 1
    mov dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    mov eax, 1
    jmp .init_return

.init_fail_overflow:
    mov r8d, PAGE_ALLOCATOR_ERROR_OVERFLOW
    jmp .init_fail_set
.init_fail_capacity:
    mov r8d, PAGE_ALLOCATOR_ERROR_CAPACITY
    jmp .init_fail_set
.init_fail_input:
    mov r8d, PAGE_ALLOCATOR_ERROR_INPUT
.init_fail_set:
    ; The info pointer was already checked, so it is safe to clear and report.
    mov rdi, rbx
    xor eax, eax
    mov ecx, PAGE_ALLOCATOR_INFO_size / 8
    cld
    rep stosq
    mov [rbx + PAGE_ALLOCATOR_INFO.last_error], r8d
    xor eax, eax
    jmp .init_return
.init_fail_no_info:
    xor eax, eax
.init_return:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Stack-local state for page_allocator_claim.
%define CLAIM_LOCAL_END          0
%define CLAIM_LOCAL_INDEX        8
%define CLAIM_LOCAL_OLD_BASE     16
%define CLAIM_LOCAL_OLD_END      24
%define CLAIM_LOCAL_OLD_PAGES    32
%define CLAIM_LOCAL_FREE_COUNT  40
%define CLAIM_LOCAL_OWNER_COUNT 48
%define CLAIM_LOCAL_OWNER_SLOT  56
%define CLAIM_LOCAL_FREE_SUM     64
%define CLAIM_LOCAL_OWNER_SUM    72

page_allocator_claim:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88                    ; aligned before owner/SMP helper calls
    cld

    mov rbx, rdi                    ; allocator info
    mov r12, rsi                    ; claim base
    mov r13, rdx                    ; claim page count
    mov r14d, ecx                   ; owner tag

    test rbx, rbx
    jz .claim_fail_no_info
    test rbx, 7
    jnz .claim_fail_no_info
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .claim_fail_no_info
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .claim_fail_input
    ; All allocator mutations require IF=0, ownership of the global paging
    ; mutation lock, and no unresolved SMP TLB shootdown barrier.
    pushfq
    pop rax
    test rax, 0x200
    jnz .claim_fail_lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .claim_fail_lock
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .claim_fail_smp
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], 0
    je .claim_fail_ledger
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], -1
    je .claim_fail_overflow

    test r12, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .claim_fail_input
    test r13, r13
    jz .claim_fail_input
    test r14d, r14d
    jz .claim_fail_input
    mov rax, r13
    shr rax, 52
    test rax, rax
    jnz .claim_fail_overflow
    mov rax, r13
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r12
    jc .claim_fail_overflow
    mov [rsp + CLAIM_LOCAL_END], rax

    mov r15, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    mov rbp, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r15, r15
    jz .claim_fail_ledger
    test r15, 7
    jnz .claim_fail_ledger
    test rbp, rbp
    jz .claim_fail_ledger
    test rbp, 7
    jnz .claim_fail_ledger
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    mov [rsp + CLAIM_LOCAL_FREE_COUNT], rax
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .claim_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .claim_fail_ledger
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity], PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .claim_fail_ledger
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rsp + CLAIM_LOCAL_OWNER_COUNT], rax
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .claim_fail_ledger
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    jae .claim_fail_owner_capacity
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.owner_capacity], PAGE_ALLOCATOR_MAX_OWNERS
    ja .claim_fail_ledger

    ; Verify metadata extents and the allocator's page-accounting identity.
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    mov rdx, rax
    shl rdx, 4
    add rdx, r15
    jc .claim_fail_overflow
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rdx, rax, PAGE_OWNER_RANGE_size
    add rdx, rbp
    jc .claim_fail_overflow
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .claim_fail_overflow
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    jne .claim_fail_counter
    cmp r13, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    ja .claim_fail_not_free
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    add rax, r13
    jc .claim_fail_overflow

    ; Validate the entire free list and reconcile its page total before search.
    ; No physical addresses are dereferenced; only BSS metadata is read.
    mov qword [rsp + CLAIM_LOCAL_INDEX], 0
    mov qword [rsp + CLAIM_LOCAL_OLD_END], 0
    mov qword [rsp + CLAIM_LOCAL_FREE_SUM], 0
.claim_validate_free:
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    cmp eax, [rsp + CLAIM_LOCAL_FREE_COUNT]
    jae .claim_validate_free_done
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .claim_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .claim_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .claim_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .claim_fail_ledger
    mov rdx, [rsp + CLAIM_LOCAL_OLD_END]
    cmp r8, rdx
    jb .claim_fail_ledger
    mov [rsp + CLAIM_LOCAL_OLD_END], rax
    add [rsp + CLAIM_LOCAL_FREE_SUM], r9
    jc .claim_fail_overflow
    inc dword [rsp + CLAIM_LOCAL_INDEX]
    jmp .claim_validate_free
.claim_validate_free_done:
    mov rax, [rsp + CLAIM_LOCAL_FREE_SUM]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jne .claim_fail_counter

    ; Locate the one free extent that must contain the complete requested run.
    mov qword [rsp + CLAIM_LOCAL_INDEX], 0
    mov qword [rsp + CLAIM_LOCAL_OLD_END], 0
.claim_scan_free:
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    cmp eax, [rsp + CLAIM_LOCAL_FREE_COUNT]
    jae .claim_fail_not_free
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .claim_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .claim_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .claim_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .claim_fail_ledger
    mov rdx, [rsp + CLAIM_LOCAL_OLD_END]
    cmp r8, rdx
    jb .claim_fail_ledger
    mov [rsp + CLAIM_LOCAL_OLD_END], rax

    cmp r12, r8
    jb .claim_scan_next
    cmp r12, rax
    jae .claim_scan_next
    cmp [rsp + CLAIM_LOCAL_END], rax
    ja .claim_scan_next
    mov [rsp + CLAIM_LOCAL_OLD_BASE], r8
    mov [rsp + CLAIM_LOCAL_OLD_END], rax
    mov [rsp + CLAIM_LOCAL_OLD_PAGES], r9
    jmp .claim_found
.claim_scan_next:
    inc dword [rsp + CLAIM_LOCAL_INDEX]
    jmp .claim_scan_free

.claim_found:
    ; The claim fits one free extent. Check for malformed or overlapping owner
    ; ledger entries before preparing any free-list mutation.
    mov dword [rsp + CLAIM_LOCAL_OWNER_SLOT], 0
    mov qword [rsp + CLAIM_LOCAL_OWNER_SUM], 0
.claim_scan_owners:
    mov eax, [rsp + CLAIM_LOCAL_OWNER_SLOT]
    cmp eax, [rsp + CLAIM_LOCAL_OWNER_COUNT]
    jae .claim_prepare_split
    mov rdi, rax
    imul rdi, PAGE_OWNER_RANGE_size
    add rdi, rbp
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .claim_fail_ledger
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], 0
    je .claim_fail_ledger
    mov r8, [rdi + PAGE_OWNER_RANGE.base]
    mov r9, [rdi + PAGE_OWNER_RANGE.page_count]
    test r9, r9
    jz .claim_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .claim_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .claim_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .claim_fail_ledger
    add [rsp + CLAIM_LOCAL_OWNER_SUM], r9
    jc .claim_fail_ledger
    cmp r12, rax
    jae .claim_owner_next
    cmp [rsp + CLAIM_LOCAL_END], r8
    jbe .claim_owner_next
    jmp .claim_fail_ledger
.claim_owner_next:
    inc dword [rsp + CLAIM_LOCAL_OWNER_SLOT]
    jmp .claim_scan_owners

.claim_prepare_split:
    mov rax, [rsp + CLAIM_LOCAL_OWNER_SUM]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jne .claim_fail_counter
    ; Interior claims need one extra free-range slot. Detect capacity exhaustion
    ; before changing either metadata array.
    mov r8, [rsp + CLAIM_LOCAL_OLD_BASE]
    mov r9, [rsp + CLAIM_LOCAL_OLD_END]
    cmp r12, r8
    je .claim_not_interior_left
    cmp [rsp + CLAIM_LOCAL_END], r9
    je .claim_not_interior_left
    mov eax, [rsp + CLAIM_LOCAL_FREE_COUNT]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    jae .claim_fail_free_capacity
.claim_not_interior_left:

    ; Compute the owner record slot and validate pointer arithmetic before the
    ; free list is mutated. The capacity check above guarantees this slot exists.
    mov eax, [rsp + CLAIM_LOCAL_OWNER_COUNT]
    imul rdx, rax, PAGE_OWNER_RANGE_size
    add rdx, rbp
    jc .claim_fail_overflow
    mov [rsp + CLAIM_LOCAL_OWNER_SLOT], rdx

    ; Update one free extent: remove, trim left/right, or split into two.
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rsp + CLAIM_LOCAL_OLD_BASE]
    mov r9, [rsp + CLAIM_LOCAL_OLD_END]
    cmp r12, r8
    jne .claim_check_right_edge
    cmp [rsp + CLAIM_LOCAL_END], r9
    jne .claim_trim_left

    ; Exact removal: compact all later extents one slot left.
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    inc eax
    mov rsi, rax
    shl rsi, 4
    add rsi, r15
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov ecx, [rsp + CLAIM_LOCAL_FREE_COUNT]
    sub ecx, [rsp + CLAIM_LOCAL_INDEX]
    dec ecx
    shl rcx, 1
    cld
    rep movsq
    dec dword [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jmp .claim_append_owner

.claim_check_right_edge:
    cmp [rsp + CLAIM_LOCAL_END], r9
    jne .claim_split
    ; Right-edge removal: shorten the extent while preserving its base.
    mov rax, r12
    sub rax, r8
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_FREE_RANGE.page_count], rax
    jmp .claim_append_owner

.claim_trim_left:
    ; Left-edge removal: advance base to the first remaining free page.
    mov rax, [rsp + CLAIM_LOCAL_END]
    mov [rdi + PAGE_FREE_RANGE.base], rax
    mov rax, r9
    sub rax, [rsp + CLAIM_LOCAL_END]
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_FREE_RANGE.page_count], rax
    jmp .claim_append_owner

.claim_split:
    ; Interior removal leaves a left and right free extent. Shift the tail one
    ; slot right, then write both sides. All checks have already succeeded.
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    inc eax
    mov rsi, rax
    shl rsi, 4
    add rsi, r15
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    add eax, 2
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov ecx, [rsp + CLAIM_LOCAL_FREE_COUNT]
    sub ecx, [rsp + CLAIM_LOCAL_INDEX]
    dec ecx                          ; number of tail records to shift right
    jz .claim_split_tail_shifted
    mov rax, rcx
    shl rax, 4                       ; tail byte count
    add rsi, rax
    sub rsi, 8                       ; last source qword
    add rdi, rax
    sub rdi, 8                       ; last destination qword
    shl rcx, 1                       ; two qwords per record
    std
    rep movsq
    cld
.claim_split_tail_shifted:
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, r12
    sub r8, [rsp + CLAIM_LOCAL_OLD_BASE]
    shr r8, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_FREE_RANGE.page_count], r8
    mov eax, [rsp + CLAIM_LOCAL_INDEX]
    inc eax
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, [rsp + CLAIM_LOCAL_END]
    mov [rdi + PAGE_FREE_RANGE.base], r8
    mov r8, [rsp + CLAIM_LOCAL_OLD_END]
    sub r8, [rsp + CLAIM_LOCAL_END]
    shr r8, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_FREE_RANGE.page_count], r8
    inc dword [rbx + PAGE_ALLOCATOR_INFO.free_range_count]

.claim_append_owner:
    mov rdi, [rsp + CLAIM_LOCAL_OWNER_SLOT]
    mov [rdi + PAGE_OWNER_RANGE.base], r12
    mov [rdi + PAGE_OWNER_RANGE.page_count], r13
    mov [rdi + PAGE_OWNER_RANGE.owner_id], r14d
    mov dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    inc dword [rbx + PAGE_ALLOCATOR_INFO.owner_count]

    sub [rbx + PAGE_ALLOCATOR_INFO.free_pages], r13
    add [rbx + PAGE_ALLOCATOR_INFO.owned_pages], r13
    inc qword [rbx + PAGE_ALLOCATOR_INFO.generation]
    mov dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    mov eax, 1
    jmp .claim_return

.claim_fail_free_capacity:
    mov r8d, PAGE_ALLOCATOR_ERROR_CAPACITY
    jmp .claim_fail_set
.claim_fail_not_free:
    mov r8d, PAGE_ALLOCATOR_ERROR_NOT_FREE
    jmp .claim_fail_set
.claim_fail_overflow:
    mov r8d, PAGE_ALLOCATOR_ERROR_OVERFLOW
    jmp .claim_fail_set
.claim_fail_counter:
    mov r8d, PAGE_ALLOCATOR_ERROR_COUNTER
    jmp .claim_fail_set
.claim_fail_ledger:
    mov r8d, PAGE_ALLOCATOR_ERROR_LEDGER
    jmp .claim_fail_set
.claim_fail_owner_capacity:
    mov r8d, PAGE_ALLOCATOR_ERROR_CAPACITY
    jmp .claim_fail_set
.claim_fail_input:
    mov r8d, PAGE_ALLOCATOR_ERROR_INPUT
    jmp .claim_fail_set
.claim_fail_lock:
    mov r8d, PAGE_ALLOCATOR_ERROR_LOCK_REQUIRED
    jmp .claim_fail_set
.claim_fail_smp:
    mov r8d, PAGE_ALLOCATOR_ERROR_SMP_BARRIER
.claim_fail_set:
    mov [rbx + PAGE_ALLOCATOR_INFO.last_error], r8d
    xor eax, eax
    jmp .claim_return
.claim_fail_no_info:
    xor eax, eax
.claim_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; page_allocator_allocate(
;   RDI = initialized PAGE_ALLOCATOR_INFO,
;   RSI = nonzero contiguous page count,
;   RDX = nonzero power-of-two alignment in pages,
;   ECX = nonzero owner ID,
;   R8  = caller-owned aligned uint64_t output physical base)
; EAX = 1 on success, 0 on failure.
;
; Uses bounded first-fit over canonical sorted free extents. The shared paging
; mutation lock remains owned from free-list scan through page_allocator_claim,
; so no allocator mutation can take the chosen interval before commit. The
; output slot is written only after claim succeeds. Physical page contents are
; untouched.
%define ALLOC_LOCAL_PREV_END       0
%define ALLOC_LOCAL_FREE_SUM       8
%define ALLOC_LOCAL_CANDIDATE     16
%define ALLOC_LOCAL_EXTENT_END    24
%define ALLOC_LOCAL_INDEX         32
%define ALLOC_LOCAL_FOUND         36
%define ALLOC_LOCAL_OUTPUT_END    40
%define ALLOC_LOCAL_FREE_END      48

page_allocator_allocate:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56                    ; aligned before helper/claim calls
    cld

    mov rbx, rdi                    ; allocator info
    mov r12, rsi                    ; requested pages
    mov r13, rdx                    ; alignment in pages
    mov r14d, ecx                   ; owner ID
    mov r15, r8                     ; caller-owned output slot

    test rbx, rbx
    jz .alloc_fail_no_info
    test rbx, 7
    jnz .alloc_fail_no_info
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .alloc_fail_no_info
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .alloc_fail_input

    ; Allocator metadata is read only while the caller owns the global lock,
    ; has IF clear, and the SMP reclamation barrier permits mutations.
    pushfq
    pop rax
    test rax, 0x200
    jnz .alloc_fail_lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .alloc_fail_lock
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .alloc_fail_smp

    test r12, r12
    jz .alloc_fail_input
    mov rax, r12
    shr rax, 52
    test rax, rax
    jnz .alloc_fail_overflow

    test r13, r13
    jz .alloc_fail_input
    mov rax, r13
    shr rax, 52
    test rax, rax
    jnz .alloc_fail_overflow
    mov rax, r13
    dec rax
    test r13, rax
    jnz .alloc_fail_input
    test r14d, r14d
    jz .alloc_fail_input
    test r15, r15
    jz .alloc_fail_input
    test r15, 7
    jnz .alloc_fail_input
    mov rax, r15
    add rax, 8
    jc .alloc_fail_overflow
    mov [rsp + ALLOC_LOCAL_OUTPUT_END], rax

    ; The caller's output slot must not alias allocator metadata.
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .alloc_fail_overflow
    cmp r15, rax
    jae .alloc_output_info_ok
    cmp rbx, [rsp + ALLOC_LOCAL_OUTPUT_END]
    jae .alloc_output_info_ok
    jmp .alloc_fail_input
.alloc_output_info_ok:

    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], 0
    je .alloc_fail_ledger
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], -1
    je .alloc_fail_overflow

    ; Validate array pointers/counts and their complete extents before scanning.
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .alloc_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .alloc_fail_ledger
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test eax, eax
    jz .alloc_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .alloc_fail_ledger
    mov rbp, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rbp, rbp
    jz .alloc_fail_ledger
    test rbp, 7
    jnz .alloc_fail_ledger
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, rbp
    jc .alloc_fail_overflow
    mov [rsp + ALLOC_LOCAL_FREE_END], rax
    cmp r15, rax
    jae .alloc_output_free_ok
    cmp rbp, [rsp + ALLOC_LOCAL_OUTPUT_END]
    jae .alloc_output_free_ok
    jmp .alloc_fail_input
.alloc_output_free_ok:

    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .alloc_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .alloc_fail_ledger
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    test eax, eax
    jz .alloc_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .alloc_fail_ledger
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rax, rax
    jz .alloc_fail_ledger
    test rax, 7
    jnz .alloc_fail_ledger
    mov rdx, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, rdx
    jc .alloc_fail_overflow
    cmp r15, rax
    jae .alloc_output_owner_ok
    cmp rdx, [rsp + ALLOC_LOCAL_OUTPUT_END]
    jae .alloc_output_owner_ok
    jmp .alloc_fail_input
.alloc_output_owner_ok:

    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .alloc_fail_counter
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    jne .alloc_fail_counter
    cmp r12, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    ja .alloc_fail_not_free

    mov qword [rsp + ALLOC_LOCAL_PREV_END], 0
    mov qword [rsp + ALLOC_LOCAL_FREE_SUM], 0
    mov qword [rsp + ALLOC_LOCAL_CANDIDATE], 0
    mov dword [rsp + ALLOC_LOCAL_FOUND], 0
    mov dword [rsp + ALLOC_LOCAL_INDEX], 0

.alloc_scan_free:
    mov eax, [rsp + ALLOC_LOCAL_INDEX]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jae .alloc_scan_done
    mov rdi, rax
    shl rdi, 4
    add rdi, rbp
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .alloc_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .alloc_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .alloc_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .alloc_fail_ledger
    mov [rsp + ALLOC_LOCAL_EXTENT_END], rax

    cmp dword [rsp + ALLOC_LOCAL_INDEX], 0
    je .alloc_extent_ordered
    cmp r8, [rsp + ALLOC_LOCAL_PREV_END]
    jbe .alloc_fail_ledger        ; overlap or uncoalesced adjacency
.alloc_extent_ordered:
    mov rax, [rsp + ALLOC_LOCAL_EXTENT_END]
    mov [rsp + ALLOC_LOCAL_PREV_END], rax
    add [rsp + ALLOC_LOCAL_FREE_SUM], r9
    jc .alloc_fail_overflow

    cmp dword [rsp + ALLOC_LOCAL_FOUND], 0
    jne .alloc_scan_next
    ; Align the extent's first page upward using page-number arithmetic.
    mov rax, r8
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdx, r13
    dec rdx
    add rax, rdx
    jc .alloc_fail_overflow
    mov rdx, r13
    neg rdx
    and rax, rdx
    mov rcx, rax
    shr rcx, 52
    test rcx, rcx
    jnz .alloc_fail_overflow
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdx, r12
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .alloc_fail_overflow
    cmp rdx, [rsp + ALLOC_LOCAL_EXTENT_END]
    ja .alloc_scan_next
    mov [rsp + ALLOC_LOCAL_CANDIDATE], rax
    mov dword [rsp + ALLOC_LOCAL_FOUND], 1

.alloc_scan_next:
    inc dword [rsp + ALLOC_LOCAL_INDEX]
    jmp .alloc_scan_free

.alloc_scan_done:
    mov rax, [rsp + ALLOC_LOCAL_FREE_SUM]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jne .alloc_fail_counter
    cmp dword [rsp + ALLOC_LOCAL_FOUND], 0
    je .alloc_fail_not_free

    ; The lock has remained held since discovery. Reuse the fully transactional
    ; claim path to revalidate both ledgers and commit owner/free-range changes.
    mov rdi, rbx
    mov rsi, [rsp + ALLOC_LOCAL_CANDIDATE]
    mov rdx, r12
    mov ecx, r14d
    call page_allocator_claim
    test eax, eax
    jz .alloc_return
    mov rax, [rsp + ALLOC_LOCAL_CANDIDATE]
    mov [r15], rax
    mov eax, 1
    jmp .alloc_return

.alloc_fail_overflow:
    mov r8d, PAGE_ALLOCATOR_ERROR_OVERFLOW
    jmp .alloc_fail_set
.alloc_fail_counter:
    mov r8d, PAGE_ALLOCATOR_ERROR_COUNTER
    jmp .alloc_fail_set
.alloc_fail_ledger:
    mov r8d, PAGE_ALLOCATOR_ERROR_LEDGER
    jmp .alloc_fail_set
.alloc_fail_not_free:
    mov r8d, PAGE_ALLOCATOR_ERROR_NOT_FREE
    jmp .alloc_fail_set
.alloc_fail_input:
    mov r8d, PAGE_ALLOCATOR_ERROR_INPUT
    jmp .alloc_fail_set
.alloc_fail_lock:
    mov r8d, PAGE_ALLOCATOR_ERROR_LOCK_REQUIRED
    jmp .alloc_fail_set
.alloc_fail_smp:
    mov r8d, PAGE_ALLOCATOR_ERROR_SMP_BARRIER
.alloc_fail_set:
    mov [rbx + PAGE_ALLOCATOR_INFO.last_error], r8d
    xor eax, eax
    jmp .alloc_return
.alloc_fail_no_info:
    xor eax, eax
.alloc_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; page_allocator_release(
;   RDI = initialized PAGE_ALLOCATOR_INFO,
;   RSI = physical base address,
;   RDX = page count,
;   ECX = expected owner ID)
; EAX = 1 on success, 0 on failure.
;
; The complete interval must belong to exactly one owner record and its owner
; tag must match. Partial releases trim or split that record. The returned
; pages are inserted into the sorted free list and coalesced with adjacent
; extents. No physical page is accessed. The caller must serialize mutations.

%define RELEASE_LOCAL_END             0
%define RELEASE_LOCAL_INDEX           8
%define RELEASE_LOCAL_INNER          16
%define RELEASE_LOCAL_FREE_COUNT     24
%define RELEASE_LOCAL_OWNER_COUNT    32
%define RELEASE_LOCAL_FREE_SUM       40
%define RELEASE_LOCAL_OWNER_SUM      48
%define RELEASE_LOCAL_PREV_END       56
%define RELEASE_LOCAL_CUR_BASE       64
%define RELEASE_LOCAL_CUR_END        72
%define RELEASE_LOCAL_CUR_PAGES      80
%define RELEASE_LOCAL_OWNER_INDEX    88
%define RELEASE_LOCAL_OWNER_BASE     96
%define RELEASE_LOCAL_OWNER_END     104
%define RELEASE_LOCAL_OWNER_PAGES   112
%define RELEASE_LOCAL_FOUND         120
%define RELEASE_LOCAL_INSERT_INDEX  128
%define RELEASE_LOCAL_PREV_ADJ      136
%define RELEASE_LOCAL_NEXT_ADJ      144
%define RELEASE_LOCAL_NEW_PAGES     152
%define RELEASE_LOCAL_TAIL_COUNT    160

GLOBAL page_allocator_release

page_allocator_release:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 184                   ; aligned before owner/SMP helper calls
    cld

    mov rbx, rdi                    ; allocator info
    mov r12, rsi                    ; release base
    mov r13, rdx                    ; release page count
    mov r14d, ecx                  ; expected owner ID

    test rbx, rbx
    jz .release_fail_no_info
    test rbx, 7
    jnz .release_fail_no_info
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .release_fail_no_info
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .release_fail_input
    ; Returning pages to the free pool is forbidden until every online CPU has
    ; acknowledged all outstanding TLB invalidations.
    pushfq
    pop rax
    test rax, 0x200
    jnz .release_fail_lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .release_fail_lock
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .release_fail_smp
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], 0
    je .release_fail_ledger
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], -1
    je .release_fail_overflow

    test r12, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .release_fail_input
    test r13, r13
    jz .release_fail_input
    test r14d, r14d
    jz .release_fail_input
    mov rax, r13
    shr rax, 52
    test rax, rax
    jnz .release_fail_overflow
    mov rax, r13
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r12
    jc .release_fail_overflow
    mov [rsp + RELEASE_LOCAL_END], rax

    mov r15, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    mov rbp, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r15, r15
    jz .release_fail_ledger
    test r15, 7
    jnz .release_fail_ledger
    test rbp, rbp
    jz .release_fail_ledger
    test rbp, 7
    jnz .release_fail_ledger

    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    mov [rsp + RELEASE_LOCAL_FREE_COUNT], rax
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .release_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .release_fail_ledger
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity], PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .release_fail_ledger

    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rsp + RELEASE_LOCAL_OWNER_COUNT], rax
    test eax, eax
    jz .release_fail_not_owned
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .release_fail_ledger
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .release_fail_ledger
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.owner_capacity], PAGE_ALLOCATOR_MAX_OWNERS
    ja .release_fail_ledger

    ; Validate the complete metadata-array extents before indexing them.
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    mov rdx, rax
    shl rdx, 4
    add rdx, r15
    jc .release_fail_overflow
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rdx, rax, PAGE_OWNER_RANGE_size
    add rdx, rbp
    jc .release_fail_overflow

    ; Reconcile aggregate counters before inspecting or changing any record.
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .release_fail_overflow
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    jne .release_fail_counter
    cmp r13, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    ja .release_fail_not_owned
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, r13
    jc .release_fail_overflow

    ; Validate the sorted, nonempty, page-aligned free list and its page sum.
    mov qword [rsp + RELEASE_LOCAL_INDEX], 0
    mov qword [rsp + RELEASE_LOCAL_PREV_END], 0
    mov qword [rsp + RELEASE_LOCAL_FREE_SUM], 0
.release_validate_free:
    mov eax, [rsp + RELEASE_LOCAL_INDEX]
    cmp eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    jae .release_validate_free_done
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .release_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .release_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .release_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .release_fail_ledger
    cmp dword [rsp + RELEASE_LOCAL_INDEX], 0
    je .release_free_first
    cmp r8, [rsp + RELEASE_LOCAL_PREV_END]
    jbe .release_fail_ledger       ; overlap or uncoalesced adjacency
.release_free_first:
    mov [rsp + RELEASE_LOCAL_PREV_END], rax
    add [rsp + RELEASE_LOCAL_FREE_SUM], r9
    jc .release_fail_overflow
    inc dword [rsp + RELEASE_LOCAL_INDEX]
    jmp .release_validate_free
.release_validate_free_done:
    mov rax, [rsp + RELEASE_LOCAL_FREE_SUM]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jne .release_fail_counter

    ; Validate every owner record, reject owner-owner and owner-free overlap,
    ; reconcile its page sum, and find one containing record for this release.
    mov qword [rsp + RELEASE_LOCAL_INDEX], 0
    mov qword [rsp + RELEASE_LOCAL_OWNER_SUM], 0
    mov qword [rsp + RELEASE_LOCAL_FOUND], 0
.release_validate_owners:
    mov eax, [rsp + RELEASE_LOCAL_INDEX]
    cmp eax, [rsp + RELEASE_LOCAL_OWNER_COUNT]
    jae .release_validate_owners_done
    mov rdi, rax
    imul rdi, PAGE_OWNER_RANGE_size
    add rdi, rbp
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .release_fail_ledger
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], 0
    je .release_fail_ledger
    mov r8, [rdi + PAGE_OWNER_RANGE.base]
    mov r9, [rdi + PAGE_OWNER_RANGE.page_count]
    test r9, r9
    jz .release_fail_ledger
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .release_fail_ledger
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .release_fail_ledger
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .release_fail_ledger
    mov [rsp + RELEASE_LOCAL_CUR_BASE], r8
    mov [rsp + RELEASE_LOCAL_CUR_END], rax
    mov [rsp + RELEASE_LOCAL_CUR_PAGES], r9
    add [rsp + RELEASE_LOCAL_OWNER_SUM], r9
    jc .release_fail_overflow

    ; Compare the current owner interval against prior owner records.
    mov qword [rsp + RELEASE_LOCAL_INNER], 0
.release_compare_prior_owners:
    mov eax, [rsp + RELEASE_LOCAL_INNER]
    cmp eax, [rsp + RELEASE_LOCAL_INDEX]
    jae .release_compare_free
    mov rdi, rax
    imul rdi, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov r8, [rdi + PAGE_OWNER_RANGE.base]
    mov r9, [rdi + PAGE_OWNER_RANGE.page_count]
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .release_fail_ledger
    cmp [rsp + RELEASE_LOCAL_CUR_BASE], rax
    jae .release_prior_next
    cmp [rsp + RELEASE_LOCAL_CUR_END], r8
    jbe .release_prior_next
    jmp .release_fail_ledger
.release_prior_next:
    inc dword [rsp + RELEASE_LOCAL_INNER]
    jmp .release_compare_prior_owners

    ; An owned page must never also appear in the free list.
.release_compare_free:
    mov qword [rsp + RELEASE_LOCAL_INNER], 0
.release_compare_free_loop:
    mov eax, [rsp + RELEASE_LOCAL_INNER]
    cmp eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    jae .release_find_target
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .release_fail_ledger
    cmp [rsp + RELEASE_LOCAL_CUR_BASE], rax
    jae .release_free_next
    cmp [rsp + RELEASE_LOCAL_CUR_END], r8
    jbe .release_free_next
    jmp .release_fail_ledger
.release_free_next:
    inc dword [rsp + RELEASE_LOCAL_INNER]
    jmp .release_compare_free_loop

.release_find_target:
    mov rax, [rsp + RELEASE_LOCAL_CUR_BASE]
    cmp r12, rax
    jb .release_owner_next
    mov rax, [rsp + RELEASE_LOCAL_CUR_END]
    cmp [rsp + RELEASE_LOCAL_END], rax
    ja .release_owner_next
    cmp dword [rsp + RELEASE_LOCAL_FOUND], 0
    jne .release_fail_ledger
    mov eax, [rsp + RELEASE_LOCAL_INDEX]
    mov [rsp + RELEASE_LOCAL_OWNER_INDEX], rax
    mov rax, [rsp + RELEASE_LOCAL_CUR_BASE]
    mov [rsp + RELEASE_LOCAL_OWNER_BASE], rax
    mov rax, [rsp + RELEASE_LOCAL_CUR_END]
    mov [rsp + RELEASE_LOCAL_OWNER_END], rax
    mov rax, [rsp + RELEASE_LOCAL_CUR_PAGES]
    mov [rsp + RELEASE_LOCAL_OWNER_PAGES], rax
    mov dword [rsp + RELEASE_LOCAL_FOUND], 1
    mov eax, [rsp + RELEASE_LOCAL_INDEX]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, rbp
    cmp [rax + PAGE_OWNER_RANGE.owner_id], r14d
    jne .release_fail_owner_mismatch
.release_owner_next:
    inc dword [rsp + RELEASE_LOCAL_INDEX]
    jmp .release_validate_owners

.release_validate_owners_done:
    mov rax, [rsp + RELEASE_LOCAL_OWNER_SUM]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jne .release_fail_counter
    cmp dword [rsp + RELEASE_LOCAL_FOUND], 1
    jne .release_fail_not_owned

    ; Find the sorted insertion point in the free list and determine whether
    ; the released interval touches the preceding and/or following extent.
    mov qword [rsp + RELEASE_LOCAL_INSERT_INDEX], 0
.release_find_insert:
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    cmp eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    jae .release_insert_found
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    cmp [rdi + PAGE_FREE_RANGE.base], r12
    jae .release_insert_found
    inc dword [rsp + RELEASE_LOCAL_INSERT_INDEX]
    jmp .release_find_insert
.release_insert_found:
    mov qword [rsp + RELEASE_LOCAL_PREV_ADJ], 0
    mov qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0

    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    test eax, eax
    jz .release_check_next
    dec eax
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGE_FREE_RANGE.page_count]
    shl r8, PAGE_ALLOCATOR_PAGE_SHIFT
    add r8, [rdi + PAGE_FREE_RANGE.base]
    jc .release_fail_ledger
    cmp r8, r12
    jne .release_check_next
    mov qword [rsp + RELEASE_LOCAL_PREV_ADJ], 1
.release_check_next:
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    cmp eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    jae .release_neighbors_done
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, [rsp + RELEASE_LOCAL_END]
    cmp r8, [rdi + PAGE_FREE_RANGE.base]
    jne .release_neighbors_done
    mov qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 1
.release_neighbors_done:

    ; Compute merged page count and all capacity changes before mutation.
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, r13
    jc .release_fail_overflow
    mov qword [rsp + RELEASE_LOCAL_NEW_PAGES], 0
    cmp qword [rsp + RELEASE_LOCAL_PREV_ADJ], 0
    je .release_not_prev_adj
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    dec eax
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGE_FREE_RANGE.page_count]
    add r8, r13
    jc .release_fail_overflow
    mov [rsp + RELEASE_LOCAL_NEW_PAGES], r8
.release_not_prev_adj:
    cmp qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0
    je .release_check_new_free_count
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    shl rax, 4
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGE_FREE_RANGE.page_count]
    cmp qword [rsp + RELEASE_LOCAL_PREV_ADJ], 0
    jne .release_add_next_to_previous
    add r8, r13
    jc .release_fail_overflow
    mov [rsp + RELEASE_LOCAL_NEW_PAGES], r8
    jmp .release_check_new_free_count
.release_add_next_to_previous:
    add [rsp + RELEASE_LOCAL_NEW_PAGES], r8
    jc .release_fail_overflow
.release_check_new_free_count:
    mov eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    cmp qword [rsp + RELEASE_LOCAL_PREV_ADJ], 0
    je .release_no_prev_count
    cmp qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0
    jne .release_both_adj_count
    jmp .release_free_count_same
.release_both_adj_count:
    dec eax
    jmp .release_capacity_check
.release_no_prev_count:
    cmp qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0
    jne .release_free_count_same
    inc eax
    jmp .release_capacity_check
.release_free_count_same:
    ; no count change
.release_capacity_check:
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .release_fail_free_capacity

    ; Interior release of an owner record requires one extra owner slot.
    mov r8, [rsp + RELEASE_LOCAL_OWNER_BASE]
    cmp r12, r8
    je .release_owner_capacity_ok
    mov r8, [rsp + RELEASE_LOCAL_OWNER_END]
    cmp [rsp + RELEASE_LOCAL_END], r8
    je .release_owner_capacity_ok
    mov eax, [rsp + RELEASE_LOCAL_OWNER_COUNT]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    jae .release_fail_owner_capacity
.release_owner_capacity_ok:

    ; Every check is complete. Mutate the free list first, with no remaining
    ; failure path, then update the ownership ledger and aggregate counters.
    cmp qword [rsp + RELEASE_LOCAL_PREV_ADJ], 0
    je .release_free_no_prev
    cmp qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0
    jne .release_free_merge_both
    ; Merge with preceding extent only.
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    dec eax
    shl rax, 4
    lea rdi, [r15 + rax]
    mov rax, [rsp + RELEASE_LOCAL_NEW_PAGES]
    mov [rdi + PAGE_FREE_RANGE.page_count], rax
    jmp .release_owner_update
.release_free_merge_both:
    ; Extend the previous record across the release and next record, then
    ; remove the consumed next record by compacting the tail.
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    dec eax
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov rax, [rsp + RELEASE_LOCAL_NEW_PAGES]
    mov [rdi + PAGE_FREE_RANGE.page_count], rax
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    inc eax
    mov rsi, rax
    shl rsi, 4
    add rsi, r15
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    sub eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    dec eax
    test eax, eax
    jz .release_free_both_compacted
    mov ecx, eax
    shl rcx, 1
    cld
    rep movsq
.release_free_both_compacted:
    dec dword [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jmp .release_owner_update
.release_free_no_prev:
    cmp qword [rsp + RELEASE_LOCAL_NEXT_ADJ], 0
    jne .release_free_merge_next
    ; No neighbors: insert a new sorted free record.
    mov eax, [rsp + RELEASE_LOCAL_FREE_COUNT]
    sub eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    mov [rsp + RELEASE_LOCAL_TAIL_COUNT], rax
    test eax, eax
    jz .release_free_insert_shifted
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    shl rax, 4
    lea rsi, [r15 + rax]
    mov rdi, rsi
    mov eax, [rsp + RELEASE_LOCAL_TAIL_COUNT]
    shl rax, 4
    add rsi, rax
    sub rsi, 8
    add rdi, rax
    sub rdi, 8
    mov ecx, [rsp + RELEASE_LOCAL_TAIL_COUNT]
    shl ecx, 1
    std
    rep movsq
    cld
.release_free_insert_shifted:
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    shl rax, 4
    lea rdi, [r15 + rax]
    mov [rdi + PAGE_FREE_RANGE.base], r12
    mov [rdi + PAGE_FREE_RANGE.page_count], r13
    inc dword [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jmp .release_owner_update
.release_free_merge_next:
    ; Move the next record's base backward and absorb the released pages.
    mov eax, [rsp + RELEASE_LOCAL_INSERT_INDEX]
    shl rax, 4
    lea rdi, [r15 + rax]
    mov [rdi + PAGE_FREE_RANGE.base], r12
    mov rax, [rsp + RELEASE_LOCAL_NEW_PAGES]
    mov [rdi + PAGE_FREE_RANGE.page_count], rax

.release_owner_update:
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    imul rax, PAGE_OWNER_RANGE_size
    lea rdi, [rbp + rax]
    mov r8, [rsp + RELEASE_LOCAL_OWNER_BASE]
    mov r9, [rsp + RELEASE_LOCAL_OWNER_END]
    cmp r12, r8
    jne .release_owner_check_right
    cmp [rsp + RELEASE_LOCAL_END], r9
    jne .release_owner_trim_left
    ; Exact owner release: remove the record.
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    inc eax
    imul rsi, rax, PAGE_OWNER_RANGE_size
    add rsi, rbp
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov eax, [rsp + RELEASE_LOCAL_OWNER_COUNT]
    sub eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    dec eax
    test eax, eax
    jz .release_owner_removed
    mov ecx, eax
    imul ecx, 3
    cld
    rep movsq
.release_owner_removed:
    dec dword [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    jmp .release_counters
.release_owner_check_right:
    cmp [rsp + RELEASE_LOCAL_END], r9
    jne .release_owner_split
    ; Release the right edge: shorten the owner record.
    mov rax, r12
    sub rax, r8
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_OWNER_RANGE.page_count], rax
    jmp .release_counters
.release_owner_trim_left:
    ; Release the left edge: advance the owned base.
    mov rax, [rsp + RELEASE_LOCAL_END]
    mov [rdi + PAGE_OWNER_RANGE.base], rax
    mov rax, r9
    sub rax, [rsp + RELEASE_LOCAL_END]
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_OWNER_RANGE.page_count], rax
    jmp .release_counters
.release_owner_split:
    ; Interior release: shift later owner records one slot right and split.
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    inc eax
    imul rsi, rax, PAGE_OWNER_RANGE_size
    add rsi, rbp
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    add eax, 2
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov eax, [rsp + RELEASE_LOCAL_OWNER_COUNT]
    sub eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    dec eax                          ; records after the split owner
    test eax, eax
    jz .release_owner_split_shifted
    mov ecx, eax
    imul ecx, 3
    mov rax, rcx
    shl rax, 3
    add rsi, rax
    sub rsi, 8
    add rdi, rax
    sub rdi, 8
    std
    rep movsq
    cld
.release_owner_split_shifted:
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov rax, r12
    sub rax, [rsp + RELEASE_LOCAL_OWNER_BASE]
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_OWNER_RANGE.page_count], rax
    mov eax, [rsp + RELEASE_LOCAL_OWNER_INDEX]
    inc eax
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov rax, [rsp + RELEASE_LOCAL_END]
    mov [rdi + PAGE_OWNER_RANGE.base], rax
    mov rax, [rsp + RELEASE_LOCAL_OWNER_END]
    sub rax, [rsp + RELEASE_LOCAL_END]
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rdi + PAGE_OWNER_RANGE.page_count], rax
    mov [rdi + PAGE_OWNER_RANGE.owner_id], r14d
    mov dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    inc dword [rbx + PAGE_ALLOCATOR_INFO.owner_count]

.release_counters:
    add [rbx + PAGE_ALLOCATOR_INFO.free_pages], r13
    sub [rbx + PAGE_ALLOCATOR_INFO.owned_pages], r13
    inc qword [rbx + PAGE_ALLOCATOR_INFO.generation]
    mov dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    mov eax, 1
    jmp .release_return

.release_fail_free_capacity:
    mov r8d, PAGE_ALLOCATOR_ERROR_CAPACITY
    jmp .release_fail_set
.release_fail_owner_capacity:
    mov r8d, PAGE_ALLOCATOR_ERROR_CAPACITY
    jmp .release_fail_set
.release_fail_not_owned:
    mov r8d, PAGE_ALLOCATOR_ERROR_NOT_OWNED
    jmp .release_fail_set
.release_fail_owner_mismatch:
    mov r8d, PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH
    jmp .release_fail_set
.release_fail_overflow:
    mov r8d, PAGE_ALLOCATOR_ERROR_OVERFLOW
    jmp .release_fail_set
.release_fail_counter:
    mov r8d, PAGE_ALLOCATOR_ERROR_COUNTER
    jmp .release_fail_set
.release_fail_ledger:
    mov r8d, PAGE_ALLOCATOR_ERROR_LEDGER
    jmp .release_fail_set
.release_fail_input:
    mov r8d, PAGE_ALLOCATOR_ERROR_INPUT
    jmp .release_fail_set
.release_fail_lock:
    mov r8d, PAGE_ALLOCATOR_ERROR_LOCK_REQUIRED
    jmp .release_fail_set
.release_fail_smp:
    mov r8d, PAGE_ALLOCATOR_ERROR_SMP_BARRIER
.release_fail_set:
    mov [rbx + PAGE_ALLOCATOR_INFO.last_error], r8d
    xor eax, eax
    jmp .release_return
.release_fail_no_info:
    xor eax, eax
.release_return:
    add rsp, 184
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Runtime smoke test for the live allocator metadata path.
;
; RDI = initialized PAGE_ALLOCATOR_INFO *
; EAX = 0 on success, nonzero internal stage on failure.
;
; IF must already be clear. The test takes the global mutation lock, rejects a
; malformed alignment request without changing accounting, allocates two pages
; at 2-MiB alignment, proves a wrong-owner release is rejected, releases the
; exact owner extent, then repeats the allocation to prove free-range coalescing
; restored the same first-fit result. It never dereferences the allocated PA.
;
%define SMOKE_LOCAL_OUTPUT          0
%define SMOKE_LOCAL_FREE_PAGES      8
%define SMOKE_LOCAL_OWNED_PAGES    16
%define SMOKE_LOCAL_TOTAL_PAGES    24
%define SMOKE_LOCAL_GENERATION     32
%define SMOKE_LOCAL_FREE_COUNT     40
%define SMOKE_LOCAL_OWNER_COUNT    44
%define SMOKE_LOCAL_FIRST_BASE     48

GLOBAL page_allocator_runtime_smoke
page_allocator_runtime_smoke:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88                   ; aligned for every nested SysV call
    cld

    mov rbx, rdi
    xor r13d, r13d                ; result stage: zero means pass
    xor r14d, r14d                ; global lock held
    xor r15d, r15d                ; allocated extent still owned by the test

    test rbx, rbx
    jz .smoke_bad_input
    test rbx, 7
    jnz .smoke_bad_input
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .smoke_bad_input

    ; This function is part of the CLI-only BSP startup validation path.
    pushfq
    pop rax
    test rax, 0x200
    jnz .smoke_lock_failure
    call paging_global_lock_try_acquire
    test eax, eax
    jz .smoke_lock_failure
    mov r14d, 1

    ; Snapshot the stable allocator state while holding its mutation lock.
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    mov [rsp + SMOKE_LOCAL_FREE_PAGES], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    mov [rsp + SMOKE_LOCAL_OWNED_PAGES], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    mov [rsp + SMOKE_LOCAL_TOTAL_PAGES], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    mov [rsp + SMOKE_LOCAL_GENERATION], rax
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    mov [rsp + SMOKE_LOCAL_FREE_COUNT], eax
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rsp + SMOKE_LOCAL_OWNER_COUNT], eax

    ; A non-power-of-two alignment must fail before claiming or publishing.
    mov rax, 0xA55A3CC3F00DBAAD
    mov [rsp + SMOKE_LOCAL_OUTPUT], rax
    mov rdi, rbx
    mov esi, 2
    mov edx, 3
    mov ecx, PAGE_OWNER_GENERIC
    lea r8, [rsp + SMOKE_LOCAL_OUTPUT]
    call page_allocator_allocate
    test eax, eax
    jnz .smoke_invalid_request_accepted
    mov rax, 0xA55A3CC3F00DBAAD
    cmp [rsp + SMOKE_LOCAL_OUTPUT], rax
    jne .smoke_invalid_request_wrote_output
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_INPUT
    jne .smoke_invalid_request_wrong_error
    call .smoke_check_original_state
    test eax, eax
    jnz .smoke_invalid_request_mutated_state

    ; Allocate two contiguous pages at a 512-page (2-MiB) alignment.
    mov qword [rsp + SMOKE_LOCAL_OUTPUT], 0
    mov rdi, rbx
    mov esi, 2
    mov edx, 512
    mov ecx, PAGE_OWNER_GENERIC
    lea r8, [rsp + SMOKE_LOCAL_OUTPUT]
    call page_allocator_allocate
    test eax, eax
    jz .smoke_allocate_failed
    mov r15d, 1

    mov rax, [rsp + SMOKE_LOCAL_OUTPUT]
    test rax, rax
    jz .smoke_bad_alignment
    test rax, 0x1FFFFF
    jnz .smoke_bad_alignment
    mov [rsp + SMOKE_LOCAL_FIRST_BASE], rax
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    jne .smoke_allocate_accounting_failed
    call .smoke_check_allocated_state
    test eax, eax
    jnz .smoke_allocate_accounting_failed
    call .smoke_check_last_owner
    test eax, eax
    jnz .smoke_owner_record_failed

    ; A wrong owner tag must be rejected without changing any ledger state.
    mov rdi, rbx
    mov rsi, [rsp + SMOKE_LOCAL_OUTPUT]
    mov edx, 2
    mov ecx, PAGE_OWNER_DRIVER
    call page_allocator_release
    test eax, eax
    jnz .smoke_wrong_owner_accepted
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH
    jne .smoke_wrong_owner_wrong_error
    call .smoke_check_allocated_state
    test eax, eax
    jnz .smoke_wrong_owner_mutated_state
    call .smoke_check_last_owner
    test eax, eax
    jnz .smoke_wrong_owner_mutated_owner

    ; Release the exact allocation. This is metadata-only; page contents and
    ; all active mappings remain untouched.
    mov rdi, rbx
    mov rsi, [rsp + SMOKE_LOCAL_OUTPUT]
    mov edx, 2
    mov ecx, PAGE_OWNER_GENERIC
    call page_allocator_release
    test eax, eax
    jz .smoke_release_failed
    xor r15d, r15d
    call .smoke_check_released_state
    test eax, eax
    jnz .smoke_release_accounting_failed
    ; Rebase the generation snapshot after the first completed round-trip.
    ; The next allocation/release pair must advance this fresh epoch by two.
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    mov [rsp + SMOKE_LOCAL_GENERATION], rax

    ; Reallocate and require the same first-fit base, proving release coalesced
    ; the original extent back into its prior canonical free-list position.
    mov qword [rsp + SMOKE_LOCAL_OUTPUT], 0
    mov rdi, rbx
    mov esi, 2
    mov edx, 512
    mov ecx, PAGE_OWNER_GENERIC
    lea r8, [rsp + SMOKE_LOCAL_OUTPUT]
    call page_allocator_allocate
    test eax, eax
    jz .smoke_reallocate_failed
    mov r15d, 1
    mov rax, [rsp + SMOKE_LOCAL_OUTPUT]
    cmp rax, [rsp + SMOKE_LOCAL_FIRST_BASE]
    jne .smoke_reallocate_changed_base
    test rax, 0x1FFFFF
    jnz .smoke_reallocate_changed_base
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    jne .smoke_reallocate_accounting_failed
    call .smoke_check_allocated_state
    test eax, eax
    jnz .smoke_reallocate_accounting_failed
    call .smoke_check_last_owner
    test eax, eax
    jnz .smoke_reallocate_owner_failed

    mov rdi, rbx
    mov rsi, [rsp + SMOKE_LOCAL_OUTPUT]
    mov edx, 2
    mov ecx, PAGE_OWNER_GENERIC
    call page_allocator_release
    test eax, eax
    jz .smoke_second_release_failed
    xor r15d, r15d
    call .smoke_check_released_state
    test eax, eax
    jnz .smoke_final_accounting_failed

    xor r13d, r13d
    jmp .smoke_cleanup

.smoke_bad_input:
    mov r13d, 1
    jmp .smoke_cleanup
.smoke_lock_failure:
    mov r13d, 2
    jmp .smoke_cleanup
.smoke_invalid_request_accepted:
    mov r13d, 3
    jmp .smoke_cleanup
.smoke_invalid_request_wrote_output:
    mov r13d, 4
    jmp .smoke_cleanup
.smoke_invalid_request_wrong_error:
    mov r13d, 5
    jmp .smoke_cleanup
.smoke_invalid_request_mutated_state:
    mov r13d, 6
    jmp .smoke_cleanup
.smoke_allocate_failed:
    mov r13d, 7
    jmp .smoke_cleanup
.smoke_bad_alignment:
    mov r13d, 8
    jmp .smoke_cleanup
.smoke_allocate_accounting_failed:
    mov r13d, 9
    jmp .smoke_cleanup
.smoke_owner_record_failed:
    mov r13d, 10
    jmp .smoke_cleanup
.smoke_wrong_owner_accepted:
    xor r15d, r15d                ; the unexpected success already freed it
    mov r13d, 11
    jmp .smoke_cleanup
.smoke_wrong_owner_wrong_error:
    mov r13d, 12
    jmp .smoke_cleanup
.smoke_wrong_owner_mutated_state:
    mov r13d, 13
    jmp .smoke_cleanup
.smoke_wrong_owner_mutated_owner:
    mov r13d, 14
    jmp .smoke_cleanup
.smoke_release_failed:
    mov r13d, 15
    jmp .smoke_cleanup
.smoke_release_accounting_failed:
    mov r13d, 16
    jmp .smoke_cleanup
.smoke_reallocate_failed:
    mov r13d, 17
    jmp .smoke_cleanup
.smoke_reallocate_changed_base:
    mov r13d, 18
    jmp .smoke_cleanup
.smoke_reallocate_accounting_failed:
    mov r13d, 19
    jmp .smoke_cleanup
.smoke_reallocate_owner_failed:
    mov r13d, 20
    jmp .smoke_cleanup
.smoke_second_release_failed:
    mov r13d, 21
    jmp .smoke_cleanup
.smoke_final_accounting_failed:
    mov r13d, 22

.smoke_cleanup:
    ; On intermediate failure, return any still-owned test extent before
    ; dropping the lock. Never leave a successful smoke allocation outstanding.
    test r15d, r15d
    jz .smoke_unlock
    mov rdi, rbx
    mov rsi, [rsp + SMOKE_LOCAL_OUTPUT]
    mov edx, 2
    mov ecx, PAGE_OWNER_GENERIC
    call page_allocator_release
.smoke_unlock:
    test r14d, r14d
    jz .smoke_return
    xor eax, eax
    call paging_global_lock_release
.smoke_return:
    mov eax, r13d
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Local read-only assertions. EAX=0 means the expected metadata state holds.
.smoke_check_original_state:
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    cmp rax, [rsp + SMOKE_LOCAL_FREE_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    cmp rax, [rsp + SMOKE_LOCAL_OWNED_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + SMOKE_LOCAL_TOTAL_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + SMOKE_LOCAL_GENERATION + 8]
    jne .smoke_state_bad
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rsp + SMOKE_LOCAL_FREE_COUNT + 8]
    jne .smoke_state_bad
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rsp + SMOKE_LOCAL_OWNER_COUNT + 8]
    jne .smoke_state_bad
    xor eax, eax
    ret

.smoke_check_allocated_state:
    mov rax, [rsp + SMOKE_LOCAL_FREE_PAGES + 8]
    sub rax, 2
    cmp [rbx + PAGE_ALLOCATOR_INFO.free_pages], rax
    jne .smoke_state_bad
    mov rax, [rsp + SMOKE_LOCAL_OWNED_PAGES + 8]
    add rax, 2
    cmp [rbx + PAGE_ALLOCATOR_INFO.owned_pages], rax
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + SMOKE_LOCAL_TOTAL_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rsp + SMOKE_LOCAL_GENERATION + 8]
    inc rax
    cmp [rbx + PAGE_ALLOCATOR_INFO.generation], rax
    jne .smoke_state_bad
    mov eax, [rsp + SMOKE_LOCAL_OWNER_COUNT + 8]
    inc eax
    cmp [rbx + PAGE_ALLOCATOR_INFO.owner_count], eax
    jne .smoke_state_bad
    xor eax, eax
    ret

.smoke_check_released_state:
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    cmp rax, [rsp + SMOKE_LOCAL_FREE_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    cmp rax, [rsp + SMOKE_LOCAL_OWNED_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + SMOKE_LOCAL_TOTAL_PAGES + 8]
    jne .smoke_state_bad
    mov rax, [rsp + SMOKE_LOCAL_GENERATION + 8]
    add rax, 2
    cmp [rbx + PAGE_ALLOCATOR_INFO.generation], rax
    jne .smoke_state_bad
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rsp + SMOKE_LOCAL_FREE_COUNT + 8]
    jne .smoke_state_bad
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rsp + SMOKE_LOCAL_OWNER_COUNT + 8]
    jne .smoke_state_bad
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.last_error], PAGE_ALLOCATOR_ERROR_NONE
    jne .smoke_state_bad
    xor eax, eax
    ret

.smoke_check_last_owner:
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    test eax, eax
    jz .smoke_state_bad
    dec eax
    imul rax, PAGE_OWNER_RANGE_size
    mov rdx, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    add rdx, rax
    jc .smoke_state_bad
    mov rax, [rsp + SMOKE_LOCAL_OUTPUT + 8]
    cmp [rdx + PAGE_OWNER_RANGE.base], rax
    jne .smoke_state_bad
    cmp qword [rdx + PAGE_OWNER_RANGE.page_count], 2
    jne .smoke_state_bad
    cmp dword [rdx + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_GENERIC
    jne .smoke_state_bad
    cmp dword [rdx + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .smoke_state_bad
    xor eax, eax
    ret

.smoke_state_bad:
    mov eax, 1
    ret


; Owner callback for page-table trees backed by the physical-page allocator.
; RDI=page physical base, RSI=required owner, RDX=PAGE_ALLOCATOR_INFO cookie.
; Returns exactly one only when the complete 4-KiB page is exclusively owned.
page_allocator_validate_table_owner:
    ; Existing page-access-backed callback for root inventory and address-space
    ; lifecycle checks. Direct-map commits use the allocator-ledger callback
    ; below because newly allocated table pages are not yet access-registered.
    push rbx
    mov rbx, rdi
    cmp esi, PAGE_OWNER_PAGE_TABLE
    jne .table_owner_invalid
    test rdx, rdx
    jz .table_owner_invalid
    mov rdi, rdx
    mov rsi, rbx
    mov rdx, rbx
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .table_owner_invalid
    mov ecx, PAGE_OWNER_PAGE_TABLE
    call page_access_owner_contains
    test eax, eax
    sete al
    movzx eax, al
    pop rbx
    ret
.table_owner_invalid:
    xor eax, eax
    pop rbx
    ret

page_allocator_validate_table_owner_claim:
    ; Newly allocated table pages are not yet in PAGE_ACCESS_INFO. Validate
    ; their exclusive allocator owner claim directly; the commit backend
    ; independently proves a writable WB alias before touching page contents.
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov dword [rsp], 0             ; lock acquired here (0 means borrowed)
    mov rbx, rdi
    mov ebp, esi
    mov r12, rdx

    cmp ebp, PAGE_OWNER_PAGE_TABLE
    jne .table_owner_claim_invalid
    test r12, r12
    jz .table_owner_claim_invalid
    test r12, 7
    jnz .table_owner_claim_invalid
    test rbx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .table_owner_claim_invalid
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .table_owner_claim_invalid

    cmp dword [r12 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .table_owner_claim_invalid
    pushfq
    pop rax
    test rax, 0x200
    jnz .table_owner_claim_invalid
    call paging_global_lock_is_owned
    test eax, eax
    jnz .table_owner_claim_lock_ready
    call paging_global_lock_try_acquire
    test eax, eax
    jz .table_owner_claim_invalid
    mov dword [rsp], 1             ; this callback owns the lock
.table_owner_claim_lock_ready:

    mov ecx, [r12 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp ecx, [r12 + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .table_owner_claim_invalid
    cmp dword [r12 + PAGE_ALLOCATOR_INFO.owner_capacity], PAGE_ALLOCATOR_MAX_OWNERS
    ja .table_owner_claim_invalid
    cmp ecx, PAGE_ALLOCATOR_MAX_OWNERS
    ja .table_owner_claim_invalid
    test ecx, ecx
    jz .table_owner_claim_invalid
    mov r13, [r12 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r13, r13
    jz .table_owner_claim_invalid
    test r13, 7
    jnz .table_owner_claim_invalid

    xor r14d, r14d
    xor r15d, r15d
.table_owner_claim_scan:
    cmp r14d, [r12 + PAGE_ALLOCATOR_INFO.owner_count]
    jae .table_owner_claim_scan_done
    mov rdx, r14
    imul rdx, PAGE_OWNER_RANGE_size
    add rdx, r13
    jc .table_owner_claim_invalid
    cmp dword [rdx + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .table_owner_claim_invalid
    cmp dword [rdx + PAGE_OWNER_RANGE.owner_id], 0
    je .table_owner_claim_invalid
    mov rcx, [rdx + PAGE_OWNER_RANGE.page_count]
    test rcx, rcx
    jz .table_owner_claim_invalid
    mov rax, rcx
    shr rax, (64 - PAGE_ALLOCATOR_PAGE_SHIFT)
    test rax, rax
    jnz .table_owner_claim_invalid
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdi, [rdx + PAGE_OWNER_RANGE.base]
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .table_owner_claim_invalid
    mov rax, rcx
    add rax, rdi
    jc .table_owner_claim_invalid

    cmp dword [rdx + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_PAGE_TABLE
    jne .table_owner_claim_next
    cmp rbx, rdi
    jb .table_owner_claim_next
    lea rdx, [rbx + PAGE_ALLOCATOR_PAGE_SIZE]
    cmp rdx, rax
    ja .table_owner_claim_next
    inc r15d
    cmp r15d, 1
    ja .table_owner_claim_invalid
.table_owner_claim_next:
    inc r14d
    jmp .table_owner_claim_scan
.table_owner_claim_scan_done:
    cmp r15d, 1
    jne .table_owner_claim_invalid
    mov eax, 1
    jmp .table_owner_claim_return
.table_owner_claim_invalid:
    xor eax, eax
.table_owner_claim_return:
    mov [rsp + 4], eax
    cmp dword [rsp], 0
    je .table_owner_claim_return_value
    call paging_global_lock_release
.table_owner_claim_return_value:
    mov eax, [rsp + 4]
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Target-owner callback for PAGING_SPACE_CONTEXT.
; RDI=page PA, RSI=owner ID, RDX=map flags (currently not policy-bearing),
; RCX=PAGE_ALLOCATOR_INFO cookie. EAX=1 only for an exact owner claim.
page_allocator_validate_mapping_owner:
    push rbx
    mov rbx, rdi
    test rsi, rsi
    jz .mapping_owner_invalid
    test rcx, rcx
    jz .mapping_owner_invalid
    mov rdi, rcx
    mov rdx, rbx
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .mapping_owner_invalid
    mov ecx, esi
    mov rsi, rbx
    call page_access_owner_contains
    test eax, eax
    sete al
    movzx eax, al
    pop rbx
    ret
.mapping_owner_invalid:
    xor eax, eax
    pop rbx
    ret

; Runtime bootstrap for one empty, allocator-owned inactive address-space root.
; RDI=PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT *, EAX=0 on success or a bounded stage.
;
; This routine constructs only a zero-entry root page and an empty mapping
; ledger. It is not a kernel address-space build: no direct/boot mappings are
; installed, no activation seal is made, and CR3 is never changed.
%define ROOT_SMOKE_LOCAL_RFLAGS       0
%define ROOT_SMOKE_LOCAL_ROOT_PA      8
%define ROOT_SMOKE_LOCAL_STAGE       16
%define ROOT_SMOKE_LOCAL_OWNED        20
%define ROOT_SMOKE_LOCAL_REGISTERED   24
%define ROOT_SMOKE_LOCAL_ACCESS_READY 28
%define ROOT_SMOKE_LOCAL_RESULT      32
%define ROOT_SMOKE_LOCAL_WALK        40
%define ROOT_SMOKE_LOCAL_ROOT_COUNT  72
%define ROOT_SMOKE_LOCAL_ROOT_GEN    80
%define ROOT_SMOKE_LOCAL_COOKIE      88
%define ROOT_SMOKE_LOCAL_CACHE       96
%define ROOT_SMOKE_LOCAL_DESCRIPTOR 104
%define ROOT_SMOKE_LOCAL_SPACE_INFO 112
%define ROOT_SMOKE_LOCAL_SPACE_CTX  120
%define ROOT_SMOKE_LOCAL_MAPS       128
%define ROOT_SMOKE_LOCAL_MAP_CAP    136
%define ROOT_SMOKE_LOCAL_RELEASE    140
%define ROOT_SMOKE_LOCAL_ALLOCATED  152

page_allocator_inactive_root_smoke:
    test rdi, rdi
    jz .root_smoke_input_nostack
    test rdi, 7
    jnz .root_smoke_input_nostack
    mov rax, rdi
    add rax, PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size
    jc .root_smoke_input_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    cld
    mov r12, rdi

    mov qword [rsp + ROOT_SMOKE_LOCAL_ROOT_PA], 0
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 1
    mov dword [rsp + ROOT_SMOKE_LOCAL_OWNED], 0
    mov dword [rsp + ROOT_SMOKE_LOCAL_REGISTERED], 0
    mov dword [rsp + ROOT_SMOKE_LOCAL_ACCESS_READY], 0
    mov dword [rsp + ROOT_SMOKE_LOCAL_ALLOCATED], 0

    pushfq
    pop rax
    mov [rsp + ROOT_SMOKE_LOCAL_RFLAGS], rax
    cli

    cmp dword [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_VALID
    jne .root_smoke_fail
    cmp qword [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.reserved], 0
    jne .root_smoke_fail

    mov rbx, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.allocator_info]
    test rbx, rbx
    jz .root_smoke_fail
    test rbx, 7
    jnz .root_smoke_fail
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .root_smoke_fail

    mov rbp, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    test rbp, rbp
    jz .root_smoke_fail
    test rbp, 7
    jnz .root_smoke_fail
    cmp dword [rbp + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .root_smoke_fail
    cmp dword [rbp + PAGE_ACCESS_INFO.reserved], 0
    jne .root_smoke_fail
    mov rax, [rbp + PAGE_ACCESS_INFO.mappings_pointer]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov eax, [rbp + PAGE_ACCESS_INFO.mapping_capacity]
    test eax, eax
    jz .root_smoke_fail
    cmp eax, PAGE_ACCESS_MAX_MAPPINGS
    ja .root_smoke_fail

    mov r13, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.active_paging_info]
    test r13, r13
    jz .root_smoke_fail
    test r13, 7
    jnz .root_smoke_fail
    test dword [r13 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .root_smoke_fail
    mov eax, [r13 + PAGING_INFO.virtual_address_bits]
    cmp eax, 48
    je .root_smoke_active_width_ok
    cmp eax, 57
    jne .root_smoke_fail
.root_smoke_active_width_ok:
    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    cmp [rax + PAGING_UEFI_RESOLVER_CONTEXT.paging_info], r13
    jne .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_COOKIE], rax

    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov edx, [rax + CACHE_POLICY_INFO.flags]
    and edx, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    cmp edx, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    jne .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_CACHE], rax
    mov ecx, [rax + CACHE_POLICY_INFO.physical_address_bits]
    cmp ecx, [r13 + PAGING_INFO.physical_address_bits]
    jne .root_smoke_fail

    mov r14, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.root_set]
    test r14, r14
    jz .root_smoke_fail
    test r14, 7
    jnz .root_smoke_fail
    cmp dword [r14 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .root_smoke_fail
    mov eax, [r14 + PAGING_ROOT_SET_INFO.count]
    cmp eax, [r14 + PAGING_ROOT_SET_INFO.capacity]
    jae .root_smoke_fail
    test eax, eax
    jz .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_ROOT_COUNT], eax
    mov rax, [r14 + PAGING_ROOT_SET_INFO.generation]
    test rax, rax
    jz .root_smoke_fail
    cmp rax, -1
    je .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_ROOT_GEN], rax
    mov rax, [r14 + PAGING_ROOT_SET_INFO.roots_pointer]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail

    mov r15, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info]
    test r15, r15
    jz .root_smoke_fail
    test r15, 7
    jnz .root_smoke_fail
    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.root_descriptor]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_DESCRIPTOR], rax

    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_SPACE_INFO], rax
    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_SPACE_CTX], rax
    mov rax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.mapping_storage]
    test rax, rax
    jz .root_smoke_fail
    test rax, 7
    jnz .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_MAPS], rax
    mov eax, [r12 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.mapping_capacity]
    test eax, eax
    jz .root_smoke_fail
    cmp eax, PAGING_SPACE_MAX_MAPPINGS
    ja .root_smoke_fail
    mov [rsp + ROOT_SMOKE_LOCAL_MAP_CAP], eax

    ; Allocate exactly one fresh page-table-owned page while the shared
    ; mutation lock is held. This changes metadata only; page contents are not
    ; touched until the writable identity alias has been fully verified.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 2
    call paging_global_lock_try_acquire
    test eax, eax
    jz .root_smoke_fail
    mov rdi, rbx
    mov esi, 1
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    lea r8, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    call page_allocator_allocate
    mov [rsp + ROOT_SMOKE_LOCAL_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + ROOT_SMOKE_LOCAL_RESULT], 1
    jne .root_smoke_fail
    mov dword [rsp + ROOT_SMOKE_LOCAL_OWNED], 1
    mov dword [rsp + ROOT_SMOKE_LOCAL_ALLOCATED], 1
    mov rax, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    test rax, rax
    jz .root_smoke_fail
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .root_smoke_fail

    ; Resolve the root page's actual active identity mapping. Accept 4-KiB,
    ; 2-MiB, or 1-GiB leaves, but require exact identity, supervisor RW, and
    ; PAT index zero. MTRR/PAT effective type is independently checked below.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 3
    mov rdi, r13
    mov rsi, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    lea rdx, [rel paging_resolve_uefi_identity]
    mov rcx, [rsp + ROOT_SMOKE_LOCAL_COOKIE]
    lea r8, [rsp + ROOT_SMOKE_LOCAL_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .root_smoke_fail
    mov rax, [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    jne .root_smoke_fail
    mov rax, [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.page_size]
    cmp rax, PAGE_ALLOCATOR_PAGE_SIZE
    je .root_smoke_leaf_size_ok
    cmp rax, 0x200000
    je .root_smoke_large_leaf
    cmp rax, 0x40000000
    jne .root_smoke_fail
.root_smoke_large_leaf:
    mov rax, [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 12))
    jnz .root_smoke_fail
    jmp .root_smoke_leaf_permissions
.root_smoke_leaf_size_ok:
    mov rax, [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 7))
    jnz .root_smoke_fail
.root_smoke_leaf_permissions:
    mov eax, [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    jne .root_smoke_fail
    test dword [rsp + ROOT_SMOKE_LOCAL_WALK + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .root_smoke_fail

    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 4
    mov rdi, [rsp + ROOT_SMOKE_LOCAL_CACHE]
    mov rsi, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call cache_policy_range_is_wb
    test eax, eax
    jnz .root_smoke_fail

    ; Rebase the access registry to the allocator generation after the root
    ; claim. The verified row is published only after the PTE and WB proofs.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 5
    mov rdi, rbp
    mov rsi, [rbp + PAGE_ACCESS_INFO.mappings_pointer]
    mov edx, [rbp + PAGE_ACCESS_INFO.mapping_capacity]
    mov rcx, rbx
    mov r8d, [r13 + PAGING_INFO.virtual_address_bits]
    call page_access_init
    cmp eax, 1
    jne .root_smoke_fail
    mov dword [rsp + ROOT_SMOKE_LOCAL_ACCESS_READY], 1

    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 6
    mov rdi, rbp
    mov rsi, rbx
    mov rdx, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov rcx, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov r8d, 1
    mov r9d, PAGE_OWNER_PAGE_TABLE
    call page_access_register_verified
    cmp eax, 1
    jne .root_smoke_fail

    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 7
    mov rdi, rbp
    mov rsi, rbx
    mov rdx, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov ecx, 1
    mov r8d, PAGE_OWNER_PAGE_TABLE
    call page_access_zero_owned
    cmp eax, 1
    jne .root_smoke_fail

    ; The table is now safe to inspect through the same verified alias.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 8
    mov rdi, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov ecx, PAGE_ALLOCATOR_PAGE_SIZE / 8
    xor eax, eax
    cld
    repe scasq
    jne .root_smoke_fail

    ; Publish a distinct synthetic paging snapshot for the new, empty root.
    ; It inherits architectural mode only; the firmware-identity-validated
    ; provenance bit is cleared because this root was allocated by our kernel.
    mov rsi, r13
    mov rdi, r15
    mov ecx, PAGING_INFO_size / 8
    cld
    rep movsq
    mov rax, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov [r15 + PAGING_INFO.root_physical], rax
    mov rax, [r15 + PAGING_INFO.cr3_raw]
    and eax, 0xFFF
    or rax, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov [r15 + PAGING_INFO.cr3_raw], rax
    and dword [r15 + PAGING_INFO.flags], ~PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    mov dword [r15 + PAGING_INFO.last_error], PAGING_ERROR_NONE
    mov dword [r15 + PAGING_INFO.reserved], 0

    ; Register the completely zeroed root in the already sealed closed-world
    ; inventory. Its owner callback validates allocator claims for this root
    ; and any subsequently attached child table pages.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 9
    mov rax, [rsp + ROOT_SMOKE_LOCAL_DESCRIPTOR]
    mov [rax + PAGING_ROOT_DESCRIPTOR.paging_info], r15
    lea rdx, [rel paging_resolve_uefi_identity]
    mov [rax + PAGING_ROOT_DESCRIPTOR.table_resolver], rdx
    mov rdx, [rsp + ROOT_SMOKE_LOCAL_COOKIE]
    mov [rax + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rdx
    lea rdx, [rel page_allocator_validate_table_owner]
    mov [rax + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rdx
    mov [rax + PAGING_ROOT_DESCRIPTOR.owner_cookie], rbx
    mov dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov dword [rax + PAGING_ROOT_DESCRIPTOR.reserved], 0

    mov rdi, r14
    mov rsi, rax
    call paging_root_set_register_inactive
    test eax, eax
    jnz .root_smoke_fail
    mov dword [rsp + ROOT_SMOKE_LOCAL_REGISTERED], 1

    ; The root-set API serializes descriptor insertion. Revalidate the sealed
    ; inventory under the same lock and check the exact generation/count delta.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 10
    call paging_global_lock_try_acquire
    test eax, eax
    jz .root_smoke_fail
    mov rdi, r14
    call paging_root_set_validate_locked
    mov [rsp + ROOT_SMOKE_LOCAL_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + ROOT_SMOKE_LOCAL_RESULT], 1
    jne .root_smoke_fail
    mov eax, [r14 + PAGING_ROOT_SET_INFO.count]
    mov ecx, [rsp + ROOT_SMOKE_LOCAL_ROOT_COUNT]
    inc ecx
    cmp eax, ecx
    jne .root_smoke_fail
    mov rax, [r14 + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rsp + ROOT_SMOKE_LOCAL_ROOT_GEN]
    inc rcx
    cmp rax, rcx
    jne .root_smoke_fail
    mov rax, [r14 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rsp + ROOT_SMOKE_LOCAL_ROOT_COUNT]
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    add rax, rcx
    jc .root_smoke_fail
    cmp [rax + PAGING_ROOT_DESCRIPTOR.paging_info], r15
    jne .root_smoke_fail
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .root_smoke_fail
    cmp [rax + PAGING_ROOT_DESCRIPTOR.owner_cookie], rbx
    jne .root_smoke_fail

    ; Initialize an empty per-root verified mapping ledger. Target ownership
    ; and table ownership use separate callback ABIs but the same allocator.
    mov dword [rsp + ROOT_SMOKE_LOCAL_STAGE], 11
    mov rax, [rsp + ROOT_SMOKE_LOCAL_SPACE_CTX]
    mov [rax + PAGING_SPACE_CONTEXT.target_paging_info], r15
    mov [rax + PAGING_SPACE_CONTEXT.active_paging_info], r13
    lea rdx, [rel paging_resolve_uefi_identity]
    mov [rax + PAGING_SPACE_CONTEXT.table_resolver], rdx
    mov rdx, [rsp + ROOT_SMOKE_LOCAL_COOKIE]
    mov [rax + PAGING_SPACE_CONTEXT.resolver_cookie], rdx
    lea rdx, [rel page_allocator_validate_table_owner]
    mov [rax + PAGING_SPACE_CONTEXT.table_owner_validator], rdx
    mov [rax + PAGING_SPACE_CONTEXT.table_owner_cookie], rbx
    lea rdx, [rel page_allocator_validate_mapping_owner]
    mov [rax + PAGING_SPACE_CONTEXT.target_validator], rdx
    mov [rax + PAGING_SPACE_CONTEXT.target_cookie], rbx
    lea rdx, [rel paging_global_mutation_lock]
    mov [rax + PAGING_SPACE_CONTEXT.serialization_lock], rdx
    mov dword [rax + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    mov dword [rax + PAGING_SPACE_CONTEXT.reserved], 0

    mov rdi, [rsp + ROOT_SMOKE_LOCAL_SPACE_INFO]
    mov rsi, [rsp + ROOT_SMOKE_LOCAL_MAPS]
    mov edx, [rsp + ROOT_SMOKE_LOCAL_MAP_CAP]
    mov rcx, [rsp + ROOT_SMOKE_LOCAL_SPACE_CTX]
    call paging_space_init
    test eax, eax
    jnz .root_smoke_fail

    ; A successful bootstrap root is allocator-owned, registered, verified
    ; empty, inactive, and has an empty generation-1 mapping ledger.
    mov rax, [rsp + ROOT_SMOKE_LOCAL_SPACE_INFO]
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .root_smoke_fail
    cmp dword [rax + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    jne .root_smoke_fail
    cmp qword [rax + PAGING_SPACE_INFO.root_physical], 0
    je .root_smoke_fail
    mov rcx, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rcx
    jne .root_smoke_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 1
    jne .root_smoke_fail
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 0
    jne .root_smoke_fail
    mov rdx, [rsp + ROOT_SMOKE_LOCAL_MAPS]
    cmp [rax + PAGING_SPACE_INFO.mappings_pointer], rdx
    jne .root_smoke_fail
    mov edx, [rsp + ROOT_SMOKE_LOCAL_MAP_CAP]
    cmp [rax + PAGING_SPACE_INFO.mapping_capacity], edx
    jne .root_smoke_fail

    xor eax, eax
    jmp .root_smoke_return

.root_smoke_fail:
    mov eax, [rsp + ROOT_SMOKE_LOCAL_STAGE]
    mov [rsp + ROOT_SMOKE_LOCAL_RESULT], eax

    ; Never free a root that remains visible in the inventory. Remove the
    ; exact inactive descriptor first; only then may allocator ownership end.
    cmp dword [rsp + ROOT_SMOKE_LOCAL_REGISTERED], 0
    je .root_smoke_cleanup_page
    mov rdi, r14
    mov rsi, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    call paging_root_set_unregister_inactive
    test eax, eax
    jnz .root_smoke_cleanup_blocked
    mov dword [rsp + ROOT_SMOKE_LOCAL_REGISTERED], 0
    mov rax, [rsp + ROOT_SMOKE_LOCAL_SPACE_INFO]
    mov dword [rax + PAGING_SPACE_INFO.flags], 0

.root_smoke_cleanup_page:
    cmp dword [rsp + ROOT_SMOKE_LOCAL_OWNED], 0
    je .root_smoke_cleanup_access
    call paging_global_lock_try_acquire
    test eax, eax
    jz .root_smoke_cleanup_blocked
    mov rdi, rbx
    mov rsi, [rsp + ROOT_SMOKE_LOCAL_ROOT_PA]
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    call page_allocator_release
    mov [rsp + ROOT_SMOKE_LOCAL_RELEASE], eax
    call paging_global_lock_release
    cmp dword [rsp + ROOT_SMOKE_LOCAL_RELEASE], 1
    jne .root_smoke_cleanup_blocked
    mov dword [rsp + ROOT_SMOKE_LOCAL_OWNED], 0

.root_smoke_cleanup_access:
    ; Allocation and release both advance the allocator generation. Restore a
    ; valid empty access registry even when failure happened before registration.
    cmp dword [rsp + ROOT_SMOKE_LOCAL_ALLOCATED], 0
    je .root_smoke_fail_return
    mov rdi, rbp
    mov rsi, [rbp + PAGE_ACCESS_INFO.mappings_pointer]
    mov edx, [rbp + PAGE_ACCESS_INFO.mapping_capacity]
    mov rcx, rbx
    mov r8d, [r13 + PAGING_INFO.virtual_address_bits]
    call page_access_init
    cmp eax, 1
    jne .root_smoke_cleanup_blocked

.root_smoke_fail_return:
    mov eax, [rsp + ROOT_SMOKE_LOCAL_RESULT]
    jmp .root_smoke_return

.root_smoke_cleanup_blocked:
    mov eax, 0xFF

.root_smoke_return:
    mov edx, [rsp + ROOT_SMOKE_LOCAL_RFLAGS]
    push rdx
    popfq
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.root_smoke_input_nostack:
    mov eax, 1
    ret


; Return an active-root identity alias only after independent PTE and WB checks.
; RDI=physical page, RSI=PAGE_ALLOCATOR_ALIAS_CONTEXT * -> RAX=alias or zero.
page_allocator_mapping_resolve_writable_alias:
    test rsi, rsi
    jz .alias_bad_nostack
    test rsi, 7
    jnz .alias_bad_nostack
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .alias_bad_nostack
    push rbx
    push rbp
    push r12
    sub rsp, 80
    mov rbx, rdi
    mov rbp, rsi
    cmp dword [rbp + PAGE_ALLOCATOR_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_ALIAS_CONTEXT_VALID
    jne .alias_bad
    cmp dword [rbp + PAGE_ALLOCATOR_ALIAS_CONTEXT.reserved], 0
    jne .alias_bad
    mov r12, [rbp + PAGE_ALLOCATOR_ALIAS_CONTEXT.active_paging_info]
    test r12, r12
    jz .alias_bad
    test r12, 7
    jnz .alias_bad
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .alias_bad
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .alias_bad
    cmp ecx, 52
    ja .alias_bad
    mov rax, rbx
    shr rax, cl
    test rax, rax
    jnz .alias_bad
    mov rax, [rbp + PAGE_ALLOCATOR_ALIAS_CONTEXT.resolver_cookie]
    test rax, rax
    jz .alias_bad
    test rax, 7
    jnz .alias_bad
    cmp [rax + PAGING_UEFI_RESOLVER_CONTEXT.paging_info], r12
    jne .alias_bad
    mov [rsp + 0], rax
    mov rax, [rbp + PAGE_ALLOCATOR_ALIAS_CONTEXT.cache_policy_info]
    test rax, rax
    jz .alias_bad
    test rax, 7
    jnz .alias_bad
    mov [rsp + 8], rax
    mov rdi, r12
    mov rsi, rbx
    lea rdx, [rel paging_resolve_uefi_identity]
    mov rcx, [rsp + 0]
    lea r8, [rsp + 32]
    call paging_walk_virtual
    test eax, eax
    jnz .alias_bad
    mov rax, [rsp + 32 + PAGING_RESULT.physical_address]
    cmp rax, rbx
    jne .alias_bad
    mov rax, [rsp + 32 + PAGING_RESULT.page_size]
    cmp rax, PAGE_ALLOCATOR_PAGE_SIZE
    je .alias_small_leaf
    cmp rax, 0x200000
    je .alias_large_leaf
    cmp rax, 0x40000000
    jne .alias_bad
.alias_large_leaf:
    mov rax, [rsp + 32 + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 12))
    jnz .alias_bad
    jmp .alias_permissions
.alias_small_leaf:
    mov rax, [rsp + 32 + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4) | (1 << 7))
    jnz .alias_bad
.alias_permissions:
    mov eax, [rsp + 32 + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    jne .alias_bad
    test dword [rsp + 32 + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .alias_bad
    mov rdi, [rsp + 8]
    mov rsi, rbx
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call cache_policy_range_is_wb
    test eax, eax
    jnz .alias_bad
    mov rax, rbx
    jmp .alias_return
.alias_bad:
    xor eax, eax
.alias_return:
    add rsp, 80
    pop r12
    pop rbp
    pop rbx
    ret
.alias_bad_nostack:
    xor eax, eax
    ret

page_allocator_mapping_resolve_direct_alias:
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .direct_alias_bad_nostack
    test rsi, rsi
    jz .direct_alias_bad_nostack
    test rdx, rdx
    jz .direct_alias_bad_nostack
    test rdx, 7
    jnz .direct_alias_bad_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov rbx, rdi                    ; physical base
    mov rbp, rsi                    ; page count
    mov r12, rdx                    ; context

    cmp dword [r12 + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT_VALID
    jne .direct_alias_bad
    cmp dword [r12 + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.reserved], 0
    jne .direct_alias_bad

    mov r13, [r12 + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.active_paging_info]
    test r13, r13
    jz .direct_alias_bad
    test r13, 7
    jnz .direct_alias_bad
    cmp dword [r13 + PAGING_INFO.flags], 0
    je .direct_alias_bad
    test dword [r13 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .direct_alias_bad
    mov eax, [r13 + PAGING_INFO.virtual_address_bits]
    cmp eax, 48
    je .direct_alias_width_ok
    cmp eax, 57
    jne .direct_alias_bad
.direct_alias_width_ok:

    mov r14, [r12 + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.direct_map_context]
    test r14, r14
    jz .direct_alias_bad
    test r14, 7
    jnz .direct_alias_bad
    cmp dword [r14 + DIRECT_MAP_RESOLVER_CONTEXT.flags], DIRECT_MAP_RESOLVER_CONTEXT_VALID
    jne .direct_alias_bad
    cmp dword [r14 + DIRECT_MAP_RESOLVER_CONTEXT.reserved], 0
    jne .direct_alias_bad
    mov r15, [r14 + DIRECT_MAP_RESOLVER_CONTEXT.plan_info]
    test r15, r15
    jz .direct_alias_bad
    test r15, 7
    jnz .direct_alias_bad
    mov rax, [r14 + DIRECT_MAP_RESOLVER_CONTEXT.install_info]
    test rax, rax
    jz .direct_alias_bad
    test rax, 7
    jnz .direct_alias_bad
    mov eax, [rax + DIRECT_MAP_INSTALL_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    cmp ecx, (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .direct_alias_bad
    test eax, (DIRECT_MAP_INSTALL_FLAG_FAILED | DIRECT_MAP_INSTALL_FLAG_PARTIAL)
    jnz .direct_alias_bad
    mov rax, [r14 + DIRECT_MAP_RESOLVER_CONTEXT.install_info]
    mov rax, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rax, [r13 + PAGING_INFO.root_physical]
    jne .direct_alias_bad

    ; Compute a non-wrapping byte extent and require it to lie in exactly one
    ; complete, WB-eligible planned RAM range.
    mov rax, rbp
    shr rax, 52
    test rax, rax
    jnz .direct_alias_bad
    mov rdx, rbp
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    jc .direct_alias_bad
    mov [rsp + 0], rdx             ; byte length
    mov rax, rbx
    add rax, rdx
    jc .direct_alias_bad
    mov [rsp + 8], rax             ; physical exclusive end
    lea rcx, [rsp + 16]
    mov rdi, r15
    mov rsi, rbx
    mov rdx, [rsp + 0]             ; complete byte length
    call direct_map_plan_address
    test eax, eax
    jnz .direct_alias_bad
    mov rax, [rsp + 16]
    test rax, rax
    jz .direct_alias_bad
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .direct_alias_bad
    mov [rsp + 24], rax            ; direct-map alias

    ; The first PTE must resolve this exact physical page in the currently
    ; active root with effective supervisor RW+NX permissions.
    mov rdi, r13
    mov rsi, [rsp + 24]
    lea rdx, [rel direct_map_resolve_table]
    mov rcx, r14
    lea r8, [rsp + 32]
    call paging_walk_virtual
    test eax, eax
    jnz .direct_alias_bad
    mov rax, [rsp + 32 + PAGING_RESULT.physical_address]
    cmp rax, rbx
    jne .direct_alias_bad
    mov eax, [rsp + 32 + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .direct_alias_bad
    test dword [rsp + 32 + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .direct_alias_bad

    mov rdi, [r12 + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.cache_policy_info]
    test rdi, rdi
    jz .direct_alias_bad
    test rdi, 7
    jnz .direct_alias_bad
    mov rsi, rbx
    mov rdx, [rsp + 0]
    call cache_policy_range_is_wb
    test eax, eax
    jnz .direct_alias_bad

    mov rax, [rsp + 24]
    jmp .direct_alias_return
.direct_alias_bad:
    xor eax, eax
.direct_alias_return:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.direct_alias_bad_nostack:
    xor eax, eax
    ret

; One-page permanent direct-map resolver adapter for the paging commit
; and unmap callbacks. RDI=table PA, RSI=direct-alias context -> RAX=alias.
page_allocator_mapping_resolve_direct_alias_one:
    mov rdx, rsi
    mov esi, 1
    jmp page_allocator_mapping_resolve_direct_alias

; PAGE_OWNER_USER_IMAGE target validator independent of PAGE_ACCESS generation.
; Page-table allocations change the allocator generation after M208 has sealed
; the image access registry, so mapping plans and commits must validate the
; authoritative owner ledger directly. RDI=PA, RSI=owner, RDX=map flags,
; RCX=PAGE_ALLOCATOR_INFO cookie -> EAX=1 only for one full-page user-image claim.
page_allocator_validate_mapping_owner_claim:
    ; PAGE_OWNER_USER_IMAGE validation reads the allocator ledger, not
    ; PAGE_ACCESS_INFO: page-table allocation changes allocator generation
    ; while a process root is being built. The generation is rechecked after
    ; the scan. RDI=PA, RSI=owner, RDX=map flags, RCX=allocator info.
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov qword [rsp + 8], 0        ; lock acquired here (0 means borrowed)
    mov rbx, rdi
    mov ebp, esi
    mov r12d, edx
    mov r13, rcx

    cmp ebp, PAGE_OWNER_USER_IMAGE
    jne .mapping_owner_claim_bad
    test r12d, PAGING_MAP_FLAG_USER
    jz .mapping_owner_claim_bad
    test r12d, ~PAGING_SPACE_MAP_MASK
    jnz .mapping_owner_claim_bad
    test r12d, PAGING_MAP_FLAG_WRITE
    jz .mapping_owner_claim_permissions_ok
    test r12d, PAGING_MAP_FLAG_NX
    jz .mapping_owner_claim_bad
.mapping_owner_claim_permissions_ok:
    test r13, r13
    jz .mapping_owner_claim_bad
    test r13, 7
    jnz .mapping_owner_claim_bad
    test rbx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .mapping_owner_claim_bad
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .mapping_owner_claim_bad
    mov [rsp], rax

    ; Serialize the owner-ledger snapshot. Commit callbacks borrow the lock;
    ; standalone plan/space validation acquires and releases it here.
    pushfq
    pop rax
    test rax, 0x200
    jnz .mapping_owner_claim_bad
    call paging_global_lock_is_owned
    test eax, eax
    jnz .mapping_owner_claim_lock_ready
    call paging_global_lock_try_acquire
    test eax, eax
    jz .mapping_owner_claim_bad
    mov qword [rsp + 8], 1
.mapping_owner_claim_lock_ready:
    cmp dword [r13 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .mapping_owner_claim_bad
    mov r14, [r13 + PAGE_ALLOCATOR_INFO.generation]
    test r14, r14
    jz .mapping_owner_claim_bad
    mov ecx, [r13 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp ecx, [r13 + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .mapping_owner_claim_bad
    cmp ecx, PAGE_ALLOCATOR_MAX_OWNERS
    ja .mapping_owner_claim_bad
    test ecx, ecx
    jz .mapping_owner_claim_bad
    mov r15, [r13 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r15, r15
    jz .mapping_owner_claim_bad
    test r15, 7
    jnz .mapping_owner_claim_bad
    mov rax, rcx
    imul rax, PAGE_OWNER_RANGE_size
    add rax, r15
    jc .mapping_owner_claim_bad

    xor r10d, r10d
    xor r11d, r11d                 ; unique intersecting owner range count
.mapping_owner_claim_scan:
    cmp r10d, [r13 + PAGE_ALLOCATOR_INFO.owner_count]
    jae .mapping_owner_claim_done
    mov rdx, r10
    imul rdx, PAGE_OWNER_RANGE_size
    add rdx, r15
    jc .mapping_owner_claim_bad
    cmp dword [rdx + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .mapping_owner_claim_bad
    cmp dword [rdx + PAGE_OWNER_RANGE.owner_id], 0
    je .mapping_owner_claim_bad
    mov rcx, [rdx + PAGE_OWNER_RANGE.page_count]
    test rcx, rcx
    jz .mapping_owner_claim_bad
    mov rax, rcx
    shr rax, (64 - PAGE_ALLOCATOR_PAGE_SHIFT)
    test rax, rax
    jnz .mapping_owner_claim_bad
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdi, [rdx + PAGE_OWNER_RANGE.base]
    test rdi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .mapping_owner_claim_bad
    mov rax, rdi
    add rax, rcx
    jc .mapping_owner_claim_bad

    ; Reject every overlapping owner record, including one with another ID.
    cmp rbx, rax
    jae .mapping_owner_claim_next
    cmp [rsp], rdi
    jbe .mapping_owner_claim_next
    inc r11d
    cmp r11d, 1
    jne .mapping_owner_claim_bad
    cmp dword [rdx + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_USER_IMAGE
    jne .mapping_owner_claim_bad
    cmp rbx, rdi
    jb .mapping_owner_claim_bad
    cmp [rsp], rax
    ja .mapping_owner_claim_bad

.mapping_owner_claim_next:
    inc r10d
    jmp .mapping_owner_claim_scan
.mapping_owner_claim_done:
    cmp r11d, 1
    jne .mapping_owner_claim_bad
    cmp r14, [r13 + PAGE_ALLOCATOR_INFO.generation]
    jne .mapping_owner_claim_bad
    mov eax, 1
    jmp .mapping_owner_claim_return
.mapping_owner_claim_bad:
    xor eax, eax
.mapping_owner_claim_return:
    mov [rsp + 16], eax
    cmp qword [rsp + 8], 0
    je .mapping_owner_claim_return_value
    call paging_global_lock_release
.mapping_owner_claim_return_value:
    mov eax, [rsp + 16]
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Root-set finalizer callback. It is called with IF=0 and the global mutation
; lock held; release the exact empty PAGE_OWNER_PAGE_TABLE root page directly.
; RDI=root PA, RSI=owner, RDX=allocator info -> EAX=1/0.
page_allocator_process_root_release:
    cmp esi, PAGE_OWNER_PAGE_TABLE
    jne .process_root_release_bad
    mov r8, rdi
    mov rdi, rdx
    mov rsi, r8
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    jmp page_allocator_release
.process_root_release_bad:
    xor eax, eax
    ret

; Table-page callbacks used by paging_commit_map_full. The backend holds the
; shared mutation lock throughout both callbacks.
page_allocator_mapping_table_allocate:
    cmp edi, PAGE_OWNER_PAGE_TABLE
    jne .table_alloc_bad_nostack
    test rsi, rsi
    jz .table_alloc_bad_nostack
    test rsi, 7
    jnz .table_alloc_bad_nostack
    push rbx
    sub rsp, 16
    mov rbx, rsi
    cmp dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    jne .table_alloc_bad
    cmp dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    jne .table_alloc_bad
    mov eax, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    test eax, eax
    jz .table_alloc_bad
    cmp eax, PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    ja .table_alloc_bad
    mov edx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    cmp edx, eax
    jae .table_alloc_bad
    mov rax, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    test rax, rax
    jz .table_alloc_bad
    test rax, 7
    jnz .table_alloc_bad
    cmp qword [rax + rdx * 8], 0
    jne .table_alloc_bad
    mov rdi, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info]
    mov esi, 1
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    lea r8, [rsp]
    call page_allocator_allocate
    cmp eax, 1
    jne .table_alloc_bad
    mov rax, [rsp]
    mov ecx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov rdx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    mov [rdx + rcx * 8], rax
    inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov rdx, rax
    mov eax, 1
    jmp .table_alloc_return
.table_alloc_bad:
    xor eax, eax
    xor edx, edx
.table_alloc_return:
    add rsp, 16
    pop rbx
    ret
.table_alloc_bad_nostack:
    xor eax, eax
    xor edx, edx
    ret

page_allocator_mapping_table_release:
    cmp esi, PAGE_OWNER_PAGE_TABLE
    jne .table_release_bad_nostack
    test rdx, rdx
    jz .table_release_bad_nostack
    test rdx, 7
    jnz .table_release_bad_nostack
    push rbx
    push rbp
    sub rsp, 8
    mov rbp, rdi
    mov rbx, rdx
    cmp dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    jne .table_release_bad
    cmp dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    jne .table_release_bad
    mov ecx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    test ecx, ecx
    jz .table_release_bad
    dec ecx
    mov rdx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    test rdx, rdx
    jz .table_release_bad
    cmp [rdx + rcx * 8], rbp
    jne .table_release_bad
    mov rdi, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info]
    mov rsi, rbp
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    call page_allocator_release
    cmp eax, 1
    jne .table_release_bad
    mov ecx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    dec ecx
    mov [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], ecx
    mov rdx, [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    mov qword [rdx + rcx * 8], 0
    mov eax, 1
    jmp .table_release_return
.table_release_bad:
    xor eax, eax
.table_release_return:
    add rsp, 8
    pop rbp
    pop rbx
    ret
.table_release_bad_nostack:
    xor eax, eax
    ret

; Rebase PAGE_ACCESS_INFO and register every still-owned page whose active-root
; identity alias has just been re-proved. RDI=root smoke context, RSI=alias
; context, RDX=data extent base (zero to omit), RCX=table allocation cookie,
; R9=contiguous data-page count.
page_allocator_mapping_refresh_access:
    test rdi, rdi
    jz .refresh_bad_nostack
    test rdi, 7
    jnz .refresh_bad_nostack
    test rsi, rsi
    jz .refresh_bad_nostack
    test rsi, 7
    jnz .refresh_bad_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov rbp, rsi
    mov [rsp + 0], rdx       ; data extent base
    mov [rsp + 8], rcx       ; table allocation cookie
    mov qword [rsp + 16], 0  ; table count
    mov qword [rsp + 24], 0  ; loop index
    mov [rsp + 32], r9       ; data page count
    mov qword [rsp + 40], 0  ; current data page
    mov r14, [rbx + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.allocator_info]
    mov r15, [rbx + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    test r14, r14
    jz .refresh_bad
    test r15, r15
    jz .refresh_bad
    mov rsi, [r15 + PAGE_ACCESS_INFO.mappings_pointer]
    test rsi, rsi
    jz .refresh_bad
    test rsi, 7
    jnz .refresh_bad
    mov edx, [r15 + PAGE_ACCESS_INFO.mapping_capacity]
    test edx, edx
    jz .refresh_bad
    cmp edx, PAGE_ACCESS_MAX_MAPPINGS
    ja .refresh_bad
    mov rdi, r15
    mov rcx, r14
    mov rax, [rbx + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.active_paging_info]
    test rax, rax
    jz .refresh_bad
    mov r8d, [rax + PAGING_INFO.virtual_address_bits]
    call page_access_init
    cmp eax, 1
    jne .refresh_bad

    mov rax, [rbx + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info]
    test rax, rax
    jz .refresh_bad
    mov r12, [rax + PAGING_INFO.root_physical]
    mov rdi, r12
    mov rsi, rbp
    call page_allocator_mapping_resolve_writable_alias
    cmp rax, r12
    jne .refresh_bad
    mov rdi, r15
    mov rsi, r14
    mov rdx, rax
    mov rcx, r12
    mov r8d, 1
    mov r9d, PAGE_OWNER_PAGE_TABLE
    call page_access_register_verified
    cmp eax, 1
    jne .refresh_bad

    mov r12, [rsp + 0]
    test r12, r12
    jz .refresh_no_data
    cmp qword [rsp + 32], 0
    je .refresh_bad
    mov rax, [rsp + 32]
    cmp rax, PAGE_ACCESS_MAX_MAPPINGS
    ja .refresh_bad
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    jc .refresh_bad
    add rax, r12
    jc .refresh_bad
    mov qword [rsp + 24], 0
.refresh_data_loop:
    mov rax, [rsp + 24]
    cmp rax, [rsp + 32]
    jae .refresh_tables
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + 0]
    jc .refresh_bad
    mov [rsp + 40], rax
    mov rdi, rax
    mov rsi, rbp
    call page_allocator_mapping_resolve_writable_alias
    cmp rax, [rsp + 40]
    jne .refresh_bad
    mov rdi, r15
    mov rsi, r14
    mov rdx, rax
    mov rcx, [rsp + 40]
    mov r8d, 1
    mov r9d, PAGE_OWNER_GENERIC
    call page_access_register_verified
    cmp eax, 1
    jne .refresh_bad
    inc qword [rsp + 24]
    jmp .refresh_data_loop

.refresh_no_data:
    mov qword [rsp + 32], 0

.refresh_tables:
    mov qword [rsp + 24], 0
    mov r13, [rsp + 8]
    test r13, r13
    jz .refresh_verify
    cmp dword [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    jne .refresh_bad
    cmp dword [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    jne .refresh_bad
    mov eax, [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    cmp eax, [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    ja .refresh_bad
    cmp eax, PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    ja .refresh_bad
    mov [rsp + 16], eax
.refresh_table_loop:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 16]
    jae .refresh_verify
    mov rdx, [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    test rdx, rdx
    jz .refresh_bad
    test rdx, 7
    jnz .refresh_bad
    mov r12, [rdx + rax * 8]
    test r12, r12
    jz .refresh_bad
    mov rdi, r12
    mov rsi, rbp
    call page_allocator_mapping_resolve_writable_alias
    cmp rax, r12
    jne .refresh_bad
    mov rdi, r15
    mov rsi, r14
    mov rdx, rax
    mov rcx, r12
    mov r8d, 1
    mov r9d, PAGE_OWNER_PAGE_TABLE
    call page_access_register_verified
    cmp eax, 1
    jne .refresh_bad
    inc qword [rsp + 24]
    jmp .refresh_table_loop
.refresh_verify:
    mov eax, [rsp + 16]
    lea ecx, [rax + 1]
    add ecx, [rsp + 32]
    cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx
    jne .refresh_bad
    mov rax, [r14 + PAGE_ALLOCATOR_INFO.generation]
    cmp [r15 + PAGE_ACCESS_INFO.allocator_generation], rax
    jne .refresh_bad
    mov eax, 1
    jmp .refresh_return
.refresh_bad:
    xor eax, eax
.refresh_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.refresh_bad_nostack:
    xor eax, eax
    ret

; M173 startup smoke: build two disjoint two-page mapping ranges in the inactive
; root, then remove one complete range while preserving the other. Reclaim the
; shared child-table chain only after the final range is unmapped.
; RDI=PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT *, EAX=0 on success.
%define MAP_SMOKE_PAGE_COUNT         PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
%define MAP_SMOKE_TARGET_PA          0
%define MAP_SMOKE_STAGE              8
%define MAP_SMOKE_COMMITTED         12
%define MAP_SMOKE_RFLAGS            16
%define MAP_SMOKE_ALIAS             32
%define MAP_SMOKE_EDIT              64
%define MAP_SMOKE_PLAN             128
%define MAP_SMOKE_COMMIT           240
%define MAP_SMOKE_ALLOC_CTX        352
%define MAP_SMOKE_TABLE_COOKIE     400
%define MAP_SMOKE_TABLES           432
%define MAP_SMOKE_REQUEST          464
%define MAP_SMOKE_WALK             496
%define MAP_SMOKE_TABLE_INDEX      528
%define MAP_SMOKE_RELEASE_RESULT   532
%define MAP_SMOKE_RESULT           536
%define MAP_SMOKE_TEMP_PA          544
%define MAP_SMOKE_UNMAP             560

GLOBAL page_allocator_inactive_mapping_smoke
page_allocator_inactive_mapping_smoke:
    test rdi, rdi
    jz .map_input_nostack
    test rdi, 7
    jnz .map_input_nostack
    mov rax, rdi
    add rax, PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size
    jc .map_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 648
    cld
    mov r12, rdi
    mov qword [rsp + MAP_SMOKE_TARGET_PA], 0
    mov qword [rel page_allocator_inactive_mapping_data_base], 0
    mov dword [rsp + MAP_SMOKE_STAGE], 1
    mov dword [rsp + MAP_SMOKE_COMMITTED], 0
    mov dword [rsp + MAP_SMOKE_RESULT], 1
    pushfq
    pop rax
    mov [rsp + MAP_SMOKE_RFLAGS], rax
    cli

    cmp dword [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_VALID
    jne .map_validation_fail
    cmp dword [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.reserved], 0
    jne .map_validation_fail
    mov r13, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.root_context]
    test r13, r13
    jz .map_validation_fail
    test r13, 7
    jnz .map_validation_fail
    cmp dword [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_VALID
    jne .map_validation_fail
    cmp qword [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.reserved], 0
    jne .map_validation_fail

    mov r15, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.allocator_info]
    test r15, r15
    jz .map_validation_fail
    mov rbx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.active_paging_info]
    test rbx, rbx
    jz .map_validation_fail
    mov rbp, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info]
    test rbp, rbp
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    test rax, rax
    jz .map_validation_fail
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .map_validation_fail
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 0
    jne .map_validation_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 1
    jne .map_validation_fail
    mov rdx, [rbp + PAGING_INFO.root_physical]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rdx
    jne .map_validation_fail
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.mmio_registry]
    test rax, rax
    jz .map_validation_fail
    test rax, 7
    jnz .map_validation_fail
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.virtual_address]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_validation_fail
    test rax, rax
    jz .map_validation_fail
    mov r14, rax

    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.active_paging_info], rbx
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.resolver_cookie], rax
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.cache_policy_info], rax
    mov dword [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_ALIAS_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.reserved], 0

    ; The callback journal is ready before the first allocator mutation.
    mov [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info], r15
    lea rax, [rsp + MAP_SMOKE_TABLES]
    mov [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer], rax
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity], PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    lea rdi, [rsp + MAP_SMOKE_TABLES]
    xor eax, eax
    mov ecx, PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    cld
    rep stosq

    ; Allocate one contiguous four-page data extent for two disjoint mappings.
    mov dword [rsp + MAP_SMOKE_STAGE], 2
    call paging_global_lock_try_acquire
    test eax, eax
    jz .map_fail
    mov rdi, r15
    mov esi, MAP_SMOKE_PAGE_COUNT
    mov edx, 1
    mov ecx, PAGE_OWNER_GENERIC
    lea r8, [rsp + MAP_SMOKE_TARGET_PA]
    call page_allocator_allocate
    mov [rsp + MAP_SMOKE_RELEASE_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + MAP_SMOKE_RELEASE_RESULT], 1
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    test rax, rax
    jz .map_fail
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_fail

    ; Prepare the target-root edit context. Each page is planned immediately
    ; before its own commit so the second plan must observe the first page's
    ; already-published parent chain.
    mov dword [rsp + MAP_SMOKE_STAGE], 3
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.paging_info], rbp
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.table_resolver], rax
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel page_allocator_validate_mapping_owner]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_validator], rax
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_cookie], r15
    mov dword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_owner_id], PAGE_OWNER_GENERIC
    mov dword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.reserved], 0

    ; Bind allocator-backed child-table ownership, active aliases, WB policy,
    ; the shared lock, and the initialized MMIO registry.
    lea rax, [rsp + MAP_SMOKE_EDIT]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.edit_context], rax
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.active_paging_info], rbx
    lea rax, [rel page_allocator_validate_table_owner]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_cookie], r15
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rsp + MAP_SMOKE_ALIAS]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.reserved], 0
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.mmio_registry]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.reserved2], 0

    lea rax, [rel page_allocator_mapping_table_allocate]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.release_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.release_cookie], rax
    mov dword [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0

    ; Commit four physical pages into two virtual ranges: pages 0-1 at the base,
    ; pages 2-3 at base+3 pages. The one-page virtual hole keeps the two ledger
    ; records distinct while all leaves share the same PT and upper-level chain.
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_page_commit_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_page_commits_done
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, 2
    jb .map_commit_va_offset_ready
    inc eax
.map_commit_va_offset_ready:
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r14
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax

    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x40
    mov [rsp + MAP_SMOKE_STAGE], eax
    lea rdi, [rsp + MAP_SMOKE_EDIT]
    mov rsi, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base]
    mov rdx, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    ; The first two pages model a read-only executable PT_LOAD segment.
    ; The second range models writable, non-executable user data.
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_segment_rw_flags
    mov ecx, PAGING_MAP_FLAG_USER
    jmp .map_segment_flags_ready
.map_segment_rw_flags:
    mov ecx, (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
.map_segment_flags_ready:
    lea r8, [rsp + MAP_SMOKE_PLAN]
    call paging_plan_map_4k
    test eax, eax
    jz .map_plan_returned
    mov [rsp + MAP_SMOKE_STAGE], eax ; expose exact PAGING_ERROR_* on failure
    jmp .map_fail
.map_plan_returned:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x70
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
    jne .map_existing_parent_chain
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x80
    mov [rsp + MAP_SMOKE_STAGE], eax
    mov eax, [rbp + PAGING_INFO.level_count]
    cmp [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], eax
    jne .map_fail
    jmp .map_plan_ready
.map_existing_parent_chain:
    ; No intermediate parent is missing now, so the planner reports VALID only.
    ; The full backend dispatches this zero-table case to the existing 4-KiB
    ; commit path, preserving the same inactive-root serialization checks.
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x80
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], 0
    jne .map_fail
.map_plan_ready:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x90
    mov [rsp + MAP_SMOKE_STAGE], eax
    ; Every missing table is allocated, alias-verified and zeroed before the
    ; backend publishes a link. Any failure rolls back only unlinked tables.
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x50
    mov [rsp + MAP_SMOKE_STAGE], eax
    lea rdi, [rsp + MAP_SMOKE_COMMIT]
    lea rsi, [rsp + MAP_SMOKE_PLAN]
    lea rdx, [rsp + MAP_SMOKE_ALLOC_CTX]
    call paging_commit_map_full
    test eax, eax
    jnz .map_fail
    mov dword [rsp + MAP_SMOKE_COMMITTED], 1
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x60
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_COMMITTED)
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], 0
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_page_commit_loop

.map_page_commits_done:
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; Register the first two-page range at the low virtual base.
    mov dword [rsp + MAP_SMOKE_STAGE], 5
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], r14
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.page_count], 2
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.owner_id], PAGE_OWNER_GENERIC
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.map_flags], PAGING_MAP_FLAG_USER
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rsi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea rdx, [rsp + MAP_SMOKE_REQUEST]
    call paging_space_register_verified
    test eax, eax
    jnz .map_fail

    ; Register the second range after one unmapped virtual page.
    mov rax, r14
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.page_count], 2
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.map_flags], (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rsi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea rdx, [rsp + MAP_SMOKE_REQUEST]
    call paging_space_register_verified
    test eax, eax
    jnz .map_fail

    ; Both separately registered ranges must be sorted and generation-stamped.
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 2
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 3
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], r14
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_GENERIC
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.map_flags], PAGING_MAP_FLAG_USER
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.reserved], 0
    jne .map_fail
    add rdx, PAGING_SPACE_MAPPING_size
    mov rax, r14
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rax
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rax
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_GENERIC
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.map_flags], (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.reserved], 0
    jne .map_fail

    ; Walk every mapped leaf at virtual offsets 0,1,3,4 and physical offsets
    ; 0,1,2,3. The one-page virtual hole at offset 2 remains absent.
    mov dword [rsp + MAP_SMOKE_STAGE], 6
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_leaf_verify_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_leaves_verified
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, 2
    jb .map_verify_va_offset_ready
    inc eax
.map_verify_va_offset_ready:
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r14
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov rdi, rbp
    mov rsi, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    jne .map_fail
    cmp qword [rsp + MAP_SMOKE_WALK + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.leaf_entry]
    test rax, 1
    jz .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_leaf_rw_flags
    ; RX user leaf: present, U/S=1, R/W=0, NX=0.
    test rax, 2
    jnz .map_fail
    test rax, 4
    jz .map_fail
    bt rax, 63
    jc .map_fail
    jmp .map_leaf_flags_verified
.map_leaf_rw_flags:
    ; RW+NX user leaf: present, U/S=1, R/W=1, NX=1.
    test rax, 2
    jz .map_fail
    test rax, 4
    jz .map_fail
    bt rax, 63
    jnc .map_fail
.map_leaf_flags_verified:
    test rax, ((1 << 3) | (1 << 4) | (1 << 7) | (1 << 8))
    jnz .map_fail
    mov rcx, rax
    mov rdx, 0x000FFFFFFFFFF000
    and rcx, rdx
    cmp rcx, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_effective_rw_flags
    ; Effective RX user permissions must survive every ancestor entry.
    test eax, PAGING_RESULT_WRITABLE
    jnz .map_fail
    test eax, PAGING_RESULT_USER
    jz .map_fail
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .map_fail
    jmp .map_effective_flags_verified
.map_effective_rw_flags:
    ; Effective RW+NX user permissions must also survive every ancestor.
    test eax, PAGING_RESULT_WRITABLE
    jz .map_fail
    test eax, PAGING_RESULT_USER
    jz .map_fail
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .map_fail
.map_effective_flags_verified:
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_leaf_verify_loop
.map_leaves_verified:

    ; Recheck every child table's exact PAGE_OWNER_PAGE_TABLE claim and its
    ; separately walked writable/WB alias before refreshing page-access metadata.
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_table_verify:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    jae .map_access_refresh
    mov rdx, [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    mov rsi, [rdx + rax * 8]
    test rsi, rsi
    jz .map_fail
    mov [rsp + MAP_SMOKE_TEMP_PA], rsi
    mov rdi, rsi
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, r15
    call page_allocator_validate_table_owner
    cmp eax, 1
    jne .map_fail
    mov rdi, [rsp + MAP_SMOKE_TEMP_PA]
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    call page_allocator_mapping_resolve_writable_alias
    cmp rax, [rsp + MAP_SMOKE_TEMP_PA]
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_table_verify

.map_access_refresh:
    ; M173: prepare checked unmap callbacks for the two disjoint ledger ranges.
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.space_context], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], rax
    lea rax, [rsp + MAP_SMOKE_ALIAS]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.release_cookie], rax
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0

    ; Remove the first page of range A. It trims that row to one page while
    ; range B and the common page-table path remain untouched.
    mov dword [rsp + MAP_SMOKE_STAGE], 8
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_a_first_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_a_first_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 2
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 4
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 1
    jne .map_fail
    add rdx, PAGING_SPACE_MAPPING_size
    mov rcx, r14
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail

    ; Prove A0 is absent, A1 remains mapped, the virtual hole is absent, and
    ; both translations in range B remain exact.
    mov dword [rsp + MAP_SMOKE_STAGE], 9
    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail
    mov rsi, r14
    add rsi, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove A's final page. Exactly one ledger record (B) must remain.
    mov dword [rsp + MAP_SMOKE_STAGE], 10
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_a_final_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_a_final_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 1
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 5
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; A is fully absent. Both leaves in B remain independently translatable.
    mov dword [rsp + MAP_SMOKE_STAGE], 11
    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail
    mov rsi, r14
    add rsi, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove the first page of B. Its row trims to the final page.
    mov dword [rsp + MAP_SMOKE_STAGE], 12
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_b_first_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_b_first_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 1
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 6
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 1
    jne .map_fail
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; Only B1 remains mapped.
    mov dword [rsp + MAP_SMOKE_STAGE], 13
    mov rdi, rbp
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove B1, empty the ledger, and reclaim the shared child-table chain.
    mov dword [rsp + MAP_SMOKE_STAGE], 14
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_final_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_final_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 0
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 7
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .map_fail
    mov ecx, [rbp + PAGING_INFO.level_count]
    dec ecx
    cmp [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], ecx
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    jne .map_fail

    lea rdx, [rsp + MAP_SMOKE_TABLES]
    xor ecx, ecx
.map_reclaimed_slots:
    cmp ecx, PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    jae .map_reclaimed_slots_done
    cmp qword [rdx + rcx * 8], 0
    jne .map_fail
    inc ecx
    jmp .map_reclaimed_slots
.map_reclaimed_slots_done:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rcx, [rbp + PAGING_INFO.root_physical]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rcx
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .map_fail

    ; Unmapping never releases caller data. Revalidate all four owner claims.
    mov dword [rsp + MAP_SMOKE_STAGE], 15
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_data_owner_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_data_owner_done
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov rdi, rax
    mov esi, PAGE_OWNER_GENERIC
    mov edx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov rcx, r15
    call page_allocator_validate_mapping_owner
    cmp eax, 1
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_data_owner_loop
.map_data_owner_done:
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    mov [rel page_allocator_inactive_mapping_data_base], rax
    mov dword [rsp + MAP_SMOKE_STAGE], 16
    mov rdi, r13
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    mov rdx, [rsp + MAP_SMOKE_TARGET_PA]
    lea rcx, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov r9d, MAP_SMOKE_PAGE_COUNT
    call page_allocator_mapping_refresh_access
    cmp eax, 1
    jne .map_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    cmp dword [rax + PAGE_ACCESS_INFO.mapping_count], 5
    jne .map_fail
    mov rcx, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp [rax + PAGE_ACCESS_INFO.allocator_generation], rcx
    jne .map_fail

    xor eax, eax
    jmp .map_return

.map_fail:
    mov eax, [rsp + MAP_SMOKE_STAGE]
    mov [rsp + MAP_SMOKE_RESULT], eax
    cmp dword [rsp + MAP_SMOKE_COMMITTED], 0
    jne .map_refresh_failure
    cmp qword [rsp + MAP_SMOKE_TARGET_PA], 0
    je .map_refresh_failure
    ; A failed full commit has published no links. Return the target data page
    ; only after its exact owner is still known and the shared lock is acquired.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .map_refresh_failure
    mov rdi, r15
    mov rsi, [rsp + MAP_SMOKE_TARGET_PA]
    mov edx, MAP_SMOKE_PAGE_COUNT
    mov ecx, PAGE_OWNER_GENERIC
    call page_allocator_release
    mov [rsp + MAP_SMOKE_RELEASE_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + MAP_SMOKE_RELEASE_RESULT], 1
    jne .map_refresh_failure
    mov qword [rsp + MAP_SMOKE_TARGET_PA], 0

.map_refresh_failure:
    ; On post-commit failures, preserve every reachable page. On rollback
    ; failures, retain and register the callback journal's still-owned pages.
    mov rdi, r13
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    mov rdx, [rsp + MAP_SMOKE_TARGET_PA]
    lea rcx, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov r9d, MAP_SMOKE_PAGE_COUNT
    call page_allocator_mapping_refresh_access
    cmp eax, 1
    je .map_return_error
    mov dword [rsp + MAP_SMOKE_RESULT], 0xFF
.map_return_error:
    mov eax, [rsp + MAP_SMOKE_RESULT]
    jmp .map_return

.map_validation_fail:
    mov eax, 1
    jmp .map_return

.map_return:
    mov edx, [rsp + MAP_SMOKE_RFLAGS]
    push rdx
    popfq
    add rsp, 648
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.map_input_nostack:
    mov eax, 1
    ret

SECTION .bss nobits alloc noexec write align=16
alignb 8
page_allocator_inactive_mapping_data_base:
    resq 1
