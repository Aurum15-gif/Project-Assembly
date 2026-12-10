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

GLOBAL page_allocator_init
GLOBAL page_allocator_claim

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
    sub rsp, 80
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
.claim_fail_set:
    mov [rbx + PAGE_ALLOCATOR_INFO.last_error], r8d
    xor eax, eax
    jmp .claim_return
.claim_fail_no_info:
    xor eax, eax
.claim_return:
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
