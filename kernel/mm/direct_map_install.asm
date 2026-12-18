; Project Assembly - construct a complete permanent RAM direct map in an
; exclusive kernel-owned INACTIVE paging root.
;
; ABI:
;   direct_map_install_preflight(RDI=DIRECT_MAP_INSTALL_CONTEXT *)
;   direct_map_install(RDI=DIRECT_MAP_INSTALL_CONTEXT *)
;   EAX = DIRECT_MAP_INSTALL_ERROR_* (zero on success).
;
; The installer maps allocator-managed, WB-verified RAM only. It emits 2-MiB
; leaves for aligned interiors and 4-KiB leaves for partial 2-MiB boundaries.
; Every leaf uses WRITE|NX, supervisor permissions, and PAT index zero.
;
; The target root must be private, inactive, never previously activated, and
; fully owned by the caller. The caller also guarantees that no other CPU can
; activate or edit it while installation runs. Every table page's writable
; alias is resolved in the currently active address space (normally the
; validated UEFI identity map). This routine never activates the target root,
; changes CR*, edits the firmware root, or performs TLB invalidation.
;
; Each leaf is an independently transactional paging_commit_map_full call.
; If a later leaf fails, earlier leaves remain in the INACTIVE target root and
; DIRECT_MAP_INSTALL_FLAG_PARTIAL is set. A partial root is permanently
; ineligible for activation; the caller must destroy the whole root tree.

BITS 64
DEFAULT REL

%include "include/direct_map.inc"
%include "include/direct_map_install.inc"
%include "include/paging.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/memory_info.inc"
%include "include/cache_policy.inc"

EXTERN direct_map_validate_cache
EXTERN direct_map_plan_address
EXTERN paging_plan_map_4k
EXTERN paging_commit_map_full
EXTERN paging_walk_virtual
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release

SECTION .text
GLOBAL direct_map_install_target_validate
GLOBAL direct_map_install_estimate
GLOBAL direct_map_install_preflight
GLOBAL direct_map_install

; direct_map_install_ranges_overlap(RDI=start1, RSI=length1,
;                                   RDX=start2, RCX=length2)
; EAX=0 disjoint, 1 overlap, 2 arithmetic overflow.
direct_map_install_ranges_overlap:
    mov r8, rdi
    add r8, rsi
    jc .overlap_overflow
    mov r9, rdx
    add r9, rcx
    jc .overlap_overflow
    cmp rdi, r9
    jae .overlap_clear
    cmp rdx, r8
    jae .overlap_clear
    mov eax, 1
    ret
.overlap_clear:
    xor eax, eax
    ret
.overlap_overflow:
    mov eax, 2
    ret

; Count the number of new translation-table buckets touched by [RDI, RSI).
; EDX=shift (21/30/39/48), RCX=previous last bucket, R8D=previous-valid.
; Return RAX=count added, RDX=last bucket touched. Caller advances previous.
direct_map_install_bucket_delta:
    test rdi, 0xFFF
    jnz .bucket_bad
    cmp rsi, rdi
    jbe .bucket_bad
    mov r10, rcx
    mov r11, rdi
    mov r9, rsi
    dec r9
    mov ecx, edx
    shr r11, cl
    shr r9, cl
    mov rdx, r9
    test r8d, r8d
    jz .bucket_clamp_done
    inc r10
    jz .bucket_none                    ; INC leaves CF unchanged; ZF marks the wrap to zero
    cmp r11, r10
    jae .bucket_clamp_done
    mov r11, r10
.bucket_clamp_done:
    cmp r11, r9
    ja .bucket_none
    mov rax, r9
    sub rax, r11
    inc rax
    ret
.bucket_none:
    xor eax, eax
    ret
.bucket_bad:
    mov rax, -1
    xor edx, edx
    ret

; Reference target validator used by paging_plan_map_4k and the full commit
; backend. The caller supplies the direct-map ledger as target_cookie.
; RDI=physical base, RSI=DIRECT_MAP_OWNER_RAM, EDX=map flags, RCX=ledger.
direct_map_install_target_validate:
    push rbx
    push rbp
    push r12
    sub rsp, 16                 ; three pushes preserve 16-byte call alignment
    mov r12, rdi                ; physical base
    mov ebp, esi                ; owner
    mov ebx, edx                ; map flags
    mov [rsp], rcx              ; direct-map info
    test rcx, rcx
    jz .target_invalid
    mov eax, [rcx + DIRECT_MAP_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    cmp ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jne .target_invalid
    cmp ebp, DIRECT_MAP_OWNER_RAM
    jne .target_invalid
    cmp ebx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    je .target_4k
    cmp ebx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_LARGE_2M)
    jne .target_invalid
    mov edx, 0x200000
    jmp .target_check
.target_4k:
    mov edx, 0x1000
.target_check:
    mov rdi, [rsp]
    mov rsi, r12
    lea rcx, [rsp + 8]
    call direct_map_plan_address
    test eax, eax
    jnz .target_invalid
    mov rax, [rsp]
    mov rax, [rax + DIRECT_MAP_INFO.virtual_base]
    add rax, r12
    jc .target_invalid
    cmp rax, [rsp + 8]
    jne .target_invalid
    mov eax, 1
    jmp .target_return
.target_invalid:
    xor eax, eax
.target_return:
    add rsp, 16
    pop r12
    pop rbp
    pop rbx
    ret

; Compute leaf counts and a conservative exact upper bound for an empty target
; root. The target root itself is already allocated. Table buckets are counted
; by the virtual address hierarchy and deduplicated across sorted extents.
; ABI: RDI=DIRECT_MAP_INFO *, RSI=DIRECT_MAP_INSTALL_INFO *; EAX=error.
%define EST_PREV_PD       0
%define EST_PREV_PDPT     8
%define EST_PREV_PML4    16
%define EST_PREV_PT      24
%define EST_VALID_BITS   32
%define EST_INDEX        40
%define EST_COUNT        48
%define EST_BASE         56
%define EST_PAGES        64
%define EST_VA_START    72
%define EST_VA_END      80
%define EST_PREFIX      88
%define EST_INTERIOR    96
%define EST_SUFFIX     104
%define EST_LEAVES4    112
%define EST_LEAVES2    120
%define EST_PD         128
%define EST_PDPT       136
%define EST_PML4       144
%define EST_PT         152
%define EST_SEG_END    160
%define EST_TEMP       168

direct_map_install_estimate:
    test rdi, rdi
    jz .estimate_input
    test rsi, rsi
    jz .estimate_input
    test rdi, 7
    jnz .estimate_input
    test rsi, 7
    jnz .estimate_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 184               ; aligned before helper calls
    mov r12, rdi
    mov rbx, rsi
    mov eax, [r12 + DIRECT_MAP_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    cmp ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jne .estimate_bad
    cmp dword [r12 + DIRECT_MAP_INFO.reserved], 0
    jne .estimate_bad
    mov eax, [r12 + DIRECT_MAP_INFO.range_count]
    test eax, eax
    jz .estimate_bad
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .estimate_bad
    cmp eax, [r12 + DIRECT_MAP_INFO.range_capacity]
    ja .estimate_bad
    mov r13, [r12 + DIRECT_MAP_INFO.ranges_pointer]
    test r13, r13
    jz .estimate_bad
    test r13, 7
    jnz .estimate_bad
    mov [rsp + EST_COUNT], rax
    mov qword [rsp + EST_INDEX], 0
    mov qword [rsp + EST_VALID_BITS], 0
    mov qword [rsp + EST_PREV_PD], 0
    mov qword [rsp + EST_PREV_PDPT], 0
    mov qword [rsp + EST_PREV_PML4], 0
    mov qword [rsp + EST_PREV_PT], 0
    mov qword [rsp + EST_LEAVES4], 0
    mov qword [rsp + EST_LEAVES2], 0
    mov qword [rsp + EST_PD], 0
    mov qword [rsp + EST_PDPT], 0
    mov qword [rsp + EST_PML4], 0
    mov qword [rsp + EST_PT], 0

.estimate_range_loop:
    mov rax, [rsp + EST_INDEX]
    cmp rax, [rsp + EST_COUNT]
    jae .estimate_done_ranges
    mov rdi, rax
    shl rdi, 5
    add rdi, r13
    mov r8, [rdi + DIRECT_MAP_RANGE.physical_base]
    mov r9, [rdi + DIRECT_MAP_RANGE.page_count]
    test r9, r9
    jz .estimate_bad
    test r8, 0xFFF
    jnz .estimate_bad
    cmp dword [rdi + DIRECT_MAP_RANGE.flags], DIRECT_MAP_RANGE_FLAG_VALID
    jne .estimate_bad
    cmp dword [rdi + DIRECT_MAP_RANGE.reserved], 0
    jne .estimate_bad
    test qword [rsp + EST_VALID_BITS], (1 << 4)
    jz .estimate_first_range
    cmp r8, [rsp + EST_SEG_END]
    jb .estimate_bad
.estimate_first_range:
    mov [rsp + EST_BASE], r8
    mov [rsp + EST_PAGES], r9
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .estimate_overflow
    mov rax, r9
    shl rax, 12
    mov r10, r8
    add r10, rax
    jc .estimate_overflow
    mov [rsp + EST_TEMP], r10       ; physical end
    ; The final included byte, rather than the exclusive end, must fit MAXPHYADDR.
    mov rax, r10
    dec rax
    mov ecx, [r12 + DIRECT_MAP_INFO.physical_address_bits]
    cmp ecx, 32
    jb .estimate_bad
    cmp ecx, 52
    ja .estimate_bad
    shr rax, cl
    jnz .estimate_bad
    mov rax, [r12 + DIRECT_MAP_INFO.virtual_base]
    add rax, r8
    jc .estimate_overflow
    mov [rsp + EST_VA_START], rax
    ; Compute the exclusive virtual end from the byte length directly; using
    ; physical_end here can spuriously wrap before subtracting physical_base.
    mov r11, [rsp + EST_TEMP]
    sub r11, r8
    jc .estimate_overflow
    add r11, rax
    jc .estimate_overflow
    mov [rsp + EST_VA_END], r11
    ; Validate both ends of the virtual interval under the declared VA width.
    mov ecx, [r12 + DIRECT_MAP_INFO.virtual_address_bits]
    cmp ecx, 48
    je .estimate_canonical_width_ok
    cmp ecx, 57
    jne .estimate_bad
.estimate_canonical_width_ok:
    mov eax, 64
    sub eax, ecx
    mov ecx, eax
    mov rax, [rsp + EST_VA_START]
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .estimate_bad
    mov rax, [rsp + EST_VA_END]
    dec rax
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .estimate_bad
    mov [rsp + EST_SEG_END], r10
    or qword [rsp + EST_VALID_BITS], (1 << 4)

    ; Prefix reaches the next 2-MiB boundary; clamp short extents to all-4-KiB.
    mov rax, r8
    and eax, 0x1FFFFF
    jz .estimate_prefix_zero
    mov edx, 0x200000
    sub rdx, rax
    shr rdx, 12
    jmp .estimate_prefix_ready
.estimate_prefix_zero:
    xor edx, edx
.estimate_prefix_ready:
    cmp rdx, [rsp + EST_PAGES]
    jbe .estimate_prefix_clamped
    mov rdx, [rsp + EST_PAGES]
.estimate_prefix_clamped:
    mov [rsp + EST_PREFIX], rdx
    mov rax, [rsp + EST_PAGES]
    sub rax, rdx
    mov rcx, rax
    shr rcx, 9
    mov [rsp + EST_INTERIOR], rcx
    and eax, 0x1FF
    mov [rsp + EST_SUFFIX], rax

    mov rax, [rsp + EST_PREFIX]
    add rax, [rsp + EST_SUFFIX]
    add [rsp + EST_LEAVES4], rax
    jc .estimate_overflow
    mov rax, [rsp + EST_INTERIOR]
    add [rsp + EST_LEAVES2], rax
    jc .estimate_overflow

    ; One PD page for every unique 1-GiB virtual bucket.
    mov rdi, [rsp + EST_VA_START]
    mov rsi, [rsp + EST_VA_END]
    mov edx, 30
    mov rcx, [rsp + EST_PREV_PD]
    mov r8d, [rsp + EST_VALID_BITS]
    and r8d, 1
    call direct_map_install_bucket_delta
    cmp rax, -1
    je .estimate_bad
    add [rsp + EST_PD], rax
    jc .estimate_overflow
    mov [rsp + EST_PREV_PD], rdx
    or qword [rsp + EST_VALID_BITS], 1

    ; One PDPT page for every unique 512-GiB virtual bucket.
    mov rdi, [rsp + EST_VA_START]
    mov rsi, [rsp + EST_VA_END]
    mov edx, 39
    mov rcx, [rsp + EST_PREV_PDPT]
    mov r8d, [rsp + EST_VALID_BITS]
    shr r8d, 1
    and r8d, 1
    call direct_map_install_bucket_delta
    cmp rax, -1
    je .estimate_bad
    add [rsp + EST_PDPT], rax
    jc .estimate_overflow
    mov [rsp + EST_PREV_PDPT], rdx
    or qword [rsp + EST_VALID_BITS], 2

    ; Five-level paging needs a PML4 page for each 256-TiB bucket.
    cmp dword [r12 + DIRECT_MAP_INFO.level_count], 5
    jne .estimate_skip_pml4
    mov rdi, [rsp + EST_VA_START]
    mov rsi, [rsp + EST_VA_END]
    mov edx, 48
    mov rcx, [rsp + EST_PREV_PML4]
    mov r8d, [rsp + EST_VALID_BITS]
    shr r8d, 2
    and r8d, 1
    call direct_map_install_bucket_delta
    cmp rax, -1
    je .estimate_bad
    add [rsp + EST_PML4], rax
    jc .estimate_overflow
    mov [rsp + EST_PREV_PML4], rdx
    or qword [rsp + EST_VALID_BITS], 4
.estimate_skip_pml4:

    ; Prefix 4-KiB pages require one PT page for the partial 2-MiB window.
    mov rax, [rsp + EST_PREFIX]
    test rax, rax
    jz .estimate_no_prefix_pt
    mov rdi, [rsp + EST_VA_START]
    mov rdx, rax
    shl rdx, 12
    mov rsi, rdi
    add rsi, rdx
    jc .estimate_overflow
    mov edx, 21
    mov rcx, [rsp + EST_PREV_PT]
    mov r8d, [rsp + EST_VALID_BITS]
    shr r8d, 3
    and r8d, 1
    call direct_map_install_bucket_delta
    cmp rax, -1
    je .estimate_bad
    add [rsp + EST_PT], rax
    jc .estimate_overflow
    mov [rsp + EST_PREV_PT], rdx
    or qword [rsp + EST_VALID_BITS], 8
.estimate_no_prefix_pt:

    ; Suffix begins after prefix plus the aligned 2-MiB interior.
    mov rax, [rsp + EST_SUFFIX]
    test rax, rax
    jz .estimate_no_suffix_pt
    mov rdi, [rsp + EST_VA_END]
    mov rdx, rax
    shl rdx, 12
    sub rdi, rdx
    jc .estimate_overflow
    mov rsi, [rsp + EST_VA_END]
    mov edx, 21
    mov rcx, [rsp + EST_PREV_PT]
    mov r8d, [rsp + EST_VALID_BITS]
    shr r8d, 3
    and r8d, 1
    call direct_map_install_bucket_delta
    cmp rax, -1
    je .estimate_bad
    add [rsp + EST_PT], rax
    jc .estimate_overflow
    mov [rsp + EST_PREV_PT], rdx
    or qword [rsp + EST_VALID_BITS], 8
.estimate_no_suffix_pt:
    inc qword [rsp + EST_INDEX]
    jmp .estimate_range_loop

.estimate_done_ranges:
    ; Expected 4-KiB plus 512 pages per 2-MiB leaf must equal the source plan.
    mov rax, [rsp + EST_LEAVES2]
    shl rax, 9
    jc .estimate_overflow
    add rax, [rsp + EST_LEAVES4]
    jc .estimate_overflow
    cmp rax, [r12 + DIRECT_MAP_INFO.total_pages]
    jne .estimate_bad
    shl rax, 12
    jc .estimate_overflow
    cmp rax, [r12 + DIRECT_MAP_INFO.total_bytes]
    jne .estimate_bad
    mov rax, [rsp + EST_PD]
    add rax, [rsp + EST_PDPT]
    jc .estimate_overflow
    add rax, [rsp + EST_PML4]
    jc .estimate_overflow
    add rax, [rsp + EST_PT]
    jc .estimate_overflow
    mov rax, [rsp + EST_LEAVES4]
    mov [rbx + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves], rax
    mov rax, [rsp + EST_LEAVES2]
    mov [rbx + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves], rax
    mov rax, [rsp + EST_PD]
    add rax, [rsp + EST_PDPT]
    add rax, [rsp + EST_PML4]
    add rax, [rsp + EST_PT]
    mov [rbx + DIRECT_MAP_INSTALL_INFO.estimated_table_pages], rax
    xor eax, eax
    jmp .estimate_return
.estimate_bad:
    mov eax, DIRECT_MAP_INSTALL_ERROR_PLAN
    jmp .estimate_return
.estimate_overflow:
    mov eax, DIRECT_MAP_INSTALL_ERROR_OVERFLOW
.estimate_return:
    add rsp, 184
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.estimate_input:
    mov eax, DIRECT_MAP_INSTALL_ERROR_INPUT
    ret

; Validate caller-provided records and compute the complete direct-map budget.
; It does not allocate or edit a page table.
%define PF_CONTEXT          0
%define PF_INFO             8
%define PF_DM              16
%define PF_CACHE           24
%define PF_TARGET          32
%define PF_EDIT            40
%define PF_COMMIT           48
%define PF_ALLOC            56
%define PF_ALLOCATOR        64
%define PF_PLAN             72
%define PF_LOCK             80
%define PF_RANGE_START      88
%define PF_RANGE_LENGTH     96
%define PF_CACHE_START     104
%define PF_CACHE_LENGTH    112
%define PF_FREE_START      120
%define PF_FREE_LENGTH     128
%define PF_OWNER_START     136
%define PF_OWNER_LENGTH    144
%define PF_TEMP            152
%define PF_OWNER_SLOTS     160
%define PF_INFO_SAFE       168
%define PF_CALLER_HELD     176
%define PF_ACQUIRED        180
%define PF_RETURN_STATUS    184

direct_map_install_preflight:
    xor esi, esi
    jmp direct_map_install_preflight_impl

; Internal entry used only after direct_map_install acquired install_lock.
direct_map_install_preflight_locked:
    ; install_lock serializes installer callers, but does not own the paging
    ; mutation lock. Let preflight acquire/release the global lock itself.
    xor esi, esi
    jmp direct_map_install_preflight_impl

direct_map_install_preflight_impl:
    test rdi, rdi
    jz .pre_input
    test rdi, 7
    jnz .pre_input
    mov rax, rdi
    add rax, DIRECT_MAP_INSTALL_CONTEXT_size
    jc .pre_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200               ; aligned before every callback
    mov rbx, rdi
    mov [rsp + PF_CONTEXT], rbx
    mov [rsp + PF_CALLER_HELD], esi
    mov dword [rsp + PF_ACQUIRED], 0
    mov qword [rsp + PF_INFO_SAFE], 0
    cmp dword [rbx + DIRECT_MAP_INSTALL_CONTEXT.flags], DIRECT_MAP_INSTALL_CONTEXT_VALID
    jne .pre_context
    cmp dword [rbx + DIRECT_MAP_INSTALL_CONTEXT.reserved], 0
    jne .pre_context

    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_DM], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_CACHE], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_TARGET], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.edit_context]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_EDIT], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.commit_context]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_COMMIT], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.table_alloc_context]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_ALLOC], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_ALLOCATOR], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.plan_scratch]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_PLAN], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_INFO], rax
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.install_lock]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_LOCK], rax

    ; Validate basic direct-map and allocator array capacities before computing
    ; any byte lengths for alias checks.
    mov r12, [rsp + PF_DM]
    mov eax, [r12 + DIRECT_MAP_INFO.range_capacity]
    test eax, eax
    jz .pre_context
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .pre_context
    cmp eax, [r12 + DIRECT_MAP_INFO.range_count]
    jb .pre_context
    cmp dword [r12 + DIRECT_MAP_INFO.range_count], 0
    je .pre_context
    mov rax, [r12 + DIRECT_MAP_INFO.ranges_pointer]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_RANGE_START], rax
    mov ecx, [r12 + DIRECT_MAP_INFO.range_capacity]
    imul rcx, DIRECT_MAP_RANGE_size
    mov [rsp + PF_RANGE_LENGTH], rcx

    mov r12, [rsp + PF_CACHE]
    mov eax, [r12 + CACHE_POLICY_INFO.variable_capacity]
    cmp eax, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .pre_context
    mov rax, [r12 + CACHE_POLICY_INFO.ranges_pointer]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_CACHE_START], rax
    mov ecx, [r12 + CACHE_POLICY_INFO.variable_capacity]
    imul rcx, CACHE_MTRR_RANGE_size
    mov [rsp + PF_CACHE_LENGTH], rcx

    mov r12, [rsp + PF_ALLOCATOR]
    cmp dword [r12 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .pre_context
    mov eax, [r12 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test eax, eax
    jz .pre_context
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .pre_context
    mov eax, [r12 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [r12 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .pre_context
    mov rax, [r12 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_FREE_START], rax
    mov ecx, [r12 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    imul rcx, PAGE_FREE_RANGE_size
    mov [rsp + PF_FREE_LENGTH], rcx
    mov eax, [r12 + PAGE_ALLOCATOR_INFO.owner_capacity]
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .pre_context
    mov edx, [r12 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp edx, eax
    ja .pre_context
    sub eax, edx
    mov [rsp + PF_OWNER_SLOTS], eax
    mov rax, [r12 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    mov [rsp + PF_OWNER_START], rax
    mov ecx, [r12 + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rcx, PAGE_OWNER_RANGE_size
    mov [rsp + PF_OWNER_LENGTH], rcx

    ; No writable output or scratch record may alias the context, fixed inputs,
    ; range arrays, allocator arrays, or installer lock.
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, rbx
    mov ecx, DIRECT_MAP_INSTALL_CONTEXT_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%macro DMI_CHECK_INFO_DISJOINT 2
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, [rsp + %1]
    mov ecx, %2
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%endmacro
    DMI_CHECK_INFO_DISJOINT PF_DM, DIRECT_MAP_INFO_size
    DMI_CHECK_INFO_DISJOINT PF_CACHE, CACHE_POLICY_INFO_size
    DMI_CHECK_INFO_DISJOINT PF_TARGET, PAGING_INFO_size
    DMI_CHECK_INFO_DISJOINT PF_EDIT, PAGING_EDIT_CONTEXT_size
    DMI_CHECK_INFO_DISJOINT PF_COMMIT, PAGING_COMMIT_CONTEXT_size
    DMI_CHECK_INFO_DISJOINT PF_ALLOC, PAGING_TABLE_ALLOC_CONTEXT_size
    DMI_CHECK_INFO_DISJOINT PF_ALLOCATOR, PAGE_ALLOCATOR_INFO_size
    DMI_CHECK_INFO_DISJOINT PF_PLAN, PAGING_EDIT_PLAN_size
    DMI_CHECK_INFO_DISJOINT PF_LOCK, 8
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, [rsp + PF_RANGE_START]
    mov rcx, [rsp + PF_RANGE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, [rsp + PF_CACHE_START]
    mov rcx, [rsp + PF_CACHE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, [rsp + PF_FREE_START]
    mov rcx, [rsp + PF_FREE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_INFO]
    mov esi, DIRECT_MAP_INSTALL_INFO_size
    mov rdx, [rsp + PF_OWNER_START]
    mov rcx, [rsp + PF_OWNER_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    ; Plan scratch must not overlap writable metadata or any input record.
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + PF_INFO]
    mov ecx, DIRECT_MAP_INSTALL_INFO_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%macro DMI_CHECK_PLAN_DISJOINT 2
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + %1]
    mov ecx, %2
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%endmacro
    DMI_CHECK_PLAN_DISJOINT PF_CONTEXT, DIRECT_MAP_INSTALL_CONTEXT_size
    DMI_CHECK_PLAN_DISJOINT PF_DM, DIRECT_MAP_INFO_size
    DMI_CHECK_PLAN_DISJOINT PF_CACHE, CACHE_POLICY_INFO_size
    DMI_CHECK_PLAN_DISJOINT PF_TARGET, PAGING_INFO_size
    DMI_CHECK_PLAN_DISJOINT PF_EDIT, PAGING_EDIT_CONTEXT_size
    DMI_CHECK_PLAN_DISJOINT PF_COMMIT, PAGING_COMMIT_CONTEXT_size
    DMI_CHECK_PLAN_DISJOINT PF_ALLOC, PAGING_TABLE_ALLOC_CONTEXT_size
    DMI_CHECK_PLAN_DISJOINT PF_ALLOCATOR, PAGE_ALLOCATOR_INFO_size
    DMI_CHECK_PLAN_DISJOINT PF_LOCK, 8
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + PF_RANGE_START]
    mov rcx, [rsp + PF_RANGE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + PF_CACHE_START]
    mov rcx, [rsp + PF_CACHE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + PF_FREE_START]
    mov rcx, [rsp + PF_FREE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_PLAN]
    mov esi, PAGING_EDIT_PLAN_size
    mov rdx, [rsp + PF_OWNER_START]
    mov rcx, [rsp + PF_OWNER_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias

    ; Context and fixed records must not overlap arrays traversed by callbacks.
    mov rdi, rbx
    mov esi, DIRECT_MAP_INSTALL_CONTEXT_size
    mov rdx, [rsp + PF_RANGE_START]
    mov rcx, [rsp + PF_RANGE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, rbx
    mov esi, DIRECT_MAP_INSTALL_CONTEXT_size
    mov rdx, [rsp + PF_CACHE_START]
    mov rcx, [rsp + PF_CACHE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, rbx
    mov esi, DIRECT_MAP_INSTALL_CONTEXT_size
    mov rdx, [rsp + PF_FREE_START]
    mov rcx, [rsp + PF_FREE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, rbx
    mov esi, DIRECT_MAP_INSTALL_CONTEXT_size
    mov rdx, [rsp + PF_OWNER_START]
    mov rcx, [rsp + PF_OWNER_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%macro DMI_CHECK_CONTEXT_DISJOINT 2
    mov rdi, rbx
    mov esi, DIRECT_MAP_INSTALL_CONTEXT_size
    mov rdx, [rsp + %1]
    mov ecx, %2
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
%endmacro
    DMI_CHECK_CONTEXT_DISJOINT PF_DM, DIRECT_MAP_INFO_size
    DMI_CHECK_CONTEXT_DISJOINT PF_CACHE, CACHE_POLICY_INFO_size
    DMI_CHECK_CONTEXT_DISJOINT PF_TARGET, PAGING_INFO_size
    DMI_CHECK_CONTEXT_DISJOINT PF_EDIT, PAGING_EDIT_CONTEXT_size
    DMI_CHECK_CONTEXT_DISJOINT PF_COMMIT, PAGING_COMMIT_CONTEXT_size
    DMI_CHECK_CONTEXT_DISJOINT PF_ALLOC, PAGING_TABLE_ALLOC_CONTEXT_size
    DMI_CHECK_CONTEXT_DISJOINT PF_ALLOCATOR, PAGE_ALLOCATOR_INFO_size
    DMI_CHECK_CONTEXT_DISJOINT PF_PLAN, PAGING_EDIT_PLAN_size
    DMI_CHECK_CONTEXT_DISJOINT PF_INFO, DIRECT_MAP_INSTALL_INFO_size
    DMI_CHECK_CONTEXT_DISJOINT PF_LOCK, 8

    ; The standalone lock must not alias any structure or backing array.
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_DM]
    mov ecx, DIRECT_MAP_INFO_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_CACHE]
    mov ecx, CACHE_POLICY_INFO_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_TARGET]
    mov ecx, PAGING_INFO_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_EDIT]
    mov ecx, PAGING_EDIT_CONTEXT_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_COMMIT]
    mov ecx, PAGING_COMMIT_CONTEXT_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_ALLOC]
    mov ecx, PAGING_TABLE_ALLOC_CONTEXT_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_ALLOCATOR]
    mov ecx, PAGE_ALLOCATOR_INFO_size
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_RANGE_START]
    mov rcx, [rsp + PF_RANGE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_CACHE_START]
    mov rcx, [rsp + PF_CACHE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_FREE_START]
    mov rcx, [rsp + PF_FREE_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias
    mov rdi, [rsp + PF_LOCK]
    mov esi, 8
    mov rdx, [rsp + PF_OWNER_START]
    mov rcx, [rsp + PF_OWNER_LENGTH]
    call direct_map_install_ranges_overlap
    test eax, eax
    jnz .pre_alias

    ; The output is now known disjoint and may safely be initialized.
    mov qword [rsp + PF_INFO_SAFE], 1
    mov rax, [rsp + PF_INFO]
    mov ecx, [rax + DIRECT_MAP_INSTALL_INFO.flags]
    test ecx, ecx
    jz .pre_info_fresh
    cmp ecx, (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_PREFLIGHT)
    jne .pre_stale
    mov rdx, [rsp + PF_TARGET]
    mov rdx, [rdx + PAGING_INFO.root_physical]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    jne .pre_stale
.pre_info_fresh:
    mov rdi, [rsp + PF_INFO]
    xor eax, eax
    mov ecx, DIRECT_MAP_INSTALL_INFO_size / 8
    cld
    rep stosq
    mov rax, [rsp + PF_TARGET]
    mov rax, [rax + PAGING_INFO.root_physical]
    mov rdi, [rsp + PF_INFO]
    mov [rdi + DIRECT_MAP_INSTALL_INFO.root_physical], rax
    mov dword [rdi + DIRECT_MAP_INSTALL_INFO.current_range], 0x100

    ; Firmware cache policy must have been captured and prove WB for the full
    ; direct-map extents. The verifier rechecks CR0 normal-cache state.
    mov rdi, [rsp + PF_DM]
    mov rsi, [rsp + PF_CACHE]
    call direct_map_validate_cache
    test eax, eax
    jnz .pre_cache
    mov r12, [rsp + PF_DM]
    mov eax, [r12 + DIRECT_MAP_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    cmp ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jne .pre_cache

    ; Check target mode and edit/commit context cross-references.
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x101
    mov r12, [rsp + PF_TARGET]
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .pre_paging
    cmp dword [r12 + PAGING_INFO.reserved], 0
    jne .pre_paging
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, 4
    je .pre_four
    cmp eax, 5
    jne .pre_paging
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 57
    jne .pre_paging
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .pre_paging
    jmp .pre_mode_ok
.pre_four:
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 48
    jne .pre_paging
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .pre_paging
.pre_mode_ok:
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x102
    mov rax, [r12 + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .pre_paging
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x103
    mov rax, [rsp + PF_COMMIT]
    mov rdx, [rax + PAGING_COMMIT_CONTEXT.active_paging_info]
    test rdx, rdx
    jz .pre_context
    test dword [rdx + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .pre_paging
    mov rdx, [rdx + PAGING_INFO.root_physical]
    cmp rdx, [r12 + PAGING_INFO.root_physical]
    je .pre_paging
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x104
    mov rax, [rsp + PF_EDIT]
    cmp qword [rax + PAGING_EDIT_CONTEXT.paging_info], r12
    jne .pre_context
    cmp dword [rax + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .pre_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.reserved], 0
    jne .pre_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.table_resolver], 0
    je .pre_context
    lea rdx, [rel direct_map_install_target_validate]
    cmp [rax + PAGING_EDIT_CONTEXT.target_validator], rdx
    jne .pre_context
    mov rdx, [rsp + PF_DM]
    cmp qword [rax + PAGING_EDIT_CONTEXT.target_cookie], rdx
    jne .pre_context
    cmp dword [rax + PAGING_EDIT_CONTEXT.target_owner_id], DIRECT_MAP_OWNER_RAM
    jne .pre_context
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x105
    mov rax, [rsp + PF_COMMIT]
    mov rdx, [rsp + PF_EDIT]
    cmp [rax + PAGING_COMMIT_CONTEXT.edit_context], rdx
    jne .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.active_paging_info], 0
    je .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.table_owner_validator], 0
    je .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.writable_alias_resolver], 0
    je .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.serialization_lock], 0
    je .pre_context
    cmp dword [rax + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .pre_context
    cmp dword [rax + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.reserved], 0
    jne .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.reserved2], 0
    jne .pre_context
    mov rdx, [rax + PAGING_COMMIT_CONTEXT.mmio_registry]
    test rdx, rdx
    jz .pre_context
    test rdx, 7
    jnz .pre_context
    cmp qword [rax + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    jne .pre_context
    mov rdx, [rsp + PF_CACHE]
    cmp [rax + PAGING_COMMIT_CONTEXT.cache_policy], rdx
    jne .pre_context
    mov rdx, [rsp + PF_INFO]
    mov dword [rdx + DIRECT_MAP_INSTALL_INFO.current_range], 0x106
    mov rax, [rsp + PF_ALLOC]
    cmp dword [rax + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    jne .pre_context
    cmp dword [rax + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0
    jne .pre_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], 0
    je .pre_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.release_page], 0
    je .pre_context

    ; Active and target modes, PA width, and VA width must agree with plan/cache.
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x107
    mov rax, [rsp + PF_DM]
    mov rdx, [rsp + PF_TARGET]
    mov ecx, [rax + DIRECT_MAP_INFO.level_count]
    cmp ecx, [rdx + PAGING_INFO.level_count]
    jne .pre_paging
    mov ecx, [rax + DIRECT_MAP_INFO.virtual_address_bits]
    cmp ecx, [rdx + PAGING_INFO.virtual_address_bits]
    jne .pre_paging
    mov ecx, [rax + DIRECT_MAP_INFO.physical_address_bits]
    cmp ecx, [rdx + PAGING_INFO.physical_address_bits]
    jne .pre_paging
    mov rdx, [rsp + PF_CACHE]
    cmp ecx, [rdx + CACHE_POLICY_INFO.physical_address_bits]
    jne .pre_cache
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x108
    mov rax, [rsp + PF_COMMIT]
    mov rdx, [rax + PAGING_COMMIT_CONTEXT.active_paging_info]
    cmp dword [rdx + PAGING_INFO.level_count], 4
    je .pre_active_four
    cmp dword [rdx + PAGING_INFO.level_count], 5
    jne .pre_paging
    cmp dword [rdx + PAGING_INFO.virtual_address_bits], 57
    jne .pre_paging
    jmp .pre_active_mode_ok
.pre_active_four:
    cmp dword [rdx + PAGING_INFO.virtual_address_bits], 48
    jne .pre_paging
.pre_active_mode_ok:
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x109
    mov rax, [rsp + PF_TARGET]
    mov ecx, [rax + PAGING_INFO.level_count]
    cmp ecx, [rdx + PAGING_INFO.level_count]
    jne .pre_paging
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    cmp ecx, [rdx + PAGING_INFO.virtual_address_bits]
    jne .pre_paging
    mov rcx, [rax + PAGING_INFO.cr0]
    cmp rcx, [rdx + PAGING_INFO.cr0]
    jne .pre_paging
    mov rcx, [rax + PAGING_INFO.cr4]
    cmp rcx, [rdx + PAGING_INFO.cr4]
    jne .pre_paging
    mov rcx, [rax + PAGING_INFO.efer]
    cmp rcx, [rdx + PAGING_INFO.efer]
    jne .pre_paging
    mov ecx, [rax + PAGING_INFO.flags]
    and ecx, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    mov r8d, [rdx + PAGING_INFO.flags]
    and r8d, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    cmp ecx, r8d
    jne .pre_paging
    mov rcx, [rax + PAGING_INFO.cr3_raw]
    and ecx, 0xFFF
    mov r8, [rdx + PAGING_INFO.cr3_raw]
    and r8d, 0xFFF
    cmp ecx, r8d
    jne .pre_paging
    mov rax, [rsp + PF_INFO]
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0x10A
    pushfq
    pop rcx
    test ecx, 0x200
    jnz .pre_if_enabled
    mov rax, [rsp + PF_LOCK]
    cmp dword [rsp + PF_CALLER_HELD], 1
    jne .pre_acquire_lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .pre_locked
    jmp .pre_lock_ready
.pre_acquire_lock:
    call paging_global_lock_try_acquire
    test eax, eax
    jz .pre_locked
    mov dword [rsp + PF_ACQUIRED], 1
.pre_lock_ready:
    pushfq
    pop rax
    test eax, 0x200
    jnz .pre_if_enabled

    ; Root ownership is verified before table-count budgeting or output success.
    mov rax, [rsp + PF_COMMIT]
    mov rax, [rax + PAGING_COMMIT_CONTEXT.table_owner_validator]
    mov rdi, [rsp + PF_TARGET]
    mov rdi, [rdi + PAGING_INFO.root_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rsp + PF_COMMIT]
    mov rdx, [rdx + PAGING_COMMIT_CONTEXT.table_owner_cookie]
    call rax
    cmp eax, 1
    jne .pre_owner

    ; Calculate exact leaf mix and conservative table-page upper bound.
    mov rdi, [rsp + PF_DM]
    mov rsi, [rsp + PF_INFO]
    call direct_map_install_estimate
    test eax, eax
    jnz .pre_plan
    mov rax, [rsp + PF_INFO]
    mov rdx, [rsp + PF_ALLOCATOR]
    mov rcx, [rax + DIRECT_MAP_INSTALL_INFO.estimated_table_pages]
    cmp rcx, [rdx + PAGE_ALLOCATOR_INFO.free_pages]
    ja .pre_capacity
    mov eax, [rsp + PF_OWNER_SLOTS]
    cmp rcx, rax
    ja .pre_capacity
    ; Final access-registry refresh needs one root row, four retained generic
    ; smoke-data rows, and one row for every still-owned table page.
    mov rax, PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)
    cmp rcx, rax
    ja .pre_capacity

    ; The callback journal is a separate hard resource limit. Validate it
    ; before the first leaf commit so a short journal cannot leave a partial
    ; inactive root after allocator mutations have begun.
    mov rdx, [rsp + PF_ALLOC]
    cmp dword [rdx + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    jne .pre_context
    cmp dword [rdx + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0
    jne .pre_context
    mov rax, [rdx + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie]
    test rax, rax
    jz .pre_context
    test rax, 7
    jnz .pre_context
    cmp dword [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    jne .pre_context
    cmp dword [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    jne .pre_context
    mov rdx, [rsp + PF_ALLOCATOR]
    cmp [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info], rdx
    jne .pre_context
    ; A composite inactive-root build may already have user-image page tables
    ; in this journal. Preserve that prefix and budget only the remaining
    ; append capacity; the caller's LIFO log is shared by later installers.
    mov r9d, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov ecx, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    cmp r9d, ecx
    ja .pre_context
    test ecx, ecx
    jz .pre_capacity
    cmp ecx, PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    ja .pre_context
    mov rdx, [rsp + PF_INFO]
    mov rdx, [rdx + DIRECT_MAP_INSTALL_INFO.estimated_table_pages]
    mov r8, rdx
    add r8, r9
    jc .pre_capacity
    cmp r8, rcx
    ja .pre_capacity
    cmp r8, PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)
    ja .pre_capacity
    mov rdx, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    test rdx, rdx
    jz .pre_context
    test rdx, 7
    jnz .pre_context
    mov rax, [rsp + PF_ALLOCATOR]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [rsp + PF_TEMP], rax
    mov rax, [rsp + PF_INFO]
    mov rdx, [rsp + PF_TEMP]
    mov [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation], rdx
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.current_range], 0
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_PREFLIGHT)
    mov dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    xor eax, eax
    jmp .pre_return

.pre_alias:
    mov eax, DIRECT_MAP_INSTALL_ERROR_INPUT
    jmp .pre_fail
.pre_context:
    mov eax, DIRECT_MAP_INSTALL_ERROR_CONTEXT
    jmp .pre_fail
.pre_paging:
    mov eax, DIRECT_MAP_INSTALL_ERROR_PAGING
    jmp .pre_fail
.pre_cache:
    mov eax, DIRECT_MAP_INSTALL_ERROR_CACHE
    jmp .pre_fail
.pre_plan:
    mov eax, DIRECT_MAP_INSTALL_ERROR_PLAN
    jmp .pre_fail
.pre_if_enabled:
    mov eax, DIRECT_MAP_INSTALL_ERROR_IF_ENABLED
    jmp .pre_fail
.pre_locked:
    mov eax, DIRECT_MAP_INSTALL_ERROR_LOCKED
    jmp .pre_fail
.pre_capacity:
    mov eax, DIRECT_MAP_INSTALL_ERROR_CAPACITY
    jmp .pre_fail
.pre_owner:
    mov eax, DIRECT_MAP_INSTALL_ERROR_OWNER
    jmp .pre_fail
.pre_stale:
    mov eax, DIRECT_MAP_INSTALL_ERROR_STALE
.pre_fail:
    cmp qword [rsp + PF_INFO_SAFE], 1
    jne .pre_return
    mov rdx, [rsp + PF_INFO]
    mov [rdx + DIRECT_MAP_INSTALL_INFO.last_error], eax
    mov dword [rdx + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_FAILED)
.pre_return:
    ; Lock release is a callback and may clobber EAX. Preserve the installer
    ; preflight result across it so success remains exactly zero.
    mov [rsp + PF_RETURN_STATUS], eax
    cmp dword [rsp + PF_ACQUIRED], 1
    jne .pre_return_unlocked
    mov rax, [rsp + PF_LOCK]
    call paging_global_lock_release
.pre_return_unlocked:
    mov eax, [rsp + PF_RETURN_STATUS]
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.pre_input:
    mov eax, DIRECT_MAP_INSTALL_ERROR_INPUT
    ret

; Commit one leaf: RSI=physical base, RDX=page size, ECX=map flags.
; Returns DIRECT_MAP_INSTALL_ERROR_* and updates counters only after an
; independent translation walk confirms the committed leaf.
%define LEAF_VA             0
%define LEAF_WALK           8
%define LEAF_SIZE          40
%define LEAF_PHYS          48
%define LEAF_FLAGS         56

direct_map_install_commit_leaf:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72                 ; aligned for every nested call
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14d, ecx
    mov r15, [rbx + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    mov [rsp + LEAF_SIZE], r13
    mov [rsp + LEAF_PHYS], r12
    mov [rsp + LEAF_FLAGS], r14

    ; Verify mapping target coverage and calculate its canonical linear address.
    mov rdi, [rbx + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    mov rsi, r12
    mov rdx, r13
    lea rcx, [rsp + LEAF_VA]
    call direct_map_plan_address
    test eax, eax
    jnz .leaf_plan_error
    mov rdi, [rbx + DIRECT_MAP_INSTALL_CONTEXT.edit_context]
    mov rsi, [rsp + LEAF_VA]
    mov rdx, [rsp + LEAF_PHYS]
    mov ecx, [rsp + LEAF_FLAGS]
    mov r8, [rbx + DIRECT_MAP_INSTALL_CONTEXT.plan_scratch]
    call paging_plan_map_4k
    test eax, eax
    jnz .leaf_plan_error

    ; Commit is an independently atomic 4-KiB or 2-MiB transaction.
    mov rdi, [rbx + DIRECT_MAP_INSTALL_CONTEXT.commit_context]
    mov rsi, [rbx + DIRECT_MAP_INSTALL_CONTEXT.plan_scratch]
    mov rdx, [rbx + DIRECT_MAP_INSTALL_CONTEXT.table_alloc_context]
    call paging_commit_map_full
    test eax, eax
    jnz .leaf_commit_error

    ; Record publication immediately after the commit backend reports success.
    ; If the independent walk below fails, the target root is still partial and
    ; must never be activated or mistaken for a clean failure.
    cmp qword [rsp + LEAF_SIZE], 0x200000
    jne .leaf_count_4k
    inc qword [r15 + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jmp .leaf_count_done
.leaf_count_4k:
    inc qword [r15 + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
.leaf_count_done:
    mov rax, [rsp + LEAF_SIZE]
    add [r15 + DIRECT_MAP_INSTALL_INFO.committed_bytes], rax
    jc .leaf_verify_error
    mov rax, [rbx + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [r15 + DIRECT_MAP_INSTALL_INFO.allocator_generation], rax

    ; Read the target root again; the direct-map ledger is not accepted merely
    ; because the commit callback returned success.
    mov rdi, [rbx + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    mov rsi, [rsp + LEAF_VA]
    mov rdx, [rbx + DIRECT_MAP_INSTALL_CONTEXT.edit_context]
    mov rdx, [rdx + PAGING_EDIT_CONTEXT.table_resolver]
    mov rcx, [rbx + DIRECT_MAP_INSTALL_CONTEXT.edit_context]
    mov rcx, [rcx + PAGING_EDIT_CONTEXT.resolver_cookie]
    lea r8, [rsp + LEAF_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .leaf_verify_error
    mov rax, [rsp + LEAF_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + LEAF_PHYS]
    jne .leaf_verify_error
    mov rax, [rsp + LEAF_WALK + PAGING_RESULT.page_size]
    cmp rax, [rsp + LEAF_SIZE]
    jne .leaf_verify_error
    mov rax, [rsp + LEAF_WALK + PAGING_RESULT.effective_flags]
    test eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .leaf_verify_error
    test eax, PAGING_RESULT_USER
    jnz .leaf_verify_error

    ; PAT index zero is required. PWT/PCD are clear for both sizes; the PAT bit
    ; is bit 7 in a PTE and bit 12 in a 2-MiB PDE. PS remains set only for 2 MiB.
    mov rax, [rsp + LEAF_WALK + PAGING_RESULT.leaf_entry]
    ; Direct-map entries must never be global: an inactive root must not
    ; populate translations that can survive a future address-space switch.
    test rax, ((1 << 3) | (1 << 4) | (1 << 8))
    jnz .leaf_verify_error
    cmp qword [rsp + LEAF_SIZE], 0x200000
    jne .leaf_verify_4k
    test rax, (1 << 12)
    jnz .leaf_verify_error
    test rax, (1 << 7)
    jz .leaf_verify_error
    jmp .leaf_verified
.leaf_verify_4k:
    test rax, (1 << 7)
    jnz .leaf_verify_error
.leaf_verified:
    xor eax, eax
    jmp .leaf_return
.leaf_plan_error:
    mov eax, DIRECT_MAP_INSTALL_ERROR_PLAN
    jmp .leaf_return
.leaf_commit_error:
    mov eax, DIRECT_MAP_INSTALL_ERROR_COMMIT
    jmp .leaf_return
.leaf_verify_error:
    mov eax, DIRECT_MAP_INSTALL_ERROR_VERIFY
.leaf_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Install all extents in ascending physical order. Direct-map-info keeps
; PLAN_ONLY; only the separate install record says the inactive root is built.
%define INST_RANGE_INDEX   0
%define INST_RANGE_PTR     8
%define INST_RANGE_PAGES  16
%define INST_RANGE_BASE   24
%define INST_PREFIX       32
%define INST_INTERIOR     40
%define INST_SUFFIX       48
%define INST_PHYS         56
%define INST_ERROR        64

direct_map_install:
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
    sub rsp, 72                 ; aligned for nested calls
    mov rbx, rdi
    mov r12, [rbx + DIRECT_MAP_INSTALL_CONTEXT.install_lock]
    test r12, r12
    jz .install_input_locked
    test r12, 7
    jnz .install_input_locked
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [r12], rdx
    jne .install_locked
    mov rdi, rbx
    call direct_map_install_preflight_locked
    test eax, eax
    jnz .install_preflight_failed
    mov rbp, [rbx + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    mov dword [rbp + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILDING)
    mov r13, [rbx + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info]
    mov r14, [r13 + DIRECT_MAP_INFO.ranges_pointer]
    mov eax, [r13 + DIRECT_MAP_INFO.range_count]
    mov dword [rsp + INST_RANGE_INDEX], 0
    mov [rsp + INST_RANGE_PTR], r14
    mov dword [rsp + INST_ERROR], 0

.install_range_loop:
    mov eax, [rsp + INST_RANGE_INDEX]
    cmp eax, [r13 + DIRECT_MAP_INFO.range_count]
    jae .install_all_ranges_done
    mov rdx, [rsp + INST_RANGE_PTR]
    mov ecx, eax
    shl rcx, 5
    add rdx, rcx
    mov r15, [rdx + DIRECT_MAP_RANGE.physical_base]
    mov rax, [rdx + DIRECT_MAP_RANGE.page_count]
    mov [rsp + INST_RANGE_BASE], r15
    mov [rsp + INST_RANGE_PAGES], rax
    mov [rbp + DIRECT_MAP_INSTALL_INFO.current_range], eax
    ; Prefix to a 2-MiB physical alignment; short extents remain 4-KiB only.
    mov rdx, r15
    and edx, 0x1FFFFF
    jz .install_prefix_zero
    mov ecx, 0x200000
    sub rcx, rdx
    shr rcx, 12
    jmp .install_prefix_ready
.install_prefix_zero:
    xor ecx, ecx
.install_prefix_ready:
    cmp rcx, [rsp + INST_RANGE_PAGES]
    jbe .install_prefix_clamped
    mov rcx, [rsp + INST_RANGE_PAGES]
.install_prefix_clamped:
    mov [rsp + INST_PREFIX], rcx
    mov rax, [rsp + INST_RANGE_PAGES]
    sub rax, rcx
    mov rdx, rax
    shr rdx, 9
    mov [rsp + INST_INTERIOR], rdx
    and eax, 0x1FF
    mov [rsp + INST_SUFFIX], rax

    ; Prefix PTE leaves.
    mov r15, [rsp + INST_RANGE_BASE]
    mov qword [rsp + INST_PHYS], r15
.install_prefix_loop:
    cmp qword [rsp + INST_PREFIX], 0
    je .install_large_begin
    mov rdi, rbx
    mov rsi, [rsp + INST_PHYS]
    mov edx, 0x1000
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    call direct_map_install_commit_leaf
    test eax, eax
    jnz .install_leaf_failed
    add qword [rsp + INST_PHYS], 0x1000
    jc .install_overflow
    dec qword [rsp + INST_PREFIX]
    jmp .install_prefix_loop

.install_large_begin:
.install_large_loop:
    cmp qword [rsp + INST_INTERIOR], 0
    je .install_suffix_begin
    mov rdi, rbx
    mov rsi, [rsp + INST_PHYS]
    mov edx, 0x200000
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_LARGE_2M)
    call direct_map_install_commit_leaf
    test eax, eax
    jnz .install_leaf_failed
    add qword [rsp + INST_PHYS], 0x200000
    jc .install_overflow
    dec qword [rsp + INST_INTERIOR]
    jmp .install_large_loop

.install_suffix_begin:
.install_suffix_loop:
    cmp qword [rsp + INST_SUFFIX], 0
    je .install_next_range
    mov rdi, rbx
    mov rsi, [rsp + INST_PHYS]
    mov edx, 0x1000
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    call direct_map_install_commit_leaf
    test eax, eax
    jnz .install_leaf_failed
    add qword [rsp + INST_PHYS], 0x1000
    jc .install_overflow
    dec qword [rsp + INST_SUFFIX]
    jmp .install_suffix_loop

.install_next_range:
    inc dword [rsp + INST_RANGE_INDEX]
    jmp .install_range_loop

.install_all_ranges_done:
    mov rax, [rbp + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    cmp rax, [rbp + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    jne .install_verify_failed
    mov rax, [rbp + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    cmp rax, [rbp + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    jne .install_verify_failed
    mov rax, [rbp + DIRECT_MAP_INSTALL_INFO.committed_bytes]
    mov rdx, [r13 + DIRECT_MAP_INFO.total_bytes]
    cmp rax, rdx
    jne .install_verify_failed
    mov dword [rbp + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    mov dword [rbp + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    mov qword [r12], 0
    xor eax, eax
    jmp .install_return

.install_leaf_failed:
    mov [rsp + INST_ERROR], eax
    mov rax, [rsp + INST_PHYS]
    mov [rbp + DIRECT_MAP_INSTALL_INFO.failed_physical], rax
    jmp .install_failure
.install_overflow:
    mov dword [rsp + INST_ERROR], DIRECT_MAP_INSTALL_ERROR_OVERFLOW
    mov rax, [rsp + INST_PHYS]
    mov [rbp + DIRECT_MAP_INSTALL_INFO.failed_physical], rax
    jmp .install_failure
.install_verify_failed:
    mov dword [rsp + INST_ERROR], DIRECT_MAP_INSTALL_ERROR_VERIFY
.install_failure:
    mov eax, [rsp + INST_ERROR]
    mov [rbp + DIRECT_MAP_INSTALL_INFO.last_error], eax
    mov rax, [rbp + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    add rax, [rbp + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    test rax, rax
    jz .install_failed_clean
    mov dword [rbp + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_PARTIAL | DIRECT_MAP_INSTALL_FLAG_FAILED)
    mov eax, DIRECT_MAP_INSTALL_ERROR_PARTIAL
    jmp .install_release_lock
.install_failed_clean:
    mov dword [rbp + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_FAILED)
    mov eax, [rsp + INST_ERROR]
.install_release_lock:
    mov qword [r12], 0
    jmp .install_return

.install_preflight_failed:
    mov qword [r12], 0
    jmp .install_return
.install_locked:
    mov eax, DIRECT_MAP_INSTALL_ERROR_LOCKED
    jmp .install_return
.install_input_locked:
    mov eax, DIRECT_MAP_INSTALL_ERROR_CONTEXT
    jmp .install_return
.install_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.install_input:
    mov eax, DIRECT_MAP_INSTALL_ERROR_INPUT
    ret
