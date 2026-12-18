; Project Assembly - build and verify boot-continuity mappings in an inactive root.
;
; This module adds identity mappings required by the executing kernel after a
; future address-space switch: page-separated kernel image sections, boot-info
; and UEFI map data, ACPI RAM descriptors, and the GOP framebuffer. Kernel and
; loader/ACPI RAM use WB PAT index zero. The framebuffer uses PAT index three,
; which is accepted only when the captured PAT entry is UC (PWT=PCD=1).
;
; Nothing here activates CR3, edits the active firmware root, changes PAT/MTRR,
; changes CR0/CR4/EFER, or performs TLB invalidation. A successful result means
; only that the inactive root contains all requested identity mappings and
; those mappings were independently walked and checked.
;
; ABI:
;   boot_map_plan_build(RDI=BOOT_MAP_CONTEXT *)
;   boot_map_install(RDI=BOOT_MAP_CONTEXT *)
;   EAX = BOOT_MAP_ERROR_* (zero on success).
;
; Native assembly/link and QEMU/OVMF testing are required before activation.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"
%include "include/cache_policy.inc"
%include "include/paging.inc"
%include "include/page_allocator.inc"
%include "include/direct_map_install.inc"
%include "include/boot_map.inc"

EXTERN cache_policy_range_is_wb
EXTERN paging_plan_map_4k
EXTERN paging_commit_map_full
EXTERN paging_walk_virtual
EXTERN paging_global_lock_try_acquire

EXTERN __image_start
EXTERN __kernel_header_start
EXTERN __kernel_header_end
EXTERN __kernel_text_start
EXTERN __kernel_text_end
EXTERN __kernel_rodata_start
EXTERN __kernel_rodata_end
EXTERN __kernel_data_start
EXTERN __kernel_memory_end

SECTION .text
GLOBAL boot_map_descriptor_find
GLOBAL boot_map_target_validate
GLOBAL boot_map_plan_build
GLOBAL boot_map_plan_failure_stage
GLOBAL boot_map_plan_paging_detail
GLOBAL boot_map_plan_helper_status
GLOBAL boot_map_plan_pages_diag
GLOBAL boot_map_plan_ranges_diag
GLOBAL boot_map_plan_tables_diag
GLOBAL boot_map_descriptor_diag_requested_base
GLOBAL boot_map_descriptor_diag_requested_length
GLOBAL boot_map_descriptor_diag_requested_type
GLOBAL boot_map_descriptor_diag_overlap_count
GLOBAL boot_map_descriptor_diag_type
GLOBAL boot_map_descriptor_diag_base
GLOBAL boot_map_descriptor_diag_length
GLOBAL boot_map_descriptor_diag_flags
GLOBAL boot_map_install

; Generic half-open range overlap check.
; RDI=start1, RSI=len1, RDX=start2, RCX=len2 -> EAX=0 disjoint, 1 overlap, 2 overflow.
boot_map_ranges_overlap:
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

; Find one memory descriptor that wholly contains [RSI, RSI+RDX).
; RDI=MEMORY_MAP_INFO *, ECX=required EFI type. Returns RAX=descriptor pointer
; or zero. The inventory must be complete and the descriptor record valid.
boot_map_descriptor_find:
    test rdi, rdi
    jz .descriptor_none
    test rdi, 7
    jnz .descriptor_none
    test rsi, 0xFFF
    jnz .descriptor_none
    test rdx, rdx
    jz .descriptor_none
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi                    ; requested start
    mov r13, rdx                    ; requested length
    mov r14d, ecx                   ; required descriptor type
    mov [rel boot_map_descriptor_diag_requested_base], r12
    mov [rel boot_map_descriptor_diag_requested_length], r13
    mov [rel boot_map_descriptor_diag_requested_type], r14d
    mov dword [rel boot_map_descriptor_diag_overlap_count], 0
    mov dword [rel boot_map_descriptor_diag_type], 0
    mov qword [rel boot_map_descriptor_diag_base], 0
    mov qword [rel boot_map_descriptor_diag_length], 0
    mov dword [rel boot_map_descriptor_diag_flags], 0
    mov r15, rsi
    add r15, rdx                    ; requested exclusive end
    jc .descriptor_none_pop
    cmp dword [rbx + MEMORY_MAP_INFO.flags], 0
    je .descriptor_none_pop
    test dword [rbx + MEMORY_MAP_INFO.flags], MEMORY_MAP_FLAG_VALID
    jz .descriptor_none_pop
    test dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_TRUNCATED | MEMORY_MAP_FLAG_ENTRY_REJECTED | MEMORY_MAP_FLAG_COUNTER_OVERFLOW | MEMORY_MAP_FLAG_RESERVATION_REJECTED)
    jnz .descriptor_none_pop
    mov ecx, [rbx + MEMORY_MAP_INFO.stored_count]
    cmp ecx, [rbx + MEMORY_MAP_INFO.descriptor_count]
    jne .descriptor_none_pop
    cmp ecx, [rbx + MEMORY_MAP_INFO.ranges_capacity]
    ja .descriptor_none_pop
    cmp ecx, MEMORY_MAP_MAX_RANGES
    ja .descriptor_none_pop
    mov r10, [rbx + MEMORY_MAP_INFO.ranges_pointer]
    test r10, r10
    jz .descriptor_none_pop
    test r10, 7
    jnz .descriptor_none_pop
    xor r11d, r11d
.descriptor_loop:
    cmp r11d, ecx
    jae .descriptor_none_pop
    mov rax, r11
    imul rax, MEMORY_RANGE_size
    add rax, r10
    test dword [rax + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_VALID
    jz .descriptor_next
    mov rdx, [rax + MEMORY_RANGE.base]
    mov rsi, [rax + MEMORY_RANGE.length]
    test rsi, rsi
    jz .descriptor_next
    mov r8, rdx
    add r8, rsi                     ; descriptor exclusive end
    jc .descriptor_next
    ; Preserve the last overlapping descriptor even when its type does not
    ; match. This is diagnostic only; a mapping still requires exact ownership.
    cmp r12, r8
    jae .descriptor_next
    cmp r15, rdx
    jbe .descriptor_next
    inc dword [rel boot_map_descriptor_diag_overlap_count]
    mov r9d, [rax + MEMORY_RANGE.type]
    mov [rel boot_map_descriptor_diag_type], r9d
    mov [rel boot_map_descriptor_diag_base], rdx
    mov [rel boot_map_descriptor_diag_length], rsi
    mov r9d, [rax + MEMORY_RANGE.flags]
    mov [rel boot_map_descriptor_diag_flags], r9d
    cmp [rax + MEMORY_RANGE.type], r14d
    jne .descriptor_next
    test rdx, 0xFFF
    jnz .descriptor_next
    cmp r12, rdx
    jb .descriptor_next
    cmp r15, r8
    ja .descriptor_next
    mov rax, r11
    imul rax, MEMORY_RANGE_size
    add rax, r10
    jmp .descriptor_return
.descriptor_next:
    inc r11d
    jmp .descriptor_loop
.descriptor_none_pop:
    xor eax, eax
.descriptor_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.descriptor_none:
    xor eax, eax
    ret

; Validate a WB RAM interval after descriptor membership was established.
; RDI=CACHE_POLICY_INFO *, RSI=base, RDX=length; EAX=zero on effective WB.
boot_map_require_wb:
    test rdi, rdi
    jz .wb_bad
    test rdi, 7
    jnz .wb_bad
    cmp dword [rdi + CACHE_POLICY_INFO.flags], 0
    je .wb_bad
    mov eax, [rdi + CACHE_POLICY_INFO.flags]
    and eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_MTRR_ENABLED)
    cmp eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_MTRR_ENABLED)
    jne .wb_bad
    jmp cache_policy_range_is_wb
.wb_bad:
    mov eax, CACHE_POLICY_ERROR_NOT_WB
    ret

; Append one already-validated page-aligned interval.
; RDI=BOOT_MAP_CONTEXT *, RSI=base, RDX=length, ECX=map flags, R8D=owner.
; Returns EAX=BOOT_MAP_ERROR_*.
boot_map_emit_range:
    test rdi, rdi
    jz .emit_input
    test rdi, 7
    jnz .emit_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14d, ecx
    mov r15d, r8d

    test r12, 0xFFF
    jnz .emit_input_pop
    test r13, 0xFFF
    jnz .emit_input_pop
    test r13, r13
    jz .emit_input_pop
    mov rax, r12
    add rax, r13
    jc .emit_overflow_pop
    ; Identity virtual addresses must be positive canonical and fit MAXPHYADDR.
    mov rbp, [rbx + BOOT_MAP_CONTEXT.target_paging_info]
    test rbp, rbp
    jz .emit_context_pop
    mov ecx, [rbp + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .emit_context_pop
    cmp ecx, 52
    ja .emit_context_pop
    mov rdx, r12
    shr rdx, cl
    test rdx, rdx
    jnz .emit_context_pop
    mov rdx, rax
    dec rdx
    mov ecx, [rbp + PAGING_INFO.physical_address_bits]
    shr rdx, cl
    test rdx, rdx
    jnz .emit_context_pop
    mov rdx, rax
    dec rdx
    mov ecx, [rbp + PAGING_INFO.virtual_address_bits]
    cmp ecx, 48
    je .emit_width_valid
    cmp ecx, 57
    jne .emit_context_pop
.emit_width_valid:
    mov ecx, 64
    sub ecx, [rbp + PAGING_INFO.virtual_address_bits]
    mov rdx, r12
    mov rsi, rdx
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rsi
    jne .emit_canonical_pop
    mov rdx, rax
    dec rdx
    mov rsi, rdx
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rsi
    jne .emit_canonical_pop

    ; Only supervisor mappings are supported: RO/RW, NX/X, with WB PAT0
    ; or UC PAT3. Large/user mappings are deliberately excluded here.
    mov eax, r14d
    and eax, ~(PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_CACHE_MASK)
    jnz .emit_input_pop
    mov eax, r14d
    and eax, PAGING_MAP_FLAG_CACHE_MASK
    cmp eax, 0
    je .emit_cache_valid
    cmp eax, PAGING_MAP_FLAG_CACHE_MASK
    jne .emit_input_pop
.emit_cache_valid:
    test r15d, r15d
    jz .emit_input_pop
    mov rbp, [rbx + BOOT_MAP_CONTEXT.plan_info]
    test rbp, rbp
    jz .emit_context_pop
    mov rsi, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    test rsi, rsi
    jz .emit_context_pop
    test rsi, 7
    jnz .emit_context_pop
    mov eax, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    cmp eax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    jae .emit_capacity_pop
    cmp eax, BOOT_MAP_MAX_RANGES
    jae .emit_capacity_pop
    imul rdx, rax, BOOT_MAP_RANGE_size
    add rdx, rsi
    mov [rdx + BOOT_MAP_RANGE.base], r12
    mov [rdx + BOOT_MAP_RANGE.length], r13
    mov [rdx + BOOT_MAP_RANGE.map_flags], r14d
    mov [rdx + BOOT_MAP_RANGE.owner_id], r15d
    inc dword [rbp + BOOT_MAP_PLAN_INFO.range_count]
    xor eax, eax
    jmp .emit_return
.emit_input_pop:
    mov eax, BOOT_MAP_ERROR_INPUT
    jmp .emit_return
.emit_overflow_pop:
    mov eax, BOOT_MAP_ERROR_OVERFLOW
    jmp .emit_return
.emit_context_pop:
    mov eax, BOOT_MAP_ERROR_CONTEXT
    jmp .emit_return
.emit_canonical_pop:
    mov eax, BOOT_MAP_ERROR_CANONICAL
    jmp .emit_return
.emit_capacity_pop:
    mov eax, BOOT_MAP_ERROR_CAPACITY
.emit_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.emit_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret

; Add a runtime kernel section as an identity range.
; RDI=context, RSI=start, RDX=end, ECX=map flags, R8D=owner.
boot_map_emit_kernel_section:
    test rdi, rdi
    jz .section_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14d, ecx
    mov r15d, r8d
    cmp r13, r12
    jbe .section_input_pop
    and r12, -4096
    add r13, 4095
    jc .section_overflow
    and r13, -4096
    cmp r13, r12
    jbe .section_input_pop
    mov rax, [rbx + BOOT_MAP_CONTEXT.boot_info]
    mov rsi, r12
    mov rdx, r13
    sub rdx, r12
    mov rdi, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov ecx, EFI_LOADER_DATA
    call boot_map_descriptor_find
    test rax, rax
    jz .section_descriptor
    mov rdi, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rsi, r12
    mov rdx, r13
    sub rdx, r12
    call boot_map_require_wb
    test eax, eax
    jnz .section_cache
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    sub rdx, r12
    mov ecx, r14d
    mov r8d, r15d
    call boot_map_emit_range
    jmp .section_return
.section_descriptor:
    mov eax, BOOT_MAP_ERROR_DESCRIPTOR
    jmp .section_return
.section_cache:
    mov eax, BOOT_MAP_ERROR_CACHE
    jmp .section_return
.section_input_pop:
    mov eax, BOOT_MAP_ERROR_KERNEL_LAYOUT
    jmp .section_return
.section_overflow:
    mov eax, BOOT_MAP_ERROR_OVERFLOW
.section_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret

; Sort ranges by base and merge same-policy overlaps/adjacent intervals. Any
; overlap with different permissions/owners is rejected rather than widened.
; RDI=BOOT_MAP_PLAN_INFO *, RSI=BOOT_MAP_RANGE *.
boot_map_normalize_ranges:
    test rdi, rdi
    jz .normalize_input
    test rsi, rsi
    jz .normalize_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov rbp, rdi
    mov rbx, rsi
    mov r13d, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    cmp r13d, BOOT_MAP_MAX_RANGES
    ja .normalize_capacity

    ; Insertion sort by physical/virtual base (identity mapping).
    mov r12d, 1
.normalize_sort_outer:
    cmp r12d, r13d
    jae .normalize_merge_init
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    lea r14, [rbx + rax]
    mov rax, [r14 + BOOT_MAP_RANGE.base]
    mov [rsp + 0], rax
    mov rax, [r14 + BOOT_MAP_RANGE.length]
    mov [rsp + 8], rax
    mov eax, [r14 + BOOT_MAP_RANGE.map_flags]
    mov [rsp + 16], eax
    mov eax, [r14 + BOOT_MAP_RANGE.owner_id]
    mov [rsp + 20], eax
    mov r15d, r12d
.normalize_sort_inner:
    test r15d, r15d
    jz .normalize_sort_insert
    mov eax, r15d
    dec eax
    imul rax, BOOT_MAP_RANGE_size
    lea r14, [rbx + rax]
    mov rdx, [r14 + BOOT_MAP_RANGE.base]
    cmp rdx, [rsp + 0]
    jbe .normalize_sort_insert
    mov eax, r15d
    imul rax, BOOT_MAP_RANGE_size
    lea rdi, [rbx + rax]
    mov rax, [r14]
    mov [rdi], rax
    mov rax, [r14 + 8]
    mov [rdi + 8], rax
    mov eax, [r14 + BOOT_MAP_RANGE.map_flags]
    mov [rdi + BOOT_MAP_RANGE.map_flags], eax
    mov eax, [r14 + BOOT_MAP_RANGE.owner_id]
    mov [rdi + BOOT_MAP_RANGE.owner_id], eax
    dec r15d
    jmp .normalize_sort_inner
.normalize_sort_insert:
    mov eax, r15d
    imul rax, BOOT_MAP_RANGE_size
    lea rdi, [rbx + rax]
    mov rax, [rsp + 0]
    mov [rdi], rax
    mov rax, [rsp + 8]
    mov [rdi + 8], rax
    mov eax, [rsp + 16]
    mov [rdi + 16], eax
    mov eax, [rsp + 20]
    mov [rdi + 20], eax
    inc r12d
    jmp .normalize_sort_outer

.normalize_merge_init:
    cmp r13d, 1
    jbe .normalize_recount
    xor r12d, r12d                  ; current output record
    mov r14d, 1                     ; input record
.normalize_merge_loop:
    cmp r14d, r13d
    jae .normalize_recount
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    lea r15, [rbx + rax]            ; previous kept record
    mov eax, r14d
    imul rax, BOOT_MAP_RANGE_size
    lea rdi, [rbx + rax]            ; current input record
    mov rax, [r15 + BOOT_MAP_RANGE.base]
    add rax, [r15 + BOOT_MAP_RANGE.length]
    jc .normalize_overflow
    mov [rsp + 24], rax             ; previous end
    mov rdx, [rdi + BOOT_MAP_RANGE.base]
    mov rcx, rdx
    add rcx, [rdi + BOOT_MAP_RANGE.length]
    jc .normalize_overflow
    mov [rsp + 32], rcx             ; current end
    cmp rdx, rax
    jae .normalize_maybe_adjacent
    ; Overlap: permissions and owner must agree, otherwise no page-size policy
    ; can safely represent both requests.
    mov eax, [r15 + BOOT_MAP_RANGE.map_flags]
    cmp eax, [rdi + BOOT_MAP_RANGE.map_flags]
    jne .normalize_overlap
    mov eax, [r15 + BOOT_MAP_RANGE.owner_id]
    cmp eax, [rdi + BOOT_MAP_RANGE.owner_id]
    jne .normalize_overlap
    mov rcx, [rsp + 32]
    cmp rcx, [rsp + 24]
    jbe .normalize_delete_current
    mov rax, [r15 + BOOT_MAP_RANGE.base]
    sub rcx, rax
    mov [r15 + BOOT_MAP_RANGE.length], rcx
.normalize_delete_current:
    ; Remove input record r14 by shifting later records left from the front.
    mov eax, r14d
    inc eax
    cmp eax, r13d
    jae .normalize_deleted
    imul rax, BOOT_MAP_RANGE_size
    lea rsi, [rbx + rax]
    mov eax, r14d
    imul rax, BOOT_MAP_RANGE_size
    lea rdi, [rbx + rax]
    mov ecx, r13d
    sub ecx, r14d
    dec ecx
    imul rcx, BOOT_MAP_RANGE_size / 8
    cld
    rep movsq
.normalize_deleted:
    dec r13d
    jmp .normalize_merge_loop
.normalize_maybe_adjacent:
    jne .normalize_keep_current
    mov eax, [r15 + BOOT_MAP_RANGE.map_flags]
    cmp eax, [rdi + BOOT_MAP_RANGE.map_flags]
    jne .normalize_keep_current
    mov eax, [r15 + BOOT_MAP_RANGE.owner_id]
    cmp eax, [rdi + BOOT_MAP_RANGE.owner_id]
    jne .normalize_keep_current
    mov rcx, [rsp + 32]
    mov rax, [r15 + BOOT_MAP_RANGE.base]
    sub rcx, rax
    mov [r15 + BOOT_MAP_RANGE.length], rcx
    jmp .normalize_delete_current
.normalize_keep_current:
    mov r12d, r14d
    inc r14d
    jmp .normalize_merge_loop

.normalize_recount:
    mov [rbp + BOOT_MAP_PLAN_INFO.range_count], r13d
    mov qword [rbp + BOOT_MAP_PLAN_INFO.total_pages], 0
    mov qword [rbp + BOOT_MAP_PLAN_INFO.total_bytes], 0
    mov qword [rbp + BOOT_MAP_PLAN_INFO.kernel_pages], 0
    mov qword [rbp + BOOT_MAP_PLAN_INFO.loader_pages], 0
    mov qword [rbp + BOOT_MAP_PLAN_INFO.acpi_pages], 0
    mov qword [rbp + BOOT_MAP_PLAN_INFO.framebuffer_pages], 0
    xor r12d, r12d
.normalize_recount_loop:
    cmp r12d, r13d
    jae .normalize_done_recount
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    lea rdi, [rbx + rax]
    mov rax, [rdi + BOOT_MAP_RANGE.length]
    test rax, rax
    jz .normalize_ledger
    test rax, 0xFFF
    jnz .normalize_ledger
    shr rax, 12
    add [rbp + BOOT_MAP_PLAN_INFO.total_pages], rax
    jc .normalize_overflow
    mov rdx, [rdi + BOOT_MAP_RANGE.length]
    add [rbp + BOOT_MAP_PLAN_INFO.total_bytes], rdx
    jc .normalize_overflow
    mov ecx, [rdi + BOOT_MAP_RANGE.owner_id]
    cmp ecx, BOOT_MAP_OWNER_KERNEL_HEADER
    je .normalize_kernel_pages
    cmp ecx, BOOT_MAP_OWNER_KERNEL_TEXT
    je .normalize_kernel_pages
    cmp ecx, BOOT_MAP_OWNER_KERNEL_RODATA
    je .normalize_kernel_pages
    cmp ecx, BOOT_MAP_OWNER_KERNEL_DATA
    je .normalize_kernel_pages
    cmp ecx, BOOT_MAP_OWNER_LOADER_DATA
    je .normalize_loader_pages
    cmp ecx, BOOT_MAP_OWNER_ACPI
    je .normalize_acpi_pages
    cmp ecx, BOOT_MAP_OWNER_FRAMEBUFFER
    je .normalize_fb_pages
    jmp .normalize_ledger
.normalize_kernel_pages:
    add [rbp + BOOT_MAP_PLAN_INFO.kernel_pages], rax
    jc .normalize_overflow
    jmp .normalize_recount_next
.normalize_loader_pages:
    add [rbp + BOOT_MAP_PLAN_INFO.loader_pages], rax
    jc .normalize_overflow
    jmp .normalize_recount_next
.normalize_acpi_pages:
    add [rbp + BOOT_MAP_PLAN_INFO.acpi_pages], rax
    jc .normalize_overflow
    jmp .normalize_recount_next
.normalize_fb_pages:
    add [rbp + BOOT_MAP_PLAN_INFO.framebuffer_pages], rax
    jc .normalize_overflow
.normalize_recount_next:
    inc r12d
    jmp .normalize_recount_loop
.normalize_done_recount:
    xor eax, eax
    jmp .normalize_return
.normalize_overlap:
    mov eax, BOOT_MAP_ERROR_OVERLAP
    jmp .normalize_return
.normalize_overflow:
    mov eax, BOOT_MAP_ERROR_OVERFLOW
    jmp .normalize_return
.normalize_ledger:
    mov eax, BOOT_MAP_ERROR_PLAN
.normalize_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.normalize_capacity:
    mov eax, BOOT_MAP_ERROR_CAPACITY
    jmp .normalize_return_no_stack
.normalize_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret
.normalize_return_no_stack:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Count unique table buckets for a sorted, normalized set of identity ranges.
; Bucket helper: RDI=start, RSI=end, EDX=shift, RCX=previous-last,
; R8D=previous-valid -> RAX=count added, RDX=last bucket (RAX=-1 on error).
boot_map_bucket_delta:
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
    jz .bucket_first
    inc r10
    jz .bucket_zero                    ; INC leaves CF unchanged; ZF marks the wrap to zero
    cmp r11, r10
    jae .bucket_first
    mov r11, r10
.bucket_first:
    cmp r11, r9
    ja .bucket_zero
    mov rax, r9
    sub rax, r11
    inc rax
    ret
.bucket_zero:
    xor eax, eax
    ret
.bucket_bad:
    mov rax, -1
    xor edx, edx
    ret

boot_map_estimate_tables:
    test rdi, rdi
    jz .estimate_bad
    test rsi, rsi
    jz .estimate_bad
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72                  ; six pushes + 72 keeps call-site alignment
    mov rbp, rdi
    mov rbx, rsi
    mov r13d, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    mov qword [rsp + 0], 0          ; previous PT bucket
    mov qword [rsp + 8], 0          ; previous PD bucket
    mov qword [rsp + 16], 0         ; previous PDPT bucket
    mov qword [rsp + 24], 0         ; previous PML4 bucket
    mov dword [rsp + 32], 0         ; valid mask
    mov qword [rsp + 40], 0         ; total pages
    xor r12d, r12d
.estimate_loop:
    cmp r12d, r13d
    jae .estimate_done
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    lea r14, [rbx + rax]
    mov rdi, [r14 + BOOT_MAP_RANGE.base]
    mov rsi, rdi
    add rsi, [r14 + BOOT_MAP_RANGE.length]
    jc .estimate_overflow

    mov edx, 21
    mov rcx, [rsp + 0]
    mov r8d, [rsp + 32]
    and r8d, 1
    call boot_map_bucket_delta
    cmp rax, -1
    je .estimate_overflow
    add [rsp + 40], rax
    jc .estimate_overflow
    mov [rsp + 0], rdx
    or dword [rsp + 32], 1

    mov rdi, [r14 + BOOT_MAP_RANGE.base]
    mov rsi, rdi
    add rsi, [r14 + BOOT_MAP_RANGE.length]
    mov edx, 30
    mov rcx, [rsp + 8]
    mov r8d, [rsp + 32]
    shr r8d, 1
    and r8d, 1
    call boot_map_bucket_delta
    cmp rax, -1
    je .estimate_overflow
    add [rsp + 40], rax
    jc .estimate_overflow
    mov [rsp + 8], rdx
    or dword [rsp + 32], 2

    mov eax, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    mov rdi, [r14 + BOOT_MAP_RANGE.base]
    mov rsi, rdi
    add rsi, [r14 + BOOT_MAP_RANGE.length]
    mov edx, 39
    mov rcx, [rsp + 16]
    mov r8d, [rsp + 32]
    shr r8d, 2
    and r8d, 1
    call boot_map_bucket_delta
    cmp rax, -1
    je .estimate_overflow
    add [rsp + 40], rax
    jc .estimate_overflow
    mov [rsp + 16], rdx
    or dword [rsp + 32], 4

    cmp dword [rbp + BOOT_MAP_PLAN_INFO.level_count], 5
    jne .estimate_next
    mov rdi, [r14 + BOOT_MAP_RANGE.base]
    mov rsi, rdi
    add rsi, [r14 + BOOT_MAP_RANGE.length]
    mov edx, 48
    mov rcx, [rsp + 24]
    mov r8d, [rsp + 32]
    shr r8d, 3
    and r8d, 1
    call boot_map_bucket_delta
    cmp rax, -1
    je .estimate_overflow
    add [rsp + 40], rax
    jc .estimate_overflow
    mov [rsp + 24], rdx
    or dword [rsp + 32], 8
.estimate_next:
    inc r12d
    jmp .estimate_loop
.estimate_done:
    mov rax, [rsp + 40]
    mov [rbp + BOOT_MAP_PLAN_INFO.table_pages], rax
    xor eax, eax
    jmp .estimate_return
.estimate_overflow:
    mov eax, BOOT_MAP_ERROR_OVERFLOW
.estimate_return:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.estimate_bad:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret

; Build the boot-continuity identity map from validated boot information,
; linker section boundaries, the complete memory inventory, and captured cache
; policy. The output remains PLAN_ONLY; no page tables are written.
boot_map_plan_build:
    test rdi, rdi
    jz .plan_input_ret
    test rdi, 7
    jnz .plan_input_ret
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56                 ; aligned locals for disjoint-range validation and helper calls
    mov rbx, rdi
    xor ebp, ebp

    cmp dword [rbx + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .plan_context
    cmp qword [rbx + BOOT_MAP_CONTEXT.reserved], 0
    jne .plan_context

    mov r12, [rbx + BOOT_MAP_CONTEXT.boot_info]
    mov r13, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov r14, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov r15, [rbx + BOOT_MAP_CONTEXT.target_paging_info]
    mov rax, [rbx + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .plan_context
    test rax, 7
    jnz .plan_context
    mov rdx, rax
    add rdx, BOOT_MAP_PLAN_INFO_size
    jc .plan_context
    mov [rsp + 32], rax          ; candidate plan pointer; do not write until disjointness is proven
    test r12, r12
    jz .plan_context
    test r13, r13
    jz .plan_context
    test r14, r14
    jz .plan_context
    test r15, r15
    jz .plan_context
    test r12, 7
    jnz .plan_context
    test r13, 7
    jnz .plan_context
    test r14, 7
    jnz .plan_context
    test r15, 7
    jnz .plan_context
    mov rax, r12
    add rax, BOOTINFO_SIZE
    jc .plan_context
    mov rax, r13
    add rax, MEMORY_MAP_INFO_size
    jc .plan_context
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .plan_context
    mov rax, r15
    add rax, PAGING_INFO_size
    jc .plan_context
    mov rax, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    test rax, rax
    jz .plan_context
    test rax, 7
    jnz .plan_context
    cmp dword [rbx + BOOT_MAP_CONTEXT.ranges_capacity], BOOT_MAP_MAX_RANGES
    jb .plan_capacity
    ; ranges_capacity is 32-bit and is followed by flags. Load only the
    ; capacity field; a qword read would fold BOOT_MAP_CONTEXT_VALID into the
    ; byte count and make the output interval depend on adjacent metadata.
    mov edx, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    imul rdx, BOOT_MAP_RANGE_size
    jo .plan_overflow
    add rdx, rax
    jc .plan_overflow
    ; The output array may not overlap any metadata record it can corrupt.
    mov [rsp + 0], rax          ; array base
    mov [rsp + 8], rdx          ; array exclusive end
    mov rdi, rax
    mov rsi, rdx
    sub rsi, rdi
    mov rdx, rbx
    mov rcx, BOOT_MAP_CONTEXT_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, [rsp + 32]
    mov rcx, BOOT_MAP_PLAN_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    ; Plan metadata must not overlap the context or any source snapshot.
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, rbx
    mov rcx, BOOT_MAP_CONTEXT_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, r12
    mov rcx, BOOTINFO_SIZE
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, r13
    mov rcx, MEMORY_MAP_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, r14
    mov rcx, CACHE_POLICY_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, r15
    mov rcx, PAGING_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context

    mov rax, [rsp + 0]
    ; Output storage must also be disjoint from each input snapshot.
    mov rdi, rax
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, r12
    mov rcx, BOOTINFO_SIZE
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, r13
    mov rcx, MEMORY_MAP_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, r14
    mov rcx, CACHE_POLICY_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, r15
    mov rcx, PAGING_INFO_size
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context

    ; Validate the boot ABI before reading descriptor fields or following the
    ; firmware map pointer. The descriptor stream must be a bounded exact
    ; sequence, and its backing bytes must be disjoint from writable outputs.
    mov rax, [r12 + BI_MAGIC]
    mov rdx, BOOTINFO_MAGIC
    cmp rax, rdx
    jne .plan_input
    cmp dword [r12 + BI_VERSION], BOOTINFO_VERSION
    jne .plan_input
    cmp dword [r12 + BI_SIZE], BOOTINFO_SIZE
    jne .plan_input
    cmp dword [r12 + BI_RESERVED], 0
    jne .plan_input
    cmp dword [r12 + BI_MEMORY_DESCRIPTOR_VERSION], MEMORY_MAP_DESCRIPTOR_VERSION
    jne .plan_descriptor

    mov rax, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    cmp rax, MEMORY_MAP_DESCRIPTOR_MIN
    jb .plan_descriptor
    cmp rax, MEMORY_MAP_DESCRIPTOR_MAX
    ja .plan_descriptor
    mov rsi, [r12 + BI_MEMORY_MAP]
    test rsi, rsi
    jz .plan_descriptor
    mov rcx, [r12 + BI_MEMORY_MAP_SIZE]
    test rcx, rcx
    jz .plan_descriptor
    cmp rcx, MEMORY_MAP_BUFFER_CAPACITY
    ja .plan_descriptor
    mov rdx, rsi
    add rdx, rcx
    jc .plan_overflow
    mov [rsp + 40], rsi          ; raw UEFI map buffer start
    mov [rsp + 48], rdx          ; raw UEFI map buffer end
    mov rax, rcx
    xor edx, edx
    div qword [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    test rdx, rdx
    jnz .plan_descriptor
    cmp eax, [r13 + MEMORY_MAP_INFO.descriptor_count]
    jne .plan_memory_map

    ; Raw map storage must not alias metadata or outputs that will be cleared.
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, rbx
    mov rsi, BOOT_MAP_CONTEXT_size
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, r12
    mov rsi, BOOTINFO_SIZE
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, r13
    mov rsi, MEMORY_MAP_INFO_size
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, r14
    mov rsi, CACHE_POLICY_INFO_size
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, r15
    mov rsi, PAGING_INFO_size
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context

    cmp dword [r13 + MEMORY_MAP_INFO.flags], 0
    je .plan_memory_map
    test dword [r13 + MEMORY_MAP_INFO.flags], MEMORY_MAP_FLAG_VALID
    jz .plan_memory_map
    test dword [r13 + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_TRUNCATED | MEMORY_MAP_FLAG_ENTRY_REJECTED | MEMORY_MAP_FLAG_COUNTER_OVERFLOW | MEMORY_MAP_FLAG_RESERVATION_REJECTED)
    jnz .plan_memory_map
    mov eax, [r13 + MEMORY_MAP_INFO.stored_count]
    cmp eax, [r13 + MEMORY_MAP_INFO.descriptor_count]
    jne .plan_memory_map
    cmp eax, [r13 + MEMORY_MAP_INFO.ranges_capacity]
    ja .plan_memory_map
    cmp eax, MEMORY_MAP_MAX_RANGES
    ja .plan_memory_map
    mov rax, [r13 + MEMORY_MAP_INFO.ranges_pointer]
    test rax, rax
    jz .plan_memory_map
    test rax, 7
    jnz .plan_memory_map
    mov ecx, [r13 + MEMORY_MAP_INFO.stored_count]
    cmp ecx, [r13 + MEMORY_MAP_INFO.ranges_capacity]
    ja .plan_memory_map
    imul rdx, rcx, MEMORY_RANGE_size
    add rdx, rax
    jc .plan_overflow
    mov [rsp + 16], rax          ; input descriptor-array base
    mov [rsp + 24], rdx          ; input descriptor-array end
    mov rdi, [rsp + 32]
    mov rsi, BOOT_MAP_PLAN_INFO_size
    mov rdx, [rsp + 16]
    mov rcx, [rsp + 24]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    sub rsi, rdi
    mov rdx, [rsp + 16]
    mov rcx, [rsp + 24]
    sub rcx, rdx
    call boot_map_ranges_overlap
    test eax, eax
    jnz .plan_context
    ; The plan output is now disjoint from every metadata source and from the
    ; caller's descriptor array and raw UEFI map bytes. It is safe to report
    ; later validation errors through this pointer.
    mov rbp, [rsp + 32]
    mov dword [rsp + 36], 0
    mov dword [rel boot_map_plan_helper_status], 0
    mov qword [rel boot_map_plan_pages_diag], 0
    mov dword [rel boot_map_plan_ranges_diag], 0
    mov qword [rel boot_map_plan_tables_diag], 0       ; set only for a GOP framebuffer absent from all UEFI descriptors

    mov dword [rel boot_map_plan_paging_detail], 0
    cmp dword [r15 + PAGING_INFO.flags], 0
    jne .plan_paging_flags_nonzero
    mov dword [rel boot_map_plan_paging_detail], 1
    jmp .plan_paging
.plan_paging_flags_nonzero:
    mov eax, [r15 + PAGING_INFO.flags]
    test eax, PAGING_FLAG_VALID
    jnz .plan_paging_valid_flag
    mov dword [rel boot_map_plan_paging_detail], 2
    jmp .plan_paging
.plan_paging_valid_flag:
    ; The target may be a private kernel-created inactive root. It must describe
    ; a supported paging mode, but it need not carry the firmware-root-only
    ; UEFI_IDENTITY_VALIDATED provenance bit.
    test eax, ~(PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jz .plan_paging_flags_supported
    mov dword [rel boot_map_plan_paging_detail], 3
    jmp .plan_paging
.plan_paging_flags_supported:
    mov eax, [r15 + PAGING_INFO.level_count]
    cmp eax, 4
    je .plan_four_level
    cmp eax, 5
    je .plan_five_level
    mov dword [rel boot_map_plan_paging_detail], 4
    jmp .plan_paging
.plan_five_level:
    cmp dword [r15 + PAGING_INFO.virtual_address_bits], 57
    je .plan_five_width
    mov dword [rel boot_map_plan_paging_detail], 5
    jmp .plan_paging
.plan_five_width:
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .plan_five_la57
    mov dword [rel boot_map_plan_paging_detail], 6
    jmp .plan_paging
.plan_five_la57:
    mov dword [rsp + 32], 5
    jmp .plan_paging_valid
.plan_four_level:
    cmp dword [r15 + PAGING_INFO.virtual_address_bits], 48
    je .plan_four_width
    mov dword [rel boot_map_plan_paging_detail], 7
    jmp .plan_paging
.plan_four_width:
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .plan_four_la57
    mov dword [rel boot_map_plan_paging_detail], 8
    jmp .plan_paging
.plan_four_la57:
    mov dword [rsp + 32], 4
.plan_paging_valid:
    mov ecx, [r15 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jae .plan_phys_width_low
    mov dword [rel boot_map_plan_paging_detail], 9
    jmp .plan_paging
.plan_phys_width_low:
    cmp ecx, 52
    jbe .plan_phys_width_valid
    mov dword [rel boot_map_plan_paging_detail], 10
    jmp .plan_paging
.plan_phys_width_valid:

    ; WB and PAT state must match the captured active CR0. PAT[3] must be UC
    ; for the PWT|PCD framebuffer leaf selector (index three).
    cmp dword [r14 + CACHE_POLICY_INFO.flags], 0
    je .plan_cache
    mov eax, [r14 + CACHE_POLICY_INFO.flags]
    and eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_MTRR_ENABLED)
    cmp eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_MTRR_ENABLED)
    jne .plan_cache
    mov rax, [r14 + CACHE_POLICY_INFO.pat_msr]
    shr rax, 24
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    jne .plan_cache
    mov rax, cr0
    cmp rax, [r14 + CACHE_POLICY_INFO.cr0_snapshot]
    jne .plan_cache
    test rax, ((1 << 30) | (1 << 29))
    jnz .plan_cache

    ; Kernel image must be the image currently executing, with a full footprint
    ; that fits in one loader-data descriptor.
    lea rax, [rel __image_start]
    cmp rax, [r12 + BI_KERNEL_BASE]
    jne .plan_kernel
    mov rax, [r12 + BI_KERNEL_BASE]
    add rax, [r12 + BI_KERNEL_SIZE]
    jc .plan_kernel
    lea rdx, [rel __kernel_memory_end]
    cmp rax, rdx
    jne .plan_kernel
    mov [rsp + 8], rax

    ; Clear plan and full caller-provided range storage only after validating
    ; the primary pointers and capacities.
    mov rdi, rbp
    xor eax, eax
    mov ecx, BOOT_MAP_PLAN_INFO_size / 8
    cld
    rep stosq
    mov eax, [rsp + 32]
    mov [rbp + BOOT_MAP_PLAN_INFO.level_count], eax
    mov eax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    mov [rbp + BOOT_MAP_PLAN_INFO.range_capacity], eax
    mov rax, [rsp + 0]
    mov [rbp + BOOT_MAP_PLAN_INFO.ranges_pointer], rax
    mov rdi, rax
    mov ecx, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    imul rcx, BOOT_MAP_RANGE_size / 8
    xor eax, eax
    cld
    rep stosq

    ; Page-separated linker ranges: header R/NX, text R/X, rodata R/NX,
    ; data+BSS RW/NX. Their permissions cannot share a 4-KiB page.
    mov dword [rel boot_map_plan_failure_stage], 1
    lea rsi, [rel __kernel_header_start]
    lea rdx, [rel __kernel_header_end]
    mov rdi, rbx
    mov ecx, PAGING_MAP_FLAG_NX
    mov r8d, BOOT_MAP_OWNER_KERNEL_HEADER
    call boot_map_emit_kernel_section
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 2
    lea rsi, [rel __kernel_text_start]
    lea rdx, [rel __kernel_text_end]
    mov rdi, rbx
    xor ecx, ecx
    mov r8d, BOOT_MAP_OWNER_KERNEL_TEXT
    call boot_map_emit_kernel_section
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 3
    lea rsi, [rel __kernel_rodata_start]
    lea rdx, [rel __kernel_rodata_end]
    mov rdi, rbx
    mov ecx, PAGING_MAP_FLAG_NX
    mov r8d, BOOT_MAP_OWNER_KERNEL_RODATA
    call boot_map_emit_kernel_section
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 4
    lea rsi, [rel __kernel_data_start]
    lea rdx, [rel __kernel_memory_end]
    mov rdi, rbx
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8d, BOOT_MAP_OWNER_KERNEL_DATA
    call boot_map_emit_kernel_section
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 5
    ; Boot-info and memory-map storage are immutable after early discovery.
    ; Keep both read-only/NX in the replacement address space.
    mov r12, [rbx + BOOT_MAP_CONTEXT.boot_info]
    test r12, 0xFFF
    jnz .plan_descriptor
    mov rsi, r12
    mov rdx, 0x1000
    mov rdi, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov ecx, EFI_LOADER_DATA
    call boot_map_descriptor_find
    test rax, rax
    jz .plan_descriptor
    mov rdi, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rsi, r12
    mov edx, 0x1000
    call boot_map_require_wb
    test eax, eax
    jnz .plan_cache
    mov rdi, rbx
    mov rsi, r12
    mov edx, 0x1000
    mov ecx, PAGING_MAP_FLAG_NX
    mov r8d, BOOT_MAP_OWNER_LOADER_DATA
    call boot_map_emit_range
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 6
    mov r12, [rbx + BOOT_MAP_CONTEXT.boot_info]
    mov rsi, [r12 + BI_MEMORY_MAP]
    mov rdx, [r12 + BI_MEMORY_MAP_SIZE]
    test rsi, rsi
    jz .plan_descriptor
    test rdx, rdx
    jz .plan_descriptor
    mov rax, rsi
    and rax, -4096
    mov [rsp + 16], rax
    add rsi, rdx
    jc .plan_overflow
    add rsi, 4095
    jc .plan_overflow
    and rsi, -4096
    mov rdx, [rsp + 16]
    mov rcx, rsi
    sub rcx, rdx
    mov [rsp + 24], rcx
    mov rdi, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, EFI_LOADER_DATA
    call boot_map_descriptor_find
    test rax, rax
    jz .plan_descriptor
    mov rdi, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rsi, [rsp + 16]
    mov rdx, [rsp + 24]
    call boot_map_require_wb
    test eax, eax
    jnz .plan_cache
    mov rdi, rbx
    mov rsi, [rsp + 16]
    mov rdx, [rsp + 24]
    mov ecx, PAGING_MAP_FLAG_NX
    mov r8d, BOOT_MAP_OWNER_LOADER_DATA
    call boot_map_emit_range
    test eax, eax
    jnz .plan_helper_error

    ; The SIPI page is a special executable loader-data reservation. Map
    ; exactly that page identity RW/X/WB; ordinary loader-data continuity
    ; mappings above remain read-only/NX.
    mov dword [rel boot_map_plan_failure_stage], 16
    mov r12, [rbx + BOOT_MAP_CONTEXT.boot_info]
    test qword [r12 + BI_FLAGS], BOOTINFO_FLAG_AP_TRAMPOLINE
    jz .plan_ap_trampoline_absent
    mov rsi, [r12 + BI_AP_TRAMPOLINE_BASE]
    mov rdx, [r12 + BI_AP_TRAMPOLINE_SIZE]
    cmp rdx, 4096
    jne .plan_descriptor
    cmp rsi, 0x1000
    jb .plan_descriptor
    cmp rsi, 0xFF000
    ja .plan_descriptor
    test rsi, 0xFFF
    jnz .plan_descriptor
    mov rdi, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov ecx, EFI_LOADER_DATA
    call boot_map_descriptor_find
    test rax, rax
    jz .plan_descriptor
    mov rdi, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rsi, [r12 + BI_AP_TRAMPOLINE_BASE]
    mov edx, 4096
    call boot_map_require_wb
    test eax, eax
    jnz .plan_cache
    mov rdi, rbx
    mov rsi, [r12 + BI_AP_TRAMPOLINE_BASE]
    mov edx, 4096
    mov ecx, PAGING_MAP_FLAG_WRITE
    mov r8d, BOOT_MAP_OWNER_LOADER_DATA
    call boot_map_emit_range
    test eax, eax
    jnz .plan_helper_error
    jmp .plan_ap_trampoline_done
.plan_ap_trampoline_absent:
    cmp qword [r12 + BI_AP_TRAMPOLINE_BASE], 0
    jne .plan_descriptor
    cmp qword [r12 + BI_AP_TRAMPOLINE_SIZE], 0
    jne .plan_descriptor
.plan_ap_trampoline_done:

    ; Map complete ACPI Reclaim/NVS descriptor ranges read-only/NX so RSDP,
    ; root tables, FADT/DSDT/SSDT, MADT, and FACS bytes remain addressable.
    mov dword [rel boot_map_plan_failure_stage], 7
    mov r13, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov r14, [r13 + MEMORY_MAP_INFO.ranges_pointer]
    mov r15d, [r13 + MEMORY_MAP_INFO.stored_count]
    xor r12d, r12d
.plan_acpi_loop:
    cmp r12d, r15d
    jae .plan_framebuffer
    mov eax, r12d
    imul rax, MEMORY_RANGE_size
    lea rsi, [r14 + rax]
    test dword [rsi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_VALID
    jz .plan_acpi_next
    mov eax, [rsi + MEMORY_RANGE.type]
    cmp eax, EFI_ACPI_RECLAIM_MEMORY
    je .plan_acpi_type
    cmp eax, EFI_ACPI_MEMORY_NVS
    jne .plan_acpi_next
.plan_acpi_type:
    mov rdx, [rsi + MEMORY_RANGE.base]
    mov rcx, [rsi + MEMORY_RANGE.length]
    test rdx, 0xFFF
    jnz .plan_descriptor
    test rcx, 0xFFF
    jnz .plan_descriptor
    test rcx, rcx
    jz .plan_descriptor
    mov [rsp + 16], rdx
    mov [rsp + 24], rcx
    mov rdi, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rsi, rdx
    mov rdx, rcx
    call boot_map_require_wb
    test eax, eax
    jnz .plan_cache
    mov rdi, rbx
    mov rsi, [rsp + 16]
    mov rdx, [rsp + 24]
    mov ecx, PAGING_MAP_FLAG_NX
    mov r8d, BOOT_MAP_OWNER_ACPI
    call boot_map_emit_range
    test eax, eax
    jnz .plan_helper_error
.plan_acpi_next:
    inc r12d
    jmp .plan_acpi_loop

.plan_framebuffer:
    mov dword [rel boot_map_plan_failure_stage], 8
    ; GOP framebuffer is MMIO, never mapped WB. PAT entry three must be UC and
    ; the descriptor must identify EFI_MEMORY_MAPPED_IO specifically.
    mov r12, [rbx + BOOT_MAP_CONTEXT.boot_info]
    mov rsi, [r12 + BI_FRAMEBUFFER_BASE]
    mov rdx, [r12 + BI_FRAMEBUFFER_SIZE]
    test rsi, rsi
    jz .plan_descriptor
    test rdx, rdx
    jz .plan_descriptor
    mov rax, rsi
    and rax, -4096
    mov [rsp + 16], rax
    add rsi, rdx
    jc .plan_overflow
    add rsi, 4095
    jc .plan_overflow
    and rsi, -4096
    mov rdx, [rsp + 16]
    mov rcx, rsi
    sub rcx, rdx
    mov [rsp + 24], rcx
    mov rdi, [rbx + BOOT_MAP_CONTEXT.memory_map_info]
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, EFI_MEMORY_MAPPED_IO
    call boot_map_descriptor_find
    test rax, rax
    jnz .plan_framebuffer_descriptor_valid
    ; GOP itself is the firmware-provided authority for this hardware frame
    ; buffer. UEFI permits an OS loader to use a physical range not described
    ; by GetMemoryMap at its discretion. Accept that case only when the complete
    ; typed inventory proves no descriptor of any type overlaps the interval.
    ; Any partial/other-type overlap remains a hard descriptor failure.
    cmp dword [rel boot_map_descriptor_diag_overlap_count], 0
    jne .plan_descriptor
    mov dword [rsp + 36], 1
.plan_framebuffer_descriptor_valid:
    ; PAT index 3 = PWT|PCD|PAT=0. Capture already validated all PAT types.
    mov rax, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    mov rax, [rax + CACHE_POLICY_INFO.pat_msr]
    shr rax, 24
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    jne .plan_cache
    mov rdi, rbx
    mov rsi, [rsp + 16]
    mov rdx, [rsp + 24]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    mov r8d, BOOT_MAP_OWNER_FRAMEBUFFER
    call boot_map_emit_range
    test eax, eax
    jnz .plan_helper_error

    mov dword [rel boot_map_plan_failure_stage], 9
    ; Normalize overlaps, calculate exact table buckets, and seal PLAN_ONLY.
    mov dword [rel boot_map_plan_failure_stage], 10
    mov rdi, rbp
    mov rsi, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    call boot_map_normalize_ranges
    test eax, eax
    jz .plan_normalize_ok
    mov [rel boot_map_plan_helper_status], eax
    jmp .plan_helper_error
.plan_normalize_ok:
    mov dword [rel boot_map_plan_failure_stage], 11
    mov rdi, rbp
    mov rsi, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    call boot_map_estimate_tables
    test eax, eax
    jz .plan_estimate_ok
    mov [rel boot_map_plan_helper_status], eax
    jmp .plan_helper_error
.plan_estimate_ok:
    mov rax, [rbp + BOOT_MAP_PLAN_INFO.total_pages]
    mov [rel boot_map_plan_pages_diag], rax
    mov eax, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    mov [rel boot_map_plan_ranges_diag], eax
    mov rax, [rbp + BOOT_MAP_PLAN_INFO.table_pages]
    mov [rel boot_map_plan_tables_diag], rax
    cmp qword [rbp + BOOT_MAP_PLAN_INFO.total_pages], 0
    jne .plan_nonempty
    mov dword [rel boot_map_plan_failure_stage], 12
    jmp .plan_plan_error
.plan_nonempty:
    mov dword [rbp + BOOT_MAP_PLAN_INFO.flags], (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
    cmp dword [rsp + 36], 0
    je .plan_framebuffer_provenance_done
    or dword [rbp + BOOT_MAP_PLAN_INFO.flags], BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED
.plan_framebuffer_provenance_done:
    mov dword [rbp + BOOT_MAP_PLAN_INFO.last_error], BOOT_MAP_ERROR_NONE
    xor eax, eax
    jmp .plan_return

.plan_helper_error:
    ; EAX already contains a BOOT_MAP_ERROR_* value.
    jmp .plan_fail
.plan_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    jmp .plan_fail
.plan_context:
    mov eax, BOOT_MAP_ERROR_CONTEXT
    jmp .plan_fail
.plan_capacity:
    mov eax, BOOT_MAP_ERROR_CAPACITY
    jmp .plan_fail
.plan_memory_map:
    mov eax, BOOT_MAP_ERROR_MEMORY_MAP
    jmp .plan_fail
.plan_descriptor:
    mov eax, BOOT_MAP_ERROR_DESCRIPTOR
    jmp .plan_fail
.plan_kernel:
    mov eax, BOOT_MAP_ERROR_KERNEL_LAYOUT
    jmp .plan_fail
.plan_paging:
    mov eax, BOOT_MAP_ERROR_PAGING
    jmp .plan_fail
.plan_cache:
    mov eax, BOOT_MAP_ERROR_CACHE
    jmp .plan_fail
.plan_overflow:
    mov eax, BOOT_MAP_ERROR_OVERFLOW
    jmp .plan_fail
.plan_plan_error:
    mov eax, BOOT_MAP_ERROR_PLAN
.plan_fail:
    test rbp, rbp
    jz .plan_return
    mov [rbp + BOOT_MAP_PLAN_INFO.last_error], eax
    mov dword [rbp + BOOT_MAP_PLAN_INFO.flags], (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_FAILED)
.plan_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.plan_input_no_frame:
.plan_input_ret:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret

; Target validator used by paging_plan_map_4k. Cookie is one BOOT_MAP_RANGE *.
; RDI=physical page, RSI=owner, EDX=map flags, RCX=range; EAX=1 on approval.
boot_map_target_validate:
    test rcx, rcx
    jz .target_no
    test rcx, 7
    jnz .target_no
    cmp esi, [rcx + BOOT_MAP_RANGE.owner_id]
    jne .target_no
    cmp edx, [rcx + BOOT_MAP_RANGE.map_flags]
    jne .target_no
    cmp esi, BOOT_MAP_OWNER_FRAMEBUFFER
    je .target_framebuffer
    ; Every non-framebuffer continuity range uses PAT index zero.
    test edx, PAGING_MAP_FLAG_CACHE_MASK
    jnz .target_no
    ; User and large-page flags are never accepted by this 4-KiB installer.
    mov eax, edx
    and eax, ~(PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jnz .target_no
    jmp .target_normal_range
.target_framebuffer:
    cmp edx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    jne .target_no
.target_normal_range:
    mov rax, [rcx + BOOT_MAP_RANGE.base]
    test rax, 0xFFF
    jnz .target_no
    mov rdx, [rcx + BOOT_MAP_RANGE.length]
    test rdx, rdx
    jz .target_no
    add rdx, rax
    jc .target_no
    test rdi, 0xFFF
    jnz .target_no
    cmp rdi, rax
    jb .target_no
    mov r8, rdi
    add r8, 0x1000
    jc .target_no
    cmp r8, rdx
    ja .target_no
    mov eax, 1
    ret
.target_no:
    xor eax, eax
    ret

%define BMINST_LOCK_HELD       0
%define BMINST_SAVED_VALIDATOR 8
%define BMINST_SAVED_COOKIE   16
%define BMINST_SAVED_OWNER    24
%define BMINST_RANGE_PTR      32
%define BMINST_PHYSICAL       40
%define BMINST_ERROR          48
%define BMINST_EDIT_CONTEXT   56
%define BMINST_PLAN_SCRATCH   64       ; 112 bytes
%define BMINST_RESULT         176      ; 32 bytes
%define BMINST_RANGE_BASE     216
%define BMINST_PLAN_INFO      224
%define BMINST_ALLOC_GEN      232

; Install identity mappings in an already direct-mapped, kernel-owned inactive
; root. This is deliberately separate from boot_map_plan_build: callers may
; inspect the plan without having any inactive root available.
;
; RDI=BOOT_MAP_CONTEXT *, EAX=BOOT_MAP_ERROR_*.
; The caller guarantees exclusive lifetime of all referenced metadata and no
; other CPU can activate or edit the target root during the complete call.
boot_map_install:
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
    sub rsp, 248                 ; aligned for all System V callbacks
    mov rbx, rdi
    xor ebp, ebp                 ; plan info until validated
    xor r13d, r13d               ; install info until validated
    mov qword [rsp + BMINST_LOCK_HELD], 0
    mov qword [rsp + BMINST_SAVED_VALIDATOR], 0
    mov qword [rsp + BMINST_SAVED_COOKIE], 0
    mov dword [rsp + BMINST_SAVED_OWNER], 0
    mov qword [rsp + BMINST_RANGE_PTR], 0
    mov qword [rsp + BMINST_PHYSICAL], 0
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_NONE
    mov qword [rsp + BMINST_EDIT_CONTEXT], 0
    mov qword [rsp + BMINST_RANGE_BASE], 0
    mov qword [rsp + BMINST_PLAN_INFO], 0
    mov qword [rsp + BMINST_ALLOC_GEN], 0

    cmp dword [rbx + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .install_context
    cmp qword [rbx + BOOT_MAP_CONTEXT.reserved], 0
    jne .install_context

    mov rbp, [rbx + BOOT_MAP_CONTEXT.plan_info]
    test rbp, rbp
    jz .install_context
    test rbp, 7
    jnz .install_context
    mov rax, [rbx + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    mov rdx, rax
    add rdx, BOOT_MAP_INSTALL_INFO_size
    jc .install_context
    mov r13, rax               ; only publish after pointer validation
    mov [rsp + BMINST_PLAN_INFO], rbp

    mov r14, [rbx + BOOT_MAP_CONTEXT.ranges_pointer]
    test r14, r14
    jz .install_context
    test r14, 7
    jnz .install_context
    mov [rsp + BMINST_RANGE_BASE], r14

    mov r15, [rbx + BOOT_MAP_CONTEXT.target_paging_info]
    test r15, r15
    jz .install_context
    test r15, 7
    jnz .install_context
    mov rax, r15
    add rax, PAGING_INFO_size
    jc .install_context
    cmp dword [r15 + PAGING_INFO.flags], 0
    je .install_context
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .install_context

    mov eax, [rbp + BOOT_MAP_PLAN_INFO.flags]
    mov edx, eax
    and edx, ~BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED
    cmp edx, (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
    jne .install_plan
    test eax, ~(BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY | BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED)
    jnz .install_plan
    cmp dword [rbp + BOOT_MAP_PLAN_INFO.reserved], 0
    jne .install_plan
    mov eax, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    test eax, eax
    jz .install_plan
    cmp eax, BOOT_MAP_MAX_RANGES
    ja .install_plan
    cmp eax, [rbp + BOOT_MAP_PLAN_INFO.range_capacity]
    ja .install_plan
    cmp eax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .install_plan
    cmp r14, [rbp + BOOT_MAP_PLAN_INFO.ranges_pointer]
    jne .install_plan
    mov rax, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]
    imul rax, BOOT_MAP_RANGE_size
    add rax, r14
    jc .install_context

    ; Require the same direct-map installation record/root. The RAM direct map
    ; is built first, then this installer adds identity aliases for boot state.
    mov rax, [rbx + BOOT_MAP_CONTEXT.direct_map_install_info]
    test rax, rax
    jz .install_direct_map
    test rax, 7
    jnz .install_direct_map
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .install_direct_map
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r15 + PAGING_INFO.root_physical]
    jne .install_direct_map

    ; Validate page-table edit and full-commit callback contexts.
    mov rax, [rbx + BOOT_MAP_CONTEXT.edit_context]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.reserved], 0
    jne .install_context
    cmp [rax + PAGING_EDIT_CONTEXT.paging_info], r15
    jne .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.table_resolver], 0
    je .install_context
    cmp qword [rax + PAGING_EDIT_CONTEXT.resolver_cookie], 0
    je .install_context
    mov [rsp + BMINST_EDIT_CONTEXT], rax

    ; Save caller policy immediately after accepting the edit context. Every
    ; subsequent validation path may return through the common restoration
    ; epilogue, so the saved values must exist before any such failure branch.
    mov rcx, [rax + PAGING_EDIT_CONTEXT.target_validator]
    mov [rsp + BMINST_SAVED_VALIDATOR], rcx
    mov rcx, [rax + PAGING_EDIT_CONTEXT.target_cookie]
    mov [rsp + BMINST_SAVED_COOKIE], rcx
    mov ecx, [rax + PAGING_EDIT_CONTEXT.target_owner_id]
    mov [rsp + BMINST_SAVED_OWNER], ecx

    mov rdx, [rbx + BOOT_MAP_CONTEXT.commit_context]
    test rdx, rdx
    jz .install_context
    test rdx, 7
    jnz .install_context
    cmp dword [rdx + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.reserved], 0
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.reserved2], 0
    jne .install_context
    mov rcx, [rdx + PAGING_COMMIT_CONTEXT.mmio_registry]
    test rcx, rcx
    jz .install_context
    test rcx, 7
    jnz .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    jne .install_context
    mov rcx, [rbx + BOOT_MAP_CONTEXT.cache_policy_info]
    test rcx, rcx
    jz .install_context
    test rcx, 7
    jnz .install_context
    cmp [rdx + PAGING_COMMIT_CONTEXT.cache_policy], rcx
    jne .install_context
    cmp [rdx + PAGING_COMMIT_CONTEXT.edit_context], rax
    jne .install_context
    cmp dword [rdx + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    jne .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.active_paging_info], 0
    je .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.table_owner_validator], 0
    je .install_context
    cmp qword [rdx + PAGING_COMMIT_CONTEXT.writable_alias_resolver], 0
    je .install_context

    mov rax, [rbx + BOOT_MAP_CONTEXT.table_alloc_context]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    jne .install_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], 0
    je .install_context
    cmp qword [rax + PAGING_TABLE_ALLOC_CONTEXT.release_page], 0
    je .install_context

    ; Page allocator must have enough physical pages and owner records for the
    ; conservative complete-tree bound before the first PTE is published.
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    test rax, rax
    jz .install_context
    test rax, 7
    jnz .install_context
    cmp dword [rax + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .install_context
    mov ecx, [rax + PAGE_ALLOCATOR_INFO.owner_count]
    mov edx, [rax + PAGE_ALLOCATOR_INFO.owner_capacity]
    cmp ecx, edx
    ja .install_capacity
    sub edx, ecx
    mov rcx, [rbp + BOOT_MAP_PLAN_INFO.table_pages]
    cmp rdx, rcx
    jb .install_capacity
    cmp [rax + PAGE_ALLOCATOR_INFO.free_pages], rcx
    jb .install_capacity

    ; IF must be clear while the address-space lock and allocator callbacks are
    ; used. The target remains inactive; the inner commit routine rechecks CR3.
    pushfq
    pop rax
    test rax, 0x200
    jnz .install_if
    mov r12, [rbx + BOOT_MAP_CONTEXT.install_lock]
    test r12, r12
    jz .install_context
    test r12, 7
    jnz .install_context
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [r12], rdx
    jne .install_locked
    mov qword [rsp + BMINST_LOCK_HELD], 1

    ; Caller policy is already saved; range-specific policy is temporary.

    mov rax, [rbp + BOOT_MAP_PLAN_INFO.total_pages]
    mov [r13 + BOOT_MAP_INSTALL_INFO.expected_pages], rax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    mov rax, [rbp + BOOT_MAP_PLAN_INFO.table_pages]
    mov [r13 + BOOT_MAP_INSTALL_INFO.estimated_table_pages], rax
    mov rax, [r15 + PAGING_INFO.root_physical]
    mov [r13 + BOOT_MAP_INSTALL_INFO.root_physical], rax
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], rax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.current_range], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.plan_error], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILDING)
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE

    xor r12d, r12d                 ; range index
.install_range_loop:
    cmp r12d, [rbp + BOOT_MAP_PLAN_INFO.range_count]
    jae .install_success_checks
    mov eax, r12d
    imul rax, BOOT_MAP_RANGE_size
    mov r14, [rsp + BMINST_RANGE_BASE]
    add r14, rax
    jc .install_overflow
    mov [rsp + BMINST_RANGE_PTR], r14
    mov rax, [r14 + BOOT_MAP_RANGE.base]
    mov [rsp + BMINST_PHYSICAL], rax
    mov [r13 + BOOT_MAP_INSTALL_INFO.current_range], r12d

    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    lea rcx, [rel boot_map_target_validate]
    mov [rax + PAGING_EDIT_CONTEXT.target_validator], rcx
    mov rcx, [rsp + BMINST_RANGE_PTR]
    mov [rax + PAGING_EDIT_CONTEXT.target_cookie], rcx
    mov ecx, [rcx + BOOT_MAP_RANGE.owner_id]
    mov [rax + PAGING_EDIT_CONTEXT.target_owner_id], ecx

.install_page_loop:
    mov r14, [rsp + BMINST_RANGE_PTR]
    mov rax, [rsp + BMINST_PHYSICAL]
    mov rcx, [r14 + BOOT_MAP_RANGE.base]
    add rcx, [r14 + BOOT_MAP_RANGE.length]
    jc .install_overflow
    cmp rax, rcx
    jae .install_next_range

    ; Plan and commit one 4-KiB identity leaf. Newly allocated tables are
    ; prepared/zeroed and verified by paging_commit_map_full before linkage.
    mov rdi, [rsp + BMINST_EDIT_CONTEXT]
    mov rsi, rax
    mov rdx, rax
    mov ecx, [r14 + BOOT_MAP_RANGE.map_flags]
    lea r8, [rsp + BMINST_PLAN_SCRATCH]
    call paging_plan_map_4k
    test eax, eax
    jnz .install_plan_failed

    mov rdi, [rbx + BOOT_MAP_CONTEXT.commit_context]
    lea rsi, [rsp + BMINST_PLAN_SCRATCH]
    mov rdx, [rbx + BOOT_MAP_CONTEXT.table_alloc_context]
    call paging_commit_map_full
    test eax, eax
    jnz .install_commit_failed

    inc qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages]
    add qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0x1000
    jc .install_overflow
    mov rax, [rbx + BOOT_MAP_CONTEXT.page_allocator_info]
    mov rax, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], rax

    ; Independently walk the new target translation using the trusted table
    ; resolver, then compare PA, size, supervisor/write/NX, and cache selector.
    mov rdi, r15
    mov rsi, [rsp + BMINST_PHYSICAL]
    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    mov rdx, [rax + PAGING_EDIT_CONTEXT.table_resolver]
    mov rcx, [rax + PAGING_EDIT_CONTEXT.resolver_cookie]
    lea r8, [rsp + BMINST_RESULT]
    call paging_walk_virtual
    test eax, eax
    jnz .install_verify_failed
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.physical_address]
    cmp rax, [rsp + BMINST_PHYSICAL]
    jne .install_verify_failed
    cmp qword [rsp + BMINST_RESULT + PAGING_RESULT.page_size], 0x1000
    jne .install_verify_failed
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .install_verify_failed
    test eax, PAGING_RESULT_USER
    jnz .install_verify_failed
    mov r14, [rsp + BMINST_RANGE_PTR]
    mov ecx, [r14 + BOOT_MAP_RANGE.map_flags]
    test ecx, PAGING_MAP_FLAG_WRITE
    jz .install_verify_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .install_verify_failed
    jmp .install_verify_write_done
.install_verify_readonly:
    test eax, PAGING_RESULT_WRITABLE
    jnz .install_verify_failed
.install_verify_write_done:
    test ecx, PAGING_MAP_FLAG_NX
    jz .install_verify_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .install_verify_failed
    jmp .install_verify_nx_done
.install_verify_exec:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .install_verify_failed
.install_verify_nx_done:
    mov rax, [rsp + BMINST_RESULT + PAGING_RESULT.leaf_entry]
    test rax, (1 << 7) | (1 << 8) ; PAT and Global must remain clear.
    jnz .install_verify_failed
    test ecx, PAGING_MAP_FLAG_PWT
    jz .install_verify_no_pwt
    test rax, (1 << 3)
    jz .install_verify_failed
    jmp .install_verify_pcd
.install_verify_no_pwt:
    test rax, (1 << 3)
    jnz .install_verify_failed
.install_verify_pcd:
    test ecx, PAGING_MAP_FLAG_PCD
    jz .install_verify_no_pcd
    test rax, (1 << 4)
    jz .install_verify_failed
    jmp .install_verify_cache_done
.install_verify_no_pcd:
    test rax, (1 << 4)
    jnz .install_verify_failed
.install_verify_cache_done:
    add qword [rsp + BMINST_PHYSICAL], 0x1000
    jc .install_overflow
    jmp .install_page_loop

.install_next_range:
    inc r12d
    jmp .install_range_loop

.install_success_checks:
    mov rax, [r13 + BOOT_MAP_INSTALL_INFO.committed_pages]
    cmp rax, [r13 + BOOT_MAP_INSTALL_INFO.expected_pages]
    jne .install_verify_failed
    mov rax, [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes]
    cmp rax, [rbp + BOOT_MAP_PLAN_INFO.total_bytes]
    jne .install_verify_failed
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    xor eax, eax
    jmp .install_return

.install_plan_failed:
    mov [r13 + BOOT_MAP_INSTALL_INFO.plan_error], eax
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_PLAN
    jmp .install_record_failed_page
.install_commit_failed:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_COMMIT
    jmp .install_record_failed_page
.install_verify_failed:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_VERIFY
.install_record_failed_page:
    mov rax, [rsp + BMINST_PHYSICAL]
    mov [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], rax
    jmp .install_fail
.install_overflow:
    mov dword [rsp + BMINST_ERROR], BOOT_MAP_ERROR_OVERFLOW
.install_fail:
    mov eax, [rsp + BMINST_ERROR]
    mov [r13 + BOOT_MAP_INSTALL_INFO.last_error], eax
    cmp qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    je .install_clean_fail
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_PARTIAL | BOOT_MAP_INSTALL_FLAG_FAILED)
    mov eax, BOOT_MAP_ERROR_PARTIAL
    jmp .install_return
.install_clean_fail:
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_FAILED)
    mov eax, [rsp + BMINST_ERROR]
    jmp .install_return

.install_input_error:
    mov eax, BOOT_MAP_ERROR_INPUT
    jmp .install_early
.install_plan:
    mov eax, BOOT_MAP_ERROR_PLAN
    jmp .install_early
.install_direct_map:
    mov eax, BOOT_MAP_ERROR_DIRECT_MAP
    jmp .install_early
.install_if:
    mov eax, BOOT_MAP_ERROR_IF_ENABLED
    jmp .install_early
.install_locked:
    mov eax, BOOT_MAP_ERROR_LOCKED
    jmp .install_early
.install_capacity:
    mov eax, BOOT_MAP_ERROR_CAPACITY
    jmp .install_early
.install_context:
    mov eax, BOOT_MAP_ERROR_CONTEXT
.install_early:
    mov [rsp + BMINST_ERROR], eax
    ; An install-info output is written only after pointer/alignment validation.
    test r13, r13
    jz .install_return
    mov [r13 + BOOT_MAP_INSTALL_INFO.last_error], eax
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.root_physical], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.expected_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.estimated_table_pages], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.failed_physical], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.current_range], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.plan_error], 0
    mov qword [r13 + BOOT_MAP_INSTALL_INFO.allocator_generation], 0
    mov dword [r13 + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_FAILED)
    jmp .install_return

.install_return:
    ; Restore the caller's target policy even on partial publication. A partial
    ; root remains FAILED and cannot be activated by the address-space manager.
    mov r11d, eax                ; preserve return status across pointer restores
    mov rax, [rsp + BMINST_EDIT_CONTEXT]
    test rax, rax
    jz .install_restore_done
    mov rcx, [rsp + BMINST_SAVED_VALIDATOR]
    mov [rax + PAGING_EDIT_CONTEXT.target_validator], rcx
    mov rcx, [rsp + BMINST_SAVED_COOKIE]
    mov [rax + PAGING_EDIT_CONTEXT.target_cookie], rcx
    mov ecx, [rsp + BMINST_SAVED_OWNER]
    mov [rax + PAGING_EDIT_CONTEXT.target_owner_id], ecx
.install_restore_done:
    cmp qword [rsp + BMINST_LOCK_HELD], 0
    je .install_return_pop
    mov rax, [rbx + BOOT_MAP_CONTEXT.install_lock]
    mov qword [rax], 0
.install_return_pop:
    mov eax, r11d
    add rsp, 248
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.install_input:
    mov eax, BOOT_MAP_ERROR_INPUT
    ret
 
SECTION .bss nobits alloc noexec write align=4
alignb 4
boot_map_plan_failure_stage:
    resd 1
boot_map_plan_paging_detail:
    resd 1
boot_map_plan_helper_status:
    resd 1
boot_map_plan_ranges_diag:
    resd 1
alignb 8
boot_map_plan_pages_diag:
    resq 1
boot_map_plan_tables_diag:
    resq 1
alignb 8
boot_map_descriptor_diag_requested_base:
    resq 1
boot_map_descriptor_diag_requested_length:
    resq 1
boot_map_descriptor_diag_requested_type:
    resd 1
boot_map_descriptor_diag_overlap_count:
    resd 1
boot_map_descriptor_diag_type:
    resd 1
boot_map_descriptor_diag_flags:
    resd 1
alignb 8
boot_map_descriptor_diag_base:
    resq 1
boot_map_descriptor_diag_length:
    resq 1
