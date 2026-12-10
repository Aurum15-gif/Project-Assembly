; Project Assembly - validated direct-map layout planning.
;
; direct_map_plan_build(RDI=PAGING_INFO *, RSI=MEMORY_USABLE_INFO *,
;                       RDX=DIRECT_MAP_INFO *, RCX=DIRECT_MAP_RANGE *,
;                       R8D=capacity)
;   EAX=0 on success, DIRECT_MAP_ERROR_* otherwise.
;
; direct_map_plan_address(RDI=DIRECT_MAP_INFO *, RSI=physical address,
;                         RDX=nonzero byte length, RCX=output u64 *)
;   EAX=0 on success, DIRECT_MAP_ERROR_* otherwise.
;
; The plan covers allocator-managed WB-eligible RAM only. It never maps,
; dereferences, or zeroes physical memory. Returned VAs are prospective offsets;
; DIRECT_MAP_FLAG_PLAN_ONLY is always set until a later backend installs and
; verifies every PTE and its cache policy in a kernel-owned address space.

BITS 64
DEFAULT REL

%include "include/memory_info.inc"
%include "include/paging.inc"
%include "include/direct_map.inc"

SECTION .text
GLOBAL direct_map_plan_build
GLOBAL direct_map_plan_address

%macro DM_BUILD_DISJOINT 4
    mov rax, [rsp + %1]
    cmp rax, [rsp + %4]
    jae %%disjoint
    mov rax, [rsp + %3]
    cmp rax, [rsp + %2]
    jae %%disjoint
    jmp .build_alias
%%disjoint:
%endmacro

%macro DM_ADDRESS_DISJOINT 4
    mov rax, [rsp + %1]
    cmp rax, [rsp + %4]
    jae %%disjoint
    mov rax, [rsp + %3]
    cmp rax, [rsp + %2]
    jae %%disjoint
    jmp .address_alias
%%disjoint:
%endmacro

; Create a complete prospective layout from MEMORY_USABLE_INFO. All source
; ranges are validated twice only in the sense that they are fully checked
; before any output range is written, then copied without further callbacks.
direct_map_plan_build:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 160

    mov r12, rdi                    ; PAGING_INFO
    mov r13, rsi                    ; MEMORY_USABLE_INFO
    mov rbx, rdx                    ; DIRECT_MAP_INFO output
    mov rbp, rcx                    ; DIRECT_MAP_RANGE output
    mov r15d, r8d                   ; output capacity
    mov dword [rsp + 152], 0        ; output pointer not yet safe to write

    test r12, r12
    jz .build_input
    test r12, 7
    jnz .build_input
    test r13, r13
    jz .build_input
    test r13, 7
    jnz .build_input
    test rbx, rbx
    jz .build_input
    test rbx, 7
    jnz .build_input
    test rbp, rbp
    jz .build_input
    test rbp, 7
    jnz .build_input
    test r15d, r15d
    jz .build_input
    cmp r15d, DIRECT_MAP_MAX_RANGES
    ja .build_input

    ; Validate fixed records and every pointer extent before following arrays.
    mov [rsp + 32], r12
    mov rax, r12
    add rax, PAGING_INFO_size
    jc .build_overflow
    mov [rsp + 40], rax
    mov [rsp + 48], r13
    mov rax, r13
    add rax, MEMORY_USABLE_INFO_size
    jc .build_overflow
    mov [rsp + 56], rax
    mov [rsp + 64], rbx
    mov rax, rbx
    add rax, DIRECT_MAP_INFO_size
    jc .build_overflow
    mov [rsp + 72], rax
    mov [rsp + 16], rbp
    mov rax, r15
    shl rax, 5
    add rax, rbp
    jc .build_overflow
    mov [rsp + 24], rax

    cmp dword [r13 + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_VALID
    jne .build_usable
    cmp dword [r13 + MEMORY_USABLE_INFO.reserved0], 0
    jne .build_usable
    mov eax, [r13 + MEMORY_USABLE_INFO.output_count]
    cmp eax, MEMORY_USABLE_MAX_RANGES
    ja .build_usable
    cmp eax, [r13 + MEMORY_USABLE_INFO.ranges_capacity]
    ja .build_usable
    mov [rsp + 80], rax            ; range count
    cmp eax, r15d
    ja .build_capacity
    mov eax, [r13 + MEMORY_USABLE_INFO.ranges_capacity]
    test eax, eax
    jz .build_usable
    cmp eax, MEMORY_USABLE_MAX_RANGES
    ja .build_usable
    mov r14, [r13 + MEMORY_USABLE_INFO.ranges_pointer]
    test r14, r14
    jz .build_usable
    test r14, 7
    jnz .build_usable
    mov [rsp + 0], r14
    mov eax, [r13 + MEMORY_USABLE_INFO.ranges_capacity]
    shl rax, 4
    add rax, r14
    jc .build_overflow
    mov [rsp + 8], rax

    ; None of the mutable output storage may alias any input record or array.
    DM_BUILD_DISJOINT 0, 8, 32, 40
    DM_BUILD_DISJOINT 0, 8, 48, 56
    DM_BUILD_DISJOINT 0, 8, 64, 72
    DM_BUILD_DISJOINT 0, 8, 16, 24
    DM_BUILD_DISJOINT 16, 24, 32, 40
    DM_BUILD_DISJOINT 16, 24, 48, 56
    DM_BUILD_DISJOINT 16, 24, 64, 72
    DM_BUILD_DISJOINT 32, 40, 48, 56
    DM_BUILD_DISJOINT 32, 40, 64, 72
    DM_BUILD_DISJOINT 48, 56, 64, 72

    ; The output info is now safe to clear and use for failure diagnostics.
    mov dword [rsp + 152], 1
    mov rdi, rbx
    xor eax, eax
    mov ecx, DIRECT_MAP_INFO_size / 8
    cld
    rep stosq
    mov [rbx + DIRECT_MAP_INFO.ranges_pointer], rbp
    mov [rbx + DIRECT_MAP_INFO.range_capacity], r15d

    ; Validate the captured paging mode and select the corresponding canonical
    ; upper-half start. Individual extents must fit below the sign-bit boundary.
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .build_paging
    cmp dword [r12 + PAGING_INFO.reserved], 0
    jne .build_paging
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    cmp eax, 32
    jb .build_paging
    cmp eax, 52
    ja .build_paging
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, 4
    je .build_four
    cmp eax, 5
    jne .build_paging
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 57
    jne .build_paging
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .build_paging
    mov rax, 0xFF00000000000000
    mov [rsp + 120], rax
    mov ecx, 56
    mov rax, 1
    shl rax, cl
    mov [rsp + 128], rax
    jmp .build_mode_valid
.build_four:
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 48
    jne .build_paging
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .build_paging
    mov rax, 0xFFFF800000000000
    mov [rsp + 120], rax
    mov ecx, 47
    mov rax, 1
    shl rax, cl
    mov [rsp + 128], rax
.build_mode_valid:
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    mov ecx, eax
    mov rax, 1
    shl rax, cl
    mov [rsp + 136], rax          ; physical-address exclusive limit
    mov rax, [r12 + PAGING_INFO.root_physical]
    test rax, (DIRECT_MAP_PAGE_SIZE - 1)
    jnz .build_paging
    cmp rax, [rsp + 136]
    jae .build_paging

    ; The usable-plan aggregates must describe an integral page count.
    mov rax, [r13 + MEMORY_USABLE_INFO.page_count]
    mov rdx, rax
    shr rdx, 52
    test rdx, rdx
    jnz .build_usable
    mov rdx, rax
    shl rdx, DIRECT_MAP_PAGE_SHIFT
    cmp rdx, [r13 + MEMORY_USABLE_INFO.usable_bytes]
    jne .build_usable

    mov qword [rsp + 88], 0       ; page sum
    mov qword [rsp + 96], 0       ; byte sum
    mov qword [rsp + 104], 0      ; previous end
    mov qword [rsp + 112], 0      ; highest end
    mov qword [rsp + 144], 0      ; range index
.build_validate_range:
    mov rax, [rsp + 144]
    cmp rax, [rsp + 80]
    jae .build_ranges_valid
    mov rdi, rax
    shl rdi, 4
    add rdi, [rsp + 0]
    mov r8, [rdi + MEMORY_USABLE_RANGE.base]
    mov r9, [rdi + MEMORY_USABLE_RANGE.length]
    test r9, r9
    jz .build_range
    test r8, (DIRECT_MAP_PAGE_SIZE - 1)
    jnz .build_range
    test r9, (DIRECT_MAP_PAGE_SIZE - 1)
    jnz .build_range
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .build_overflow
    mov rax, r8
    add rax, r9                  ; exclusive physical end
    jc .build_overflow
    cmp rax, [rsp + 136]
    ja .build_address_width
    cmp rax, [rsp + 128]
    ja .build_address_width
    ; Direct-map start and final byte must not wrap out of canonical high-half.
    mov rcx, [rsp + 120]
    add rcx, r8
    jc .build_overflow
    mov rdx, rax
    dec rdx
    mov rcx, [rsp + 120]
    add rcx, rdx
    jc .build_overflow
    cmp qword [rsp + 144], 0
    je .build_range_order_valid
    cmp r8, [rsp + 104]
    jbe .build_range
.build_range_order_valid:
    mov [rsp + 104], rax
    mov [rsp + 112], rax
    mov rcx, r9
    shr rcx, DIRECT_MAP_PAGE_SHIFT
    add [rsp + 88], rcx
    jc .build_overflow
    add [rsp + 96], r9
    jc .build_overflow
    inc qword [rsp + 144]
    jmp .build_validate_range

.build_ranges_valid:
    mov rax, [rsp + 88]
    cmp rax, [r13 + MEMORY_USABLE_INFO.page_count]
    jne .build_usable
    mov rax, [rsp + 96]
    cmp rax, [r13 + MEMORY_USABLE_INFO.usable_bytes]
    jne .build_usable
    mov eax, [r13 + MEMORY_USABLE_INFO.output_count]
    test eax, eax
    jz .build_publish_empty
    mov rax, [rsp + 112]
    test rax, rax
    jz .build_usable

    mov [rbx + DIRECT_MAP_INFO.range_count], eax
    mov rax, [rsp + 120]
    mov [rbx + DIRECT_MAP_INFO.virtual_base], rax
    mov rax, [rsp + 88]
    mov [rbx + DIRECT_MAP_INFO.total_pages], rax
    mov rax, [rsp + 96]
    mov [rbx + DIRECT_MAP_INFO.total_bytes], rax
    mov rax, [rsp + 112]
    mov [rbx + DIRECT_MAP_INFO.highest_physical_end], rax
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    mov [rbx + DIRECT_MAP_INFO.physical_address_bits], eax
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
    mov [rbx + DIRECT_MAP_INFO.virtual_address_bits], eax
    mov eax, [r12 + PAGING_INFO.level_count]
    mov [rbx + DIRECT_MAP_INFO.level_count], eax
    mov eax, DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .build_publish_flags
    or eax, DIRECT_MAP_FLAG_LA57
.build_publish_flags:
    mov [rbx + DIRECT_MAP_INFO.flags], eax

    ; Copy already-validated extents into the output ledger.
    mov qword [rsp + 144], 0
.build_copy_range:
    mov rax, [rsp + 144]
    cmp rax, [rbx + DIRECT_MAP_INFO.range_count]
    jae .build_success
    mov rsi, rax
    shl rsi, 4
    add rsi, [rsp + 0]
    mov rdi, rax
    shl rdi, 5
    add rdi, rbp
    mov r8, [rsi + MEMORY_USABLE_RANGE.base]
    mov r9, [rsi + MEMORY_USABLE_RANGE.length]
    mov [rdi + DIRECT_MAP_RANGE.physical_base], r8
    mov rax, [rsp + 120]
    add rax, r8
    mov [rdi + DIRECT_MAP_RANGE.virtual_base], rax
    mov rax, r9
    shr rax, DIRECT_MAP_PAGE_SHIFT
    mov [rdi + DIRECT_MAP_RANGE.page_count], rax
    mov dword [rdi + DIRECT_MAP_RANGE.flags], DIRECT_MAP_RANGE_FLAG_VALID
    mov dword [rdi + DIRECT_MAP_RANGE.reserved], 0
    inc qword [rsp + 144]
    jmp .build_copy_range

.build_publish_empty:
    mov rax, [rsp + 120]
    mov [rbx + DIRECT_MAP_INFO.virtual_base], rax
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    mov [rbx + DIRECT_MAP_INFO.physical_address_bits], eax
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
    mov [rbx + DIRECT_MAP_INFO.virtual_address_bits], eax
    mov eax, [r12 + PAGING_INFO.level_count]
    mov [rbx + DIRECT_MAP_INFO.level_count], eax
    mov eax, DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .build_empty_flags
    or eax, DIRECT_MAP_FLAG_LA57
.build_empty_flags:
    mov [rbx + DIRECT_MAP_INFO.flags], eax
.build_success:
    mov dword [rbx + DIRECT_MAP_INFO.last_error], DIRECT_MAP_ERROR_NONE
    xor eax, eax
    jmp .build_return

.build_alias:
    mov eax, DIRECT_MAP_ERROR_ALIAS
    jmp .build_return
.build_capacity:
    mov eax, DIRECT_MAP_ERROR_CAPACITY
    jmp .build_return
.build_address_width:
    mov eax, DIRECT_MAP_ERROR_ADDRESS_WIDTH
    jmp .build_return
.build_range:
    mov eax, DIRECT_MAP_ERROR_RANGE
    jmp .build_return
.build_paging:
    mov eax, DIRECT_MAP_ERROR_PAGING
    jmp .build_return
.build_usable:
    mov eax, DIRECT_MAP_ERROR_USABLE
    jmp .build_return
.build_overflow:
    mov eax, DIRECT_MAP_ERROR_OVERFLOW
.build_return:
    test eax, eax
    jz .build_epilogue
    cmp dword [rsp + 152], 1
    jne .build_epilogue
    mov [rbx + DIRECT_MAP_INFO.last_error], eax
    mov dword [rbx + DIRECT_MAP_INFO.flags], 0
.build_epilogue:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.build_input:
    mov eax, DIRECT_MAP_ERROR_INPUT
    jmp .build_return

; Translate an interval using the plan, after revalidating the entire bounded
; extent ledger and aggregate totals. The result is prospective, not dereferenceable.
direct_map_plan_address:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 144

    mov rbx, rdi                    ; DIRECT_MAP_INFO
    mov r12, rsi                    ; physical start
    mov r13, rdx                    ; byte length
    mov r14, rcx                    ; output pointer

    test rbx, rbx
    jz .address_input
    test rbx, 7
    jnz .address_input
    test r14, r14
    jz .address_input
    test r14, 7
    jnz .address_input
    mov [rsp + 0], rbx
    mov rax, rbx
    add rax, DIRECT_MAP_INFO_size
    jc .address_overflow
    mov [rsp + 8], rax
    mov [rsp + 32], r14
    mov rax, r14
    add rax, 8
    jc .address_overflow
    mov [rsp + 40], rax

    mov eax, [rbx + DIRECT_MAP_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY)
    cmp ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY)
    jne .address_ledger
    test eax, ~(DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_LA57)
    jnz .address_ledger
    cmp dword [rbx + DIRECT_MAP_INFO.reserved], 0
    jne .address_ledger
    mov eax, [rbx + DIRECT_MAP_INFO.range_count]
    cmp eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    ja .address_ledger
    cmp dword [rbx + DIRECT_MAP_INFO.range_capacity], DIRECT_MAP_MAX_RANGES
    ja .address_ledger
    mov [rsp + 64], rax
    mov eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    test eax, eax
    jz .address_ledger
    mov r15, [rbx + DIRECT_MAP_INFO.ranges_pointer]
    test r15, r15
    jz .address_ledger
    test r15, 7
    jnz .address_ledger
    mov [rsp + 16], r15
    mov eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    imul rax, DIRECT_MAP_RANGE_size
    add rax, r15
    jc .address_overflow
    mov [rsp + 24], rax
    DM_ADDRESS_DISJOINT 0, 8, 16, 24
    DM_ADDRESS_DISJOINT 0, 8, 32, 40
    DM_ADDRESS_DISJOINT 16, 24, 32, 40

    mov eax, [rbx + DIRECT_MAP_INFO.physical_address_bits]
    cmp eax, 32
    jb .address_ledger
    cmp eax, 52
    ja .address_ledger
    mov ecx, eax
    mov rax, 1
    shl rax, cl
    mov [rsp + 136], rax             ; physical limit
    mov eax, [rbx + DIRECT_MAP_INFO.virtual_address_bits]
    cmp eax, 48
    je .address_four
    cmp eax, 57
    jne .address_ledger
    cmp dword [rbx + DIRECT_MAP_INFO.level_count], 5
    jne .address_ledger
    test dword [rbx + DIRECT_MAP_INFO.flags], DIRECT_MAP_FLAG_LA57
    jz .address_ledger
    mov rax, 0xFF00000000000000
    cmp rax, [rbx + DIRECT_MAP_INFO.virtual_base]
    jne .address_ledger
    mov ecx, 56
    mov rax, 1
    shl rax, cl
    mov [rsp + 128], rax             ; lower canonical exclusive limit
    jmp .address_mode_done
.address_four:
    cmp dword [rbx + DIRECT_MAP_INFO.level_count], 4
    jne .address_ledger
    test dword [rbx + DIRECT_MAP_INFO.flags], DIRECT_MAP_FLAG_LA57
    jnz .address_ledger
    mov rax, 0xFFFF800000000000
    cmp rax, [rbx + DIRECT_MAP_INFO.virtual_base]
    jne .address_ledger
    mov ecx, 47
    mov rax, 1
    shl rax, cl
    mov [rsp + 128], rax
.address_mode_done:
    mov rax, [rbx + DIRECT_MAP_INFO.total_pages]
    shr rax, 52
    test rax, rax
    jnz .address_ledger
    mov rax, [rbx + DIRECT_MAP_INFO.total_pages]
    shl rax, DIRECT_MAP_PAGE_SHIFT
    cmp rax, [rbx + DIRECT_MAP_INFO.total_bytes]
    jne .address_ledger
    mov rax, [rbx + DIRECT_MAP_INFO.highest_physical_end]
    cmp rax, [rsp + 136]
    ja .address_ledger
    cmp rax, [rsp + 128]
    ja .address_ledger

    test r13, r13
    jz .address_input
    mov rax, r12
    add rax, r13
    jc .address_overflow
    mov [rsp + 56], rax             ; request end
    cmp rax, [rsp + 136]
    ja .address_width
    cmp rax, [rsp + 128]
    ja .address_width

    mov qword [rsp + 72], 0         ; page sum
    mov qword [rsp + 80], 0         ; byte sum
    mov qword [rsp + 88], 0         ; previous end
    mov qword [rsp + 96], 0         ; highest end
    mov qword [rsp + 104], 0        ; match count
    mov qword [rsp + 112], 0        ; matched VA
    mov qword [rsp + 120], 0        ; range index
.address_range_loop:
    mov rax, [rsp + 120]
    cmp rax, [rsp + 64]
    jae .address_ranges_done
    mov rdi, rax
    shl rdi, 5
    add rdi, r15
    cmp dword [rdi + DIRECT_MAP_RANGE.flags], DIRECT_MAP_RANGE_FLAG_VALID
    jne .address_ledger
    cmp dword [rdi + DIRECT_MAP_RANGE.reserved], 0
    jne .address_ledger
    mov r8, [rdi + DIRECT_MAP_RANGE.physical_base]
    mov r9, [rdi + DIRECT_MAP_RANGE.virtual_base]
    mov r10, [rdi + DIRECT_MAP_RANGE.page_count]
    test r10, r10
    jz .address_ledger
    test r8, (DIRECT_MAP_PAGE_SIZE - 1)
    jnz .address_ledger
    mov rax, r10
    shr rax, 52
    test rax, rax
    jnz .address_ledger
    mov rax, r10
    shl rax, DIRECT_MAP_PAGE_SHIFT
    mov r11, r8
    add r11, rax
    jc .address_overflow
    cmp r11, [rsp + 136]
    ja .address_ledger
    cmp r11, [rsp + 128]
    ja .address_ledger
    cmp qword [rsp + 120], 0
    je .address_order_valid
    cmp r8, [rsp + 88]
    jbe .address_ledger
.address_order_valid:
    mov rax, [rbx + DIRECT_MAP_INFO.virtual_base]
    add rax, r8
    jc .address_overflow
    cmp rax, r9
    jne .address_ledger
    cmp r12, r8
    jb .address_no_match
    cmp [rsp + 56], r11
    ja .address_no_match
    inc qword [rsp + 104]
    mov rax, [rbx + DIRECT_MAP_INFO.virtual_base]
    add rax, r12
    jc .address_overflow
    mov [rsp + 112], rax
.address_no_match:
    mov [rsp + 88], r11
    mov [rsp + 96], r11
    add [rsp + 72], r10
    jc .address_overflow
    shl r10, DIRECT_MAP_PAGE_SHIFT
    add [rsp + 80], r10
    jc .address_overflow
    inc qword [rsp + 120]
    jmp .address_range_loop

.address_ranges_done:
    mov rax, [rsp + 72]
    cmp rax, [rbx + DIRECT_MAP_INFO.total_pages]
    jne .address_ledger
    mov rax, [rsp + 80]
    cmp rax, [rbx + DIRECT_MAP_INFO.total_bytes]
    jne .address_ledger
    mov rax, [rsp + 96]
    cmp rax, [rbx + DIRECT_MAP_INFO.highest_physical_end]
    jne .address_ledger
    cmp qword [rsp + 104], 1
    jne .address_not_covered
    mov rax, [rsp + 112]
    test rax, rax
    jz .address_ledger
    ; The physical exclusive end is below the lower canonical limit, and the
    ; direct-map base is exactly the corresponding upper-half start.
    mov rdx, [rsp + 56]
    dec rdx
    mov rcx, [rbx + DIRECT_MAP_INFO.virtual_base]
    add rcx, rdx
    jc .address_overflow
    mov [r14], rax
    xor eax, eax
    jmp .address_return

.address_alias:
    mov eax, DIRECT_MAP_ERROR_ALIAS
    jmp .address_return
.address_not_covered:
    mov eax, DIRECT_MAP_ERROR_NOT_COVERED
    jmp .address_return
.address_width:
    mov eax, DIRECT_MAP_ERROR_ADDRESS_WIDTH
    jmp .address_return
.address_overflow:
    mov eax, DIRECT_MAP_ERROR_OVERFLOW
    jmp .address_return
.address_ledger:
    mov eax, DIRECT_MAP_ERROR_LEDGER
    jmp .address_return
.address_input:
    mov eax, DIRECT_MAP_ERROR_INPUT
.address_return:
    add rsp, 144
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
