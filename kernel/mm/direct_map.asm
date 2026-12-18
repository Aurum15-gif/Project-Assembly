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
%include "include/cache_policy.inc"
%include "include/direct_map_install.inc"

SECTION .text
GLOBAL direct_map_plan_build
GLOBAL direct_map_plan_address
GLOBAL direct_map_resolve_table
GLOBAL direct_map_validate_cache
GLOBAL direct_map_cache_failure_stage
GLOBAL direct_map_cache_inner_error
EXTERN cache_policy_range_is_wb
EXTERN arch_serial_write
EXTERN arch_serial_write_hex64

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

%macro DM_CACHE_DISJOINT 4
    mov rax, [rsp + %1]
    cmp rax, [rsp + %4]
    jae %%disjoint
    mov rax, [rsp + %3]
    cmp rax, [rsp + %2]
    jae %%disjoint
    jmp .cache_alias
%%disjoint:
%endmacro

; Create a complete prospective layout from MEMORY_USABLE_INFO. All source
; ranges are validated twice only in the sense that they are fully checked
; before any output range is written, then copied without further callbacks.
%define DMC_LOCAL_INFO_START  0
%define DMC_LOCAL_INFO_END    8
%define DMC_LOCAL_RANGES_START 16
%define DMC_LOCAL_RANGES_END  24
%define DMC_LOCAL_COUNT       32
%define DMC_LOCAL_INDEX       40
%define DMC_LOCAL_PAGES       48
%define DMC_LOCAL_BYTES       56
%define DMC_LOCAL_HIGHEST     64
%define DMC_LOCAL_PHYS_END    72
%define DMC_LOCAL_VA          80
%define DMC_LOCAL_RANGE_BASE   88
%define DMC_LOCAL_RANGE_VA     96
%define DMC_LOCAL_RANGE_PAGES 104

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
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_builder_entered]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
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

    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_inputs_validated]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    ; The output info is now safe to clear and use for failure diagnostics.
    mov dword [rsp + 152], 1
    mov rdi, rbx
    xor eax, eax
    mov ecx, DIRECT_MAP_INFO_size / 8
    cld
    rep stosq
    mov [rbx + DIRECT_MAP_INFO.ranges_pointer], rbp
    mov [rbx + DIRECT_MAP_INFO.range_capacity], r15d

    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_output_record_safe]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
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

    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_paging_mode_valid]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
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
    mov r11, [rsp + 144]
    push r11
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    sub rsp, 8
    lea rdi, [rel serial_dm_validate_range_index]
    call arch_serial_write
    mov rdi, r11
    call arch_serial_write_hex64
    add rsp, 8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    pop r11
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
    mov r11, [rsp + 144]
    push r11
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    sub rsp, 8
    lea rdi, [rel serial_dm_range_validated]
    call arch_serial_write
    mov rdi, r11
    call arch_serial_write_hex64
    add rsp, 8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    pop r11
    inc qword [rsp + 144]
    jmp .build_validate_range
    inc qword [rsp + 144]
    jmp .build_validate_range

.build_ranges_valid:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_all_ranges_validated]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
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

    ; EAX was clobbered by the highest physical-end load above. Publish the
    ; previously validated input range count, not the low 32 bits of an address.
    mov eax, [rsp + 80]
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

    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_output_ledger_copy_start]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    ; Copy already-validated extents into the output ledger.
    mov qword [rsp + 144], 0
.build_copy_range:
    mov r11, [rsp + 144]
    push r11
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    sub rsp, 8
    lea rdi, [rel serial_dm_copy_range_index]
    call arch_serial_write
    mov rdi, r11
    call arch_serial_write_hex64
    add rsp, 8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    pop r11
    mov rax, [rsp + 144]
    ; range_count is a 32-bit field adjacent to range_capacity. Do not read
    ; both fields as one qword when comparing against the 64-bit loop index.
    mov ecx, [rbx + DIRECT_MAP_INFO.range_count]
    cmp rax, rcx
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
    mov r11, [rsp + 144]
    push r11
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    sub rsp, 8
    lea rdi, [rel serial_dm_range_copied]
    call arch_serial_write
    mov rdi, r11
    call arch_serial_write_hex64
    add rsp, 8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    pop r11
    inc qword [rsp + 144]
    jmp .build_copy_range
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
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    lea rdi, [rel serial_dm_builder_success]
    call arch_serial_write
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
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
    test eax, ~(DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_LA57 | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jnz .address_ledger
    cmp dword [rbx + DIRECT_MAP_INFO.reserved], 0
    jne .address_ledger
    mov eax, [rbx + DIRECT_MAP_INFO.range_count]
    test eax, eax
    jz .address_ledger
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


; Validate the effective cache type of every planned allocator-RAM interval.
; direct_map_plan_build only applies UEFI WB eligibility filters. This second
; pass proves that the current PAT[0] is WB and that the captured MTRR rules
; resolve every byte in every extent to WB. It still does not install PTEs.
;
; ABI: direct_map_validate_cache(RDI=DIRECT_MAP_INFO *, RSI=CACHE_POLICY_INFO *)
; EAX=0 on success. CACHE_WB_VERIFIED is added only after all ranges pass.

direct_map_validate_cache:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200                ; locals and 16-byte alignment for nested calls
    mov dword [rel direct_map_cache_failure_stage], 1
    mov dword [rel direct_map_cache_inner_error], 0
    mov qword [rsp + 160], 0        ; output record is not safe to mutate yet

    mov rbx, rdi                    ; DIRECT_MAP_INFO
    mov r12, rsi                    ; CACHE_POLICY_INFO
    test rbx, rbx
    jz .cache_input
    test rbx, 7
    jnz .cache_input
    test r12, r12
    jz .cache_input
    test r12, 7
    jnz .cache_input
    mov eax, [rbx + DIRECT_MAP_INFO.flags]
    mov ecx, eax
    and ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY)
    cmp ecx, (DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY)
    jne .cache_ledger
    test eax, ~(DIRECT_MAP_FLAG_VALID | DIRECT_MAP_FLAG_PLAN_ONLY | DIRECT_MAP_FLAG_LA57 | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED)
    jnz .cache_ledger
    cmp dword [rbx + DIRECT_MAP_INFO.reserved], 0
    jne .cache_ledger
    mov eax, [r12 + CACHE_POLICY_INFO.flags]
    mov ecx, eax
    and ecx, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    cmp ecx, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    jne .cache_policy
    test eax, ~(CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_FIXED_ENABLED | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_WC_SUPPORTED)
    jnz .cache_policy
    ; The cache snapshot must describe the same physical address width as the
    ; direct-map plan, and all metadata extents must be mutually disjoint.
    mov eax, [r12 + CACHE_POLICY_INFO.physical_address_bits]
    cmp eax, [rbx + DIRECT_MAP_INFO.physical_address_bits]
    jne .cache_policy
    mov [rsp + 112], r12
    mov rax, r12
    add rax, CACHE_POLICY_INFO_size
    jc .cache_overflow
    mov [rsp + 120], rax
    mov r14, [r12 + CACHE_POLICY_INFO.ranges_pointer]
    test r14, r14
    jz .cache_policy
    test r14, 7
    jnz .cache_policy
    mov [rsp + 128], r14
    mov eax, [r12 + CACHE_POLICY_INFO.variable_capacity]
    cmp eax, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .cache_policy
    imul rax, CACHE_MTRR_RANGE_size
    add rax, r14
    jc .cache_overflow
    mov [rsp + 136], rax

    mov eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .cache_ledger
    mov eax, [rbx + DIRECT_MAP_INFO.range_count]
    cmp eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    ja .cache_ledger
    cmp eax, DIRECT_MAP_MAX_RANGES
    ja .cache_ledger
    mov [rsp + DMC_LOCAL_COUNT], rax
    mov r14, [rbx + DIRECT_MAP_INFO.ranges_pointer]
    test r14, r14
    jz .cache_ledger
    test r14, 7
    jnz .cache_ledger
    mov [rsp + DMC_LOCAL_RANGES_START], r14
    mov eax, [rbx + DIRECT_MAP_INFO.range_capacity]
    imul rax, DIRECT_MAP_RANGE_size
    add rax, r14
    jc .cache_overflow
    mov [rsp + DMC_LOCAL_RANGES_END], rax
    mov [rsp + DMC_LOCAL_INFO_START], rbx
    mov rax, rbx
    add rax, DIRECT_MAP_INFO_size
    jc .cache_overflow
    mov [rsp + DMC_LOCAL_INFO_END], rax
    cmp rbx, [rsp + DMC_LOCAL_RANGES_END]
    jae .cache_storage_disjoint
    cmp r14, rax
    jae .cache_storage_disjoint
    jmp .cache_alias
.cache_storage_disjoint:
    DM_CACHE_DISJOINT 0, 8, 112, 120
    DM_CACHE_DISJOINT 0, 8, 128, 136
    DM_CACHE_DISJOINT 16, 24, 112, 120
    DM_CACHE_DISJOINT 16, 24, 128, 136
    mov qword [rsp + 160], 1        ; disjoint writable output record is safe
    mov dword [rel direct_map_cache_failure_stage], 2

    mov qword [rsp + DMC_LOCAL_PAGES], 0
    mov qword [rsp + DMC_LOCAL_BYTES], 0
    mov qword [rsp + DMC_LOCAL_HIGHEST], 0
    mov qword [rsp + DMC_LOCAL_INDEX], 0
.cache_validate_loop:
    mov dword [rel direct_map_cache_failure_stage], 3
    mov rax, [rsp + DMC_LOCAL_INDEX]
    cmp rax, [rsp + DMC_LOCAL_COUNT]
    jae .cache_ranges_done
    mov rdi, rax
    shl rdi, 5
    add rdi, r14
    cmp dword [rdi + DIRECT_MAP_RANGE.flags], DIRECT_MAP_RANGE_FLAG_VALID
    jne .cache_ledger
    cmp dword [rdi + DIRECT_MAP_RANGE.reserved], 0
    jne .cache_ledger
    mov r8, [rdi + DIRECT_MAP_RANGE.physical_base]
    mov r9, [rdi + DIRECT_MAP_RANGE.virtual_base]
    mov r10, [rdi + DIRECT_MAP_RANGE.page_count]
    mov [rsp + DMC_LOCAL_RANGE_BASE], r8
    mov [rsp + DMC_LOCAL_RANGE_VA], r9
    mov [rsp + DMC_LOCAL_RANGE_PAGES], r10
    test r10, r10
    jz .cache_ledger
    test r8, (DIRECT_MAP_PAGE_SIZE - 1)
    jnz .cache_ledger
    mov rax, r10
    shr rax, 52
    test rax, rax
    jnz .cache_overflow
    mov rax, r10
    shl rax, DIRECT_MAP_PAGE_SHIFT
    mov r11, r8
    add r11, rax
    jc .cache_overflow
    mov [rsp + DMC_LOCAL_PHYS_END], r11
    cmp qword [rsp + DMC_LOCAL_INDEX], 0
    je .cache_first_range
    mov rax, [rsp + DMC_LOCAL_HIGHEST]
    cmp r8, rax
    jbe .cache_ledger
.cache_first_range:
    mov [rsp + DMC_LOCAL_HIGHEST], r11
    mov rax, [rbx + DIRECT_MAP_INFO.virtual_base]
    add rax, r8
    jc .cache_overflow
    cmp rax, r9
    jne .cache_ledger
    ; direct_map_plan_address revalidates the complete bounded ledger and
    ; confirms this entire physical interval has exactly one prospective VA.
    mov rdi, rbx
    mov rsi, r8
    mov rdx, [rsp + DMC_LOCAL_PHYS_END]
    sub rdx, r8
    lea rcx, [rsp + DMC_LOCAL_VA]
    mov dword [rel direct_map_cache_failure_stage], 4
    call direct_map_plan_address
    test eax, eax
    jz .cache_plan_address_ok
    mov [rel direct_map_cache_inner_error], eax
    jmp .cache_ledger
.cache_plan_address_ok:
    mov dword [rel direct_map_cache_failure_stage], 5
    mov rax, [rsp + DMC_LOCAL_VA]
    cmp rax, [rsp + DMC_LOCAL_RANGE_VA]
    jne .cache_ledger

    ; The cache verifier segments the interval at every MTRR boundary.
    mov rdi, r12
    mov rsi, [rsp + DMC_LOCAL_RANGE_BASE]
    mov rdx, [rsp + DMC_LOCAL_PHYS_END]
    sub rdx, [rsp + DMC_LOCAL_RANGE_BASE]
    mov dword [rel direct_map_cache_failure_stage], 6
    call cache_policy_range_is_wb
    test eax, eax
    jz .cache_range_wb_ok
    mov [rel direct_map_cache_inner_error], eax
    jmp .cache_policy
.cache_range_wb_ok:
    mov dword [rel direct_map_cache_failure_stage], 7

    mov rax, [rsp + DMC_LOCAL_RANGE_PAGES]
    add [rsp + DMC_LOCAL_PAGES], rax
    jc .cache_overflow
    mov rax, [rsp + DMC_LOCAL_RANGE_PAGES]
    shl rax, DIRECT_MAP_PAGE_SHIFT
    add [rsp + DMC_LOCAL_BYTES], rax
    jc .cache_overflow
    inc qword [rsp + DMC_LOCAL_INDEX]
    jmp .cache_validate_loop

.cache_ranges_done:
    mov dword [rel direct_map_cache_failure_stage], 8
    mov rax, [rsp + DMC_LOCAL_PAGES]
    cmp rax, [rbx + DIRECT_MAP_INFO.total_pages]
    jne .cache_ledger
    mov rax, [rsp + DMC_LOCAL_BYTES]
    cmp rax, [rbx + DIRECT_MAP_INFO.total_bytes]
    jne .cache_ledger
    mov rax, [rsp + DMC_LOCAL_HIGHEST]
    cmp rax, [rbx + DIRECT_MAP_INFO.highest_physical_end]
    jne .cache_ledger
    or dword [rbx + DIRECT_MAP_INFO.flags], DIRECT_MAP_FLAG_CACHE_WB_VERIFIED
    mov dword [rbx + DIRECT_MAP_INFO.last_error], DIRECT_MAP_ERROR_NONE
    xor eax, eax
    jmp .cache_return

.cache_policy:
    mov eax, DIRECT_MAP_ERROR_CACHE_POLICY
    jmp .cache_fail
.cache_alias:
    mov eax, DIRECT_MAP_ERROR_ALIAS
    jmp .cache_fail
.cache_overflow:
    mov eax, DIRECT_MAP_ERROR_OVERFLOW
    jmp .cache_fail
.cache_ledger:
    mov eax, DIRECT_MAP_ERROR_LEDGER
.cache_fail:
    cmp qword [rsp + 160], 1
    jne .cache_return              ; overlapping/untrusted output must not be mutated
    and dword [rbx + DIRECT_MAP_INFO.flags], ~DIRECT_MAP_FLAG_CACHE_WB_VERIFIED
    mov [rbx + DIRECT_MAP_INFO.last_error], eax
    jmp .cache_return
.cache_input:
    mov eax, DIRECT_MAP_ERROR_INPUT
.cache_return:
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

SECTION .bss nobits alloc noexec write align=8
alignb 8
direct_map_cache_failure_stage:
    resd 1
direct_map_cache_inner_error:
    resd 1

SECTION .rdata progbits alloc noexec nowrite align=1
serial_dm_builder_entered:
    db 'Project Assembly: direct-map builder entered', 13, 10, 0
serial_dm_inputs_validated:
    db 'Project Assembly: direct-map fixed inputs validated', 13, 10, 0
serial_dm_output_record_safe:
    db 'Project Assembly: direct-map output record initialized', 13, 10, 0
serial_dm_paging_mode_valid:
    db 'Project Assembly: direct-map paging mode validated', 13, 10, 0
serial_dm_validate_range_index:
    db 'Project Assembly: direct-map validating range index (hex): ', 0
serial_dm_range_validated:
    db 'Project Assembly: direct-map validated range index (hex): ', 0
serial_dm_all_ranges_validated:
    db 'Project Assembly: all direct-map input ranges validated', 13, 10, 0
serial_dm_output_ledger_copy_start:
    db 'Project Assembly: direct-map output ledger copy starting', 13, 10, 0
serial_dm_copy_range_index:
    db 'Project Assembly: direct-map copying range index (hex): ', 0
serial_dm_range_copied:
    db 'Project Assembly: direct-map copied range index (hex): ', 0
serial_dm_builder_success:
    db 'Project Assembly: direct-map builder completed successfully', 13, 10, 0

SECTION .text

; ---------------------------------------------------------------------------
; direct_map_resolve_table (M180 page-table resolver)
;   RDI = physical page-table page (4-KiB aligned)
;   RSI = DIRECT_MAP_RESOLVER_CONTEXT *
; -> RAX = high-half direct-map alias of that page, or 0 on refusal.
;
; Same ABI as paging_resolve_uefi_identity, for walking the kernel root after
; the CR3 handoff. It refuses unless: the context is valid; the install record
; is VALID|BUILT_INACTIVE without FAILED/PARTIAL; the plan record is VALID and
; WB-verified with matching address width; and the live CR3 (PCID bits and bit
; 63 masked) equals the install root, i.e. the direct map is the live
; translation. The page must lie wholly inside exactly one planned range.
; Read-only: no memory writes, no control-register writes.
; ---------------------------------------------------------------------------
direct_map_resolve_table:
    test rdi, 0xFFF
    jnz .dmr_bad
    test rsi, rsi
    jz .dmr_bad
    test rsi, 7
    jnz .dmr_bad
    cmp dword [rsi + DIRECT_MAP_RESOLVER_CONTEXT.flags], DIRECT_MAP_RESOLVER_CONTEXT_VALID
    jne .dmr_bad
    cmp dword [rsi + DIRECT_MAP_RESOLVER_CONTEXT.reserved], 0
    jne .dmr_bad
    mov r8, [rsi + DIRECT_MAP_RESOLVER_CONTEXT.install_info]
    test r8, r8
    jz .dmr_bad
    test r8, 7
    jnz .dmr_bad
    mov eax, [r8 + DIRECT_MAP_INSTALL_INFO.flags]
    test eax, DIRECT_MAP_INSTALL_FLAG_VALID
    jz .dmr_bad
    test eax, DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE
    jz .dmr_bad
    test eax, (DIRECT_MAP_INSTALL_FLAG_FAILED | DIRECT_MAP_INSTALL_FLAG_PARTIAL)
    jnz .dmr_bad
    mov r9, [rsi + DIRECT_MAP_RESOLVER_CONTEXT.plan_info]
    test r9, r9
    jz .dmr_bad
    test r9, 7
    jnz .dmr_bad
    mov eax, [r9 + DIRECT_MAP_INFO.flags]
    test eax, DIRECT_MAP_FLAG_VALID
    jz .dmr_bad
    test eax, DIRECT_MAP_FLAG_CACHE_WB_VERIFIED
    jz .dmr_bad
    mov ecx, [r9 + DIRECT_MAP_INFO.physical_address_bits]
    cmp ecx, 32
    jb .dmr_bad
    cmp ecx, 52
    ja .dmr_bad
    ; The live root must be the root the direct map was installed into.
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov rax, cr3
    and rax, rdx
    cmp rax, [r8 + DIRECT_MAP_INSTALL_INFO.root_physical]
    jne .dmr_bad
    ; The table page must lie below the physical width.
    cmp rdi, rdx
    ja .dmr_bad
    ; Locate the unique planned range containing [PA, PA+4K).
    mov ecx, [r9 + DIRECT_MAP_INFO.range_count]
    cmp ecx, [r9 + DIRECT_MAP_INFO.range_capacity]
    ja .dmr_bad
    cmp ecx, DIRECT_MAP_MAX_RANGES
    ja .dmr_bad
    mov r10, [r9 + DIRECT_MAP_INFO.ranges_pointer]
    test r10, r10
    jz .dmr_bad
    test r10, 7
    jnz .dmr_bad
.dmr_scan:
    test ecx, ecx
    jz .dmr_bad
    mov rax, [r10 + DIRECT_MAP_RANGE.physical_base]
    cmp rdi, rax
    jb .dmr_next
    mov rdx, [r10 + DIRECT_MAP_RANGE.page_count]
    mov r11, rdx
    shr r11, 52
    jnz .dmr_bad
    shl rdx, 12
    add rdx, rax
    jc .dmr_bad
    cmp rdi, rdx
    jae .dmr_next
    ; The resolver ABI promises a complete readable 4-KiB page, not just an
    ; in-range first byte. Reject a page that straddles the planned extent.
    mov r11, rdi
    add r11, 4096
    jc .dmr_bad
    cmp r11, rdx
    ja .dmr_bad
    ; Found: alias = range.virtual_base + (PA - range.physical_base).
    mov rdx, rdi
    sub rdx, rax
    mov rax, [r10 + DIRECT_MAP_RANGE.virtual_base]
    add rax, rdx
    jc .dmr_bad
    test rax, rax
    jz .dmr_bad
    ret
.dmr_next:
    add r10, DIRECT_MAP_RANGE_size
    dec ecx
    jmp .dmr_scan
.dmr_bad:
    xor eax, eax
    ret

