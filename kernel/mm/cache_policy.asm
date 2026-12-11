; Project Assembly - read-only PAT/MTRR capture and effective-WB range checks.
;
; cache_policy_capture(RDI=CPU_INFO *, RSI=PAGING_INFO *, RDX=output,
;                      RCX=CACHE_MTRR_RANGE storage, R8D=capacity)
;   EAX=0 on success, CACHE_POLICY_ERROR_* otherwise.
;
; cache_policy_range_is_wb(RDI=CACHE_POLICY_INFO *, RSI=physical base,
;                           RDX=byte length)
;   EAX=0 only when the *entire* interval has effective MTRR WB and PAT[0]=WB.
;
; This module is strictly read-only with respect to architectural cache state.
; It executes RDMSR only for advertised PAT/MTRR support. It never executes
; WRMSR, changes CRs, changes page tables, or performs TLB operations.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/paging.inc"
%include "include/cache_policy.inc"

SECTION .text
GLOBAL cache_policy_capture
GLOBAL cache_policy_range_is_wb

%macro CACHE_CHECK_DISJOINT 4
    mov rax, [rsp + %1]
    cmp rax, [rsp + %4]
    jae %%disjoint
    mov rax, [rsp + %3]
    cmp rax, [rsp + %2]
    jae %%disjoint
    jmp .capture_input
%%disjoint:
%endmacro

; ---------------------------------------------------------------------------
; Capture PAT, MTRR_CAP, MTRR_DEF_TYPE, fixed MTRRs, and bounded variable MTRRs.
; Variable records are normalized to [base,end), type, and VALID.
; ---------------------------------------------------------------------------
%define CAP_CPU_START       0
%define CAP_CPU_END         8
%define CAP_PAGING_START   16
%define CAP_PAGING_END     24
%define CAP_INFO_START     32
%define CAP_INFO_END       40
%define CAP_RANGES_START   48
%define CAP_RANGES_END     56
%define CAP_PHYS_MASK      64
%define CAP_PHYS_LIMIT     72
%define CAP_MTRR_CAP       80
%define CAP_DEF_TYPE       88
%define CAP_PAT            96
%define CAP_INDEX         104
%define CAP_BASE_RAW      112
%define CAP_MASK_RAW      120
%define CAP_INFO_SAFE     128
%define CAP_CR0            136

cache_policy_capture:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 144

    mov r12, rdi                    ; CPU_INFO
    mov r13, rsi                    ; PAGING_INFO
    mov rbx, rdx                    ; CACHE_POLICY_INFO output
    mov rbp, rcx                    ; variable-range storage
    mov r15d, r8d                   ; range capacity
    mov qword [rsp + CAP_INFO_SAFE], 0

    test r12, r12
    jz .capture_input
    test r12, 7
    jnz .capture_input
    test r13, r13
    jz .capture_input
    test r13, 7
    jnz .capture_input
    test rbx, rbx
    jz .capture_input
    test rbx, 7
    jnz .capture_input
    test rbp, rbp
    jz .capture_input
    test rbp, 7
    jnz .capture_input
    test r15d, r15d
    jz .capture_capacity
    cmp r15d, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .capture_capacity

    mov [rsp + CAP_CPU_START], r12
    mov rax, r12
    add rax, CPU_INFO_size
    jc .capture_overflow
    mov [rsp + CAP_CPU_END], rax
    mov [rsp + CAP_PAGING_START], r13
    mov rax, r13
    add rax, PAGING_INFO_size
    jc .capture_overflow
    mov [rsp + CAP_PAGING_END], rax
    mov [rsp + CAP_INFO_START], rbx
    mov rax, rbx
    add rax, CACHE_POLICY_INFO_size
    jc .capture_overflow
    mov [rsp + CAP_INFO_END], rax
    mov [rsp + CAP_RANGES_START], rbp
    mov rax, r15
    imul rax, CACHE_MTRR_RANGE_size
    add rax, rbp
    jc .capture_overflow
    mov [rsp + CAP_RANGES_END], rax

    ; Fixed records and output arrays must not alias any other record.
    CACHE_CHECK_DISJOINT CAP_CPU_START, CAP_CPU_END, CAP_PAGING_START, CAP_PAGING_END
    CACHE_CHECK_DISJOINT CAP_CPU_START, CAP_CPU_END, CAP_INFO_START, CAP_INFO_END
    CACHE_CHECK_DISJOINT CAP_CPU_START, CAP_CPU_END, CAP_RANGES_START, CAP_RANGES_END
    CACHE_CHECK_DISJOINT CAP_PAGING_START, CAP_PAGING_END, CAP_INFO_START, CAP_INFO_END
    CACHE_CHECK_DISJOINT CAP_PAGING_START, CAP_PAGING_END, CAP_RANGES_START, CAP_RANGES_END
    CACHE_CHECK_DISJOINT CAP_INFO_START, CAP_INFO_END, CAP_RANGES_START, CAP_RANGES_END

    ; CPU and captured active paging metadata must agree on MAXPHYADDR.
    test qword [r12 + CPU_INFO.features], (1 << CPU_FEAT_MSR)
    jz .capture_cpu
    test qword [r12 + CPU_INFO.features], (1 << CPU_FEAT_MTRR)
    jz .capture_cpu
    test qword [r12 + CPU_INFO.features], (1 << CPU_FEAT_PAT)
    jz .capture_cpu
    test dword [r13 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .capture_paging
    movzx r14d, byte [r12 + CPU_INFO.physical_address_bits]
    cmp r14d, 32
    jb .capture_cpu
    cmp r14d, 52
    ja .capture_cpu
    cmp r14d, [r13 + PAGING_INFO.physical_address_bits]
    jne .capture_paging
    ; PAT/MTRR WB proofs are only meaningful with paging active and normal
    ; caching enabled. Intel defines CD=1 as UC; NW must also be clear.
    mov rax, cr0
    mov [rsp + CAP_CR0], rax
    mov rdx, [r13 + PAGING_INFO.cr0]
    mov rcx, ((1 << 31) | (1 << 30) | (1 << 29))
    and rax, rcx
    and rdx, rcx
    cmp rax, rdx
    jne .capture_paging
    test rax, (1 << 31)          ; CR0.PG
    jz .capture_paging
    test rax, ((1 << 29) | (1 << 30)) ; CR0.CD | CR0.NW
    jnz .capture_paging

    ; Clear output and caller storage only after every pointer extent is safe.
    mov rdi, rbx
    xor eax, eax
    mov ecx, CACHE_POLICY_INFO_size / 8
    cld
    rep stosq
    mov [rbx + CACHE_POLICY_INFO.ranges_pointer], rbp
    mov [rbx + CACHE_POLICY_INFO.variable_capacity], r15d
    mov [rbx + CACHE_POLICY_INFO.physical_address_bits], r14d
    mov rax, [rsp + CAP_CR0]
    mov [rbx + CACHE_POLICY_INFO.cr0_snapshot], rax
    mov dword [rsp + CAP_INFO_SAFE], 1
    mov rdi, rbp
    mov ecx, r15d
    imul rcx, CACHE_MTRR_RANGE_size / 8
    xor eax, eax
    cld
    rep stosq

    ; Construct MAXPHYADDR masks.
    mov ecx, r14d
    mov rax, 1
    shl rax, cl
    mov [rsp + CAP_PHYS_LIMIT], rax
    dec rax
    and rax, -4096
    mov [rsp + CAP_PHYS_MASK], rax

    ; IA32_PAT must be implemented and PAT entry zero must be WB. All eight
    ; entries must contain a defined architectural memory type.
    mov ecx, 0x277
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsp + CAP_PAT], rax
    mov [rbx + CACHE_POLICY_INFO.pat_msr], rax
    mov r10, rax
    xor r11d, r11d
.capture_pat_loop:
    mov ecx, r11d
    shl ecx, 3
    mov rdx, r10
    shr rdx, cl
    and edx, 0xFF
    cmp edx, CACHE_TYPE_UC
    je .capture_pat_type_ok
    cmp edx, CACHE_TYPE_WC
    je .capture_pat_type_ok
    cmp edx, CACHE_TYPE_WT
    je .capture_pat_type_ok
    cmp edx, CACHE_TYPE_WP
    je .capture_pat_type_ok
    cmp edx, CACHE_TYPE_WB
    je .capture_pat_type_ok
    cmp edx, CACHE_TYPE_UC_MINUS
    jne .capture_pat_error
.capture_pat_type_ok:
    inc r11d
    cmp r11d, 8
    jb .capture_pat_loop
    mov eax, [rsp + CAP_PAT]
    and eax, 7
    cmp eax, CACHE_TYPE_WB
    jne .capture_pat_error

    ; IA32_MTRR_CAP (0xFE).
    mov ecx, 0xFE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsp + CAP_MTRR_CAP], rax
    mov [rbx + CACHE_POLICY_INFO.mtrr_cap], rax
    mov ecx, eax
    and ecx, 0xFF               ; variable MTRR count
    cmp ecx, r15d
    ja .capture_capacity
    mov [rbx + CACHE_POLICY_INFO.variable_count], ecx
    test rax, (1 << 10)
    jz .capture_no_wc
    or dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
.capture_no_wc:

    ; IA32_MTRR_DEF_TYPE (0x2FF). MTRRs must already be enabled; this code
    ; deliberately refuses to enable or repair an inconsistent cache setup.
    mov ecx, 0x2FF
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsp + CAP_DEF_TYPE], rax
    mov [rbx + CACHE_POLICY_INFO.mtrr_def_type], rax
    mov rcx, rax
    and rcx, ~0xCFF
    test rcx, rcx
    jnz .capture_mtrr_error
    test rax, (1 << 11)
    jz .capture_mtrr_error
    mov eax, [rsp + CAP_DEF_TYPE]
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    je .capture_default_ok
    cmp eax, CACHE_TYPE_WC
    je .capture_default_wc
    cmp eax, CACHE_TYPE_WT
    je .capture_default_ok
    cmp eax, CACHE_TYPE_WP
    je .capture_default_ok
    cmp eax, CACHE_TYPE_WB
    jne .capture_mtrr_error
.capture_default_ok:
    or dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_MTRR_ENABLED
    mov rax, [rsp + CAP_DEF_TYPE]
    test rax, (1 << 10)
    jz .capture_fixed_done
    test qword [rsp + CAP_MTRR_CAP], (1 << 8)
    jz .capture_mtrr_error
    or dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED

    ; Fixed MTRRs: 0x250, 0x258, 0x259, and 0x268..0x26F.
    xor r11d, r11d
.capture_fixed_loop:
    mov ecx, r11d
    test ecx, ecx
    jnz .capture_fixed_not_first
    mov ecx, 0x250
    jmp .capture_fixed_read
.capture_fixed_not_first:
    cmp ecx, 1
    jb .capture_fixed_first_block
    cmp ecx, 2
    ja .capture_fixed_variable_block
.capture_fixed_first_block:
    add ecx, 0x257              ; index 1=>0x258, 2=>0x259
    jmp .capture_fixed_read
.capture_fixed_variable_block:
    sub ecx, 3
    add ecx, 0x268              ; index 3..10=>0x268..0x26F
.capture_fixed_read:
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rbx + CACHE_POLICY_INFO.fixed_mtrrs + r11 * 8], rax
    mov r10, rax
    xor r9d, r9d
.capture_fixed_type_loop:
    mov ecx, r9d
    shl ecx, 3
    mov rdx, r10
    shr rdx, cl
    and edx, 0xFF
    cmp edx, CACHE_TYPE_UC
    je .capture_fixed_type_ok
    cmp edx, CACHE_TYPE_WC
    je .capture_fixed_wc
    cmp edx, CACHE_TYPE_WT
    je .capture_fixed_type_ok
    cmp edx, CACHE_TYPE_WP
    je .capture_fixed_type_ok
    cmp edx, CACHE_TYPE_WB
    jne .capture_mtrr_error
.capture_fixed_type_ok:
    inc r9d
    cmp r9d, 8
    jb .capture_fixed_type_loop
    inc r11d
    cmp r11d, 11
    jb .capture_fixed_loop
.capture_fixed_done:

    ; Variable MTRRs: validate mask contiguity and base alignment, then store
    ; normalized [base,end) extents. Invalid (V=0) slots remain zero/ignored.
    mov dword [rsp + CAP_INDEX], 0
.capture_variable_loop:
    mov r11d, [rsp + CAP_INDEX]
    cmp r11d, [rbx + CACHE_POLICY_INFO.variable_count]
    jae .capture_success
    mov ecx, r11d
    shl ecx, 1
    add ecx, 0x200
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsp + CAP_BASE_RAW], rax
    inc ecx
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsp + CAP_MASK_RAW], rax

    bt qword [rsp + CAP_MASK_RAW], 11
    jnc .capture_variable_next

    ; Only MAXPHYADDR and V may be set in the mask; only MAXPHYADDR and the
    ; low memory-type byte may be set in the base.
    mov rax, [rsp + CAP_MASK_RAW]
    mov rcx, [rsp + CAP_PHYS_MASK]
    or rcx, (1 << 11)
    not rcx
    test rax, rcx
    jnz .capture_mtrr_error
    mov rax, [rsp + CAP_BASE_RAW]
    mov rcx, [rsp + CAP_PHYS_MASK]
    or rcx, 0xFF
    not rcx
    test rax, rcx
    jnz .capture_mtrr_error

    mov eax, [rsp + CAP_BASE_RAW]
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    je .capture_variable_type_ok
    cmp eax, CACHE_TYPE_WC
    je .capture_variable_wc
    cmp eax, CACHE_TYPE_WT
    je .capture_variable_type_ok
    cmp eax, CACHE_TYPE_WP
    je .capture_variable_type_ok
    cmp eax, CACHE_TYPE_WB
    jne .capture_mtrr_error
.capture_variable_type_ok:
    ; Size = (~mask_address & phys_mask) + 4 KiB. It must be a power of two,
    ; and the encoded mask must equal the canonical contiguous high-bit mask.
    mov rax, [rsp + CAP_MASK_RAW]
    and rax, [rsp + CAP_PHYS_MASK]
    not rax
    and rax, [rsp + CAP_PHYS_MASK]
    add rax, 0x1000
    jc .capture_mtrr_error
    test rax, rax
    jz .capture_mtrr_error
    mov rcx, rax
    dec rcx
    test rax, rcx
    jnz .capture_mtrr_error
    not rcx
    and rcx, [rsp + CAP_PHYS_MASK]
    mov rdx, [rsp + CAP_MASK_RAW]
    and rdx, [rsp + CAP_PHYS_MASK]
    cmp rcx, rdx
    jne .capture_mtrr_error

    mov r8, [rsp + CAP_BASE_RAW]
    and r8, [rsp + CAP_PHYS_MASK]
    mov rcx, rax
    dec rcx
    test r8, rcx
    jnz .capture_mtrr_error
    mov rdx, r8
    add rdx, rax
    jc .capture_mtrr_error
    cmp rdx, [rsp + CAP_PHYS_LIMIT]
    ja .capture_mtrr_error

    mov eax, [rsp + CAP_INDEX]
    imul rax, CACHE_MTRR_RANGE_size
    add rax, rbp
    mov [rax + CACHE_MTRR_RANGE.base], r8
    mov [rax + CACHE_MTRR_RANGE.end], rdx
    mov ecx, [rsp + CAP_BASE_RAW]
    and ecx, 0xFF
    mov [rax + CACHE_MTRR_RANGE.memory_type], ecx
    mov dword [rax + CACHE_MTRR_RANGE.flags], CACHE_MTRR_RANGE_VALID
.capture_variable_next:
    inc dword [rsp + CAP_INDEX]
    jmp .capture_variable_loop

.capture_success:
    mov dword [rbx + CACHE_POLICY_INFO.flags], (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    test qword [rsp + CAP_DEF_TYPE], (1 << 10)
    jz .capture_success_no_fixed
    or dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
.capture_success_no_fixed:
    test qword [rsp + CAP_MTRR_CAP], (1 << 10)
    jz .capture_success_no_wc
    or dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
.capture_success_no_wc:
    mov dword [rbx + CACHE_POLICY_INFO.last_error], CACHE_POLICY_ERROR_NONE
    xor eax, eax
    jmp .capture_return

.capture_default_wc:
    test qword [rsp + CAP_MTRR_CAP], (1 << 10)
    jz .capture_mtrr_error
    jmp .capture_default_ok
.capture_fixed_wc:
    test qword [rsp + CAP_MTRR_CAP], (1 << 10)
    jz .capture_mtrr_error
    jmp .capture_fixed_type_ok
.capture_variable_wc:
    test qword [rsp + CAP_MTRR_CAP], (1 << 10)
    jz .capture_mtrr_error
    jmp .capture_variable_type_ok
.capture_pat_error:
    mov eax, CACHE_POLICY_ERROR_PAT
    jmp .capture_fail
.capture_cpu:
    mov eax, CACHE_POLICY_ERROR_CPU
    jmp .capture_fail
.capture_paging:
    mov eax, CACHE_POLICY_ERROR_PAGING
    jmp .capture_fail
.capture_capacity:
    mov eax, CACHE_POLICY_ERROR_CAPACITY
    jmp .capture_fail
.capture_overflow:
    mov eax, CACHE_POLICY_ERROR_OVERFLOW
    jmp .capture_fail
.capture_mtrr_error:
    mov eax, CACHE_POLICY_ERROR_MTRR
    jmp .capture_fail
.capture_input:
    mov eax, CACHE_POLICY_ERROR_INPUT
.capture_fail:
    cmp dword [rsp + CAP_INFO_SAFE], 1
    jne .capture_return
    mov [rbx + CACHE_POLICY_INFO.last_error], eax
    mov dword [rbx + CACHE_POLICY_INFO.flags], 0
.capture_return:
    add rsp, 144
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Return the effective MTRR type for the segment containing RSI. The segment
; ends at the next fixed or variable MTRR boundary. EAX=type, or 0xFFFFFFFF
; for undefined overlaps / malformed policy.
; RDI=policy, RSI=physical address, RDX=output next boundary.
; ---------------------------------------------------------------------------
cache_policy_type_at_segment:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword [rsp + 0], 0xFFFFFFFFFFFFFFFF ; next boundary
    mov dword [rsp + 8], 0                 ; match count
    mov eax, [r12 + CACHE_POLICY_INFO.mtrr_def_type]
    and eax, 0xFF
    mov r15d, eax

    ; Fixed MTRRs override variable/default MTRRs below 1 MiB when enabled.
    test dword [r12 + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
    jz .type_variable
    cmp r13, 0x100000
    jae .type_variable
    cmp r13, 0x80000
    jae .type_fixed_512
    xor r10d, r10d
    mov rax, r13
    shr rax, 16
    mov r11d, eax
    shl r11d, 16
    inc rax
    shl rax, 16
    mov [rsp + 0], rax
    jmp .type_fixed_extract
.type_fixed_512:
    cmp r13, 0xA0000
    jae .type_fixed_640
    mov r10d, 1
    mov rax, r13
    sub rax, 0x80000
    mov r11, rax
    shr rax, 14
    mov r11d, eax
    inc rax
    shl rax, 14
    add rax, 0x80000
    mov [rsp + 0], rax
    jmp .type_fixed_extract
.type_fixed_640:
    cmp r13, 0xC0000
    jae .type_fixed_768
    mov r10d, 2
    mov rax, r13
    sub rax, 0xA0000
    shr rax, 14
    mov r11d, eax
    inc rax
    shl rax, 14
    add rax, 0xA0000
    mov [rsp + 0], rax
    jmp .type_fixed_extract
.type_fixed_768:
    mov rax, r13
    sub rax, 0xC0000
    mov r10, rax
    shr rax, 15
    add rax, 3
    mov r10d, eax
    mov rax, r13
    sub rax, 0xC0000
    shr rax, 12
    and eax, 7
    mov r11d, eax
    mov rax, r13
    and rax, -4096
    add rax, 4096
    mov [rsp + 0], rax
.type_fixed_extract:
    mov rax, [r12 + CACHE_POLICY_INFO.fixed_mtrrs + r10 * 8]
    mov ecx, r11d
    shl ecx, 3
    shr rax, cl
    and eax, 0xFF
    mov rdx, [rsp + 0]
    mov [r14], rdx
    jmp .type_return

.type_variable:
    mov r8d, 0                    ; index
    mov r9d, 0                    ; match count
.type_variable_loop:
    cmp r8d, [r12 + CACHE_POLICY_INFO.variable_count]
    jae .type_variable_done
    mov rax, r8
    imul rax, CACHE_MTRR_RANGE_size
    add rax, [r12 + CACHE_POLICY_INFO.ranges_pointer]
    cmp dword [rax + CACHE_MTRR_RANGE.flags], CACHE_MTRR_RANGE_VALID
    jne .type_variable_next
    mov rbx, [rax + CACHE_MTRR_RANGE.base]
    mov r10, [rax + CACHE_MTRR_RANGE.end]
    mov ecx, [rax + CACHE_MTRR_RANGE.memory_type]
    cmp r13, rbx
    jb .type_before_range
    cmp r13, r10
    jae .type_variable_next

    ; Address is in this range. Resolve architecturally defined overlaps.
    test r9d, r9d
    jz .type_first_match
    cmp r15d, ecx
    je .type_same_match
    cmp r15d, CACHE_TYPE_UC
    je .type_uc_match
    cmp ecx, CACHE_TYPE_UC
    je .type_uc_match
    cmp r15d, CACHE_TYPE_WB
    jne .type_overlap_check_reverse
    cmp ecx, CACHE_TYPE_WT
    jne .type_undefined
    mov r15d, CACHE_TYPE_WT
    jmp .type_same_match
.type_overlap_check_reverse:
    cmp r15d, CACHE_TYPE_WT
    jne .type_undefined
    cmp ecx, CACHE_TYPE_WB
    jne .type_undefined
    mov r15d, CACHE_TYPE_WT
    jmp .type_same_match
.type_uc_match:
    mov r15d, CACHE_TYPE_UC
.type_same_match:
    inc r9d
    jmp .type_update_end
.type_first_match:
    mov r15d, ecx
    mov r9d, 1
.type_update_end:
    cmp r10, [rsp + 0]
    jae .type_variable_next
    mov [rsp + 0], r10
    jmp .type_variable_next
.type_before_range:
    cmp rbx, [rsp + 0]
    jae .type_variable_next
    mov [rsp + 0], rbx
.type_variable_next:
    inc r8d
    jmp .type_variable_loop
.type_variable_done:
    mov rdx, [rsp + 0]
    mov [r14], rdx
    mov eax, r15d
    jmp .type_return
.type_undefined:
    mov eax, 0xFFFFFFFF
.type_return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Verify that every sub-interval in [RSI, RSI+RDX) has effective WB memory type
; under the captured MTRRs and that PAT index 0 is WB.
; ---------------------------------------------------------------------------
%define WB_LOCAL_END       0
%define WB_LOCAL_CURSOR    8
%define WB_LOCAL_NEXT     16
%define WB_LOCAL_PHYS_LIM 24

cache_policy_range_is_wb:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                 ; keep RSP 16-byte aligned before helper calls
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx

    test rbx, rbx
    jz .wb_input
    test rbx, 7
    jnz .wb_input
    test r13, r13
    jz .wb_input
    test r12, 0xFFF
    jnz .wb_input
    test r13, 0xFFF
    jnz .wb_input
    mov eax, [rbx + CACHE_POLICY_INFO.flags]
    and eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    cmp eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    jne .wb_flags_error
    test dword [rbx + CACHE_POLICY_INFO.flags], ~(CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_FIXED_ENABLED | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_WC_SUPPORTED)
    jnz .wb_ledger
    cmp dword [rbx + CACHE_POLICY_INFO.reserved0], 0
    jne .wb_ledger
    ; The snapshot must still match live CR0's paging/cache mode.
    mov rax, [rbx + CACHE_POLICY_INFO.cr0_snapshot]
    mov rcx, ((1 << 31) | (1 << 30) | (1 << 29))
    and rax, rcx
    mov rdx, cr0
    and rdx, rcx
    cmp rax, rdx
    jne .wb_ledger
    test rdx, (1 << 31)         ; paging must be active
    jz .wb_ledger
    test rdx, ((1 << 29) | (1 << 30)) ; CD and NW must be clear
    jnz .wb_ledger
    mov eax, [rbx + CACHE_POLICY_INFO.physical_address_bits]
    cmp eax, 32
    jb .wb_ledger
    cmp eax, 52
    ja .wb_ledger
    mov ecx, eax
    mov rax, 1
    shl rax, cl
    mov [rsp + WB_LOCAL_PHYS_LIM], rax
    mov rax, [rbx + CACHE_POLICY_INFO.pat_msr]
    mov r10, rax
    xor r11d, r11d
.wb_pat_validate_loop:
    mov ecx, r11d
    shl ecx, 3
    mov rdx, r10
    shr rdx, cl
    and edx, 0xFF
    cmp edx, CACHE_TYPE_UC
    je .wb_pat_type_ok
    cmp edx, CACHE_TYPE_WC
    je .wb_pat_wc
    cmp edx, CACHE_TYPE_WT
    je .wb_pat_type_ok
    cmp edx, CACHE_TYPE_WP
    je .wb_pat_type_ok
    cmp edx, CACHE_TYPE_WB
    je .wb_pat_type_ok
    cmp edx, CACHE_TYPE_UC_MINUS
    jne .wb_ledger
.wb_pat_type_ok:
    inc r11d
    cmp r11d, 8
    jb .wb_pat_validate_loop
    mov eax, [rbx + CACHE_POLICY_INFO.pat_msr]
    and eax, 0xFF
    cmp eax, CACHE_TYPE_WB
    jne .wb_not_wb

    ; Re-read IA32_PAT at commit time. PAT[0] must still be WB, and the full
    ; snapshot must match so no concurrent PAT change can alter other indices.
    mov ecx, 0x277
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [rbx + CACHE_POLICY_INFO.pat_msr]
    jne .wb_ledger

    ; Validate the raw default-type and capability snapshot as well as flags.
    mov rax, [rbx + CACHE_POLICY_INFO.mtrr_def_type]
    mov rcx, rax
    and rcx, ~0xCFF
    test rcx, rcx
    jnz .wb_ledger
    test rax, (1 << 11)
    jz .wb_ledger
    bt rax, 10
    setc cl
    movzx ecx, cl
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
    setnz dl
    movzx edx, dl
    cmp ecx, edx
    jne .wb_ledger
    mov rax, [rbx + CACHE_POLICY_INFO.mtrr_cap]
    mov ecx, eax
    and ecx, 0xFF
    cmp ecx, [rbx + CACHE_POLICY_INFO.variable_count]
    jne .wb_ledger
    bt rax, 8
    setc cl
    movzx ecx, cl
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
    setnz dl
    movzx edx, dl
    cmp ecx, edx
    jne .wb_ledger
    bt rax, 10
    setc cl
    movzx ecx, cl
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
    setnz dl
    movzx edx, dl
    cmp ecx, edx
    jne .wb_ledger
    mov eax, [rbx + CACHE_POLICY_INFO.mtrr_def_type]
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    je .wb_default_type_ok
    cmp eax, CACHE_TYPE_WC
    je .wb_default_wc
    cmp eax, CACHE_TYPE_WT
    je .wb_default_type_ok
    cmp eax, CACHE_TYPE_WP
    je .wb_default_type_ok
    cmp eax, CACHE_TYPE_WB
    jne .wb_ledger
.wb_default_type_ok:
    mov eax, [rbx + CACHE_POLICY_INFO.variable_count]
    cmp eax, [rbx + CACHE_POLICY_INFO.variable_capacity]
    ja .wb_ledger
    cmp eax, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .wb_ledger
    mov r14, [rbx + CACHE_POLICY_INFO.ranges_pointer]
    test r14, r14
    jz .wb_ledger
    test r14, 7
    jnz .wb_ledger
    mov eax, [rbx + CACHE_POLICY_INFO.variable_capacity]
    imul rax, CACHE_MTRR_RANGE_size
    add rax, r14
    jc .wb_ledger
    mov [rsp + 0], r14
    mov [rsp + 8], rax
    mov rdx, rbx
    mov rax, rbx
    add rax, CACHE_POLICY_INFO_size
    jc .wb_ledger
    cmp rdx, [rsp + 8]
    jae .wb_storage_disjoint
    cmp r14, rax
    jae .wb_storage_disjoint
    jmp .wb_ledger
.wb_storage_disjoint:

    ; If fixed MTRRs are enabled, revalidate all 88 captured type bytes.
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
    jz .wb_fixed_valid
    xor r15d, r15d
.wb_fixed_validate_reg:
    cmp r15d, 11
    jae .wb_fixed_valid
    mov rax, [rbx + CACHE_POLICY_INFO.fixed_mtrrs + r15 * 8]
    xor r11d, r11d
.wb_fixed_validate_byte:
    mov ecx, r11d
    shl ecx, 3
    mov rdx, rax
    shr rdx, cl
    and edx, 0xFF
    cmp edx, CACHE_TYPE_UC
    je .wb_fixed_byte_ok
    cmp edx, CACHE_TYPE_WC
    je .wb_fixed_byte_wc
    cmp edx, CACHE_TYPE_WT
    je .wb_fixed_byte_ok
    cmp edx, CACHE_TYPE_WP
    je .wb_fixed_byte_ok
    cmp edx, CACHE_TYPE_WB
    jne .wb_ledger
.wb_fixed_byte_ok:
    inc r11d
    cmp r11d, 8
    jb .wb_fixed_validate_byte
    inc r15d
    jmp .wb_fixed_validate_reg
.wb_fixed_byte_wc:
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
    jz .wb_ledger
    jmp .wb_fixed_byte_ok
.wb_fixed_valid:

    ; Validate every normalized variable range before evaluating overlaps.
    xor r15d, r15d
.wb_validate_loop:
    cmp r15d, [rbx + CACHE_POLICY_INFO.variable_count]
    jae .wb_ranges_valid
    mov rax, r15
    imul rax, CACHE_MTRR_RANGE_size
    add rax, r14
    mov ecx, [rax + CACHE_MTRR_RANGE.flags]
    cmp ecx, 0
    je .wb_validate_next
    cmp ecx, CACHE_MTRR_RANGE_VALID
    jne .wb_ledger
    mov rdx, [rax + CACHE_MTRR_RANGE.base]
    mov r8, [rax + CACHE_MTRR_RANGE.end]
    test rdx, 0xFFF
    jnz .wb_ledger
    cmp r8, rdx
    jbe .wb_ledger
    cmp r8, [rsp + WB_LOCAL_PHYS_LIM]
    ja .wb_ledger
    mov rcx, r8
    sub rcx, rdx
    mov r9, rcx
    dec r9
    test rcx, r9
    jnz .wb_ledger
    mov r9, rcx
    dec r9
    test rdx, r9
    jnz .wb_ledger
    mov ecx, [rax + CACHE_MTRR_RANGE.memory_type]
    cmp ecx, CACHE_TYPE_UC
    je .wb_type_ok
    cmp ecx, CACHE_TYPE_WC
    je .wb_validate_wc
    cmp ecx, CACHE_TYPE_WT
    je .wb_type_ok
    cmp ecx, CACHE_TYPE_WP
    je .wb_type_ok
    cmp ecx, CACHE_TYPE_WB
    jne .wb_ledger
.wb_type_ok:
    jmp .wb_validate_next
.wb_validate_wc:
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
    jz .wb_ledger
.wb_validate_next:
    inc r15d
    jmp .wb_validate_loop

.wb_ranges_valid:
    mov rax, r12
    add rax, r13
    jc .wb_overflow
    cmp rax, [rsp + WB_LOCAL_PHYS_LIM]
    ja .wb_overflow
    mov [rsp + WB_LOCAL_END], rax
    mov [rsp + WB_LOCAL_CURSOR], r12
.wb_segment_loop:
    mov rsi, [rsp + WB_LOCAL_CURSOR]
    lea rdx, [rsp + WB_LOCAL_NEXT]
    mov rdi, rbx
    call cache_policy_type_at_segment
    cmp eax, CACHE_TYPE_WB
    jne .wb_not_wb
    mov rax, [rsp + WB_LOCAL_NEXT]
    cmp rax, [rsp + WB_LOCAL_CURSOR]
    jbe .wb_ledger
    cmp rax, [rsp + WB_LOCAL_END]
    jbe .wb_advance
    mov rax, [rsp + WB_LOCAL_END]
.wb_advance:
    mov [rsp + WB_LOCAL_CURSOR], rax
    cmp rax, [rsp + WB_LOCAL_END]
    jb .wb_segment_loop
    xor eax, eax
    jmp .wb_return

.wb_pat_wc:
    ; PAT has its own WC encoding; MTRR_CAP.WC is unrelated to PAT entries.
    jmp .wb_pat_type_ok
.wb_default_wc:
    test dword [rbx + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_WC_SUPPORTED
    jz .wb_ledger
    jmp .wb_default_type_ok
.wb_not_wb:
    mov eax, CACHE_POLICY_ERROR_NOT_WB
    jmp .wb_return
.wb_flags_error:
    mov eax, CACHE_POLICY_ERROR_MTRR
    jmp .wb_return
.wb_ledger:
    mov eax, CACHE_POLICY_ERROR_LEDGER
    jmp .wb_return
.wb_overflow:
    mov eax, CACHE_POLICY_ERROR_OVERFLOW
    jmp .wb_return
.wb_input:
    mov eax, CACHE_POLICY_ERROR_INPUT
.wb_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Prove that a complete page-aligned physical interval selects PAT index 3,
; and that PAT[3] is UC in the captured, still-current cache-policy snapshot.
; For 4-KiB PTEs and 2-MiB PDEs, PWT=1 and PCD=1 with PAT=0 select index 3.
; An architectural UC PAT type overrides supported MTRR types for the
; effective type. This proof assumes MTRRs remain unchanged since capture.
;
; cache_policy_range_is_uc(RDI=CACHE_POLICY_INFO *, RSI=physical base,
;                           RDX=byte length) -> EAX=0 on proof, else error.
; This is a read-only proof. It neither installs PTEs nor accesses the range.
; ---------------------------------------------------------------------------

GLOBAL cache_policy_range_is_uc
cache_policy_range_is_uc:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx

    test rbx, rbx
    jz .uc_input
    test rbx, 7
    jnz .uc_input
    test r13, r13
    jz .uc_input
    test r12, 0xFFF
    jnz .uc_input
    test r13, 0xFFF
    jnz .uc_input

    mov eax, [rbx + CACHE_POLICY_INFO.flags]
    and eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    cmp eax, (CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB)
    jne .uc_flags
    test dword [rbx + CACHE_POLICY_INFO.flags], ~(CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_FIXED_ENABLED | CACHE_POLICY_FLAG_PAT0_WB | CACHE_POLICY_FLAG_WC_SUPPORTED)
    jnz .uc_ledger
    cmp dword [rbx + CACHE_POLICY_INFO.reserved0], 0
    jne .uc_ledger

    ; The capture is valid only while the relevant live CR0 mode is unchanged.
    mov rax, [rbx + CACHE_POLICY_INFO.cr0_snapshot]
    mov rcx, ((1 << 31) | (1 << 30) | (1 << 29))
    and rax, rcx
    mov rdx, cr0
    and rdx, rcx
    cmp rax, rdx
    jne .uc_ledger
    test rdx, (1 << 31)
    jz .uc_ledger
    test rdx, ((1 << 29) | (1 << 30))
    jnz .uc_ledger

    ; Validate an exclusive, non-wrapping end at or below MAXPHYADDR.
    mov eax, [rbx + CACHE_POLICY_INFO.physical_address_bits]
    cmp eax, 32
    jb .uc_ledger
    cmp eax, 52
    ja .uc_ledger
    mov ecx, eax
    mov r15, 1
    shl r15, cl
    mov r14, r12
    add r14, r13
    jc .uc_overflow
    cmp r12, r15
    jae .uc_overflow
    cmp r14, r15
    ja .uc_overflow

    ; Re-read IA32_PAT so a later PAT write cannot leave a stale UC proof.
    ; PAT byte 3 occupies bits 24..31; only the selected entry must be UC.
    mov ecx, 0x277
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [rbx + CACHE_POLICY_INFO.pat_msr]
    jne .uc_ledger
    mov edx, eax
    and edx, 0xFF
    cmp edx, CACHE_TYPE_WB
    jne .uc_ledger               ; PAT0_WB flag must match the captured MSR
    shr rax, 24
    and eax, 0xFF
    cmp eax, CACHE_TYPE_UC
    jne .uc_not_uc

    xor eax, eax
    jmp .uc_return
.uc_input:
    mov eax, CACHE_POLICY_ERROR_INPUT
    jmp .uc_return
.uc_flags:
    mov eax, CACHE_POLICY_ERROR_MTRR
    jmp .uc_return
.uc_ledger:
    mov eax, CACHE_POLICY_ERROR_LEDGER
    jmp .uc_return
.uc_overflow:
    mov eax, CACHE_POLICY_ERROR_OVERFLOW
    jmp .uc_return
.uc_not_uc:
    mov eax, CACHE_POLICY_ERROR_NOT_UC
.uc_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
