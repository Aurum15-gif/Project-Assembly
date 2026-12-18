; Project Assembly - read-only UC mapping-policy preflight for an MCFG window.
;
; ABI (System V AMD64):
;   RDI = validated MCFG_INFO *
;   RSI = CPU_INFO * from cpu_detect
;   RDX = CACHE_POLICY_INFO * from cache_policy_capture
;   ECX = zero-based MCFG allocation index
;   EAX = 1 only when the entire allocation fits MAXPHYADDR and PAT index 3
;         is proven UC by the current cache-policy snapshot; otherwise zero.
;
; This routine does not install a mapping, walk or change page tables, reserve
; a resource, dereference ECAM, or access PCI configuration space. A future
; mapping transaction still requires resource-ownership validation and an
; independently verified resulting page-table mapping.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/mcfg_info.inc"
%include "include/cache_policy.inc"

EXTERN pcie_ecam_validate_physical_address
EXTERN cache_policy_range_is_uc

GLOBAL pcie_ecam_validate_uc_aperture

SECTION .text

pcie_ecam_validate_uc_aperture:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                    ; align the stack before nested calls

    mov rbx, rdi                  ; MCFG_INFO
    mov r12, rsi                  ; CPU_INFO
    mov r13, rdx                  ; CACHE_POLICY_INFO
    mov r14d, ecx                 ; allocation index

    test rbx, rbx
    jz .invalid
    test rbx, 7
    jnz .invalid
    mov rax, rbx
    add rax, MCFG_INFO_size
    jc .invalid
    test r12, r12
    jz .invalid
    test r12, 7
    jnz .invalid
    mov rax, r12
    add rax, CPU_INFO_size         ; reject a wrapping CPU_INFO extent before dereference
    jc .invalid
    test r13, r13
    jz .invalid
    test r13, 7
    jnz .invalid
    mov rax, r13
    add rax, CACHE_POLICY_INFO_size ; reject a wrapping cache-policy extent before dereference
    jc .invalid

    ; Validate the bounded MCFG inventory envelope and required flags.
    mov eax, [rbx + MCFG_INFO.flags]
    test eax, (1 << MCFG_FLAG_TABLE_VALID)
    jz .invalid
    test eax, (1 << MCFG_FLAG_HAS_ALLOCATIONS)
    jz .invalid
    test eax, (1 << MCFG_FLAG_MALFORMED)
    jnz .invalid
    test eax, ~((1 << MCFG_FLAG_TABLE_VALID) | (1 << MCFG_FLAG_PARTIAL) | (1 << MCFG_FLAG_TRUNCATED) | (1 << MCFG_FLAG_HAS_ALLOCATIONS) | (1 << MCFG_FLAG_MALFORMED))
    jnz .invalid
    mov eax, [rbx + MCFG_INFO.entry_count]
    test eax, eax
    jz .invalid
    cmp eax, MCFG_MAX_ALLOCATIONS
    ja .invalid
    cmp r14d, eax
    jae .invalid

    ; Each accepted MCFG record is exactly 16 bytes in the fixed-size ledger.
    mov eax, r14d
    shl rax, 4
    lea rbp, [rbx + MCFG_INFO.allocations + rax]
    mov r15, [rbp + MCFG_ALLOCATION.base_address]
    test r15, r15
    jz .invalid
    test r15, 0xFFFFF
    jnz .invalid
    movzx eax, byte [rbp + MCFG_ALLOCATION.start_bus]
    movzx ecx, byte [rbp + MCFG_ALLOCATION.end_bus]
    cmp eax, ecx
    ja .invalid
    cmp dword [rbp + MCFG_ALLOCATION.reserved], 0
    jne .invalid

    ; Compute the full half-open ECAM window: one MiB per inclusive bus.
    sub ecx, eax
    inc ecx
    shl rcx, 20
    mov [rsp], rcx                ; full aperture byte length
    mov rax, r15
    add rax, rcx
    jc .invalid
    dec rax
    mov r14, rax                  ; last byte, for inclusive MAXPHYADDR check

    ; CPU_INFO and cache-policy capture must describe the same physical width.
    movzx ecx, byte [r12 + CPU_INFO.physical_address_bits]
    cmp ecx, [r13 + CACHE_POLICY_INFO.physical_address_bits]
    jne .invalid

    ; Both ends must be representable by the CPU's extended CPUID width.
    mov rdi, r12
    mov rsi, r15
    call pcie_ecam_validate_physical_address
    cmp eax, 1
    jne .invalid
    mov rdi, r12
    mov rsi, r14
    call pcie_ecam_validate_physical_address
    cmp eax, 1
    jne .invalid

    ; The mapper's supported UC selector is PWT=1 | PCD=1, PAT bit zero:
    ; this selects IA32_PAT entry 3 for both 4-KiB and 2-MiB leaves.
    mov rdi, r13
    mov rsi, r15
    mov rdx, [rsp]
    call cache_policy_range_is_uc
    test eax, eax
    jnz .invalid

    mov eax, 1
    jmp .return
.invalid:
    xor eax, eax
.return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
