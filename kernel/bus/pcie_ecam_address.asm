; Project Assembly - checked PCIe ECAM physical-address calculation.
;
; ABI: pcie_ecam_calculate_address(
;          RDI=validated MCFG_INFO*, ESI=segment, EDX=bus,
;          ECX=device, R8D=function, R9D=dword-aligned register offset)
;      -> RAX=physical configuration-space address, or zero on failure.
;
; This routine performs arithmetic only. It does not map, dereference, or
; access the returned physical address. A future ECAM backend must establish
; a suitable UC mapping and verify the CPU physical-address width first.

BITS 64
DEFAULT REL

%include "include/mcfg_info.inc"

GLOBAL pcie_ecam_calculate_address

SECTION .text

pcie_ecam_calculate_address:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi                    ; validated MCFG inventory
    mov r12d, esi                   ; PCI segment group
    mov r13d, edx                   ; bus
    mov r14d, ecx                   ; device
    mov r15d, r8d                   ; function
    mov ebp, r9d                    ; register offset

    ; Zero is the failure sentinel; valid ECAM bases are nonzero.
    xor eax, eax
    test rbx, rbx
    jz .return
    test rbx, 7                     ; fixed inventory is an aligned ABI record
    jnz .return
    mov rax, rbx
    add rax, MCFG_INFO_size         ; reject a wrapping fixed-record extent
    jc .return

    ; Address calculation requires a complete MCFG inventory. A partial or
    ; truncated list cannot establish which aperture owns this BDF.
    cmp dword [rbx + MCFG_INFO.flags], ((1 << MCFG_FLAG_TABLE_VALID) | (1 << MCFG_FLAG_HAS_ALLOCATIONS))
    jne .return

    cmp dword [rbx + MCFG_INFO.entry_count], 1
    jb .return
    cmp dword [rbx + MCFG_INFO.entry_count], MCFG_MAX_ALLOCATIONS
    ja .return
    mov eax, [rbx + MCFG_INFO.entry_count]
    cmp eax, [rbx + MCFG_INFO.source_count]
    jne .return
    cmp dword [rbx + MCFG_INFO.rejected_count], 0
    jne .return

    cmp r12d, 0xFFFF
    ja .return
    cmp r13d, 0xFF
    ja .return
    cmp r14d, 31
    ja .return
    cmp r15d, 7
    ja .return
    cmp ebp, 4092
    ja .return
    test ebp, 3                     ; dword accesses must be naturally aligned
    jnz .return

    xor r10d, r10d                  ; allocation index
.find_allocation:
    cmp r10d, [rbx + MCFG_INFO.entry_count]
    jae .return

    mov eax, r10d
    shl rax, 4
    lea rdi, [rbx + MCFG_INFO_ALLOCATIONS_OFFSET + rax]
    movzx esi, word [rdi + MCFG_ALLOCATION.segment_group]
    cmp esi, r12d
    jne .next_allocation

    movzx esi, byte [rdi + MCFG_ALLOCATION.start_bus]
    cmp r13d, esi
    jb .next_allocation
    movzx edx, byte [rdi + MCFG_ALLOCATION.end_bus]
    cmp r13d, edx
    ja .next_allocation

    ; Recheck the selected record's essential arithmetic invariants before
    ; using it, so a damaged summary cannot produce a wrapped address.
    mov r11, [rdi + MCFG_ALLOCATION.base_address]
    test r11, r11
    jz .return
    test r11, 0xFFFFF
    jnz .return
    cmp esi, edx
    ja .return
    cmp dword [rdi + MCFG_ALLOCATION.reserved], 0
    jne .return

    ; Exclusive end of this accepted ECAM window. Carry means corrupt input.
    mov ecx, edx
    sub ecx, esi
    inc ecx
    shl rcx, 20
    mov rdx, r11
    add rdx, rcx
    jc .return

    ; ECAM formula:
    ; base + (bus-start)<<20 + device<<15 + function<<12 + register.
    mov eax, r13d
    sub eax, esi
    shl rax, 20
    mov rcx, r14
    shl rcx, 15
    add rax, rcx
    jc .return
    mov rcx, r15
    shl rcx, 12
    add rax, rcx
    jc .return
    add rax, rbp
    jc .return
    add rax, r11
    jc .return
    cmp rax, rdx
    jae .return
    jmp .done

.next_allocation:
    inc r10d
    jmp .find_allocation

.return:
    xor eax, eax
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
