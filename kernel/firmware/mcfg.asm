; Project Assembly - bounded ACPI MCFG / PCIe ECAM aperture inventory.
;
; Validates the MCFG table envelope/checksum, then inventories non-overlapping
; ECAM regions. Invalid individual allocation records are rejected while
; later records continue to be inspected. This is metadata-only: no ECAM
; address is mapped or dereferenced and no PCI configuration is changed.
;
; ABI: mcfg_parse(RDI=MCFG physical address, RSI=MCFG_INFO*), EAX=0 on success.
; The caller supplies a table already range-checked against ACPI memory by
; acpi_discover. The parser repeats signature/length/checksum validation.

BITS 64
DEFAULT REL

%include "include/mcfg_info.inc"

GLOBAL mcfg_parse

SECTION .text

mcfg_parse:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; MCFG table
    mov r13, rsi                    ; output summary
    test r13, r13
    jz .invalid_no_output

    ; Deterministic output even when the source table is malformed.
    mov rdi, r13
    xor eax, eax
    mov ecx, MCFG_INFO_size / 8
    cld
    rep stosq

    test r12, r12
    jz .invalid
    cmp dword [r12], 0x4746434D     ; "MCFG"
    jne .invalid

    ; Header plus 8 reserved bytes is the 44-byte fixed MCFG prefix.
    mov r15d, [r12 + 4]
    cmp r15d, 44
    jb .invalid
    cmp r15d, 0x00100000
    ja .invalid
    mov rax, r12
    add rax, r15
    jc .invalid                    ; reject end-pointer overflow
    cmp qword [r12 + 36], 0
    jne .invalid                    ; fixed MCFG reserved field must be zero

    ; The complete table checksum must be valid before reading allocations.
    mov rdi, r12
    mov ecx, r15d
    xor eax, eax
.checksum_loop:
    add al, [rdi]
    inc rdi
    dec ecx
    jnz .checksum_loop
    test al, al
    jnz .invalid

    ; Allocation records are fixed 16-byte structures after byte 44.
    mov eax, r15d
    sub eax, 44
    test eax, MCFG_ALLOCATION_SIZE - 1
    jnz .invalid
    shr eax, 4
    mov [r13 + MCFG_INFO.source_count], eax
    mov r15d, eax                   ; remaining source entries
    lea r14, [r12 + 44]             ; current allocation
    mov dword [r13 + MCFG_INFO.flags], (1 << MCFG_FLAG_TABLE_VALID)
    xor ebx, ebx                    ; accepted entry count

.entry_loop:
    test r15d, r15d
    jz .success

    ; ACPI MCFG allocation fields: base, segment, start/end bus, reserved.
    mov r8, [r14 + MCFG_ALLOCATION.base_address]
    test r8, r8
    jz .reject_entry
    test r8, 0xFFFFF
    jnz .reject_entry               ; ECAM base is 1 MiB aligned

    movzx r10d, word [r14 + MCFG_ALLOCATION.segment_group]
    movzx r11d, byte [r14 + MCFG_ALLOCATION.start_bus]
    movzx ebp, byte [r14 + MCFG_ALLOCATION.end_bus]
    cmp r11d, ebp
    ja .reject_entry
    cmp dword [r14 + MCFG_ALLOCATION.reserved], 0
    jne .reject_entry

    ; A bus consumes one MiB of ECAM space. Reject a wrapping end address.
    mov eax, ebp
    sub eax, r11d
    inc eax
    shl rax, 20
    mov r9, r8
    add r9, rax
    jc .reject_entry

    ; Existing accepted windows must not overlap physically, regardless of
    ; segment. Within one segment, their bus-number intervals must also be
    ; disjoint even when firmware assigns separate physical apertures.
    xor ecx, ecx
.overlap_loop:
    cmp ecx, ebx
    jae .store_entry
    mov eax, ecx
    shl rax, 4
    lea rdi, [r13 + MCFG_INFO_ALLOCATIONS_OFFSET + rax]

    mov rax, [rdi + MCFG_ALLOCATION.base_address]
    cmp r9, rax
    jbe .next_existing              ; candidate ends before old window
    movzx edx, byte [rdi + MCFG_ALLOCATION.end_bus]
    movzx esi, byte [rdi + MCFG_ALLOCATION.start_bus]
    sub edx, esi
    inc edx
    shl rdx, 20
    add rdx, rax                    ; old end is safe from accepted record
    cmp r8, rdx
    jb .reject_entry                ; physical ECAM windows overlap

    movzx eax, word [rdi + MCFG_ALLOCATION.segment_group]
    cmp eax, r10d
    jne .next_existing
    movzx eax, byte [rdi + MCFG_ALLOCATION.end_bus]
    cmp r11d, eax
    ja .next_existing               ; candidate starts after old bus range
    movzx eax, byte [rdi + MCFG_ALLOCATION.start_bus]
    cmp eax, ebp
    ja .next_existing               ; old bus range ends before candidate
    jmp .reject_entry               ; same-segment bus numbers overlap

.next_existing:
    inc ecx
    jmp .overlap_loop

.store_entry:
    cmp ebx, MCFG_MAX_ALLOCATIONS
    jae .truncate_entry
    mov eax, ebx
    shl rax, 4
    lea rdi, [r13 + MCFG_INFO_ALLOCATIONS_OFFSET + rax]
    mov [rdi + MCFG_ALLOCATION.base_address], r8
    mov [rdi + MCFG_ALLOCATION.segment_group], r10w
    mov [rdi + MCFG_ALLOCATION.start_bus], r11b
    mov [rdi + MCFG_ALLOCATION.end_bus], bpl
    mov dword [rdi + MCFG_ALLOCATION.reserved], 0
    inc ebx
    mov [r13 + MCFG_INFO.entry_count], ebx
    bts dword [r13 + MCFG_INFO.flags], MCFG_FLAG_HAS_ALLOCATIONS
    jmp .next_entry

.truncate_entry:
    bts dword [r13 + MCFG_INFO.flags], MCFG_FLAG_TRUNCATED
    bts dword [r13 + MCFG_INFO.flags], MCFG_FLAG_PARTIAL
    jmp .next_entry

.reject_entry:
    inc dword [r13 + MCFG_INFO.rejected_count]
    bts dword [r13 + MCFG_INFO.flags], MCFG_FLAG_PARTIAL

.next_entry:
    add r14, MCFG_ALLOCATION_SIZE
    dec r15d
    jmp .entry_loop

.success:
    xor eax, eax
    jmp .return

.invalid:
    mov dword [r13 + MCFG_INFO.flags], (1 << MCFG_FLAG_MALFORMED)
.invalid_no_output:
    mov eax, 1
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
