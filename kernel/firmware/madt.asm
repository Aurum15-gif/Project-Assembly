; Project Assembly - bounded ACPI MADT topology parser.
;
; Parses the fixed MADT header plus variable-length records. It records legacy
; Local APIC processors, x2APIC processors, I/O APICs, interrupt-source
; overrides, and the optional 64-bit Local APIC address override.
;
; ABI: madt_parse(RDI=MADT physical address, RSI=MADT_INFO*), EAX=0 on success.
; This is discovery only: it does not map MMIO, enable an APIC, program an
; I/O APIC, change interrupt routing, or start application processors.

BITS 64
DEFAULT REL

%include "include/madt_info.inc"

GLOBAL madt_parse

SECTION .text

madt_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; MADT base
    mov r14, rsi                    ; output record
    test r14, r14
    jz .invalid

    ; Clear the complete fixed-size output record for deterministic results.
    mov rdi, r14
    xor eax, eax
    mov ecx, MADT_INFO_size / 8
    cld
    rep stosq

    test r12, r12
    jz .invalid
    cmp dword [r12], 0x43495041   ; "APIC"
    jne .invalid

    ; MADT = 36-byte SDT header + 4-byte LAPIC address + 4-byte flags.
    mov eax, [r12 + 4]
    cmp eax, 44
    jb .invalid
    cmp eax, 0x00100000
    ja .invalid
    mov r15d, eax                  ; bounded table length
    mov r13, r12
    add r13, r15
    jc .invalid                    ; reject pointer addition overflow

    ; Verify the complete SDT checksum before trusting any subtable.
    mov rdi, r12
    mov ecx, r15d
    xor edx, edx
.checksum_loop:
    add dl, [rdi]
    inc rdi
    dec ecx
    jnz .checksum_loop
    test dl, dl
    jnz .invalid

    ; Only PCAT_COMPAT (bit 0) is defined in the fixed MADT flags.
    test dword [r12 + 40], 0xFFFFFFFE
    jnz .invalid

    ; Fixed MADT header fields.
    mov eax, [r12 + 36]
    mov [r14 + MADT_INFO.local_apic_address], rax
    test dword [r12 + 40], 1       ; PCAT_COMPAT flag
    jz .header_flags_done
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_PCAT_COMPAT
.header_flags_done:
    lea rbx, [r12 + 44]             ; first variable-length record

.entry_loop:
    cmp rbx, r13
    je .success
    ja .invalid

    ; Every subtable needs at least a type and length byte. Its complete extent
    ; must fit in the already checksum-validated MADT region.
    mov rax, r13
    sub rax, rbx
    cmp rax, 2
    jb .invalid
    movzx eax, byte [rbx + 1]
    cmp eax, 2
    jb .invalid
    mov r10, rbx
    add r10, rax
    jc .invalid
    cmp r10, r13
    ja .invalid

    ; A hard entry-count cap prevents pathological firmware tables from
    ; consuming unbounded time. The partial summary is explicitly marked.
    cmp dword [r14 + MADT_INFO.entry_count], MADT_MAX_ENTRIES
    jae .truncated_success
    inc dword [r14 + MADT_INFO.entry_count]

    movzx eax, byte [rbx]
    cmp eax, 0
    je .local_apic
    cmp eax, 1
    je .io_apic
    cmp eax, 2
    je .interrupt_override
    cmp eax, 3
    je .nmi_source
    cmp eax, 4
    je .local_apic_nmi
    cmp eax, 5
    je .local_apic_override
    cmp eax, 9
    je .local_x2apic
    cmp eax, 10
    je .local_x2apic_nmi
    jmp .ignored_entry

.local_apic:
    cmp byte [rbx + 1], 8
    jb .invalid
    mov edx, [rbx + 4]
    test edx, 0xFFFFFFFC
    jnz .invalid
    mov eax, [r14 + MADT_INFO.processor_count]
    cmp eax, MADT_MAX_PROCESSORS
    jae .processor_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_PROCESSORS_OFFSET + rax]
    movzx edx, byte [rbx + 2]      ; ACPI processor UID
    mov [r8 + 0], edx
    movzx edx, byte [rbx + 3]      ; Local APIC ID
    mov [r8 + 4], edx
    mov edx, [rbx + 4]             ; enabled / online-capable flags
    mov [r8 + 8], edx
    mov dword [r8 + 12], 0         ; MADT record type
    inc dword [r14 + MADT_INFO.processor_count]
    jmp .advance

.local_x2apic:
    cmp byte [rbx + 1], 16
    jb .invalid
    cmp word [rbx + 2], 0
    jne .invalid
    mov edx, [rbx + 8]
    test edx, 0xFFFFFFFC
    jnz .invalid
    mov eax, [r14 + MADT_INFO.processor_count]
    cmp eax, MADT_MAX_PROCESSORS
    jae .processor_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov edx, [rbx + 12]            ; ACPI processor UID
    mov [r8 + 0], edx
    mov edx, [rbx + 4]             ; x2APIC ID
    mov [r8 + 4], edx
    mov edx, [rbx + 8]             ; enabled / online-capable flags
    mov [r8 + 8], edx
    mov dword [r8 + 12], 9         ; MADT record type
    inc dword [r14 + MADT_INFO.processor_count]
    jmp .advance

.processor_capacity:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_TRUNCATED
    jmp .advance

.io_apic:
    cmp byte [rbx + 1], 12
    jb .invalid
    cmp byte [rbx + 3], 0
    jne .invalid
    mov eax, [r14 + MADT_INFO.ioapic_count]
    cmp eax, MADT_MAX_IOAPICS
    jae .ioapic_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_IOAPICS_OFFSET + rax]
    movzx edx, byte [rbx + 2]
    mov [r8 + 0], edx
    mov eax, [rbx + 4]             ; I/O APIC MMIO physical address
    mov [r8 + 4], eax
    mov eax, [rbx + 8]             ; global system interrupt base
    mov [r8 + 8], eax
    mov dword [r8 + 12], 0
    inc dword [r14 + MADT_INFO.ioapic_count]
    jmp .advance

.ioapic_capacity:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_TRUNCATED
    jmp .advance

.interrupt_override:
    cmp byte [rbx + 1], 10
    jb .invalid
    movzx edx, word [rbx + 8]
    call .validate_interrupt_flags
    jc .invalid
    mov eax, [r14 + MADT_INFO.iso_count]
    cmp eax, MADT_MAX_ISO
    jae .iso_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_ISO_OFFSET + rax]
    movzx edx, byte [rbx + 2]      ; bus (normally ISA bus 0)
    mov [r8 + 0], edx
    movzx edx, byte [rbx + 3]      ; source IRQ
    mov [r8 + 4], edx
    mov edx, [rbx + 4]             ; GSI
    mov [r8 + 8], edx
    movzx edx, word [rbx + 8]      ; polarity / trigger flags
    mov [r8 + 12], edx
    inc dword [r14 + MADT_INFO.iso_count]
    jmp .advance

.iso_capacity:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_TRUNCATED
    jmp .advance

; NMI records share a compact 16-byte output layout:
; type, processor UID (or 0xFFFFFFFF), GSI (or 0xFFFFFFFF), flags, LINT#.
; Type 3 describes an NMI source; types 4 and 10 target a processor/LINT pin.
.nmi_source:
    cmp byte [rbx + 1], 8
    jb .invalid
    movzx edx, word [rbx + 2]
    call .validate_interrupt_flags
    jc .invalid
    mov eax, [r14 + MADT_INFO.nmi_count]
    cmp eax, MADT_MAX_NMI
    jae .nmi_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_NMI_OFFSET + rax]
    mov dword [r8 + 0], 3
    mov dword [r8 + 4], 0xFFFFFFFF
    mov edx, [rbx + 4]             ; global system interrupt
    mov [r8 + 8], edx
    movzx edx, word [rbx + 2]      ; polarity / trigger flags
    mov [r8 + 12], dx
    mov byte [r8 + 14], 0xFF       ; no processor LINT pin
    mov byte [r8 + 15], 0
    inc dword [r14 + MADT_INFO.nmi_count]
    jmp .advance

.local_apic_nmi:
    cmp byte [rbx + 1], 6
    jb .invalid
    movzx edx, word [rbx + 3]
    call .validate_interrupt_flags
    jc .invalid
    cmp byte [rbx + 5], 1
    ja .invalid
    mov eax, [r14 + MADT_INFO.nmi_count]
    cmp eax, MADT_MAX_NMI
    jae .nmi_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_NMI_OFFSET + rax]
    mov dword [r8 + 0], 4
    movzx edx, byte [rbx + 2]      ; processor UID; 0xFF means all processors
    cmp edx, 0xFF
    jne .local_apic_nmi_uid_ready
    mov edx, 0xFFFFFFFF           ; normalize broadcast target sentinel
.local_apic_nmi_uid_ready:
    mov [r8 + 4], edx
    mov dword [r8 + 8], 0xFFFFFFFF
    movzx edx, word [rbx + 3]      ; polarity / trigger flags
    mov [r8 + 12], dx
    movzx edx, byte [rbx + 5]      ; LINT input
    mov [r8 + 14], dl
    mov byte [r8 + 15], 0
    inc dword [r14 + MADT_INFO.nmi_count]
    jmp .advance

.local_x2apic_nmi:
    cmp byte [rbx + 1], 12
    jb .invalid
    movzx edx, word [rbx + 2]
    call .validate_interrupt_flags
    jc .invalid
    cmp byte [rbx + 8], 1
    ja .invalid
    cmp word [rbx + 9], 0
    jne .invalid
    cmp byte [rbx + 11], 0
    jne .invalid
    mov eax, [r14 + MADT_INFO.nmi_count]
    cmp eax, MADT_MAX_NMI
    jae .nmi_capacity
    shl eax, 4
    lea r8, [r14 + MADT_INFO_NMI_OFFSET + rax]
    mov dword [r8 + 0], 10
    mov edx, [rbx + 4]             ; 32-bit ACPI processor UID
    mov [r8 + 4], edx
    mov dword [r8 + 8], 0xFFFFFFFF
    movzx edx, word [rbx + 2]      ; polarity / trigger flags
    mov [r8 + 12], dx
    movzx edx, byte [rbx + 8]      ; LINT input
    mov [r8 + 14], dl
    mov byte [r8 + 15], 0
    inc dword [r14 + MADT_INFO.nmi_count]
    jmp .advance

.nmi_capacity:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_TRUNCATED
    jmp .advance

.local_apic_override:
    cmp byte [rbx + 1], 12
    jb .invalid
    cmp word [rbx + 2], 0
    jne .invalid
    mov rax, [rbx + 4]
    test rax, rax
    jz .invalid
    mov [r14 + MADT_INFO.local_apic_address], rax
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_LAPIC_OVERRIDE
    jmp .advance

; Validate the ACPI two-bit polarity and trigger encodings. Input: EDX.
.validate_interrupt_flags:
    mov eax, edx
    test eax, 0xFFFFFFF0
    jnz .bad_interrupt_flags
    and eax, 3
    cmp eax, 2
    je .bad_interrupt_flags
    mov eax, edx
    shr eax, 2
    and eax, 3
    cmp eax, 2
    je .bad_interrupt_flags
    clc
    ret
.bad_interrupt_flags:
    stc
    ret

.ignored_entry:
    inc dword [r14 + MADT_INFO.ignored_count]

.advance:
    mov rbx, r10
    jmp .entry_loop

.truncated_success:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_TRUNCATED
    jmp .mark_valid

.success:
.mark_valid:
    bts dword [r14 + MADT_INFO.flags], MADT_FLAG_VALID
    xor eax, eax
    jmp .exit

.invalid:
    mov eax, 1
.exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
