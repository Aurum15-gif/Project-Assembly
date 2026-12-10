; Project Assembly - bounded ACPI root-table discovery.
;
; This stage validates the RSDP, RSDT/XSDT and each referenced SDT checksum,
; then records pointers to APIC (MADT), MCFG, HPET and FACP (FADT). It does not
; execute AML, parse MADT entries, map MMIO, or initialize any device.
;
; ABI: acpi_discover(RDI=RSDP physical address, RSI=ACPI_INFO*), EAX=0.
; Firmware-provided pointers are dereferenced under the current bootstrap
; identity-mapping assumption. Later paging must replace this with validated
; physical-memory mappings before arbitrary firmware tables are accessed.

BITS 64
DEFAULT REL

%include "include/acpi_info.inc"

GLOBAL acpi_discover

SECTION .text

acpi_discover:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; RSDP
    mov r13, rsi                    ; ACPI_INFO output
    test r13, r13
    jz .return

    ; Deterministic output, including all optional table pointers.
    mov rdi, r13
    xor eax, eax
    mov ecx, ACPI_INFO_size / 8
    cld
    rep stosq

    test r12, r12
    jz .return
    mov [r13 + ACPI_INFO.rsdp_address], r12

    ; RSDP signature is the eight-byte ASCII string "RSD PTR ".
    cmp dword [r12 + 0], 0x20445352
    jne .return
    cmp dword [r12 + 4], 0x20525450
    jne .return

    ; Legacy 20-byte checksum applies to every RSDP revision.
    mov rax, r12
    add rax, 20
    jc .return                    ; reject legacy RSDP end-pointer overflow
    mov rdi, r12
    mov ecx, 20
    call acpi_checksum
    test al, al
    jnz .return

    mov byte [r13 + ACPI_INFO.root_entry_width], 4
    mov eax, [r12 + 16]             ; RSDT address
    mov r14, rax
    xor r15d, r15d                  ; 0 = RSDT
    mov al, [r12 + 15]
    mov [r13 + ACPI_INFO.revision], al
    cmp al, 2
    jb .root_selected

    ; Extended RSDP: bound the declared length before checksumming it.
    mov eax, [r12 + 20]
    cmp eax, 36
    jb .return
    cmp eax, 4096
    ja .return
    mov ecx, eax
    mov rax, r12
    add rax, rcx
    jc .return                    ; reject RSDP end-pointer overflow
    mov rdi, r12
    call acpi_checksum
    test al, al
    jnz .return
    mov r14, [r12 + 24]             ; XSDT address
    mov byte [r13 + ACPI_INFO.root_entry_width], 8
    mov r15d, 1

.root_selected:
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_RSDP_VALID
    test r14, r14
    jz .return
    test r15d, r15d
    jz .root_is_rsdt
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_XSDT

.root_is_rsdt:
    ; Validate root table header, declared length and checksum.
    mov rdi, r14
    call acpi_validate_sdt
    test eax, eax
    jz .return

    ; Require root signature to match the RSDP-selected pointer type.
    test r15d, r15d
    jnz .expect_xsdt
    cmp dword [r14], 0x54445352       ; "RSDT"
    jne .return
    jmp .root_signature_ok
.expect_xsdt:
    cmp dword [r14], 0x54445358       ; "XSDT"
    jne .return
.root_signature_ok:
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_ROOT_VALID
    mov [r13 + ACPI_INFO.root_address], r14
    mov eax, [r14 + 4]
    mov [r13 + ACPI_INFO.root_length], eax

    ; Root payload must consist of complete 32-bit or 64-bit addresses.
    sub eax, 36
    movzx ecx, byte [r13 + ACPI_INFO.root_entry_width]
    xor edx, edx
    div ecx
    test edx, edx
    jnz .return
    cmp eax, ACPI_MAX_ROOT_ENTRIES
    ja .return                      ; keep firmware table traversal bounded
    mov [r13 + ACPI_INFO.root_entry_count], eax
    mov ebx, eax                    ; iteration count
    xor r15d, r15d                  ; entry index

.table_loop:
    cmp r15d, ebx
    jae .done
    mov r14, [r13 + ACPI_INFO.root_address]
    cmp byte [r13 + ACPI_INFO.root_entry_width], 8
    jne .read_rsdt_entry
    mov r10, [r14 + 36 + r15 * 8]
    jmp .entry_read
.read_rsdt_entry:
    mov eax, [r14 + 36 + r15 * 4]
    mov r10, rax
.entry_read:
    inc r15d
    test r10, r10
    jz .table_loop

    ; Invalid optional tables are ignored; a bad child does not invalidate a
    ; structurally sound root table or prevent discovery of later entries.
    mov rdi, r10
    call acpi_validate_sdt
    test eax, eax
    jz .table_loop
    inc dword [r13 + ACPI_INFO.valid_table_count]

    mov eax, [r10]
    cmp eax, 0x43495041             ; "APIC" (MADT)
    jne .check_mcfg
    mov [r13 + ACPI_INFO.madt_address], r10
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_MADT_FOUND
    jmp .table_loop
.check_mcfg:
    cmp eax, 0x4746434D             ; "MCFG"
    jne .check_hpet
    mov [r13 + ACPI_INFO.mcfg_address], r10
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_MCFG_FOUND
    jmp .table_loop
.check_hpet:
    cmp eax, 0x54455048             ; "HPET"
    jne .check_fadt
    mov [r13 + ACPI_INFO.hpet_address], r10
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_HPET_FOUND
    jmp .table_loop
.check_fadt:
    cmp eax, 0x50434146             ; "FACP" (FADT)
    jne .check_ssdt
    mov [r13 + ACPI_INFO.fadt_address], r10
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_FADT_FOUND
    jmp .table_loop
.check_ssdt:
    cmp eax, 0x54445353             ; "SSDT"
    jne .table_loop

    ; Retain a bounded, duplicate-free list of checksum-valid SSDTs. AML is
    ; opaque at this stage; consumers receive only validated table pointers.
    mov ecx, [r13 + ACPI_INFO.ssdt_count]
    lea rdx, [r13 + ACPI_INFO.ssdt_addresses]
    xor eax, eax
.scan_ssdt:
    cmp eax, ecx
    jae .record_ssdt
    cmp [rdx + rax * 8], r10
    je .table_loop                  ; ignore duplicate root references
    inc eax
    jmp .scan_ssdt
.record_ssdt:
    cmp ecx, ACPI_MAX_SSDT
    jae .ssdt_capacity
    mov [rdx + rcx * 8], r10
    inc dword [r13 + ACPI_INFO.ssdt_count]
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_SSDT_FOUND
    jmp .table_loop
.ssdt_capacity:
    mov dword [r13 + ACPI_INFO.ssdt_truncated], 1
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_SSDT_TRUNCATED
    jmp .table_loop

.done:
.return:
    xor eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; acpi_validate_sdt(RDI=SDT pointer) -> EAX=1 when length and checksum valid.
; ACPI SDT header is 36 bytes. 1 MiB is a conservative bootstrap bound.
acpi_validate_sdt:
    test rdi, rdi
    jz .invalid
    mov ecx, [rdi + 4]
    cmp ecx, 36
    jb .invalid
    cmp ecx, 0x00100000
    ja .invalid
    mov rax, rdi
    add rax, rcx
    jc .invalid                    ; reject SDT end-pointer overflow
    xor r8d, r8d
.sum_loop:
    add r8b, [rdi]
    inc rdi
    dec ecx
    jnz .sum_loop
    test r8b, r8b
    jnz .invalid
    mov eax, 1
    ret
.invalid:
    xor eax, eax
    ret

; acpi_checksum(RDI=bytes, ECX=count) -> AL=sum modulo 256.
acpi_checksum:
    xor eax, eax
.sum:
    add al, [rdi]
    inc rdi
    dec ecx
    jnz .sum
    ret
