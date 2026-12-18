; Project Assembly - bounded ACPI root-table discovery.
;
; This stage validates the RSDP, RSDT/XSDT and each referenced SDT checksum,
; then records pointers to APIC (MADT), MCFG, HPET and FACP (FADT). It does not
; execute AML, parse MADT entries, map MMIO, or initialize any device.
;
; ABI: acpi_discover(RDI=RSDP, RSI=ACPI_INFO*, RDX=memory map,
;                    RCX=map bytes, R8=descriptor size), EAX=0.
; RSDP/root/child SDTs must each fit inside one ACPI Reclaim or ACPI NVS
; descriptor before any bytes beyond the validated range are dereferenced.
; This validates physical ownership, not the active virtual mapping.

BITS 64
DEFAULT REL

%include "include/acpi_info.inc"

GLOBAL acpi_discover
EXTERN uefi_acpi_range_valid

SECTION .text

acpi_discover:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32                     ; preserved UEFI memory-map arguments

    mov [rsp + 0], rdx              ; memory-map pointer
    mov [rsp + 8], rcx              ; memory-map byte length
    mov [rsp + 16], r8              ; descriptor size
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

    ; Validate the legacy RSDP bytes against the firmware map before reading
    ; its signature or checksum fields.
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    mov rdx, [rsp + 16]
    mov rcx, r12
    mov r8d, 20
    call uefi_acpi_range_valid
    test eax, eax
    jnz .rsdp_range_ok
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_RSDP_RANGE_REJECTED
    jmp .return
.rsdp_range_ok:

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

    ; Prove the complete fixed extended-RSDP prefix is in ACPI memory before
    ; reading the length field at offset 20.
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    mov rdx, [rsp + 16]
    mov rcx, r12
    mov r8d, 36
    call uefi_acpi_range_valid
    test eax, eax
    jnz .rsdp_extended_prefix_ok
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_RSDP_RANGE_REJECTED
    jmp .return
.rsdp_extended_prefix_ok:

    ; Extended RSDP: bound the declared length before checksumming it.
    mov eax, [r12 + 20]
    cmp eax, 36
    jb .return
    cmp eax, 4096
    ja .return
    mov ecx, eax
    mov rdi, [rsp + 0]
    mov rsi, [rsp + 8]
    mov rdx, [rsp + 16]
    mov rcx, r12
    mov r8d, eax
    call uefi_acpi_range_valid
    test eax, eax
    jnz .rsdp_full_range_ok
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_RSDP_RANGE_REJECTED
    jmp .return
.rsdp_full_range_ok:
    mov ecx, [r12 + 20]
    mov rdi, r12
    call acpi_checksum
    test al, al
    jnz .return
    ; Prefer XSDT when firmware supplies one. A zero XSDT pointer means
    ; use the legacy RSDT address retained from the common RSDP prefix.
    mov r14, [r12 + 24]             ; XSDT address
    test r14, r14
    jz .extended_rsdt_fallback
    mov byte [r13 + ACPI_INFO.root_entry_width], 8
    mov r15d, 1
    jmp .root_selected

.extended_rsdt_fallback:
    mov eax, [r12 + 16]             ; fall back to RSDT when XSDT is absent
    mov r14, rax
    mov byte [r13 + ACPI_INFO.root_entry_width], 4
    xor r15d, r15d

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
    jnz .root_sdt_valid
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_TABLE_REJECTED
    jmp .return
.root_sdt_valid:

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
    jnz .child_sdt_valid
    bts dword [r13 + ACPI_INFO.flags], ACPI_FLAG_TABLE_REJECTED
    jmp .table_loop
.child_sdt_valid:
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
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; acpi_validate_sdt(RDI=SDT pointer) -> EAX=1 when the complete SDT range is
; contained in one ACPI descriptor and its checksum is valid. The caller's
; saved memory-map arguments are used to check the header before reading it.
acpi_validate_sdt:
    push rbx
    push r10                        ; callers keep child-table address in R10
    sub rsp, 8                      ; maintain 16-byte call alignment
    mov rbx, rdi                    ; retain table pointer across helper calls
    test rbx, rbx
    jz .invalid

    ; First establish that the fixed 36-byte SDT header is safe to read.
    mov rdi, [rsp + 32]             ; caller's memory-map pointer
    mov rsi, [rsp + 40]             ; caller's map byte length
    mov rdx, [rsp + 48]             ; caller's descriptor size
    mov rcx, rbx
    mov r8d, 36
    call uefi_acpi_range_valid
    test eax, eax
    jz .invalid

    mov ecx, [rbx + 4]
    cmp ecx, 36
    jb .invalid
    cmp ecx, 0x00100000
    ja .invalid
    mov [rsp + 56], ecx             ; parent local slot +24

    ; Validate the entire declared SDT before checksumming any payload bytes.
    mov rdi, [rsp + 32]
    mov rsi, [rsp + 40]
    mov rdx, [rsp + 48]
    mov rcx, rbx
    mov r8, [rsp + 56]
    call uefi_acpi_range_valid
    test eax, eax
    jz .invalid

    mov rdi, rbx
    mov ecx, [rsp + 56]
    call acpi_checksum
    test al, al
    jnz .invalid
    mov eax, 1
    add rsp, 8
    pop r10
    pop rbx
    ret
.invalid:
    xor eax, eax
    add rsp, 8
    pop r10
    pop rbx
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
