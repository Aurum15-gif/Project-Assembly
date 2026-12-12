; Project Assembly - bounded, read-only FADT metadata parser.
;
; Extracts selected legacy fixed-register metadata and the extended PM timer
; Generic Address Structure. It validates the complete FADT checksum and, when
; present, validates the referenced DSDT SDT signature/length/checksum. The
; FACS pointer is retained as an opaque physical address: FACS is not an SDT.
;
; ABI: fadt_parse(RDI=FADT physical address, RSI=FADT_INFO*,
;                 RDX=UEFI memory map, RCX=map bytes, R8=descriptor size).
; EAX=0 on success, EAX=1 on invalid FADT. The FADT itself was range-checked
; by ACPI discovery; the referenced DSDT is checked here before dereferencing.
; No hardware I/O or writes occur.

BITS 64
DEFAULT REL

%include "include/fadt_info.inc"

GLOBAL fadt_parse
EXTERN uefi_acpi_range_valid

SECTION .text

fadt_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32                     ; preserved UEFI memory-map arguments

    mov [rsp + 0], rdx              ; memory-map pointer
    mov [rsp + 8], rcx              ; memory-map byte length
    mov [rsp + 16], r8              ; descriptor size
    mov r12, rdi                    ; FADT base
    mov r13, rsi                    ; output record
    test r13, r13
    jz .invalid

    ; The output is always deterministic, including on parse failure.
    mov rdi, r13
    xor eax, eax
    mov ecx, FADT_INFO_size / 8
    cld
    rep stosq

    test r12, r12
    jz .invalid
    cmp dword [r12], 0x50434146     ; "FACP"
    jne .invalid

    ; FADT fields through Flags (offset 112, width 4) are required.
    mov r14d, [r12 + 4]
    cmp r14d, 116
    jb .invalid
    cmp r14d, 0x00100000
    ja .invalid
    mov rax, r12
    add rax, r14
    jc .invalid                    ; reject table-end pointer overflow

    ; Verify checksum before consuming any table fields.
    mov rdi, r12
    mov ecx, r14d
    call fadt_checksum
    test al, al
    jnz .invalid

    mov al, [r12 + 8]               ; FADT revision
    mov [r13 + FADT_INFO.revision], al
    mov eax, [r12 + 112]            ; FADT capability flags
    mov [r13 + FADT_INFO.fadt_flags], eax
    test eax, (1 << 20)             ; HW_REDUCED_ACPI
    jz .not_hw_reduced
    bts dword [r13 + FADT_INFO.flags], FADT_FLAG_HW_REDUCED
.not_hw_reduced:

    ; Legacy fixed hardware metadata. These values are only recorded; no I/O
    ; port is accessed and HW-reduced systems must not use these blocks.
    mov ax, [r12 + 46]              ; SCI interrupt
    mov [r13 + FADT_INFO.sci_interrupt], ax
    mov eax, [r12 + 56]             ; PM1a event block
    mov [r13 + FADT_INFO.pm1a_event_block], eax
    mov eax, [r12 + 60]             ; PM1b event block
    mov [r13 + FADT_INFO.pm1b_event_block], eax
    mov eax, [r12 + 64]             ; PM1a control block
    mov [r13 + FADT_INFO.pm1a_control_block], eax
    mov eax, [r12 + 68]             ; PM1b control block
    mov [r13 + FADT_INFO.pm1b_control_block], eax
    mov eax, [r12 + 76]             ; legacy PM timer block
    mov [r13 + FADT_INFO.pm_timer_block], eax
    mov al, [r12 + 88]              ; PM1 event block length
    mov [r13 + FADT_INFO.pm1_event_length], al
    mov al, [r12 + 89]              ; PM1 control block length
    mov [r13 + FADT_INFO.pm1_control_length], al
    mov al, [r12 + 91]              ; PM timer block length
    mov [r13 + FADT_INFO.pm_timer_length], al

    ; FACS uses a distinct format and has no SDT checksum. Keep its address
    ; opaque; prefer the extended 64-bit field when that field is present.
    mov eax, [r12 + 36]             ; FirmwareCtrl (legacy FACS address)
    mov [r13 + FADT_INFO.facs_address], rax
    cmp r14d, 140
    jb .facs_done
    mov rax, [r12 + 132]            ; X_FirmwareCtrl
    test rax, rax
    jz .facs_done
    mov [r13 + FADT_INFO.facs_address], rax
.facs_done:

    ; The DSDT is an SDT. Prefer X_DSDT when it is present and nonzero.
    mov eax, [r12 + 40]             ; legacy DSDT address
    mov r15, rax
    cmp r14d, 148
    jb .dsdt_selected
    mov rax, [r12 + 140]            ; X_DSDT
    test rax, rax
    jz .dsdt_selected
    mov r15, rax
.dsdt_selected:
    mov [r13 + FADT_INFO.dsdt_address], r15
    test r15, r15
    jz .dsdt_done
    mov rdi, r15
    call fadt_validate_dsdt
    test eax, eax
    jz .dsdt_done
    mov [r13 + FADT_INFO.dsdt_length], ecx
    lea rax, [r15 + 36]             ; AML payload starts after the SDT header
    mov [r13 + FADT_INFO.dsdt_aml_address], rax
    sub ecx, 36
    mov [r13 + FADT_INFO.dsdt_aml_length], ecx
    bts dword [r13 + FADT_INFO.flags], FADT_FLAG_DSDT_VALID
.dsdt_done:

    ; Minor FADT version was added at offset 131. X_PM_TMR_BLK is a 12-byte
    ; Generic Address Structure at offset 208, present in tables >= 220 bytes.
    cmp r14d, 132
    jb .minor_done
    mov al, [r12 + 131]
    mov [r13 + FADT_INFO.minor_version], al
.minor_done:
    cmp r14d, 220
    jb .mark_valid
    mov al, [r12 + 208]             ; Address Space ID
    mov [r13 + FADT_INFO.pm_timer_gas_space_id], al
    mov al, [r12 + 209]             ; Register Bit Width
    mov [r13 + FADT_INFO.pm_timer_gas_bit_width], al
    mov al, [r12 + 210]             ; Register Bit Offset
    mov [r13 + FADT_INFO.pm_timer_gas_bit_offset], al
    mov al, [r12 + 211]             ; Access Size
    mov [r13 + FADT_INFO.pm_timer_gas_access_size], al
    mov rax, [r12 + 212]            ; 64-bit register address
    mov [r13 + FADT_INFO.pm_timer_gas_address], rax
    test rax, rax
    jz .mark_valid                    ; zero address means the optional GAS is absent

    ; PM_TMR is a 32-bit register in System I/O or System Memory space.
    ; GAS access size 0 is unspecified; 3 explicitly requests a DWORD access.
    mov al, [r13 + FADT_INFO.pm_timer_gas_space_id]
    cmp al, 0
    je .gas_space_valid
    cmp al, 1
    jne .gas_invalid
.gas_space_valid:
    cmp byte [r13 + FADT_INFO.pm_timer_gas_bit_width], 32
    jne .gas_invalid
    cmp byte [r13 + FADT_INFO.pm_timer_gas_bit_offset], 0
    jne .gas_invalid
    mov al, [r13 + FADT_INFO.pm_timer_gas_access_size]
    test al, al
    jz .gas_valid
    cmp al, 3
    jne .gas_invalid
.gas_valid:
    bts dword [r13 + FADT_INFO.flags], FADT_FLAG_PM_TIMER_GAS
    jmp .mark_valid
.gas_invalid:
    bts dword [r13 + FADT_INFO.flags], FADT_FLAG_PM_TIMER_GAS_INVALID

.mark_valid:
    bts dword [r13 + FADT_INFO.flags], FADT_FLAG_VALID
    xor eax, eax
    jmp .return

.invalid:
    mov eax, 1
.return:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; fadt_validate_dsdt(RDI=DSDT physical pointer) -> EAX=1 if valid SDT and
; ECX=the validated table length. The parent frame supplies the saved map.
fadt_validate_dsdt:
    push rbx
    mov rbx, rdi
    test rbx, rbx
    jz .invalid

    ; Validate the fixed SDT header before reading its signature or length.
    mov rdi, [rsp + 16]             ; parent memory-map pointer
    mov rsi, [rsp + 24]             ; parent map byte length
    mov rdx, [rsp + 32]             ; parent descriptor size
    mov rcx, rbx
    mov r8d, 36
    call uefi_acpi_range_valid
    test eax, eax
    jz .invalid

    cmp dword [rbx], 0x54445344     ; "DSDT"
    jne .invalid
    mov ecx, [rbx + 4]
    cmp ecx, 36
    jb .invalid
    cmp ecx, 0x00100000
    ja .invalid
    mov [rsp + 40], ecx             ; parent local slot +24

    ; Validate the complete DSDT before reading the AML payload/checksum.
    mov rdi, [rsp + 16]
    mov rsi, [rsp + 24]
    mov rdx, [rsp + 32]
    mov rcx, rbx
    mov r8, [rsp + 40]
    call uefi_acpi_range_valid
    test eax, eax
    jz .invalid

    mov rdi, rbx
    mov ecx, [rsp + 40]
    call fadt_checksum
    test al, al
    jnz .invalid
    mov ecx, [rsp + 40]
    mov eax, 1
    pop rbx
    ret
.invalid:
    xor eax, eax
    pop rbx
    ret

; fadt_checksum(RDI=table bytes, ECX=byte count) -> AL=sum modulo 256.
fadt_checksum:
    xor eax, eax
.sum:
    add al, [rdi]
    inc rdi
    dec ecx
    jnz .sum
    ret
