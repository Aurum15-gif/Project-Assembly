; Project Assembly - bounded ACPI AML package-length decoder.
;
; This module implements only the AML PkgLength encoding primitive. It does
; not decode opcodes, walk namespaces, evaluate methods, or execute AML.
;
; ABI: aml_decode_pkg_length(RDI=PkgLength byte, RSI=exclusive AML buffer end)
;   CF=0: EAX=total package length (including encoded length bytes),
;         EDX=encoded field width (1..4), R8=first package content byte,
;         R9=exclusive package end.
;   CF=1: invalid/truncated/out-of-range input; outputs are zero.
;
; Firmware AML is untrusted input. The caller must pass a validated enclosing
; AML byte range. The decoder checks the length-field bytes, minimum encoded
; length, pointer addition overflow, and that the complete package is inside
; the enclosing range. No address is dereferenced before the field is bounded.

BITS 64
DEFAULT REL

GLOBAL aml_decode_pkg_length

SECTION .text

aml_decode_pkg_length:
    ; Deterministic failure outputs. RDI/RSI are preserved as inputs.
    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d

    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp rdi, rsi
    jae .invalid                    ; at least one byte must remain

    ; The upper two bits encode the number of following bytes; total width
    ; is therefore 1..4. Verify the full encoding field before reading it.
    mov r10, rsi
    sub r10, rdi                    ; available bytes in enclosing AML range
    movzx ecx, byte [rdi]
    mov edx, ecx
    shr edx, 6
    inc edx                         ; encoded field width
    cmp r10, rdx
    jb .invalid

    ; A one-byte PkgLength contributes six low bits. Multi-byte encodings
    ; contribute four low bits plus subsequent bytes at shifts 4, 12, 20.
    mov eax, ecx
    cmp edx, 1
    jne .multi_byte
    and eax, 0x3F
    jmp .length_ready

.multi_byte:
    and eax, 0x0F
    mov r8d, 1                      ; next encoded byte index
.decode_more:
    cmp r8d, edx
    jae .length_ready
    movzx r10d, byte [rdi + r8]
    mov ecx, r8d
    dec ecx
    shl ecx, 3
    add ecx, 4
    shl r10, cl
    or eax, r10d
    inc r8d
    jmp .decode_more

.length_ready:
    ; PkgLength includes its own encoded bytes; shorter values are invalid.
    cmp eax, edx
    jb .invalid

    ; Return the first content byte and the checked exclusive package end.
    mov r8, rdi
    add r8, rdx
    jc .invalid
    mov r9, rdi
    add r9, rax
    jc .invalid
    cmp r9, rsi
    ja .invalid

    clc
    ret

.invalid:
    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    stc
    ret
