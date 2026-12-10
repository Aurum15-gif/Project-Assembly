; Project Assembly - bounded ACPI AML parsing primitives.
;
; This module does not evaluate AML, resolve names, invoke methods, or perform
; hardware I/O. Firmware AML is untrusted input and is treated as read-only.

BITS 64
DEFAULT REL

%include "include/aml_info.inc"

GLOBAL aml_decode_pkg_length
GLOBAL aml_parse_namestring
GLOBAL aml_walk_package_terms

SECTION .text

; aml_decode_pkg_length(RDI=PkgLength byte, RSI=exclusive AML buffer end)
;   CF=0: EAX=total package length including encoded bytes, EDX=encoded width,
;         R8=first package content byte, R9=exclusive package end.
;   CF=1: invalid/truncated/out-of-range input; outputs are zero.
; Caller supplies an already validated and mapped enclosing byte range.

aml_decode_pkg_length:
    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d

    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp rdi, rsi
    jae .invalid

    mov r10, rsi
    sub r10, rdi
    movzx ecx, byte [rdi]
    mov edx, ecx
    shr edx, 6
    inc edx
    cmp r10, rdx
    jb .invalid

    mov eax, ecx
    cmp edx, 1
    jne .multi_byte
    and eax, 0x3F
    jmp .length_ready

.multi_byte:
    test ecx, 0x30                  ; reserved PkgLength lead bits must be zero
    jnz .invalid
    and eax, 0x0F
    mov r8d, 1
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
    cmp eax, edx
    jb .invalid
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


; aml_parse_namestring(RDI=start, RSI=exclusive end)
;   CF=0: RAX=first byte after a valid AML NameString.
;   CF=1: malformed/truncated NameString.
; Supports root/parent prefixes, NullName, NameSeg, DualNamePrefix and
; MultiNamePrefix. It validates NameSeg characters and all byte ranges.

aml_parse_namestring:
    mov r8, rdi
    test r8, r8
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp r8, rsi
    jae .invalid

    movzx eax, byte [r8]
    cmp al, 0x5C                    ; RootChar
    je .root_prefix
    cmp al, 0x5E                    ; ParentPrefixChar
    jne .name_form
.parent_prefixes:
    cmp r8, rsi
    jae .invalid
    cmp byte [r8], 0x5E
    jne .name_form
    inc r8
    jmp .parent_prefixes
.root_prefix:
    inc r8

.name_form:
    cmp r8, rsi
    jae .invalid
    movzx eax, byte [r8]
    test al, al                     ; NullName
    jz .null_name
    cmp al, 0x2E                    ; DualNamePrefix
    je .dual_name
    cmp al, 0x2F                    ; MultiNamePrefix
    je .multi_name
    mov r9d, 1                      ; single NameSeg
    jmp .segments

.dual_name:
    inc r8
    mov r9d, 2
    jmp .segments

.multi_name:
    inc r8
    cmp r8, rsi
    jae .invalid
    movzx r9d, byte [r8]
    test r9d, r9d
    jz .invalid
    inc r8
    jmp .segments

.segments:
    ; Each NameSeg is exactly four bytes. The first byte must be a letter or
    ; underscore; the remaining three may also contain decimal digits.
.segment_loop:
    mov rcx, rsi
    sub rcx, r8
    cmp rcx, 4
    jb .invalid

    movzx eax, byte [r8]
    cmp al, '_'
    je .lead_valid
    cmp al, 'A'
    jb .lead_lower
    cmp al, 'Z'
    jbe .lead_valid
.lead_lower:
    cmp al, 'a'
    jb .invalid
    cmp al, 'z'
    ja .invalid
.lead_valid:
    movzx eax, byte [r8 + 1]
    call .validate_name_char
    jc .invalid
    movzx eax, byte [r8 + 2]
    call .validate_name_char
    jc .invalid
    movzx eax, byte [r8 + 3]
    call .validate_name_char
    jc .invalid

    add r8, 4
    dec r9d
    jnz .segment_loop
    mov rax, r8
    clc
    ret

.null_name:
    inc r8
    mov rax, r8
    clc
    ret

.validate_name_char:
    cmp al, '_'
    je .char_valid
    cmp al, '0'
    jb .char_upper
    cmp al, '9'
    jbe .char_valid
.char_upper:
    cmp al, 'A'
    jb .char_lower
    cmp al, 'Z'
    jbe .char_valid
.char_lower:
    cmp al, 'a'
    jb .char_invalid
    cmp al, 'z'
    ja .char_invalid
.char_valid:
    clc
    ret
.char_invalid:
    stc
    ret

.invalid:
    xor eax, eax
    stc
    ret


; aml_walk_package_terms(RDI=TermList start, RSI=exclusive end, RDX=AML_WALK_INFO*)
;   CF=0: ABI accepted; inspect AML_WALK_INFO.status for completion state.
;   CF=1: invalid API arguments; no summary is available.
;
; This intentionally narrow walker accepts a list containing only ScopeOp,
; MethodOp, DeviceOp, ProcessorOp, PowerResourceOp and ThermalZoneOp terms.
; It validates each PkgLength, NameString and known fixed header, then skips
; that complete package atomically. Package bodies remain opaque (not walked
; recursively). Unsupported top-level opcodes stop the pass at that byte;
; the walker never guesses operand lengths or scans arbitrary operand bytes.
; AML_WALK_MAX_TERMS bounds processing. No AML code is executed.

aml_walk_package_terms:
    push rbx
    push r12
    push r13
    push r14
    push r15

    test rdi, rdi
    jz .bad_arguments
    test rsi, rsi
    jz .bad_arguments
    test rdx, rdx
    jz .bad_arguments
    cmp rdi, rsi
    ja .bad_arguments

    mov r12, rdi                    ; current term
    mov r13, rsi                    ; exclusive AML buffer end
    mov r14, rdx                    ; output summary
    mov qword [r14 + 0], 0
    mov qword [r14 + 8], 0
    mov qword [r14 + 16], 0
    mov qword [r14 + 24], 0

.term_loop:
    cmp r12, r13
    je .complete
    ja .malformed

    movzx eax, byte [r12]
    cmp al, 0x10                    ; ScopeOp
    je .scope
    cmp al, 0x14                    ; MethodOp
    je .method
    cmp al, 0x5B                    ; ExtOpPrefix
    je .extended
    jmp .unsupported

.scope:
    mov r15d, 1
    inc r12
    jmp .decode_package
.method:
    mov r15d, 2
    inc r12
    jmp .decode_package
.extended:
    mov rax, r13
    sub rax, r12
    cmp rax, 2
    jb .malformed
    movzx eax, byte [r12 + 1]
    cmp al, 0x82                    ; DeviceOp
    je .device
    cmp al, 0x83                    ; ProcessorOp
    je .processor
    cmp al, 0x84                    ; PowerResourceOp
    je .power_resource
    cmp al, 0x85                    ; ThermalZoneOp
    je .thermal_zone
    jmp .unsupported
.device:
    mov r15d, 3
    add r12, 2
    jmp .decode_package
.processor:
    mov r15d, 4
    add r12, 2
    jmp .decode_package
.power_resource:
    mov r15d, 5
    add r12, 2
    jmp .decode_package
.thermal_zone:
    mov r15d, 6
    add r12, 2

.decode_package:
    mov rdi, r12
    mov rsi, r13
    call aml_decode_pkg_length
    jc .malformed
    mov rbx, r9                    ; checked package end
    mov rdi, r8                    ; NameString start
    mov rsi, rbx
    call aml_parse_namestring
    jc .malformed

    ; MethodOp adds MethodFlags after NameString.
    cmp r15d, 2
    jne .check_processor_header
    add rax, 1
    jc .malformed
    cmp rax, rbx
    ja .malformed

.check_processor_header:
    ; ProcessorOp adds ProcID (1), PblkAddr (4), PblkLen (1).
    cmp r15d, 4
    jne .check_power_header
    add rax, 6
    jc .malformed
    cmp rax, rbx
    ja .malformed

.check_power_header:
    ; PowerResourceOp adds SystemLevel (1) and ResourceOrder (2).
    cmp r15d, 5
    jne .package_header_valid
    add rax, 3
    jc .malformed
    cmp rax, rbx
    ja .malformed

.package_header_valid:
    mov eax, [r14 + AML_WALK_INFO.term_count]
    cmp eax, AML_WALK_MAX_TERMS
    jae .limit_reached
    inc eax
    mov [r14 + AML_WALK_INFO.term_count], eax
    mov r12, rbx                    ; skip entire validated package

    cmp r15d, 1
    jne .count_method
    inc dword [r14 + AML_WALK_INFO.scope_count]
    jmp .term_loop
.count_method:
    cmp r15d, 2
    jne .count_device
    inc dword [r14 + AML_WALK_INFO.method_count]
    jmp .term_loop
.count_device:
    cmp r15d, 3
    jne .count_processor
    inc dword [r14 + AML_WALK_INFO.device_count]
    jmp .term_loop
.count_processor:
    cmp r15d, 4
    jne .count_power_resource
    inc dword [r14 + AML_WALK_INFO.processor_count]
    jmp .term_loop
.count_power_resource:
    cmp r15d, 5
    jne .count_thermal_zone
    inc dword [r14 + AML_WALK_INFO.power_resource_count]
    jmp .term_loop
.count_thermal_zone:
    inc dword [r14 + AML_WALK_INFO.thermal_zone_count]
    jmp .term_loop

.complete:
    mov dword [r14 + AML_WALK_INFO.status], AML_WALK_STATUS_COMPLETE
    jmp .return_summary
.unsupported:
    mov dword [r14 + AML_WALK_INFO.status], AML_WALK_STATUS_UNSUPPORTED
    jmp .return_summary
.malformed:
    mov dword [r14 + AML_WALK_INFO.status], AML_WALK_STATUS_MALFORMED
    jmp .return_summary
.limit_reached:
    mov dword [r14 + AML_WALK_INFO.status], AML_WALK_STATUS_LIMIT
.return_summary:
    mov rax, r12
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    clc
    ret

.bad_arguments:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    xor eax, eax
    stc
    ret
