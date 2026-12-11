; Project Assembly - bounded ACPI AML parsing primitives.
;
; This module does not evaluate AML, resolve names, invoke methods, or perform
; hardware I/O. Firmware AML is untrusted input and is treated as read-only.

BITS 64
DEFAULT REL

%include "include/aml_info.inc"
%include "include/acpi_info.inc"
%include "include/fadt_info.inc"

GLOBAL aml_decode_pkg_length
GLOBAL aml_parse_namestring
GLOBAL aml_walk_package_terms
GLOBAL aml_walk_namespace_terms
GLOBAL aml_inventory_system_tables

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
    ; Entry RSP is 8 mod 16 under the System V AMD64 ABI. This routine
    ; calls a local validator, so align the call site and unwind with LEA
    ; (not ADD) to preserve the returned carry flag.
    sub rsp, 8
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
    lea rsp, [rsp + 8]
    ret

.null_name:
    inc r8
    mov rax, r8
    clc
    lea rsp, [rsp + 8]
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
    lea rsp, [rsp + 8]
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


; aml_walk_namespace_terms(RDI=TermList start, RSI=exclusive end, RDX=AML_NAMESPACE_INFO*)
;   CF=0: arguments accepted; inspect info.status for COMPLETE/UNSUPPORTED/
;         MALFORMED/LIMIT. RAX returns the summary pointer.
;   CF=1: invalid API arguments; no summary is available.
;
; Unlike aml_walk_package_terms, this bounded pass descends into namespace
; container packages (Scope, Device, Processor, PowerResource, ThermalZone).
; It skips Method bodies atomically. It recognizes Alias and External terms,
; and Name terms only when initialized by a simple integer or string literal.
; Complex DataRefObjects and unknown terms stop the walk; they are never
; guessed or scanned. This is still an inventory parser, not an AML evaluator.

aml_walk_namespace_terms:
    push r12
    push r13
    push r14

    test rdi, rdi
    jz .bad_arguments
    test rsi, rsi
    jz .bad_arguments
    test rdx, rdx
    jz .bad_arguments
    cmp rdi, rsi
    ja .bad_arguments

    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword [r14 + 0], 0
    mov qword [r14 + 8], 0
    mov qword [r14 + 16], 0
    mov qword [r14 + 24], 0
    mov qword [r14 + 32], 0
    mov qword [r14 + 40], 0
    mov qword [r14 + 48], 0
    mov qword [r14 + 56], 0

    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    xor ecx, ecx
    call aml_walk_list_internal
    jc .accepted_with_status
    mov dword [r14 + AML_NAMESPACE_INFO.status], AML_WALK_STATUS_COMPLETE
.accepted_with_status:
    mov rax, r14
    pop r14
    pop r13
    pop r12
    clc
    ret

.bad_arguments:
    pop r14
    pop r13
    pop r12
    xor eax, eax
    stc
    ret


; Internal recursive TermList walker. Depth and total-term caps are independent.
; Preserves all nonvolatile registers and propagates status through the summary.
aml_walk_list_internal:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16

    mov r12, rdi                    ; current byte
    mov r13, rsi                    ; exclusive enclosing end
    mov r14, rdx                    ; summary
    mov r15d, ecx                   ; namespace nesting depth

.list_loop:
    cmp r12, r13
    je .list_complete
    ja .list_malformed

    mov eax, [r14 + AML_NAMESPACE_INFO.term_count]
    cmp eax, AML_WALK_MAX_TERMS
    jae .list_limit

    movzx eax, byte [r12]
    cmp al, 0x10                    ; ScopeOp
    je .scope_package
    cmp al, 0x14                    ; MethodOp
    je .method_package
    cmp al, 0x5B                    ; ExtOpPrefix
    je .extended_package
    cmp al, 0x06                    ; AliasOp
    je .alias_term
    cmp al, 0x08                    ; NameOp
    je .name_term
    cmp al, 0x15                    ; ExternalOp
    je .external_term
    jmp .list_unsupported

.scope_package:
    mov dword [rsp + 8], 1
    lea rdi, [r12 + 1]
    jmp .package_decode
.method_package:
    mov dword [rsp + 8], 2
    lea rdi, [r12 + 1]
    jmp .package_decode
.extended_package:
    mov rax, r13
    sub rax, r12
    cmp rax, 2
    jb .list_malformed
    movzx eax, byte [r12 + 1]
    cmp al, 0x82                    ; DeviceOp
    je .device_package
    cmp al, 0x83                    ; ProcessorOp
    je .processor_package
    cmp al, 0x84                    ; PowerResourceOp
    je .power_package
    cmp al, 0x85                    ; ThermalZoneOp
    je .thermal_package
    jmp .list_unsupported
.device_package:
    mov dword [rsp + 8], 3
    lea rdi, [r12 + 2]
    jmp .package_decode
.processor_package:
    mov dword [rsp + 8], 4
    lea rdi, [r12 + 2]
    jmp .package_decode
.power_package:
    mov dword [rsp + 8], 5
    lea rdi, [r12 + 2]
    jmp .package_decode
.thermal_package:
    mov dword [rsp + 8], 6
    lea rdi, [r12 + 2]

.package_decode:
    mov rsi, r13
    call aml_decode_pkg_length
    jc .list_malformed
    mov [rsp], r9                  ; validated package end
    mov rdi, r8
    mov rsi, r9
    call aml_parse_namestring
    jc .list_malformed

    ; MethodFlags (1), Processor header (6), or PowerResource header (3).
    mov ecx, [rsp + 8]
    cmp ecx, 2
    jne .package_processor_header
    add rax, 1
    jc .list_malformed
    jmp .package_body_check
.package_processor_header:
    cmp ecx, 4
    jne .package_power_header
    add rax, 6
    jc .list_malformed
    jmp .package_body_check
.package_power_header:
    cmp ecx, 5
    jne .package_body_check
    add rax, 3
    jc .list_malformed
.package_body_check:
    cmp rax, [rsp]
    ja .list_malformed
    mov [rsp + 8], rax             ; body start (reuses kind slot)

    inc dword [r14 + AML_NAMESPACE_INFO.term_count]
    mov ecx, [rsp + 8]
    ; Counts are selected from the opcode kind stored temporarily in RBP-free
    ; scratch: reconstruct it from the opcode bytes to keep recursion state safe.
    movzx eax, byte [r12]
    cmp al, 0x10
    je .count_scope
    cmp al, 0x14
    je .count_method
    movzx eax, byte [r12 + 1]
    cmp al, 0x82
    je .count_device
    cmp al, 0x83
    je .count_processor
    cmp al, 0x84
    je .count_power
    jmp .count_thermal
.count_scope:
    inc dword [r14 + AML_NAMESPACE_INFO.scope_count]
    jmp .package_recurse_decision
.count_method:
    inc dword [r14 + AML_NAMESPACE_INFO.method_count]
    jmp .package_skip
.count_device:
    inc dword [r14 + AML_NAMESPACE_INFO.device_count]
    jmp .package_recurse_decision
.count_processor:
    inc dword [r14 + AML_NAMESPACE_INFO.processor_count]
    jmp .package_recurse_decision
.count_power:
    inc dword [r14 + AML_NAMESPACE_INFO.power_resource_count]
    jmp .package_recurse_decision
.count_thermal:
    inc dword [r14 + AML_NAMESPACE_INFO.thermal_zone_count]

.package_recurse_decision:
    mov rax, [rsp + 8]
    cmp rax, [rsp]
    je .package_skip              ; empty namespace body
    cmp r15d, AML_NAMESPACE_MAX_DEPTH
    jae .list_limit
    mov eax, r15d
    inc eax
    cmp eax, [r14 + AML_NAMESPACE_INFO.max_depth]
    jbe .depth_recorded
    mov [r14 + AML_NAMESPACE_INFO.max_depth], eax
.depth_recorded:
    inc dword [r14 + AML_NAMESPACE_INFO.nested_container_count]
    mov rdi, [rsp + 8]
    mov rsi, [rsp]
    mov rdx, r14
    mov ecx, r15d
    inc ecx
    call aml_walk_list_internal
    jc .list_error_return
.package_skip:
    mov r12, [rsp]
    jmp .list_loop

.alias_term:
    lea rdi, [r12 + 1]
    mov rsi, r13
    call aml_parse_namestring
    jc .list_malformed
    mov rdi, rax
    mov rsi, r13
    call aml_parse_namestring
    jc .list_malformed
    mov r12, rax
    inc dword [r14 + AML_NAMESPACE_INFO.term_count]
    inc dword [r14 + AML_NAMESPACE_INFO.alias_count]
    jmp .list_loop

.name_term:
    lea rdi, [r12 + 1]
    mov rsi, r13
    call aml_parse_namestring
    jc .list_malformed
    mov rdi, rax
    mov rsi, r13
    call aml_skip_scalar_data_object
    jnc .name_scalar_valid
    cmp edx, 1                     ; unsupported DataRefObject vs malformed literal
    je .list_unsupported
    jmp .list_malformed
.name_scalar_valid:
    mov r12, rax
    inc dword [r14 + AML_NAMESPACE_INFO.term_count]
    inc dword [r14 + AML_NAMESPACE_INFO.name_count]
    jmp .list_loop

.external_term:
    lea rdi, [r12 + 1]
    mov rsi, r13
    call aml_parse_namestring
    jc .list_malformed
    mov rbx, rax
    mov rax, r13
    sub rax, rbx
    cmp rax, 2
    jb .list_malformed
    ; ObjectType is a raw ByteData value; only ArgumentCount is constrained.
    cmp byte [rbx + 1], 7            ; Method argument count is 0..7
    ja .list_malformed
    lea r12, [rbx + 2]
    inc dword [r14 + AML_NAMESPACE_INFO.term_count]
    inc dword [r14 + AML_NAMESPACE_INFO.external_count]
    jmp .list_loop

.list_complete:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    clc
    ret
.list_unsupported:
    mov dword [r14 + AML_NAMESPACE_INFO.status], AML_WALK_STATUS_UNSUPPORTED
    jmp .list_error_return
.list_malformed:
    mov dword [r14 + AML_NAMESPACE_INFO.status], AML_WALK_STATUS_MALFORMED
    jmp .list_error_return
.list_limit:
    mov dword [r14 + AML_NAMESPACE_INFO.status], AML_WALK_STATUS_LIMIT
.list_error_return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    stc
    ret


; aml_inventory_system_tables(RDI=ACPI_INFO*, RSI=FADT_INFO*, RDX=AML_SYSTEM_INFO*)
;   EAX=0: arguments accepted and aggregate summary populated.
;   EAX=1: a required pointer was null; output is cleared when available.
;
; The input records must be outputs of acpi_discover/fadt_parse. Those parsers
; validate complete SDT checksums. This routine rechecks signatures, lengths,
; and end-pointer arithmetic before passing AML payload ranges to the walker.
; DSDT is scanned first, followed by the bounded, duplicate-free SSDT list.
; The combined AML payload budget is 4 MiB; each table is capped at 1 MiB.
; Unsupported terms stop only their own table. No AML is executed.

aml_inventory_system_tables:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 80                    ; 64-byte summary plus local table metadata

    mov r12, rdi                   ; ACPI_INFO
    mov r13, rsi                   ; FADT_INFO
    mov r14, rdx                   ; AML_SYSTEM_INFO
    test r14, r14
    jz .system_bad_arguments

    ; Always return a deterministic aggregate, even if an input is missing.
    mov rdi, r14
    xor eax, eax
    mov ecx, AML_SYSTEM_INFO_size / 4
    rep stosd
    test r12, r12
    jz .system_bad_arguments
    test r13, r13
    jz .system_bad_arguments

    ; DSDT: FADT parsing already verified its SDT checksum and AML offset.
    test dword [r13 + FADT_INFO.flags], (1 << FADT_FLAG_VALID)
    jz .system_ssdt_setup
    test dword [r13 + FADT_INFO.flags], (1 << FADT_FLAG_DSDT_VALID)
    jz .system_ssdt_setup
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_DSDT_FOUND
    mov rdi, [r13 + FADT_INFO.dsdt_address]
    mov esi, 0x54445344             ; "DSDT"
    xor edx, edx                    ; table kind 0 = DSDT
    call .system_scan_table
    test eax, eax
    jnz .system_finish              ; combined byte budget exhausted

.system_ssdt_setup:
    ; SSDT table pointers were checksum-validated and deduplicated by ACPI.
    test dword [r12 + ACPI_INFO.flags], (1 << ACPI_FLAG_ROOT_VALID)
    jz .system_finish
    mov ebx, [r12 + ACPI_INFO.ssdt_count]
    test ebx, ebx
    jz .system_finish
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_SSDT_FOUND
    cmp dword [r12 + ACPI_INFO.ssdt_truncated], 0
    jne .system_ssdt_truncated
    test dword [r12 + ACPI_INFO.flags], (1 << ACPI_FLAG_SSDT_TRUNCATED)
    jnz .system_ssdt_truncated
    jmp .system_ssdt_bound
.system_ssdt_truncated:
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_TABLES_TRUNCATED
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
.system_ssdt_bound:
    cmp ebx, ACPI_MAX_SSDT
    jbe .system_ssdt_loop_start
    mov ebx, ACPI_MAX_SSDT
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_TABLES_TRUNCATED
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
.system_ssdt_loop_start:
    xor r15d, r15d
.system_ssdt_loop:
    cmp r15d, ebx
    jae .system_finish
    mov rdi, [r12 + ACPI_INFO.ssdt_addresses + r15 * 8]
    mov esi, 0x54445353             ; "SSDT"
    mov edx, 1                      ; table kind 1 = SSDT
    call .system_scan_table
    test eax, eax
    jnz .system_finish              ; combined byte budget exhausted
    inc r15d
    jmp .system_ssdt_loop

; Local helper: validate one SDT envelope, invoke the namespace walker, and
; fold the per-table result into AML_SYSTEM_INFO. Uses only caller-saved regs
; plus the local stack and preserves RBX/R12-R15 for the outer traversal.
.system_scan_table:
    sub rsp, 72                    ; 64-byte summary, length slot, call alignment
    test rdi, rdi
    jz .system_table_malformed
    cmp [rdi], esi
    jne .system_table_malformed
    mov ecx, [rdi + 4]
    cmp ecx, 36
    jb .system_table_malformed
    cmp ecx, AML_SYSTEM_MAX_TABLE_LENGTH
    ja .system_table_malformed
    mov rax, rdi
    add rax, rcx
    jc .system_table_malformed

    ; Enforce a total payload budget before reading AML bytes.
    mov eax, ecx
    sub eax, 36
    mov edx, AML_SYSTEM_MAX_BYTES
    sub edx, [r14 + AML_SYSTEM_INFO.total_bytes]
    cmp eax, edx
    ja .system_byte_budget

    mov [rsp + 64], ecx            ; table length, outside the 64-byte summary
    lea rdi, [rdi + 36]
    mov rsi, rdi
    mov eax, [rsp + 64]
    sub eax, 36
    add rsi, rax                   ; end pointer; base+length was checked above
    mov rdx, rsp                   ; AML_NAMESPACE_INFO scratch
    call aml_walk_namespace_terms
    jc .system_table_malformed

    inc dword [r14 + AML_SYSTEM_INFO.table_count]
    mov eax, [rsp + AML_NAMESPACE_INFO.status]
    cmp eax, AML_WALK_STATUS_COMPLETE
    je .system_table_complete
    cmp eax, AML_WALK_STATUS_UNSUPPORTED
    je .system_table_unsupported
    cmp eax, AML_WALK_STATUS_MALFORMED
    je .system_table_malformed_count
    cmp eax, AML_WALK_STATUS_LIMIT
    je .system_table_limited
    jmp .system_table_malformed_count

.system_table_complete:
    inc dword [r14 + AML_SYSTEM_INFO.complete_count]
    jmp .system_table_aggregate
.system_table_unsupported:
    inc dword [r14 + AML_SYSTEM_INFO.unsupported_count]
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
    jmp .system_table_aggregate
.system_table_malformed_count:
    inc dword [r14 + AML_SYSTEM_INFO.malformed_count]
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
    jmp .system_table_aggregate
.system_table_limited:
    inc dword [r14 + AML_SYSTEM_INFO.limit_count]
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL

.system_table_aggregate:
    ; Include this table's bounded AML payload length in the aggregate.
    mov eax, [rsp + 64]
    sub eax, 36
    add [r14 + AML_SYSTEM_INFO.total_bytes], eax

    mov eax, [rsp + AML_NAMESPACE_INFO.term_count]
    add [r14 + AML_SYSTEM_INFO.term_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.scope_count]
    add [r14 + AML_SYSTEM_INFO.scope_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.method_count]
    add [r14 + AML_SYSTEM_INFO.method_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.device_count]
    add [r14 + AML_SYSTEM_INFO.device_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.processor_count]
    add [r14 + AML_SYSTEM_INFO.processor_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.power_resource_count]
    add [r14 + AML_SYSTEM_INFO.power_resource_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.thermal_zone_count]
    add [r14 + AML_SYSTEM_INFO.thermal_zone_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.alias_count]
    add [r14 + AML_SYSTEM_INFO.alias_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.name_count]
    add [r14 + AML_SYSTEM_INFO.name_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.external_count]
    add [r14 + AML_SYSTEM_INFO.external_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.nested_container_count]
    add [r14 + AML_SYSTEM_INFO.nested_container_count], eax
    mov eax, [rsp + AML_NAMESPACE_INFO.max_depth]
    cmp eax, [r14 + AML_SYSTEM_INFO.max_depth]
    jbe .system_table_done
    mov [r14 + AML_SYSTEM_INFO.max_depth], eax
.system_table_done:
    xor eax, eax
    add rsp, 72
    ret

.system_table_malformed:
    inc dword [r14 + AML_SYSTEM_INFO.table_count]
    inc dword [r14 + AML_SYSTEM_INFO.malformed_count]
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
    xor eax, eax
    add rsp, 72
    ret
.system_byte_budget:
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_BYTE_BUDGET
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_TABLES_TRUNCATED
    bts dword [r14 + AML_SYSTEM_INFO.flags], AML_SYSTEM_FLAG_PARTIAL
    mov eax, 1
    add rsp, 72
    ret

.system_finish:
    xor eax, eax
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.system_bad_arguments:
    mov eax, 1
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; aml_skip_scalar_data_object(RDI=start, RSI=exclusive end)
; Supports only Zero/One/Ones, fixed-width integer literals, and StringPrefix.
; CF=0 returns RAX=first byte after the literal; CF=1 means unsupported/bad.
aml_skip_scalar_data_object:
    test rdi, rdi
    jz .scalar_invalid
    test rsi, rsi
    jz .scalar_invalid
    cmp rdi, rsi
    jae .scalar_invalid
    movzx eax, byte [rdi]
    cmp al, 0x00                    ; ZeroOp
    je .scalar_one_byte
    cmp al, 0x01                    ; OneOp
    je .scalar_one_byte
    cmp al, 0xFF                    ; OnesOp
    je .scalar_one_byte
    cmp al, 0x0A                    ; BytePrefix + 1 byte
    je .scalar_two_bytes
    cmp al, 0x0B                    ; WordPrefix + 2 bytes
    je .scalar_three_bytes
    cmp al, 0x0C                    ; DWordPrefix + 4 bytes
    je .scalar_five_bytes
    cmp al, 0x0E                    ; QWordPrefix + 8 bytes
    je .scalar_nine_bytes
    cmp al, 0x0D                    ; StringPrefix + NUL-terminated bytes
    je .scalar_string
    mov edx, 1                     ; recognized opcode subset does not include this object
    stc
    ret
.scalar_one_byte:
    mov ecx, 1
    jmp .scalar_fixed
.scalar_two_bytes:
    mov ecx, 2
    jmp .scalar_fixed
.scalar_three_bytes:
    mov ecx, 3
    jmp .scalar_fixed
.scalar_five_bytes:
    mov ecx, 5
    jmp .scalar_fixed
.scalar_nine_bytes:
    mov ecx, 9
.scalar_fixed:
    mov rax, rsi
    sub rax, rdi
    cmp rax, rcx
    jb .scalar_malformed
    lea rax, [rdi + rcx]
    clc
    ret
.scalar_string:
    lea r8, [rdi + 1]
.scalar_string_loop:
    cmp r8, rsi
    jae .scalar_malformed
    cmp byte [r8], 0
    je .scalar_string_end
    cmp byte [r8], 0x7F
    ja .scalar_malformed
    inc r8
    jmp .scalar_string_loop
.scalar_string_end:
    lea rax, [r8 + 1]
    clc
    ret
.scalar_malformed:
    xor eax, eax
    mov edx, 2
    stc
    ret
.scalar_invalid:
    xor eax, eax
    mov edx, 2
    stc
    ret
