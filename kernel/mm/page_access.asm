; Project Assembly - verified virtual access to allocator-owned RAM.
;
; This module deliberately does not manipulate page tables. The AP resource
; initializer first walks the active root and verifies every page is present,
; writable, supervisor-only, NX, and effectively WB before it calls
; page_access_register_verified. Registration is tied to the allocator
; generation; any successful claim or release invalidates prior windows.
;
; System V AMD64 ABI:
;   page_access_init(RDI=PAGE_ACCESS_INFO *, RSI=PAGE_ACCESS_RANGE storage,
;                    EDX=capacity, RCX=initialized PAGE_ALLOCATOR_INFO *,
;                    R8D=virtual address width (48 or 57; zero selects 48)
;   page_access_register_verified(
;                    RDI=PAGE_ACCESS_INFO *, RSI=PAGE_ALLOCATOR_INFO *,
;                    RDX=verified virtual base, RCX=physical base,
;                    R8=page count, R9D=owner ID)
;   page_access_zero_owned(RDI=PAGE_ACCESS_INFO *, RSI=PAGE_ALLOCATOR_INFO *,
;                          RDX=physical base, RCX=page count, R8D=owner ID)
;
; A zero request succeeds only when one currently registered, writable WB RAM
; mapping covers the complete physical request and the complete request is
; still owned by the supplied owner. It then writes through the registered
; virtual address. The opt-in AP resource initializer registers and zeros only
; after its active-root PTE and cache-policy verification; startup does not
; invoke that initializer.

BITS 64
DEFAULT REL

%include "include/page_allocator.inc"
%include "include/page_access.inc"

GLOBAL page_access_init
GLOBAL page_access_register_verified
GLOBAL page_access_zero_owned
GLOBAL page_access_owner_contains
GLOBAL page_access_owner_failure_stage
GLOBAL page_access_owner_failure_index
GLOBAL page_access_register_failure_stage
GLOBAL page_access_register_failure_index

SECTION .text

; Internal helper: RDI = candidate virtual address, ESI = canonical width
; (48 or 57), EAX = 1 only when sign extension is valid for that width.
page_access_is_canonical:
    push rcx
    cmp esi, 48
    je .width_valid
    cmp esi, 57
    jne .not_canonical
.width_valid:
    mov ecx, 64
    sub ecx, esi
    mov rax, rdi
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .not_canonical
    mov eax, 1
    pop rcx
    ret
.not_canonical:
    xor eax, eax
    pop rcx
    ret

; Exported read-only ownership predicate:
;   RDI = PAGE_ALLOCATOR_INFO *, RSI = physical start, RDX = physical end,
;   ECX = owner ID. Returns zero only when the complete nonempty interval is
;   contained in exactly one matching owner record and overlaps no free page;
;   otherwise returns a PAGE_ACCESS_ERROR_* value. It validates the complete
;   owner/free ledger counters and page sums. Callers requiring a stable result
;   must serialize allocator mutations and recheck PAGE_ALLOCATOR_INFO.generation.
page_access_owner_contains:
    mov dword [rel page_access_owner_failure_stage], 1
    mov dword [rel page_access_owner_failure_index], 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14d, ecx
    mov dword [rel page_access_owner_failure_stage], 10

    test rbx, rbx
    jz .owner_ledger_error
    test rbx, 7
    jnz .owner_ledger_error
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .owner_ledger_error
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .owner_ledger_error
    cmp qword [rbx + PAGE_ALLOCATOR_INFO.generation], 0
    je .owner_ledger_error
    test r12, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .owner_input_error
    cmp r13, r12
    jbe .owner_input_error
    test r14d, r14d
    jz .owner_input_error

    mov dword [rel page_access_owner_failure_stage], 20
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .owner_ledger_error
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .owner_ledger_error
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.owner_capacity], PAGE_ALLOCATOR_MAX_OWNERS
    ja .owner_ledger_error
    mov r15, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r15, r15
    jz .owner_ledger_error
    test r15, 7
    jnz .owner_ledger_error
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, r15
    jc .owner_ledger_error

    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .owner_ledger_error
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    jne .owner_ledger_error

    ; Validate the free list too: an access request must not still be marked
    ; free, and malformed/free-overlapping ledgers must fail closed.
    mov dword [rel page_access_owner_failure_stage], 30
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .owner_ledger_error
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .owner_ledger_error
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity], PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .owner_ledger_error
    mov r11, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test r11, r11
    jz .owner_ledger_error
    test r11, 7
    jnz .owner_ledger_error
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, r11
    jc .owner_ledger_error
    mov qword [rsp + 16], 0         ; free-range index
    mov qword [rsp + 24], 0         ; free page sum
    mov qword [rsp + 32], 0         ; previous free end
    mov dword [rel page_access_owner_failure_stage], 31
.owner_free_scan:
    mov eax, [rsp + 16]
    mov [rel page_access_owner_failure_index], eax
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jae .owner_free_done
    mov rdi, rax
    shl rdi, 4
    add rdi, r11
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .owner_ledger_error
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .owner_ledger_error
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .owner_ledger_error
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .owner_ledger_error
    cmp r8, [rsp + 32]
    jb .owner_ledger_error
    cmp qword [rsp + 16], 0
    je .owner_free_first
    cmp r8, [rsp + 32]
    je .owner_ledger_error
.owner_free_first:
    mov [rsp + 32], rax
    add [rsp + 24], r9
    jc .owner_ledger_error
    ; The pages being accessed may not overlap any free extent.
    cmp rax, r12
    jbe .owner_free_next
    cmp r8, r13
    jae .owner_free_next
    jmp .owner_ledger_error
.owner_free_next:
    inc qword [rsp + 16]
    jmp .owner_free_scan
    mov dword [rel page_access_owner_failure_stage], 40
.owner_free_done:
    mov rax, [rsp + 24]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jne .owner_ledger_error

    mov dword [rel page_access_owner_failure_stage], 50
    mov qword [rsp], 0              ; owner record index
    mov qword [rsp + 8], 0          ; owner page sum
    xor ebp, ebp                    ; number of records containing request
    mov dword [rel page_access_owner_failure_stage], 51
.owner_scan:
    mov eax, [rsp]
    mov [rel page_access_owner_failure_index], eax
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    jae .owner_scan_done
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, r15
    mov r8, [rdi + PAGE_OWNER_RANGE.base]
    mov r9, [rdi + PAGE_OWNER_RANGE.page_count]
    test r9, r9
    jz .owner_ledger_error
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .owner_ledger_error
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .owner_ledger_error
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .owner_ledger_error
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], 0
    je .owner_ledger_error
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .owner_ledger_error
    add [rsp + 8], r9
    jc .owner_ledger_error

    ; Only records intersecting the requested interval affect ownership proof.
    cmp rax, r12
    jbe .owner_next
    cmp r8, r13
    jae .owner_next
    cmp r12, r8
    jb .owner_not_owned
    cmp r13, rax
    ja .owner_not_owned
    inc ebp
    cmp ebp, 1
    jne .owner_ledger_error
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], r14d
    jne .owner_mismatch
.owner_next:
    inc qword [rsp]
    jmp .owner_scan

    mov dword [rel page_access_owner_failure_stage], 60
.owner_scan_done:
    mov rax, [rsp + 8]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jne .owner_ledger_error
    test ebp, ebp
    jz .owner_not_owned
    mov dword [rel page_access_owner_failure_stage], 0
    xor eax, eax
    jmp .owner_return
.owner_input_error:
    mov eax, PAGE_ACCESS_ERROR_INPUT
    jmp .owner_return
.owner_not_owned:
    mov eax, PAGE_ACCESS_ERROR_NOT_OWNED
    jmp .owner_return
.owner_mismatch:
    mov eax, PAGE_ACCESS_ERROR_OWNER_MISMATCH
    jmp .owner_return
.owner_ledger_error:
    mov eax, PAGE_ACCESS_ERROR_LEDGER
.owner_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Read-only inverse ownership predicate for lifecycle release recovery.
; RDI=allocator, RSI=page-aligned start, RDX=exclusive end. EAX=0 only when
; one coalesced free range contains the complete interval and no owner row
; overlaps it. The complete free/owner ledgers and their page sums are checked.
GLOBAL page_access_free_contains
page_access_free_contains:
    test rdi, rdi
    jz .free_ledger_error_nostack
    test rdi, 7
    jnz .free_ledger_error_nostack
    mov rax, rdi
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .free_ledger_error_nostack
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .free_input_error_nostack
    cmp rdx, rsi
    jbe .free_input_error_nostack
    mov rax, rdx
    sub rax, rsi
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .free_input_error_nostack
    cmp dword [rdi + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .free_ledger_error_nostack
    cmp qword [rdi + PAGE_ALLOCATOR_INFO.generation], 0
    je .free_ledger_error_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56                    ; aligned: free and owner scan accounting
    mov rbx, rdi
    mov r12, rsi                   ; requested base
    mov r13, rdx                   ; requested end
    mov qword [rsp + 0], 0         ; free page sum
    mov qword [rsp + 8], 0         ; previous free end
    mov qword [rsp + 16], 0        ; free row index
    mov dword [rsp + 24], 0        ; exact containing free rows
    mov qword [rsp + 32], 0        ; owner page sum
    mov qword [rsp + 40], 0        ; previous owner end
    mov qword [rsp + 48], 0        ; owner row index

    ; Validate every free-range record and prove exactly one row contains the
    ; whole requested interval. Partial overlap is never an ALREADY result.
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .free_ledger_error
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .free_ledger_error
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity], PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .free_ledger_error
    mov r15, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test r15, r15
    jz .free_ledger_error
    test r15, 7
    jnz .free_ledger_error
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, r15
    jc .free_ledger_error
.free_scan:
    mov eax, [rsp + 16]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    jae .free_scan_done
    mov rdi, rax
    shl rdi, 4
    add rdi, r15
    mov r8, [rdi + PAGE_FREE_RANGE.base]
    mov r9, [rdi + PAGE_FREE_RANGE.page_count]
    test r9, r9
    jz .free_ledger_error
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .free_ledger_error
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .free_ledger_error
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .free_ledger_error
    cmp r8, [rsp + 8]
    jb .free_ledger_error
    cmp qword [rsp + 16], 0
    je .free_first_row
    cmp r8, [rsp + 8]
    je .free_ledger_error        ; free intervals must be coalesced
.free_first_row:
    mov [rsp + 8], rax
    add [rsp + 0], r9
    jc .free_ledger_error
    cmp rax, r12
    jbe .free_next_row
    cmp r8, r13
    jae .free_next_row
    cmp r8, r12
    ja .free_ledger_error
    cmp rax, r13
    jb .free_ledger_error
    inc dword [rsp + 24]
    cmp dword [rsp + 24], 1
    jne .free_ledger_error
.free_next_row:
    inc qword [rsp + 16]
    jmp .free_scan
.free_scan_done:
    mov rax, [rsp + 0]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jne .free_ledger_error
    cmp dword [rsp + 24], 1
    jne .free_not_free

    ; Validate every owner row and prove none intersects the candidate free
    ; extent. This also checks the complete owned-page total and sorted ranges.
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .free_ledger_error
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .free_ledger_error
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.owner_capacity], PAGE_ALLOCATOR_MAX_OWNERS
    ja .free_ledger_error
    mov rbp, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rbp, rbp
    jz .free_ledger_error
    test rbp, 7
    jnz .free_ledger_error
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, rbp
    jc .free_ledger_error
.free_owner_scan:
    mov eax, [rsp + 48]
    cmp eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    jae .free_owner_done
    imul rdi, rax, PAGE_OWNER_RANGE_size
    add rdi, rbp
    mov r8, [rdi + PAGE_OWNER_RANGE.base]
    mov r9, [rdi + PAGE_OWNER_RANGE.page_count]
    test r9, r9
    jz .free_ledger_error
    test r8, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .free_ledger_error
    mov rax, r9
    shr rax, 52
    test rax, rax
    jnz .free_ledger_error
    mov rax, r9
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r8
    jc .free_ledger_error
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], 0
    je .free_ledger_error
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .free_ledger_error
    cmp r8, [rsp + 40]
    jb .free_ledger_error        ; owner ranges may touch, but never overlap
    mov [rsp + 40], rax
    add [rsp + 32], r9
    jc .free_ledger_error
    cmp rax, r12
    jbe .free_owner_next
    cmp r8, r13
    jae .free_owner_next
    jmp .free_ledger_error      ; a free interval cannot still have an owner
.free_owner_next:
    inc qword [rsp + 48]
    jmp .free_owner_scan
.free_owner_done:
    mov rax, [rsp + 32]
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    jne .free_ledger_error
    add rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    jc .free_ledger_error
    cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    jne .free_ledger_error
    xor eax, eax
    jmp .free_return
.free_not_free:
    mov eax, PAGE_ACCESS_ERROR_NOT_FREE
    jmp .free_return
.free_input_error:
    mov eax, PAGE_ACCESS_ERROR_INPUT
    jmp .free_return
.free_ledger_error:
    mov eax, PAGE_ACCESS_ERROR_LEDGER
.free_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.free_input_error_nostack:
    mov eax, PAGE_ACCESS_ERROR_INPUT
    ret
.free_ledger_error_nostack:
    mov eax, PAGE_ACCESS_ERROR_LEDGER
    ret

; Initialize an empty access registry against the current allocator generation.
page_access_init:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 8
    cld
    mov rbx, rdi
    mov rbp, rsi
    mov r12d, edx
    mov r13d, r8d
    test r13d, r13d
    jnz .init_width_given
    mov r13d, 48
.init_width_given:
    cmp r13d, 48
    je .init_width_valid
    cmp r13d, 57
    jne .init_fail
.init_width_valid:

    test rbx, rbx
    jz .init_no_info
    test rbx, 7
    jnz .init_no_info
    mov rax, rbx
    add rax, PAGE_ACCESS_INFO_size
    jc .init_no_info
    test rbp, rbp
    jz .init_fail
    test rbp, 7
    jnz .init_fail
    test r12d, r12d
    jz .init_fail
    cmp r12d, PAGE_ACCESS_MAX_MAPPINGS
    ja .init_fail
    mov rax, r12
    shl rax, 5
    add rax, rbp
    jc .init_fail
    mov rdi, rcx
    test rdi, rdi
    jz .init_fail
    test rdi, 7
    jnz .init_fail
    mov rax, rdi
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .init_fail
    cmp dword [rdi + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .init_fail
    mov rax, [rdi + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .init_fail
    mov [rsp], rax

    mov rdi, rbx
    xor eax, eax
    mov ecx, PAGE_ACCESS_INFO_size / 8
    cld
    rep stosq
    mov rdi, rbp
    mov ecx, r12d
    shl ecx, 2
    xor eax, eax
    cld
    rep stosq
    mov [rbx + PAGE_ACCESS_INFO.mappings_pointer], rbp
    mov [rbx + PAGE_ACCESS_INFO.mapping_capacity], r12d
    mov rax, [rsp]
    mov [rbx + PAGE_ACCESS_INFO.allocator_generation], rax
    mov [rbx + PAGE_ACCESS_INFO.virtual_address_bits], r13d
    mov dword [rbx + PAGE_ACCESS_INFO.reserved], 0
    mov dword [rbx + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NONE
    mov dword [rbx + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    mov eax, 1
    jmp .init_return
.init_fail:
    test rbx, rbx
    jz .init_no_info
    mov dword [rbx + PAGE_ACCESS_INFO.flags], 0
    mov dword [rbx + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_INPUT
    xor eax, eax
    jmp .init_return
.init_no_info:
    xor eax, eax
.init_return:
    add rsp, 8
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Register one already-verified linear physical-to-virtual mapping for a single
; allocator-owned extent. This is a trusted paging-backend entry point.
page_access_register_verified:
    mov dword [rel page_access_register_failure_stage], 1
    mov dword [rel page_access_register_failure_index], 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    cld
    mov rbx, rdi                    ; access info
    mov rbp, rsi                    ; allocator info
    mov r12, rdx                    ; virtual base
    mov r13, rcx                    ; physical base
    mov r14, r8                     ; page count
    mov r15d, r9d                   ; owner ID

    test rbx, rbx
    jz .reg_no_info
    test rbx, 7
    jnz .reg_no_info
    mov rax, rbx
    add rax, PAGE_ACCESS_INFO_size
    jc .reg_no_info
    cmp dword [rbx + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .reg_fail_input
    mov eax, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    cmp eax, 48
    je .reg_width_valid
    cmp eax, 57
    jne .reg_fail_ledger
.reg_width_valid:
    cmp dword [rbx + PAGE_ACCESS_INFO.reserved], 0
    jne .reg_fail_ledger
    test rbp, rbp
    jz .reg_fail_input
    test rbp, 7
    jnz .reg_fail_input
    mov rax, rbp
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .reg_fail_input
    cmp dword [rbp + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .reg_fail_input
    test r12, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .reg_fail_input
    test r13, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .reg_fail_input
    test r14, r14
    jz .reg_fail_input
    test r15d, r15d
    jz .reg_fail_input
    mov rax, r14
    shr rax, 52
    test rax, rax
    jnz .reg_fail_overflow
    mov rax, r14
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r12
    jc .reg_fail_overflow
    mov [rsp], rax                  ; virtual end
    mov rax, r14
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r13
    jc .reg_fail_overflow
    mov [rsp + 8], rax             ; physical end
    mov rdi, r12
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .reg_fail_input
    mov rdi, [rsp]
    dec rdi
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .reg_fail_input
    mov ecx, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    dec ecx
    mov rax, r12
    shr rax, cl
    and eax, 1
    mov rdx, [rsp]
    dec rdx
    shr rdx, cl
    and edx, 1
    cmp eax, edx
    jne .reg_fail_input

    mov rdi, rbp
    mov rsi, r13
    mov rdx, [rsp + 8]
    mov ecx, r15d
    call page_access_owner_contains
    test eax, eax
    jnz .reg_fail_owner_result
    mov dword [rel page_access_register_failure_stage], 10

    ; Validate the registry storage before invalidating stale-generation rows.
    mov eax, [rbx + PAGE_ACCESS_INFO.mapping_capacity]
    test eax, eax
    jz .reg_fail_ledger
    cmp eax, PAGE_ACCESS_MAX_MAPPINGS
    ja .reg_fail_ledger
    mov [rsp + 24], rax
    mov eax, [rbx + PAGE_ACCESS_INFO.mapping_count]
    cmp eax, [rsp + 24]
    ja .reg_fail_ledger
    mov [rsp + 16], rax             ; count
    mov r11, [rbx + PAGE_ACCESS_INFO.mappings_pointer]
    test r11, r11
    jz .reg_fail_ledger
    test r11, 7
    jnz .reg_fail_ledger
    mov rax, [rsp + 24]
    shl rax, 5
    add rax, r11
    jc .reg_fail_overflow
    mov rax, [rbp + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .reg_fail_ledger
    cmp rax, [rbx + PAGE_ACCESS_INFO.allocator_generation]
    je .reg_generation_current
    mov dword [rbx + PAGE_ACCESS_INFO.mapping_count], 0
    mov qword [rsp + 16], 0
    mov [rbx + PAGE_ACCESS_INFO.allocator_generation], rax
.reg_generation_current:
    mov eax, [rsp + 16]
    mov [rsp + 32], rax             ; insertion index defaults to count
    mov qword [rsp + 40], 0         ; previous virtual end
    mov qword [rsp + 48], 0         ; insertion index found flag
    mov dword [rel page_access_register_failure_stage], 20
    mov dword [rsp + 80], 0         ; exact existing row found
    xor ecx, ecx                    ; mapping index
    mov dword [rel page_access_register_failure_stage], 30
.reg_validate_loop:
    mov [rsp + 56], ecx
    mov [rel page_access_register_failure_index], ecx
    cmp ecx, [rsp + 16]
    jae .reg_insert
    mov eax, ecx
    shl rax, 5
    lea rdi, [r11 + rax]
    mov r8, [rdi + PAGE_ACCESS_RANGE.virtual_base]
    mov r9, [rdi + PAGE_ACCESS_RANGE.physical_base]
    mov r10, [rdi + PAGE_ACCESS_RANGE.page_count]
    test r10, r10
    jz .reg_fail_ledger
    test r8, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .reg_fail_ledger
    test r9, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .reg_fail_ledger
    mov rax, r10
    shr rax, 52
    test rax, rax
    jnz .reg_fail_ledger
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .reg_fail_ledger
    mov rdx, rax                    ; existing virtual end
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r9
    jc .reg_fail_ledger
    mov [rsp + 64], rax             ; existing physical end
    cmp dword [rdi + PAGE_ACCESS_RANGE.owner_id], 0
    je .reg_fail_ledger
    mov dword [rel page_access_register_failure_stage], 31
    cmp dword [rdi + PAGE_ACCESS_RANGE.flags], PAGE_ACCESS_RANGE_REQUIRED
    jne .reg_fail_ledger
    mov rdi, r8
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .reg_fail_ledger
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .reg_fail_ledger
    mov rdx, rax
    mov rdi, rdx
    dec rdi
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .reg_fail_ledger
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .reg_fail_ledger
    mov rdx, rax
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .reg_fail_ledger
    mov rdx, rax
    mov ecx, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    dec ecx
    mov rax, r8
    shr rax, cl
    and eax, 1
    mov rdi, rdx
    dec rdi
    shr rdi, cl
    and edi, 1
    cmp eax, edi
    jne .reg_fail_ledger
    mov dword [rel page_access_register_failure_stage], 35
    cmp r8, [rsp + 40]
    jb .reg_fail_ledger             ; sorted and disjoint virtual intervals
    mov [rsp + 40], rdx

    ; A registry permits exactly one virtual alias for any physical page.
    ; An identical row is idempotent; any partial or second physical alias is
    ; rejected before the registry can become ambiguous for zero_owned.
    mov ecx, [rsp + 56]
    mov dword [rsp + 72], 0         ; current row is not yet an exact match
    cmp r8, r12
    jne .reg_check_physical_overlap
    cmp r9, r13
    jne .reg_check_physical_overlap
    cmp r10, r14
    jne .reg_fail_input
    ; Idempotence is valid only for one exact row. A duplicated row means
    ; the registry invariant is already corrupt and must not be normalized.
    cmp dword [rsp + 80], 0
    jne .reg_fail_ledger
    mov eax, [rsp + 56]
    shl rax, 5
    add rax, r11
    cmp dword [rax + PAGE_ACCESS_RANGE.owner_id], r15d
    jne .reg_fail_owner_mismatch
    mov dword [rsp + 72], 1
    mov dword [rsp + 80], 1
.reg_check_physical_overlap:
    mov dword [rel page_access_register_failure_stage], 36
    mov rax, r9
    cmp rax, [rsp + 8]
    jae .reg_no_physical_overlap
    cmp r13, [rsp + 64]
    jae .reg_no_physical_overlap
    cmp dword [rsp + 72], 1
    jne .reg_fail_input
.reg_no_physical_overlap:
    ; Any virtual overlap is likewise ambiguous unless this exact row matches.
    mov dword [rel page_access_register_failure_stage], 37
    cmp r12, rdx
    jae .reg_no_virtual_overlap
    cmp r8, [rsp]
    jae .reg_no_virtual_overlap
    cmp dword [rsp + 72], 1
    jne .reg_fail_input
.reg_no_virtual_overlap:
    cmp qword [rsp + 48], 0
    jne .reg_next_existing
    cmp r8, r12
    jb .reg_next_existing
    mov ecx, [rsp + 56]
    mov [rsp + 32], rcx
    mov qword [rsp + 48], 1
.reg_next_existing:
    mov ecx, [rsp + 56]
    inc ecx
    jmp .reg_validate_loop

.reg_insert:
    mov dword [rel page_access_register_failure_stage], 40
    cmp dword [rsp + 80], 1
    je .reg_existing_success
    mov eax, [rsp + 16]
    cmp eax, [rsp + 24]
    jae .reg_fail_capacity
    ; The insertion index is the first virtual row above the new mapping; when
    ; none exists it remains the old count. Shift the tail backward if needed.
    mov eax, [rsp + 16]
    sub eax, [rsp + 32]
    jz .reg_shift_done
    mov ecx, eax
    imul ecx, PAGE_ACCESS_RANGE_size / 8
    mov eax, [rsp + 32]
    shl rax, 5
    lea rsi, [r11 + rax]
    mov rdi, rsi
    mov eax, ecx
    shl rax, 3
    add rsi, rax
    sub rsi, 8
    add rdi, rax
    add rdi, PAGE_ACCESS_RANGE_size
    sub rdi, 8
    std
    rep movsq
    cld
.reg_shift_done:
    mov eax, [rsp + 32]
    shl rax, 5
    lea rdi, [r11 + rax]
    mov [rdi + PAGE_ACCESS_RANGE.virtual_base], r12
    mov [rdi + PAGE_ACCESS_RANGE.physical_base], r13
    mov [rdi + PAGE_ACCESS_RANGE.page_count], r14
    mov [rdi + PAGE_ACCESS_RANGE.owner_id], r15d
    mov dword [rdi + PAGE_ACCESS_RANGE.flags], PAGE_ACCESS_RANGE_REQUIRED
    inc dword [rbx + PAGE_ACCESS_INFO.mapping_count]
    mov dword [rbx + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NONE
    mov eax, 1
    jmp .reg_return
.reg_existing_success:
    mov dword [rel page_access_register_failure_stage], 0
    mov dword [rbx + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NONE
    mov eax, 1
    jmp .reg_return

.reg_fail_owner_result:
    mov r8d, eax
    jmp .reg_fail_set
.reg_fail_capacity:
    mov r8d, PAGE_ACCESS_ERROR_CAPACITY
    jmp .reg_fail_set
.reg_fail_overflow:
    mov r8d, PAGE_ACCESS_ERROR_OVERFLOW
    jmp .reg_fail_set
.reg_fail_owner_mismatch:
    mov r8d, PAGE_ACCESS_ERROR_OWNER_MISMATCH
    jmp .reg_fail_set
.reg_fail_ledger:
    mov r8d, PAGE_ACCESS_ERROR_LEDGER
    jmp .reg_fail_set
.reg_fail_input:
    mov r8d, PAGE_ACCESS_ERROR_INPUT
.reg_fail_set:
    mov [rbx + PAGE_ACCESS_INFO.last_error], r8d
    xor eax, eax
    jmp .reg_return
.reg_no_info:
    xor eax, eax
.reg_return:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Zero allocator-owned pages through a previously verified writable WB mapping.
page_access_zero_owned:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    cld
    mov rbx, rdi                    ; access info
    mov rbp, rsi                    ; allocator info
    mov r12, rdx                    ; physical base
    mov r13, rcx                    ; page count
    mov r14d, r8d                   ; owner ID

    test rbx, rbx
    jz .zero_no_info
    test rbx, 7
    jnz .zero_no_info
    mov rax, rbx
    add rax, PAGE_ACCESS_INFO_size
    jc .zero_no_info
    cmp dword [rbx + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .zero_fail_input
    mov eax, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    cmp eax, 48
    je .zero_width_valid
    cmp eax, 57
    jne .zero_fail_ledger
.zero_width_valid:
    cmp dword [rbx + PAGE_ACCESS_INFO.reserved], 0
    jne .zero_fail_ledger
    test rbp, rbp
    jz .zero_fail_input
    test rbp, 7
    jnz .zero_fail_input
    mov rax, rbp
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .zero_fail_input
    cmp dword [rbp + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .zero_fail_input
    test r12, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .zero_fail_input
    test r13, r13
    jz .zero_fail_input
    test r14d, r14d
    jz .zero_fail_input
    mov rax, r13
    shr rax, 52
    test rax, rax
    jnz .zero_fail_overflow
    mov rax, r13
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r12
    jc .zero_fail_overflow
    mov [rsp], rax                  ; physical end

    mov rax, [rbp + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .zero_fail_ledger
    cmp rax, [rbx + PAGE_ACCESS_INFO.allocator_generation]
    jne .zero_fail_not_mapped

    mov rdi, rbp
    mov rsi, r12
    mov rdx, [rsp]
    mov ecx, r14d
    call page_access_owner_contains
    test eax, eax
    jnz .zero_fail_owner_result

    mov eax, [rbx + PAGE_ACCESS_INFO.mapping_capacity]
    test eax, eax
    jz .zero_fail_ledger
    cmp eax, PAGE_ACCESS_MAX_MAPPINGS
    ja .zero_fail_ledger
    mov [rsp + 8], rax              ; capacity
    mov eax, [rbx + PAGE_ACCESS_INFO.mapping_count]
    cmp eax, [rsp + 8]
    ja .zero_fail_ledger
    mov [rsp + 16], rax             ; count
    mov r15, [rbx + PAGE_ACCESS_INFO.mappings_pointer]
    test r15, r15
    jz .zero_fail_ledger
    test r15, 7
    jnz .zero_fail_ledger
    mov rax, [rsp + 8]
    shl rax, 5
    add rax, r15
    jc .zero_fail_overflow

    mov qword [rsp + 24], 0         ; matched virtual address
    mov qword [rsp + 32], 0         ; previous virtual end
    mov dword [rsp + 48], 0         ; mapping index (survives canonical helper)
    xor ecx, ecx
.zero_scan:
    mov ecx, [rsp + 48]
    cmp ecx, [rsp + 16]
    jae .zero_scan_done
    mov eax, ecx
    shl rax, 5
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGE_ACCESS_RANGE.virtual_base]
    mov r9, [rdi + PAGE_ACCESS_RANGE.physical_base]
    mov r10, [rdi + PAGE_ACCESS_RANGE.page_count]
    test r10, r10
    jz .zero_fail_ledger
    test r8, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .zero_fail_ledger
    test r9, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .zero_fail_ledger
    mov rax, r10
    shr rax, 52
    test rax, rax
    jnz .zero_fail_ledger
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .zero_fail_ledger
    mov rdx, rax                    ; virtual end
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r9
    jc .zero_fail_ledger
    mov [rsp + 40], rax             ; physical end
    mov eax, [rdi + PAGE_ACCESS_RANGE.owner_id]
    mov [rsp + 44], eax            ; mapping owner ID
    cmp dword [rdi + PAGE_ACCESS_RANGE.owner_id], 0
    je .zero_fail_ledger
    cmp dword [rdi + PAGE_ACCESS_RANGE.flags], PAGE_ACCESS_RANGE_REQUIRED
    jne .zero_fail_ledger
    cmp r8, [rsp + 32]
    jb .zero_fail_ledger
    mov [rsp + 32], rdx
    mov rdi, r8
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .zero_fail_ledger
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .zero_fail_ledger
    mov rdx, rax
    mov rdi, rdx
    dec rdi
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .zero_fail_ledger
    ; page_access_is_canonical uses RDX as scratch; reconstruct the exclusive
    ; end before checking that the interval stays within one canonical half.
    mov rax, r10
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, r8
    jc .zero_fail_ledger
    mov rdx, rax
    mov ecx, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    dec ecx
    mov rax, r8
    shr rax, cl
    and eax, 1
    mov rdi, rdx
    dec rdi
    shr rdi, cl
    and edi, 1
    cmp eax, edi
    jne .zero_fail_ledger

    ; Any physical overlap with the requested extent must be a complete
    ; containing row. A partial overlap indicates a second alias or malformed
    ; registry interval and is rejected before a write can occur.
    cmp r12, [rsp + 40]
    jae .zero_next
    mov rax, [rsp]
    cmp r9, rax
    jae .zero_next
    cmp r12, r9
    jb .zero_fail_ledger
    mov rax, [rsp]
    cmp rax, [rsp + 40]
    ja .zero_fail_ledger
    ; A containing mapping must belong to the same owner ledger record.
    mov eax, [rsp + 44]
    cmp eax, r14d
    jne .zero_fail_owner_mismatch
    cmp qword [rsp + 24], 0
    jne .zero_fail_ledger         ; multiple aliases are ambiguous for this API
    mov rax, r12
    sub rax, r9
    add rax, r8
    jc .zero_fail_ledger
    mov [rsp + 24], rax
.zero_next:
    mov ecx, [rsp + 48]
    inc ecx
    mov [rsp + 48], ecx
    jmp .zero_scan

.zero_scan_done:
    mov rdi, [rsp + 24]
    test rdi, rdi
    jz .zero_fail_not_mapped
    ; Validate the resolved target remains canonical and covers the full run.
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .zero_fail_not_mapped
    mov rdi, [rsp + 24]
    mov rax, r13
    shl rax, PAGE_ACCESS_PAGE_SHIFT
    add rax, rdi
    jc .zero_fail_not_mapped
    dec rax
    mov rdi, rax
    mov esi, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    call page_access_is_canonical
    test eax, eax
    jz .zero_fail_not_mapped
    mov ecx, [rbx + PAGE_ACCESS_INFO.virtual_address_bits]
    dec ecx
    mov rax, [rsp + 24]
    shr rax, cl
    and eax, 1
    mov rdx, [rsp + 24]
    mov r10, r13
    shl r10, PAGE_ACCESS_PAGE_SHIFT
    add rdx, r10
    dec rdx
    shr rdx, cl
    and edx, 1
    cmp eax, edx
    jne .zero_fail_not_mapped

    ; Each page is 512 qwords. Mapping is registered writable WB normal RAM.
    mov rdi, [rsp + 24]
    mov rcx, r13
    shl rcx, 9
    xor eax, eax
    cld
    rep stosq
    mov dword [rbx + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NONE
    mov eax, 1
    jmp .zero_return

.zero_fail_owner_result:
    mov r8d, eax
    jmp .zero_fail_set
.zero_fail_overflow:
    mov r8d, PAGE_ACCESS_ERROR_OVERFLOW
    jmp .zero_fail_set
.zero_fail_not_mapped:
    mov r8d, PAGE_ACCESS_ERROR_NOT_MAPPED
    jmp .zero_fail_set
.zero_fail_owner_mismatch:
    mov r8d, PAGE_ACCESS_ERROR_OWNER_MISMATCH
    jmp .zero_fail_set
.zero_fail_ledger:
    mov r8d, PAGE_ACCESS_ERROR_LEDGER
    jmp .zero_fail_set
.zero_fail_input:
    mov r8d, PAGE_ACCESS_ERROR_INPUT
.zero_fail_set:
    mov [rbx + PAGE_ACCESS_INFO.last_error], r8d
    xor eax, eax
    jmp .zero_return
.zero_no_info:
    xor eax, eax
.zero_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


SECTION .bss nobits alloc noexec write align=16
alignb 4
page_access_owner_failure_stage:
    resd 1
page_access_owner_failure_index:
    resd 1


SECTION .bss nobits alloc noexec write align=16
alignb 4
page_access_register_failure_stage:
    resd 1
page_access_register_failure_index:
    resd 1
