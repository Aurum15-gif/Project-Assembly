; Project Assembly - exclusive physical-MMIO ownership registry.
;
; mmio_registry_init(RDI=registry, RSI=entry storage, EDX=capacity)
;   EAX = MMIO_REGISTRY_STATUS_*.
; mmio_registry_claim(RDI=registry, RSI=physical base, RDX=byte length,
;                     RCX=nonzero owner key, R8D=resource kind,
;                     R9=MMIO_REGISTRY_HANDLE* output)
;   EAX = status. The output handle is written only on success.
; mmio_registry_release(RDI=registry, RSI=const handle)
;   EAX = status; rejects stale, forged, or already-released handles.
; mmio_registry_validate(RDI=registry)
;   EAX = 1 only when every record is internally valid and mutually exclusive.
;
; This is a bounded spin-locked ledger, not a page-table mapper or device
; driver. It changes no hardware state and is not called by startup.

BITS 64
DEFAULT REL

%include "include/mmio_registry.inc"

GLOBAL mmio_registry_init
GLOBAL mmio_registry_claim
GLOBAL mmio_registry_release
GLOBAL mmio_registry_validate

SECTION .text

; ---------------------------------------------------------------------------
; Initialize a private registry before publishing its address to other CPUs.
; The header and entry array must be disjoint and 8-byte aligned.
; ---------------------------------------------------------------------------
mmio_registry_init:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    test r12, r12
    jz .init_invalid
    test r13, r13
    jz .init_invalid
    test r12, 7
    jnz .init_invalid
    test r13, 7
    jnz .init_invalid
    cmp r14d, 1
    jb .init_invalid
    cmp r14d, MMIO_REGISTRY_MAX_ENTRIES
    ja .init_invalid

    mov rax, r12
    add rax, MMIO_REGISTRY_INFO_size
    jc .init_invalid
    mov rbp, rax                    ; header end
    mov rax, r14
    imul rax, MMIO_REGISTRY_ENTRY_size
    add rax, r13
    jc .init_invalid
    mov r15, rax                    ; entry-array end
    cmp r13, rbp
    jae .init_disjoint
    cmp r12, r15
    jb .init_invalid
.init_disjoint:
    ; Clear the registry header and caller-provided fixed-capacity storage.
    mov rdi, r12
    xor eax, eax
    mov ecx, MMIO_REGISTRY_INFO_size / 8
    cld
    rep stosq
    mov rdi, r13
    mov ecx, r14d
    imul rcx, MMIO_REGISTRY_ENTRY_size / 8
    xor eax, eax
    cld
    rep stosq

    mov [r12 + MMIO_REGISTRY_INFO.capacity], r14d
    mov [r12 + MMIO_REGISTRY_INFO.entries_pointer], r13
    mov qword [r12 + MMIO_REGISTRY_INFO.next_generation], 1
    mov dword [r12 + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    xor eax, eax
    jmp .init_return
.init_invalid:
    mov eax, MMIO_REGISTRY_STATUS_INVALID
.init_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Claim a page-aligned half-open physical interval. Every active ledger record
; is revalidated under the lock; overlapping claims are rejected even when
; they use the same owner key. Generation zero and wrap are never issued.
; ---------------------------------------------------------------------------
mmio_registry_claim:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; registry
    mov r14, rsi                    ; new physical base
    mov rax, rsi
    test r14, r14
    jz .claim_invalid
    test r14, 0xFFF
    jnz .claim_invalid
    test rdx, rdx
    jz .claim_invalid
    test rdx, 0xFFF
    jnz .claim_invalid
    add rax, rdx
    jc .claim_invalid
    mov r15, rax                    ; exclusive end
    mov rbx, rcx                    ; owner key
    test rbx, rbx
    jz .claim_invalid
    cmp r8d, MMIO_RESOURCE_KIND_ECAM
    jb .claim_invalid
    cmp r8d, MMIO_RESOURCE_KIND_OTHER
    ja .claim_invalid
    mov rbp, r9                     ; output handle
    test rbp, rbp
    jz .claim_invalid
    test rbp, 7
    jnz .claim_invalid

    ; Validate immutable header fields and pointer extents before locking.
    test r12, r12
    jz .claim_invalid
    test r12, 7
    jnz .claim_invalid
    cmp dword [r12 + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    jne .claim_invalid
    cmp qword [r12 + MMIO_REGISTRY_INFO.reserved0], 0
    jne .claim_invalid
    mov r10d, [r12 + MMIO_REGISTRY_INFO.capacity]
    cmp r10d, 1
    jb .claim_invalid
    cmp r10d, MMIO_REGISTRY_MAX_ENTRIES
    ja .claim_invalid
    mov r13, [r12 + MMIO_REGISTRY_INFO.entries_pointer]
    test r13, r13
    jz .claim_invalid
    test r13, 7
    jnz .claim_invalid
    mov rax, r12
    add rax, MMIO_REGISTRY_INFO_size
    jc .claim_invalid
    mov rdi, r10
    imul rdi, MMIO_REGISTRY_ENTRY_size
    add rdi, r13
    jc .claim_invalid
    ; Header and entry storage must remain disjoint after initialization.
    cmp r13, rax
    jae .claim_header_disjoint
    cmp r12, rdi
    jb .claim_invalid
.claim_header_disjoint:
    ; Handle output must not alias either registry metadata or entry storage.
    mov rax, rbp
    add rax, MMIO_REGISTRY_HANDLE_size
    jc .claim_invalid
    mov rdx, r12
    add rdx, MMIO_REGISTRY_INFO_size
    cmp rbp, rdx
    jae .claim_handle_header_disjoint
    cmp r12, rax
    jb .claim_invalid
.claim_handle_header_disjoint:
    cmp rbp, rdi
    jae .claim_handle_entries_disjoint
    cmp r13, rax
    jb .claim_invalid
.claim_handle_entries_disjoint:
    sub rsp, 8
    mov [rsp], r8d                 ; temporary kind, preserves call alignment

.claim_lock_retry:
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword [r12 + MMIO_REGISTRY_INFO.lock], edx
    jz .claim_locked
    cmp eax, 1
    jne .claim_corrupt_unlocked
    pause
    jmp .claim_lock_retry

.claim_locked:
    mov rdi, r12
    mov rsi, r13
    call mmio_registry_validate_locked
    test eax, eax
    jz .claim_corrupt_locked

    mov r10d, [r12 + MMIO_REGISTRY_INFO.capacity]
    xor r11d, r11d                 ; index
    mov r9d, 0xFFFFFFFF            ; first free slot, if any
    xor r8d, r8d                   ; conflict flag
.claim_scan:
    cmp r11d, r10d
    jae .claim_scan_done
    mov eax, r11d
    imul rax, MMIO_REGISTRY_ENTRY_size
    lea rdi, [r13 + rax]
    cmp dword [rdi + MMIO_REGISTRY_ENTRY.flags], 0
    jne .claim_scan_active
    cmp r9d, 0xFFFFFFFF
    jne .claim_scan_next
    mov r9d, r11d
    jmp .claim_scan_next
.claim_scan_active:
    mov rax, [rdi + MMIO_REGISTRY_ENTRY.base]
    mov rdx, [rdi + MMIO_REGISTRY_ENTRY.length]
    add rdx, rax
    jc .claim_corrupt_locked
    cmp rax, r15
    jae .claim_scan_next
    cmp rdx, r14
    jbe .claim_scan_next
    mov r8d, 1
.claim_scan_next:
    inc r11d
    jmp .claim_scan

.claim_scan_done:
    test r8d, r8d
    jnz .claim_conflict_locked
    cmp r9d, 0xFFFFFFFF
    je .claim_capacity_locked
    mov rax, [r12 + MMIO_REGISTRY_INFO.next_generation]
    test rax, rax
    jz .claim_generation_locked
    cmp rax, -1
    je .claim_generation_locked

    ; Fill the slot completely before publishing its ACTIVE flag.
    mov r11d, r9d
    mov rdi, r11
    imul rdi, MMIO_REGISTRY_ENTRY_size
    add rdi, r13
    mov [rdi + MMIO_REGISTRY_ENTRY.base], r14
    mov rax, r15
    sub rax, r14
    mov [rdi + MMIO_REGISTRY_ENTRY.length], rax
    mov [rdi + MMIO_REGISTRY_ENTRY.owner], rbx
    mov rax, [r12 + MMIO_REGISTRY_INFO.next_generation]
    mov [rdi + MMIO_REGISTRY_ENTRY.generation], rax
    mov eax, [rsp]
    mov [rdi + MMIO_REGISTRY_ENTRY.kind], eax
    mov qword [rdi + MMIO_REGISTRY_ENTRY.reserved0], 0
    mov dword [rdi + MMIO_REGISTRY_ENTRY.flags], MMIO_REGISTRY_ENTRY_ACTIVE
    inc rax
    mov [r12 + MMIO_REGISTRY_INFO.next_generation], rax
    inc dword [r12 + MMIO_REGISTRY_INFO.active_count]

    mov [rbp + MMIO_REGISTRY_HANDLE.slot_index], r11d
    mov dword [rbp + MMIO_REGISTRY_HANDLE.reserved0], 0
    mov rax, [rdi + MMIO_REGISTRY_ENTRY.generation]
    mov [rbp + MMIO_REGISTRY_HANDLE.generation], rax
    mov [rbp + MMIO_REGISTRY_HANDLE.owner], rbx
    mov eax, MMIO_REGISTRY_STATUS_OK
    jmp .claim_unlock

.claim_conflict_locked:
    mov eax, MMIO_REGISTRY_STATUS_CONFLICT
    jmp .claim_unlock
.claim_capacity_locked:
    mov eax, MMIO_REGISTRY_STATUS_CAPACITY
    jmp .claim_unlock
.claim_generation_locked:
    mov eax, MMIO_REGISTRY_STATUS_GENERATION
    jmp .claim_unlock
.claim_corrupt_locked:
    mov eax, MMIO_REGISTRY_STATUS_CORRUPT
.claim_unlock:
    mov dword [r12 + MMIO_REGISTRY_INFO.lock], 0
    add rsp, 8
    jmp .claim_return
.claim_corrupt_unlocked:
    mov eax, MMIO_REGISTRY_STATUS_CORRUPT
    add rsp, 8
    jmp .claim_return
.claim_invalid:
    mov eax, MMIO_REGISTRY_STATUS_INVALID
.claim_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Release requires the exact slot, generation, and owner tuple. A successful
; release clears both the slot and handle; old copied handles become stale.
; ---------------------------------------------------------------------------
mmio_registry_release:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                     ; align internal helper call

    mov r12, rdi
    mov rbp, rsi
    test r12, r12
    jz .release_invalid
    test rbp, rbp
    jz .release_invalid
    test r12, 7
    jnz .release_invalid
    test rbp, 7
    jnz .release_invalid
    cmp dword [r12 + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    jne .release_invalid
    cmp qword [r12 + MMIO_REGISTRY_INFO.reserved0], 0
    jne .release_invalid
    mov r10d, [r12 + MMIO_REGISTRY_INFO.capacity]
    cmp r10d, 1
    jb .release_invalid
    cmp r10d, MMIO_REGISTRY_MAX_ENTRIES
    ja .release_invalid
    mov r13, [r12 + MMIO_REGISTRY_INFO.entries_pointer]
    test r13, r13
    jz .release_invalid
    test r13, 7
    jnz .release_invalid
    mov rax, r12
    add rax, MMIO_REGISTRY_INFO_size
    jc .release_invalid
    mov rdi, r10
    imul rdi, MMIO_REGISTRY_ENTRY_size
    add rdi, r13
    jc .release_invalid
    cmp r13, rax
    jae .release_registry_disjoint
    cmp r12, rdi
    jb .release_invalid
.release_registry_disjoint:
    mov rdx, rbp
    add rdx, MMIO_REGISTRY_HANDLE_size
    jc .release_invalid
    ; Reject output-token aliases with either registry storage interval.
    cmp rbp, rax
    jae .release_handle_header_disjoint
    cmp rdx, r12
    jbe .release_handle_header_disjoint
    jmp .release_invalid
.release_handle_header_disjoint:
    cmp rbp, rdi
    jae .release_lock
    cmp rdx, r13
    jbe .release_lock
    jmp .release_invalid

.release_lock:
.release_lock_retry:
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword [r12 + MMIO_REGISTRY_INFO.lock], edx
    jz .release_locked
    cmp eax, 1
    jne .release_corrupt_unlocked
    pause
    jmp .release_lock_retry

.release_locked:
    mov rdi, r12
    mov rsi, r13
    call mmio_registry_validate_locked
    test eax, eax
    jz .release_corrupt_locked

    mov r14d, [rbp + MMIO_REGISTRY_HANDLE.slot_index]
    cmp dword [rbp + MMIO_REGISTRY_HANDLE.reserved0], 0
    jne .release_stale_locked
    mov r15, [rbp + MMIO_REGISTRY_HANDLE.generation]
    test r15, r15
    jz .release_stale_locked
    mov rbx, [rbp + MMIO_REGISTRY_HANDLE.owner]
    test rbx, rbx
    jz .release_stale_locked
    cmp r14d, [r12 + MMIO_REGISTRY_INFO.capacity]
    jae .release_stale_locked
    mov rax, r14
    imul rax, MMIO_REGISTRY_ENTRY_size
    lea rdi, [r13 + rax]
    cmp dword [rdi + MMIO_REGISTRY_ENTRY.flags], MMIO_REGISTRY_ENTRY_ACTIVE
    jne .release_stale_locked
    cmp [rdi + MMIO_REGISTRY_ENTRY.generation], r15
    jne .release_stale_locked
    cmp [rdi + MMIO_REGISTRY_ENTRY.owner], rbx
    jne .release_stale_locked
    cmp dword [r12 + MMIO_REGISTRY_INFO.active_count], 0
    je .release_corrupt_locked

    ; Clear entry and caller token while exclusive ownership is held.
    xor eax, eax
    mov ecx, MMIO_REGISTRY_ENTRY_size / 8
    cld
    rep stosq
    mov rdi, rbp
    mov ecx, MMIO_REGISTRY_HANDLE_size / 8
    xor eax, eax
    cld
    rep stosq
    dec dword [r12 + MMIO_REGISTRY_INFO.active_count]
    mov eax, MMIO_REGISTRY_STATUS_OK
    jmp .release_unlock
.release_stale_locked:
    mov eax, MMIO_REGISTRY_STATUS_STALE
    jmp .release_unlock
.release_corrupt_locked:
    mov eax, MMIO_REGISTRY_STATUS_CORRUPT
.release_unlock:
    mov dword [r12 + MMIO_REGISTRY_INFO.lock], 0
    jmp .release_return
.release_corrupt_unlocked:
    mov eax, MMIO_REGISTRY_STATUS_CORRUPT
    jmp .release_return
.release_invalid:
    mov eax, MMIO_REGISTRY_STATUS_INVALID
.release_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; Public integrity check. It serializes with claim/release and checks active
; counts, per-record fields, generation/owner values, and pairwise exclusivity.
; ---------------------------------------------------------------------------
mmio_registry_validate:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                     ; align internal helper call

    mov r12, rdi
    test r12, r12
    jz .validate_invalid
    test r12, 7
    jnz .validate_invalid
    cmp dword [r12 + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    jne .validate_invalid
    cmp qword [r12 + MMIO_REGISTRY_INFO.reserved0], 0
    jne .validate_invalid
    mov r10d, [r12 + MMIO_REGISTRY_INFO.capacity]
    cmp r10d, 1
    jb .validate_invalid
    cmp r10d, MMIO_REGISTRY_MAX_ENTRIES
    ja .validate_invalid
    mov r13, [r12 + MMIO_REGISTRY_INFO.entries_pointer]
    test r13, r13
    jz .validate_invalid
    test r13, 7
    jnz .validate_invalid
    mov rax, r12
    add rax, MMIO_REGISTRY_INFO_size
    jc .validate_invalid
    mov rdi, r10
    imul rdi, MMIO_REGISTRY_ENTRY_size
    add rdi, r13
    jc .validate_invalid
    cmp r13, rax
    jae .validate_disjoint
    cmp r12, rdi
    jb .validate_invalid
.validate_disjoint:
.validate_lock_retry:
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword [r12 + MMIO_REGISTRY_INFO.lock], edx
    jz .validate_locked
    cmp eax, 1
    jne .validate_invalid
    pause
    jmp .validate_lock_retry
.validate_locked:
    mov rdi, r12
    mov rsi, r13
    call mmio_registry_validate_locked
    mov ebx, eax
    mov dword [r12 + MMIO_REGISTRY_INFO.lock], 0
    mov eax, ebx
    jmp .validate_return
.validate_invalid:
    xor eax, eax
.validate_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Internal helper called only while registry lock is held.
; RDI=registry, RSI=entries. Preserves all callee-saved registers.
mmio_registry_validate_locked:
    sub rsp, 32
    mov [rsp + 16], rdi             ; registry pointer survives inner scan
    mov r10d, [rdi + MMIO_REGISTRY_INFO.capacity]
    mov r9d, [rdi + MMIO_REGISTRY_INFO.active_count]
    cmp r9d, r10d
    ja .ledger_invalid
    cmp qword [rdi + MMIO_REGISTRY_INFO.next_generation], 0
    je .ledger_invalid
    xor r8d, r8d                    ; outer index
    xor r9d, r9d                    ; recomputed active count
.ledger_outer:
    cmp r8d, r10d
    jae .ledger_outer_done
    mov rax, r8
    imul rax, MMIO_REGISTRY_ENTRY_size
    lea rdx, [rsi + rax]
    mov eax, [rdx + MMIO_REGISTRY_ENTRY.flags]
    test eax, eax
    jz .ledger_empty
    cmp eax, MMIO_REGISTRY_ENTRY_ACTIVE
    jne .ledger_invalid

    mov r11, [rdx + MMIO_REGISTRY_ENTRY.base]
    test r11, r11
    jz .ledger_invalid
    test r11, 0xFFF
    jnz .ledger_invalid
    mov rax, [rdx + MMIO_REGISTRY_ENTRY.length]
    test rax, rax
    jz .ledger_invalid
    test rax, 0xFFF
    jnz .ledger_invalid
    add rax, r11
    jc .ledger_invalid
    mov [rsp], r11                  ; outer base
    mov [rsp + 8], rax              ; outer end
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.owner], 0
    je .ledger_invalid
    mov rax, [rdx + MMIO_REGISTRY_ENTRY.generation]
    test rax, rax
    jz .ledger_invalid
    mov rdi, [rsp + 16]
    cmp rax, [rdi + MMIO_REGISTRY_INFO.next_generation]
    jae .ledger_invalid
    mov [rsp + 24], rax             ; outer generation
    cmp dword [rdx + MMIO_REGISTRY_ENTRY.kind], MMIO_RESOURCE_KIND_ECAM
    jb .ledger_invalid
    cmp dword [rdx + MMIO_REGISTRY_ENTRY.kind], MMIO_RESOURCE_KIND_OTHER
    ja .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.reserved0], 0
    jne .ledger_invalid
    inc r9d

    ; Compare this interval with every later active interval.
    mov ecx, r8d
    inc ecx
.ledger_inner:
    cmp ecx, r10d
    jae .ledger_next_outer
    mov rax, rcx
    imul rax, MMIO_REGISTRY_ENTRY_size
    lea rdx, [rsi + rax]
    mov eax, [rdx + MMIO_REGISTRY_ENTRY.flags]
    test eax, eax
    jz .ledger_inner_next
    cmp eax, MMIO_REGISTRY_ENTRY_ACTIVE
    jne .ledger_invalid
    mov rax, [rdx + MMIO_REGISTRY_ENTRY.generation]
    test rax, rax
    jz .ledger_invalid
    mov rdi, [rsp + 16]
    cmp rax, [rdi + MMIO_REGISTRY_INFO.next_generation]
    jae .ledger_invalid
    cmp rax, [rsp + 24]
    je .ledger_invalid             ; generations are unique within a registry
    mov rax, [rdx + MMIO_REGISTRY_ENTRY.base]
    test rax, rax
    jz .ledger_invalid
    test rax, 0xFFF
    jnz .ledger_invalid
    mov rdi, [rdx + MMIO_REGISTRY_ENTRY.length]
    test rdi, rdi
    jz .ledger_invalid
    test rdi, 0xFFF
    jnz .ledger_invalid
    add rdi, rax
    jc .ledger_invalid
    cmp rax, [rsp + 8]
    jae .ledger_inner_next
    cmp rdi, [rsp]
    jbe .ledger_inner_next
    jmp .ledger_invalid
.ledger_inner_next:
    inc ecx
    jmp .ledger_inner

.ledger_empty:
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.base], 0
    jne .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.length], 0
    jne .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.owner], 0
    jne .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.generation], 0
    jne .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.kind], 0
    jne .ledger_invalid
    cmp qword [rdx + MMIO_REGISTRY_ENTRY.reserved0], 0
    jne .ledger_invalid
.ledger_next_outer:
    inc r8d
    jmp .ledger_outer
.ledger_outer_done:
    mov rdx, [rsp + 16]
    cmp r9d, [rdx + MMIO_REGISTRY_INFO.active_count]
    jne .ledger_invalid
    mov eax, 1
    add rsp, 32
    ret
.ledger_invalid:
    xor eax, eax
    add rsp, 32
    ret
