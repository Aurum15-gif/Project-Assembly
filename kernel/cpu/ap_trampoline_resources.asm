; Project Assembly - transactional physical resource reservation for one AP.
;
; The BSP allocates a contiguous stack and CPU-local extent from the checked
; physical page allocator. A failed second claim rolls the first claim back.
; If rollback itself fails, the record is retained in ROLLBACK_REQUIRED state
; with the still-owned extent recorded for explicit recovery. This module never
; maps pages, zeros page contents, changes CR3/TLB state, or sends INIT/SIPI.

BITS 64
DEFAULT REL

%include "include/ap_trampoline.inc"
%include "include/apic_info.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging_smp.inc"

EXTERN paging_global_lock_is_owned
EXTERN paging_smp_reclamation_allowed
EXTERN page_allocator_claim
EXTERN page_allocator_release
EXTERN page_access_owner_contains
EXTERN ap_trampoline_validate_root
EXTERN ap_trampoline_validate_canonical

GLOBAL ap_trampoline_resources_allocate
GLOBAL ap_trampoline_resources_bind

SECTION .text

%define RES_LOCAL_RECORD_END       0
%define RES_LOCAL_ALLOC_END        8
%define RES_LOCAL_FREE_END        16
%define RES_LOCAL_OWNER_END       24
%define RES_LOCAL_INITIAL_GEN     32
%define RES_LOCAL_REQUEST_END      40

%macro RES_REQUIRE_DISJOINT 5
    ; Load both starts into registers so stack-local end operands are legal
    ; without memory-to-memory CMP. RAX/RDX are scratch at every call site.
    mov rax, %1
    cmp rax, %4
    jae %%disjoint
    mov rdx, %3
    cmp rdx, %2
    jae %%disjoint
    jmp %5
%%disjoint:
%endmacro

; ap_trampoline_resources_allocate(RDI=AP_TRAMPOLINE_RESOURCE_RECORD *, RSI=AP_TRAMPOLINE_REQUEST *)
; Returns AP_TRAMPOLINE_RESOURCE_STATUS_* in EAX.
;
; The input record must be EMPTY and initialized with VALID, APIC_ID,
; launch_generation, allocator_info, stack_bytes and cpu_local_bytes. Output
; physical bases/page counts and allocator_generation are published before
; READY. Stack size is page granular (4..64 KiB); CPU-local bytes may be
; sub-page (1..16 KiB); the request VA offset is included when rounding the
; physical claim to whole pages.
ap_trampoline_resources_allocate:
    test rdi, rdi
    jz .invalid_nostack
    test rsi, rsi
    jz .invalid_nostack
    test rdi, 15
    jnz .invalid_nostack
    test rsi, 15
    jnz .invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56                    ; aligned; includes request end
    cld

    mov r12, rdi                    ; resource record
    mov rbp, rsi                    ; AP request for exact CPU-local page offset
    mov rax, rbp
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .invalid
    mov [rsp + RES_LOCAL_REQUEST_END], rax
    mov rax, r12
    add rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    jc .invalid
    mov [rsp + RES_LOCAL_RECORD_END], rax
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    cmp qword [rbp + AP_TRAMPOLINE_REQUEST.launch_generation], 0
    je .invalid
    mov rax, [rbp + AP_TRAMPOLINE_REQUEST.launch_generation]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .invalid
    cmp dword [rbp + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .invalid
    cmp qword [rbp + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .invalid
    cmp qword [rbp + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .invalid
    mov rdi, [rbp + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov esi, [rbp + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    jne .state
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    jne .invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    jne .invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0
    jne .invalid
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], 0
    je .invalid
    ; All output fields must be zero before an allocation attempt.
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation]
    or rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    or rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    or rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    or rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    test rax, rax
    jnz .invalid

    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .invalid
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .invalid
    mov r14, rax
    shr r14, PAGE_ALLOCATOR_PAGE_SHIFT ; exact stack page count
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    test rax, rax
    jz .invalid
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .invalid
    ; The complete byte extent, not only its first byte, must remain canonical.
    mov rdi, [rbp + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov rdx, rdi
    add rdx, rax
    jc .invalid
    test rdx, rdx
    jz .invalid
    dec rdx
    mov rdi, rdx
    mov esi, [rbp + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    mov rcx, [rbp + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rcx, rcx
    jz .invalid
    and ecx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, rcx                    ; include the object's offset in its first page
    jc .invalid
    add rax, PAGE_ALLOCATOR_PAGE_SIZE - 1
    jc .invalid
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov r15, rax                    ; exact physical pages intersecting the object

    mov r13, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    test r13, r13
    jz .invalid
    test r13, 7
    jnz .invalid
    mov rax, r13
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .invalid
    mov [rsp + RES_LOCAL_ALLOC_END], rax
    cmp dword [r13 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .invalid

    ; Check the complete record, allocator header, and full-capacity arrays for
    ; wrap and pairwise overlap before any allocation can mutate the ledger.
    mov eax, [r13 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test eax, eax
    jz .capacity
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .capacity
    mov ecx, [r13 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp ecx, eax
    ja .invalid
    mov r8, [r13 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test r8, r8
    jz .invalid
    test r8, 7
    jnz .invalid
    mov rax, [r13 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, r8
    jc .invalid
    mov [rsp + RES_LOCAL_FREE_END], rax

    mov eax, [r13 + PAGE_ALLOCATOR_INFO.owner_capacity]
    test eax, eax
    jz .capacity
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .capacity
    mov ecx, [r13 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp ecx, eax
    ja .invalid
    add ecx, 2                      ; both claims need owner-ledger slots
    jc .capacity
    cmp ecx, eax
    ja .capacity
    mov r9, [r13 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    mov eax, [r13 + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, r9
    jc .invalid
    mov [rsp + RES_LOCAL_OWNER_END], rax

    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r13, [rsp + RES_LOCAL_ALLOC_END], .invalid
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r8, [rsp + RES_LOCAL_FREE_END], .invalid
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], r8, [rsp + RES_LOCAL_FREE_END], .invalid
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    RES_REQUIRE_DISJOINT r8, [rsp + RES_LOCAL_FREE_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    RES_REQUIRE_DISJOINT r8, [rsp + RES_LOCAL_FREE_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    RES_REQUIRE_DISJOINT r9, [rsp + RES_LOCAL_OWNER_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid

    mov rax, [r13 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .invalid
    cmp rax, -3                    ; reserve room below the terminal generation
    jae .generation
    mov [rsp + RES_LOCAL_INITIAL_GEN], rax

    ; The allocator is BSP-only at this stage. Keep IF clear and prove this
    ; CPU owns the shared mutation lock before scanning the free list.
    pushfq
    pop rax
    test rax, 0x200
    jnz .lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .lock
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .lock

    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_CLAIMING
    mfence

    ; First-fit a single contiguous stack run and claim it with the dedicated
    ; owner ID. page_allocator_claim revalidates the entire free/owner ledger.
    mov rdi, r13
    mov rsi, r14
    call .find_free_run
    cmp eax, 1
    je .stack_candidate
    cmp eax, 0
    je .no_space
    jmp .invalid_claim
.stack_candidate:
    mov rbx, rdx                    ; stack physical base
    mov rdi, r13
    mov rsi, rbx
    mov rdx, r14
    mov ecx, PAGE_OWNER_AP_STACK
    call page_allocator_claim
    cmp eax, 1
    jne .claim_failure
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], rbx
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], r14

    mov rax, [rsp + RES_LOCAL_INITIAL_GEN]
    inc rax
    cmp [r13 + PAGE_ALLOCATOR_INFO.generation], rax
    jne .generation_recovery

    ; Search again after the stack claim. The allocator has split/trimmed the
    ; free list, so this guarantees the CPU-local extent cannot overlap it.
    mov rdi, r13
    mov rsi, r15
    call .find_free_run
    cmp eax, 1
    je .cpu_local_candidate
    cmp eax, 0
    je .rollback_no_space
    jmp .rollback_invalid
.cpu_local_candidate:
    mov rbp, rdx                    ; CPU-local physical base
    mov rdi, r13
    mov rsi, rbp
    mov rdx, r15
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_allocator_claim
    cmp eax, 1
    jne .rollback_allocator
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], rbp
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], r15

    mov rax, [rsp + RES_LOCAL_INITIAL_GEN]
    add rax, 2
    jc .generation_recovery
    cmp [r13 + PAGE_ALLOCATOR_INFO.generation], rax
    jne .generation_recovery
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_OK
    jmp .return

.rollback_no_space:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_NO_SPACE
    jmp .rollback_stack
.rollback_allocator:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_ALLOCATOR
.rollback_stack:
    ; Second allocation failed. Return the first extent immediately. The generic
    ; allocator release is itself lock/barrier checked and owner-tag checked.
    mov rdi, r13
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    mov ecx, PAGE_OWNER_AP_STACK
    call page_allocator_release
    cmp eax, 1
    jne .rollback_failed
    mov rax, [rsp + RES_LOCAL_INITIAL_GEN]
    add rax, 2
    jc .rollback_generation
    cmp [r13 + PAGE_ALLOCATOR_INFO.generation], rax
    jne .rollback_generation
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], 0
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 0
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    mov eax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error] ; preserve original failure reason
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    jmp .return

.rollback_failed:
    mov eax, [r13 + PAGE_ALLOCATOR_INFO.last_error]
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], eax
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
    jmp .return

.rollback_invalid:
    ; The allocator snapshot became malformed after the first successful claim.
    ; Do not guess whether the ledger is safe to mutate; preserve the claim.
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    jmp .mark_recovery
.generation_recovery:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
.mark_recovery:
    mov rax, [r13 + PAGE_ALLOCATOR_INFO.generation]
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
    jmp .return
.rollback_generation:
    ; Release succeeded but the mutation counter is no longer the exact expected
    ; value. The pages are no longer owned; publish EMPTY, but report corruption.
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], 0
    mov qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 0
    mov rax, [r13 + PAGE_ALLOCATOR_INFO.generation]
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
    jmp .return

.claim_failure:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_ALLOCATOR
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ALLOCATOR
    jmp .return
.no_space:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_NO_SPACE
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_NO_SPACE
    jmp .return
.invalid_claim:
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    mfence
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    jmp .return

.capacity:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_CAPACITY
    jmp .set_empty_error
.generation:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
    jmp .set_empty_error
.lock:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
.set_empty_error:
    mov [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], eax
    jmp .return
.state:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_STATE
    jmp .return
.invalid:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
.return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.invalid_nostack:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    ret

; Private checked first-fit selector.
; Input: RDI=allocator, RSI=page_count. Output: EAX=1 and RDX=base;
; EAX=0 means no contiguous run, EAX=2 means malformed allocator metadata.
; It validates the complete free list and its counters before returning a base.
.find_free_run:
    test rdi, rdi
    jz .find_bad_nostack
    test rdi, 7
    jnz .find_bad_nostack
    test rsi, rsi
    jz .find_bad_nostack
    push rbx
    push rbp
    mov rbp, rdi                    ; preserve allocator pointer during the scan
    mov eax, [rbp + PAGE_ALLOCATOR_INFO.flags]
    cmp eax, PAGE_ALLOCATOR_FLAG_VALID
    jne .find_bad
    mov r8d, [rbp + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp r8d, [rbp + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .find_bad
    cmp r8d, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .find_bad
    cmp dword [rbp + PAGE_ALLOCATOR_INFO.free_range_capacity], PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .find_bad
    mov r9, [rbp + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test r9, r9
    jz .find_bad
    test r9, 7
    jnz .find_bad
    mov eax, [rbp + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, r9
    jc .find_bad
    mov rax, [rbp + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [rbp + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .find_bad
    cmp rax, [rbp + PAGE_ALLOCATOR_INFO.total_pages]
    jne .find_bad
    xor ebx, ebx                    ; first fitting physical base, zero is invalid
    xor ecx, ecx                    ; range index
    xor r10d, r10d                  ; free page sum
    xor r11d, r11d                  ; previous end
.find_loop:
    cmp ecx, r8d
    jae .find_done
    mov eax, ecx
    shl rax, 4
    lea rdx, [r9 + rax]
    mov rax, [rdx + PAGE_FREE_RANGE.base]
    mov rdx, [rdx + PAGE_FREE_RANGE.page_count]
    test rdx, rdx
    jz .find_bad
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .find_bad
    test rax, rax
    jz .find_bad
    mov rdi, rdx
    shr rdi, 52
    test rdi, rdi
    jnz .find_bad
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .find_bad
    test ecx, ecx
    jz .find_first
    cmp rax, r11
    jbe .find_bad                 ; overlap or non-coalesced adjacency
.find_first:
    mov r11, rdx
    ; Accumulate original page count after validating its byte conversion.
    mov eax, ecx
    shl rax, 4
    lea rdi, [r9 + rax]
    mov rax, [rdi + PAGE_FREE_RANGE.page_count]
    add r10, rax
    jc .find_bad
    cmp rax, rsi
    jb .find_next
    test rbx, rbx
    jnz .find_next
    mov rbx, [rdi + PAGE_FREE_RANGE.base]
.find_next:
    inc ecx
    jmp .find_loop
.find_done:
    cmp r10, [rbp + PAGE_ALLOCATOR_INFO.free_pages]
    jne .find_bad
    test rbx, rbx
    jz .find_none
    mov rdx, rbx
    mov eax, 1
    pop rbp
    pop rbx
    ret
.find_none:
    xor eax, eax
    pop rbp
    pop rbx
    ret
.find_bad:
    mov eax, 2
    pop rbp
    pop rbx
    ret
.find_bad_nostack:
    mov eax, 2
    ret

; Bind a READY allocation to an already mapped request/context pair.
; RDI=resource record, RSI=AP_TRAMPOLINE_REQUEST, RDX=validate context.
; Returns EAX=1 only when owner-ledger and complete virtual/physical root proof
; succeeds. It updates the context transactionally and restores old fields on
; any failed proof. Caller holds the BSP mutation lock with IF=0.
ap_trampoline_resources_bind:
    test rdi, rdi
    jz .bind_bad_nostack
    test rsi, rsi
    jz .bind_bad_nostack
    test rdx, rdx
    jz .bind_bad_nostack
    test rdi, 15
    jnz .bind_bad_nostack
    test rsi, 15
    jnz .bind_bad_nostack
    test rdx, 7
    jnz .bind_bad_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168                   ; aligned; saved context and interval endpoints
    mov r12, rdi                   ; resource record
    mov r13, rsi                   ; request
    mov r14, rdx                   ; validation context

    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .bind_bad
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .bind_bad
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0
    jne .bind_bad
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], 0
    je .bind_bad
    cmp [r13 + AP_TRAMPOLINE_REQUEST.cookie], r14
    jne .bind_bad
    mov rax, r13
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .bind_bad
    mov [rsp + 56], rax             ; request end
    mov rax, r12
    add rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    jc .bind_bad
    mov [rsp + 72], rax             ; resource record end
    mov rax, r14
    add rax, AP_TRAMPOLINE_VALIDATE_CONTEXT_size
    jc .bind_bad
    mov [rsp + 64], rax             ; validation context end
    RES_REQUIRE_DISJOINT r12, [rsp + 72], r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT r12, [rsp + 72], r14, [rsp + 64], .bind_bad
    RES_REQUIRE_DISJOINT r13, [rsp + 56], r14, [rsp + 64], .bind_bad
    pushfq
    pop rax
    test rax, 0x200
    jnz .bind_bad
    call paging_global_lock_is_owned
    test eax, eax
    jz .bind_bad

    cmp dword [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.flags], AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID
    jne .bind_bad
    cmp dword [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.reserved], 0
    jne .bind_bad
    mov rax, [r13 + AP_TRAMPOLINE_REQUEST.launch_generation]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .bind_bad
    mov rbx, [r13 + AP_TRAMPOLINE_REQUEST.sequence]
    test rbx, rbx
    jz .bind_bad
    test rbx, 3
    jnz .bind_bad
    mov [rsp + 80], rbx             ; APIC_IPI_SEQUENCE start
    mov r9, rbx
    add r9, APIC_IPI_SEQUENCE_size
    jc .bind_bad
    mov [rsp + 88], r9              ; APIC_IPI_SEQUENCE end
    RES_REQUIRE_DISJOINT rbx, r9, r12, [rsp + 72], .bind_bad
    RES_REQUIRE_DISJOINT rbx, r9, r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT rbx, r9, r14, [rsp + 64], .bind_bad
    mov eax, [rbx + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    jne .bind_bad
    mov r10, [r13 + AP_TRAMPOLINE_REQUEST.apic_info]
    test r10, r10
    jz .bind_bad
    test r10, 7
    jnz .bind_bad
    mov r11, r10
    add r11, APIC_INFO_size
    jc .bind_bad
    mov [rsp + 96], r10             ; APIC_INFO start
    mov [rsp + 104], r11            ; APIC_INFO end
    RES_REQUIRE_DISJOINT r10, r11, r12, [rsp + 72], .bind_bad
    RES_REQUIRE_DISJOINT r10, r11, r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT r10, r11, r14, [rsp + 64], .bind_bad
    RES_REQUIRE_DISJOINT r10, r11, rbx, [rsp + 88], .bind_bad
    mov eax, [r10 + APIC_INFO.flags]
    test eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP)
    jz .bind_bad
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP)
    jne .bind_bad
    mov eax, [r10 + APIC_INFO.flags]
    and eax, ~APIC_INFO_FLAG_MASK
    jnz .bind_bad
    mov eax, [r10 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .bind_apic_mode_ok
    cmp eax, APIC_MODE_X2APIC
    jne .bind_bad
.bind_apic_mode_ok:
    cmp eax, [rbx + APIC_IPI_SEQUENCE.mode]
    jne .bind_bad
    mov eax, [r10 + APIC_INFO.bsp_apic_id]
    cmp eax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    je .bind_bad

    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    test r15, r15
    jz .bind_bad
    test r15, 7
    jnz .bind_bad
    mov rax, r15
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .bind_bad
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .bind_bad
    mov [rsp + 112], r15            ; allocator header start
    mov [rsp + 120], rax            ; allocator header end
    mov r8, [r15 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test r8, r8
    jz .bind_bad
    test r8, 7
    jnz .bind_bad
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test eax, eax
    jz .bind_bad
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .bind_bad
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_count]
    jb .bind_bad
    mov [rsp + 128], r8             ; free-range array start
    shl rax, 4
    add rax, r8
    jc .bind_bad
    mov [rsp + 136], rax            ; free-range array end
    mov r9, [r15 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test r9, r9
    jz .bind_bad
    test r9, 7
    jnz .bind_bad
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.owner_capacity]
    test eax, eax
    jz .bind_bad
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .bind_bad
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.owner_count]
    jb .bind_bad
    mov [rsp + 144], r9             ; owner array start
    imul rax, PAGE_OWNER_RANGE_size
    add rax, r9
    jc .bind_bad
    mov [rsp + 152], rax            ; owner array end

    ; All request, context, record, sequence, APIC, allocator, and metadata
    ; intervals must be pairwise disjoint before the first ownership query.
    RES_REQUIRE_DISJOINT r15, [rsp + 120], r12, [rsp + 72], .bind_bad
    RES_REQUIRE_DISJOINT r15, [rsp + 120], r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT r15, [rsp + 120], r14, [rsp + 64], .bind_bad
    RES_REQUIRE_DISJOINT r15, [rsp + 120], [rsp + 80], [rsp + 88], .bind_bad
    RES_REQUIRE_DISJOINT r15, [rsp + 120], [rsp + 96], [rsp + 104], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], r12, [rsp + 72], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], r14, [rsp + 64], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], [rsp + 80], [rsp + 88], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], [rsp + 96], [rsp + 104], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 128], [rsp + 136], r15, [rsp + 120], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], r12, [rsp + 72], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], r13, [rsp + 56], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], r14, [rsp + 64], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], [rsp + 80], [rsp + 88], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], [rsp + 96], [rsp + 104], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], r15, [rsp + 120], .bind_bad
    RES_REQUIRE_DISJOINT [rsp + 144], [rsp + 152], [rsp + 128], [rsp + 136], .bind_bad

    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .bind_bad
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    je .bind_bad
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation]
    jb .bind_bad                   ; allocator generations never move backward
    mov [rsp + 0], rax             ; generation snapshot across owner queries

    ; Revalidate exact rounded sizes/counts, including physical end arithmetic.
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .bind_bad
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .bind_bad
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .bind_bad
    mov rdx, rax
    shr rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rdx, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    jne .bind_bad
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    test rsi, rsi
    jz .bind_bad
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .bind_bad
    mov rax, rdx
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .bind_bad
    mov rdi, r15
    mov rdx, rax
    mov ecx, PAGE_OWNER_AP_STACK
    call page_access_owner_contains
    test eax, eax
    jnz .bind_bad
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + 0]
    jne .bind_bad

    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    test rax, rax
    jz .bind_bad
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .bind_bad
    mov rcx, [r13 + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rcx, rcx
    jz .bind_bad
    and ecx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, rcx                    ; exact pages include the virtual start offset
    jc .bind_bad
    add rax, PAGE_ALLOCATOR_PAGE_SIZE - 1
    jc .bind_bad
    mov rdx, rax
    shr rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rdx, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    jne .bind_bad
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    test rsi, rsi
    jz .bind_bad
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .bind_bad
    mov rax, rdx
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .bind_bad
    mov rdi, r15
    mov rdx, rax
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_owner_contains
    test eax, eax
    jnz .bind_bad
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + 0]
    jne .bind_bad

    ; Require the request to use a page-aligned stack top matching the byte
    ; size, and preserve old context values for fail-closed rollback.
    mov rax, [r13 + AP_TRAMPOLINE_REQUEST.stack_top]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .bind_bad
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    jb .bind_bad
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info]
    mov [rsp + 8], rax
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation]
    mov [rsp + 16], rax
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size]
    mov [rsp + 24], rax
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size]
    mov [rsp + 32], rax
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_physical_base]
    mov [rsp + 40], rax
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_physical_base]
    mov [rsp + 48], rax

    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info], r15
    mov rax, [rsp + 0]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation], rax
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size], rax
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size], rax
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_physical_base], rax
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_physical_base], rax

    mov rdi, r13
    call ap_trampoline_validate_root
    cmp eax, 1
    jne .bind_restore
    pushfq
    pop rax
    test rax, 0x200
    jnz .bind_restore
    call paging_global_lock_is_owned
    test eax, eax
    jz .bind_restore
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + 0]
    jne .bind_restore
    mov eax, 1
    jmp .bind_return

.bind_restore:
    mov rax, [rsp + 8]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info], rax
    mov rax, [rsp + 16]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation], rax
    mov rax, [rsp + 24]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size], rax
    mov rax, [rsp + 32]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size], rax
    mov rax, [rsp + 40]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_physical_base], rax
    mov rax, [rsp + 48]
    mov [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_physical_base], rax
.bind_bad:
    xor eax, eax
.bind_return:
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.bind_bad_nostack:
    xor eax, eax
    ret
