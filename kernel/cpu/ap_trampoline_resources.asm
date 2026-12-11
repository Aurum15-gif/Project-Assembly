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
%include "include/paging.inc"
%include "include/paging_smp.inc"

EXTERN paging_global_lock_is_owned
EXTERN paging_smp_reclamation_allowed
EXTERN page_allocator_claim
EXTERN page_allocator_release
EXTERN page_access_owner_contains
EXTERN ap_trampoline_validate_root
EXTERN ap_trampoline_validate_canonical
EXTERN paging_space_validate_pair
EXTERN paging_space_validate_ledger
EXTERN paging_space_ranges_disjoint
EXTERN paging_space_register_verified
EXTERN paging_space_unmap_page

GLOBAL ap_trampoline_resources_allocate
GLOBAL ap_trampoline_resources_bind
GLOBAL ap_trampoline_resources_map
GLOBAL ap_trampoline_resources_map_recover
GLOBAL ap_trampoline_resources_ledger_recover
GLOBAL ap_trampoline_resources_map_rollback_recover

%define AP_TRAMPOLINE_MAP_MODE_INITIAL          0
%define AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY 1
%define AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY  2
%define AP_TRAMPOLINE_MAP_MODE_ROLLBACK         3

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


; Internal one-page lifecycle publication helper.
; RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *, RDX=VA, RCX=PA, R8D=owner ID.
; Returns the paging_space_register_verified error in EAX.
ap_trampoline_resources_register_map_page:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 32                    ; one PAGING_SPACE_MAP_REQUEST; call aligned
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14d, r8d
    mov [rsp + PAGING_SPACE_MAP_REQUEST.virtual_base], r12
    mov [rsp + PAGING_SPACE_MAP_REQUEST.physical_base], r13
    mov qword [rsp + PAGING_SPACE_MAP_REQUEST.page_count], 1
    mov [rsp + PAGING_SPACE_MAP_REQUEST.owner_id], r14d
    mov dword [rsp + PAGING_SPACE_MAP_REQUEST.map_flags], (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov rdi, rbx
    mov rsi, rbp
    mov rdx, rsp
    call paging_space_register_verified
    add rsp, 32
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Roll back only mappings represented by this transaction's one-page ledger
; rows. CPU-local pages are removed before stack pages, each in reverse order.
; RDI=MAP_TRANSACTION *, RSI=SPACE_INFO *, RDX=MAP_ADAPTER_CONTEXT *,
; ECX=original mapping error. Returns the original error after clean rollback,
; or AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK with durable remaining counters.
ap_trampoline_resources_map_rollback_internal:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 16                    ; call aligned
    mov rbx, rdi
    mov rbp, rsi
    mov r12, [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.unmap_context]
    mov [rsp + 0], ecx
    mov dword [rsp + 4], 0

.rollback_local:
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    test rax, rax
    jz .rollback_stack
    dec rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base]
    jc .rollback_corrupt
    mov rdi, rbp
    mov rsi, r12
    mov rdx, rcx
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call paging_space_unmap_page
    test eax, eax
    jnz .rollback_failed
    dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jmp .rollback_local

.rollback_stack:
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    test rax, rax
    jz .rollback_done
    dec rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    jc .rollback_corrupt
    mov rdi, rbp
    mov rsi, r12
    mov rdx, rcx
    mov ecx, PAGE_OWNER_AP_STACK
    call paging_space_unmap_page
    test eax, eax
    jnz .rollback_failed
    dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    jmp .rollback_stack

.rollback_done:
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    mov eax, [rsp + 0]
    jmp .rollback_return
.rollback_failed:
    mov [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], eax
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
    jmp .rollback_return
.rollback_corrupt:
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], PAGING_SPACE_ERROR_LEDGER
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
.rollback_return:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ap_trampoline_resources_map(
;   RDI=AP_TRAMPOLINE_MAP_TRANSACTION *,
;   RSI=AP_TRAMPOLINE_RESOURCE_RECORD *,
;   RDX=AP_TRAMPOLINE_REQUEST *,
;   RCX=PAGING_SPACE_INFO *, R8=PAGING_SPACE_CONTEXT *,
;   R9=AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT *) -> resource status in EAX.
;
; The recovery entry points use the same complete preflight as the first map
; operation. They differ only in the journal state they admit:
;   map_recover: resolve an uncertain map outcome by exact verification and,
;                only if absent, retry the one pending map callback;
;   ledger_recover: verify and retry only the pending one-page ledger insert;
;   map_rollback_recover: retry reverse-order removal of ledger-owned pages.
; The normal map entry accepts only EMPTY/PREPARED journals. No root
; activation, CR3/TLB change, or AP startup occurs here.
ap_trampoline_resources_map:
    mov r10d, AP_TRAMPOLINE_MAP_MODE_INITIAL
    jmp ap_trampoline_resources_map_entry
ap_trampoline_resources_map_recover:
    mov r10d, AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY
    jmp ap_trampoline_resources_map_entry
ap_trampoline_resources_ledger_recover:
    mov r10d, AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    jmp ap_trampoline_resources_map_entry
ap_trampoline_resources_map_rollback_recover:
    mov r10d, AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    jmp ap_trampoline_resources_map_entry

ap_trampoline_resources_map_entry:
    test rdi, rdi
    jz .map_invalid_nostack
    test rsi, rsi
    jz .map_invalid_nostack
    test rdx, rdx
    jz .map_invalid_nostack
    test rcx, rcx
    jz .map_invalid_nostack
    test r8, r8
    jz .map_invalid_nostack
    test r9, r9
    jz .map_invalid_nostack
    test rdi, 15
    jnz .map_invalid_nostack
    test rsi, 15
    jnz .map_invalid_nostack
    test rdx, 15
    jnz .map_invalid_nostack
    test rcx, 7
    jnz .map_invalid_nostack
    test r8, 7
    jnz .map_invalid_nostack
    test r9, 7
    jnz .map_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200                   ; aligned locals, range bounds, and callback scratch
    cld
    mov [rsp + 192], r10d          ; explicit recovery entry mode
    mov r12, rdi                   ; transaction journal
    mov r13, rsi                   ; allocated resources
    mov r14, rdx                   ; launch request
    mov r15, rcx                   ; address-space information
    mov rbp, r8                    ; address-space context
    mov rbx, r9                    ; mapping adapter context
    mov dword [rsp + 136], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    mov dword [rsp + 140], 0

    ; Prove every object range is non-wrapping before dereferencing embedded
    ; pointers, and keep the mutable journal disjoint from all supplied inputs.
    mov rax, r12
    add rax, AP_TRAMPOLINE_MAP_TRANSACTION_size
    jc .map_invalid
    mov rax, r13
    add rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    jc .map_invalid
    mov rax, r14
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .map_invalid
    mov rax, r15
    add rax, PAGING_SPACE_INFO_size
    jc .map_invalid
    mov rax, rbp
    add rax, PAGING_SPACE_CONTEXT_size
    jc .map_invalid
    mov rax, rbx
    add rax, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size
    jc .map_invalid

%macro MAP_REQUIRE_DISJOINT 5
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz %5
%endmacro
    ; No caller-owned control block may alias another one. The transaction,
    ; space-info ledger header, and unmap context are mutated by this path or
    ; its callbacks, so this is stronger than merely checking the journal.
    mov rax, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.unmap_context]
    mov [rsp + 160], rax
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, r14, AP_TRAMPOLINE_REQUEST_size, .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, r15, PAGING_SPACE_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, rbp, PAGING_SPACE_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, r14, AP_TRAMPOLINE_REQUEST_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, r15, PAGING_SPACE_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, rbp, PAGING_SPACE_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, r15, PAGING_SPACE_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, rbp, PAGING_SPACE_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r15, PAGING_SPACE_INFO_size, rbp, PAGING_SPACE_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r15, PAGING_SPACE_INFO_size, rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbp, PAGING_SPACE_CONTEXT_size, rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .map_invalid

    cmp dword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.flags], AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_VALID
    jne .map_invalid
    cmp dword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.reserved], 0
    jne .map_invalid
    cmp qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page], 0
    je .map_invalid
    cmp qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page], 0
    je .map_invalid
    mov rax, [rsp + 160]
    test rax, rax
    jz .map_invalid
    test rax, 7
    jnz .map_invalid
    add rax, PAGING_SPACE_UNMAP_CONTEXT_size
    jc .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT r15, PAGING_SPACE_INFO_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbp, PAGING_SPACE_CONTEXT_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, .map_invalid
    mov rax, [rsp + 160]
    cmp dword [rax + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    jne .map_invalid
    cmp dword [rax + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0
    jne .map_invalid
    cmp [rax + PAGING_SPACE_UNMAP_CONTEXT.space_context], rbp
    jne .map_invalid
    cmp qword [rax + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], 0
    je .map_invalid
    cmp qword [rax + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], 0
    je .map_invalid

    ; All mutating sub-operations require IF=0. Their individual backends take
    ; and release the shared non-blocking page-table lock around each change.
    pushfq
    pop rax
    test rax, 0x200
    jnz .map_lock

    mov rdi, r15
    mov rsi, rbp
    call paging_space_validate_pair
    test eax, eax
    jnz .map_invalid
    mov eax, [r15 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .map_state
    mov rdi, r15
    mov rsi, rbp
    call paging_space_validate_ledger
    test eax, eax
    jnz .map_invalid

    ; The ledger validator already excludes its backing array from the two
    ; paging-info records, SPACE_INFO, and SPACE_CONTEXT. Also exclude every
    ; AP-specific control object, including the rollback context.
    mov eax, [r15 + PAGING_SPACE_INFO.mapping_capacity]
    imul rax, PAGING_SPACE_MAPPING_size
    mov [rsp + 168], rax            ; complete ledger-storage byte length
    mov rax, [r15 + PAGING_SPACE_INFO.mappings_pointer]
    mov [rsp + 176], rax            ; complete ledger-storage base
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + 176], [rsp + 168], .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + 176], [rsp + 168], .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, [rsp + 176], [rsp + 168], .map_invalid
    MAP_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, [rsp + 176], [rsp + 168], .map_invalid
    MAP_REQUIRE_DISJOINT [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, [rsp + 176], [rsp + 168], .map_invalid

    mov rax, [rbp + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .map_invalid
    mov [rsp + 56], rax
    mov rdx, [rbp + PAGING_SPACE_CONTEXT.active_paging_info]
    mov [rsp + 184], rdx
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r15, PAGING_SPACE_INFO_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbp, PAGING_SPACE_CONTEXT_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, [rsp + 56], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r15, PAGING_SPACE_INFO_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbp, PAGING_SPACE_CONTEXT_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_REQUEST_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT [rsp + 160], PAGING_SPACE_UNMAP_CONTEXT_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    MAP_REQUIRE_DISJOINT [rsp + 56], PAGING_INFO_size, [rsp + 184], PAGING_INFO_size, .map_invalid
    mov rax, [rsp + 56]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .map_invalid
    mov rdx, [rsp + 56]
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.root_physical]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    cmp rax, [r15 + PAGING_SPACE_INFO.root_physical]
    jne .map_invalid
    cmp rax, [rdx + PAGING_INFO.root_physical]
    jne .map_invalid
    mov eax, [rdx + PAGING_INFO.virtual_address_bits]
    cmp eax, 48
    je .map_va_width_ok
    cmp eax, 57
    jne .map_invalid
.map_va_width_ok:
    cmp eax, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    jne .map_invalid
    mov eax, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    cmp eax, 48
    je .map_level4
    cmp dword [rdx + PAGING_INFO.level_count], 5
    jne .map_invalid
    jmp .map_width_consistent
.map_level4:
    cmp dword [rdx + PAGING_INFO.level_count], 4
    jne .map_invalid
.map_width_consistent:

    ; Revalidate the allocation/request binding. The full writable-WB owner
    ; proof remains the responsibility of the earlier bind gate and the map
    ; callback's target validator; the ledger independently re-walks each page.
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .map_state
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .map_invalid
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0
    jne .map_invalid
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    jne .map_invalid
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    jne .map_invalid
    cmp qword [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], 0
    je .map_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.launch_generation]
    cmp rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .map_generation
    cmp dword [r14 + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .map_invalid
    cmp qword [r14 + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .map_invalid
    cmp qword [r14 + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .map_invalid

    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .map_invalid
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .map_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    mov rcx, rax
    shr rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rcx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    jne .map_invalid
    cmp rcx, 1
    jb .map_invalid
    cmp rcx, 16
    ja .map_invalid
    mov [rsp + 80], rcx
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.stack_top]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    cmp rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    jb .map_invalid
    sub rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    mov [rsp + 64], rax
    mov rdx, [rsp + 80]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .map_invalid
    cmp rdx, [r14 + AP_TRAMPOLINE_REQUEST.stack_top]
    jne .map_invalid

    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    test rax, rax
    jz .map_invalid
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .map_invalid
    mov rcx, [r14 + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rcx, rcx
    jz .map_invalid
    mov rdx, rcx
    and edx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, rdx
    jc .map_invalid
    add rax, PAGE_ALLOCATOR_PAGE_SIZE - 1
    jc .map_invalid
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    jne .map_invalid
    cmp rax, 1
    jb .map_invalid
    cmp rax, 5
    ja .map_invalid
    mov [rsp + 88], rax
    and rcx, -PAGE_ALLOCATOR_PAGE_SIZE
    mov [rsp + 72], rcx

    ; Physical extents must be page-aligned, non-wrapping, within MAXPHYADDR,
    ; mutually disjoint, and exactly the allocator page counts above.
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    test rax, rax
    jz .map_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    mov rcx, [rsp + 80]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, rax
    jc .map_invalid
    mov [rsp + 144], rcx
    mov rdx, rcx
    dec rdx
    mov r11, [rsp + 56]
    mov ecx, [r11 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .map_invalid
    cmp ecx, 52
    ja .map_invalid
    shr rdx, cl
    jnz .map_invalid

    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    test rax, rax
    jz .map_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    mov rcx, [rsp + 88]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, rax
    jc .map_invalid
    mov [rsp + 152], rcx
    mov rdx, rcx
    dec rdx
    mov r11, [rsp + 56]
    mov ecx, [r11 + PAGING_INFO.physical_address_bits]
    shr rdx, cl
    jnz .map_invalid
    mov rdx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    cmp rdx, [rsp + 152]
    jae .map_physical_disjoint
    cmp rax, [rsp + 144]
    jb .map_invalid
.map_physical_disjoint:

    ; Every mapped-page extent endpoint must be canonical in the target root.
    mov rdi, [rsp + 64]
    mov esi, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    cmp eax, 1
    jne .map_invalid
    mov rdi, [r14 + AP_TRAMPOLINE_REQUEST.stack_top]
    mov esi, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    cmp eax, 1
    jne .map_invalid
    mov rax, [rsp + 64]
    mov rcx, [rsp + 80]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rcx
    jc .map_invalid
    dec rax
    mov rdi, rax
    mov esi, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    cmp eax, 1
    jne .map_invalid

    mov rdi, [rsp + 72]
    mov esi, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    cmp eax, 1
    jne .map_invalid
    mov rax, [rsp + 72]
    mov rcx, [rsp + 88]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rcx
    jc .map_invalid
    dec rax
    mov rdi, rax
    mov esi, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    cmp eax, 1
    jne .map_invalid

    ; The two virtual extents and their two physical extents must not overlap.
    mov rax, [rsp + 64]
    mov rcx, [rsp + 80]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rcx
    cmp rax, [rsp + 72]
    jbe .map_virtual_disjoint
    mov rdx, [rsp + 72]
    mov rcx, [rsp + 88]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rcx
    cmp rdx, [rsp + 64]
    ja .map_invalid
.map_virtual_disjoint:

    ; A new journal is accepted only when every byte is zero. A PREPARED
    ; journal may resume after a clean rollback or a completed recovery call.
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    jne .map_resume
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_INITIAL
    jne .map_state
    mov rdi, r12
    xor eax, eax
    mov ecx, AP_TRAMPOLINE_MAP_TRANSACTION_size / 8
    repe scasq
    jne .map_invalid
    mov dword [rsp + 140], 1
    jmp .map_capacity

.map_resume:
    ; Recovery entry points may resume only their corresponding durable state.
    ; The ordinary mapper remains restricted to PREPARED; callers cannot
    ; accidentally replay an uncertain or committed-but-unledgered page.
    mov eax, [rsp + 192]
    cmp eax, AP_TRAMPOLINE_MAP_MODE_INITIAL
    je .map_expect_prepared
    cmp eax, AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY
    je .map_expect_mapping_recovery
    cmp eax, AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    je .map_expect_ledger_recovery
    cmp eax, AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    je .map_expect_rollback_recovery
    jmp .map_state
.map_expect_prepared:
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    jne .map_state
    jmp .map_resume_common
.map_expect_mapping_recovery:
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    jne .map_state
    jmp .map_resume_common
.map_expect_ledger_recovery:
    mov eax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state]
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED
    je .map_resume_common
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL
    jne .map_state
    jmp .map_resume_common
.map_expect_rollback_recovery:
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    jne .map_state
.map_resume_common:
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .map_invalid
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .map_invalid
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r13
    jne .map_invalid
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .map_invalid
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_context], rbp
    jne .map_invalid
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], rax
    jne .map_generation
    mov rax, [rsp + 64]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base], rax
    jne .map_invalid
    mov rax, [rsp + 72]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base], rax
    jne .map_invalid
    mov rax, [rsp + 80]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rax
    jne .map_invalid
    mov rax, [rsp + 88]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rax
    jne .map_invalid

    ; All progress counters are bounded and mapped pages are always a prefix.
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    ja .map_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    cmp rdx, rax
    ja .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    ja .map_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    cmp rdx, rax
    ja .map_invalid

    ; PREPARED is emitted only by a clean rollback. It must contain no progress
    ; or pending page before a fresh transaction is resumed.
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_INITIAL
    jne .map_resume_recovery_checks
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .map_invalid
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .map_invalid
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .map_invalid
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], 0
    jne .map_state
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], 0
    jne .map_state
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], 0
    jne .map_state
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], 0
    jne .map_state
    mov dword [rsp + 140], 0
    jmp .map_capacity

.map_resume_recovery_checks:
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    je .map_resume_rollback_checks
    ; Every map/ledger recovery transaction must preserve exact pending VA/PA/kind data.
    mov eax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind]
    cmp eax, AP_TRAMPOLINE_MAP_TXN_PENDING_STACK
    je .map_pending_stack
    cmp eax, AP_TRAMPOLINE_MAP_TXN_PENDING_CPU_LOCAL
    je .map_pending_local
    jmp .map_invalid
.map_pending_stack:
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], 0
    jne .map_invalid
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], 0
    jne .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    je .map_pending_stack_ledger
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    jae .map_invalid
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    jne .map_invalid
    jmp .map_pending_stack_address
.map_pending_stack_ledger:
    test rax, rax
    jz .map_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    inc rdx
    cmp rax, rdx
    jne .map_invalid
.map_pending_stack_address:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    jne .map_pending_stack_index_ready
    ; Ledger retry addresses the just-mapped page (mapped_count - 1).
    dec rax
.map_pending_stack_index_ready:
    mov [rsp + 128], rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [rsp + 64]
    jc .map_invalid
    cmp rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    jne .map_invalid
    mov rdx, [rsp + 128]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    jc .map_invalid
    cmp rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    jne .map_invalid
    mov eax, PAGE_OWNER_AP_STACK
    mov [rsp + 120], eax
    jmp .map_pending_validated

.map_pending_local:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    jne .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    jne .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    je .map_pending_local_ledger
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jne .map_invalid
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    jae .map_invalid
    jmp .map_pending_local_address
.map_pending_local_ledger:
    test rax, rax
    jz .map_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    inc rdx
    cmp rax, rdx
    jne .map_invalid
.map_pending_local_address:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    jne .map_pending_local_index_ready
    dec rax
.map_pending_local_index_ready:
    mov [rsp + 128], rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [rsp + 72]
    jc .map_invalid
    cmp rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    jne .map_invalid
    mov rdx, [rsp + 128]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    jc .map_invalid
    cmp rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    jne .map_invalid
    mov dword [rsp + 120], PAGE_OWNER_AP_CPU_LOCAL
    jmp .map_pending_validated

.map_resume_rollback_checks:
    ; Rollback recovery has no unresolved page. Every mapped page must already
    ; have a ledger row so the unmap backend can prove transaction ownership.
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .map_invalid
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .map_invalid
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .map_invalid
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    je .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    jne .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jne .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    add rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jz .map_invalid                ; ROLLBACK_REQUIRED must retain work to retry
    jmp .map_recover_rollback

.map_pending_validated:
    ; Map-uncertain means neither progress counter includes the pending page.
    ; Ledger-recovery means exactly one mapped page is missing its ledger row.
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    test rax, rax
    jz .map_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    test rax, rax
    jz .map_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_invalid
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    jne .map_resume_recovery_valid
    jmp .map_invalid
.map_resume_recovery_valid:
    mov dword [rsp + 140], 0
    jmp .map_capacity

.map_recover_rollback:
    mov rdi, r12
    mov rsi, r15
    mov rdx, rbx
    xor ecx, ecx                    ; successful recovery returns STATUS_OK
    call ap_trampoline_resources_map_rollback_internal
    jmp .map_return

.map_capacity:
    ; Admission accounts for the live configured capacity and occupancy, not
    ; merely the compile-time 256-row ceiling. On resume only unledgered pages
    ; remain to be admitted; all existing rows are already represented.
    mov eax, [r15 + PAGING_SPACE_INFO.mapping_capacity]
    mov [rsp + 196], eax          ; preserve capacity across 64-bit counter math
    test eax, eax
    jz .map_capacity_error
    cmp eax, PAGING_SPACE_MAX_MAPPINGS
    ja .map_capacity_error
    mov edx, [r15 + PAGING_SPACE_INFO.mapping_count]
    cmp edx, eax
    ja .map_capacity_error
    mov r8, [rsp + 80]
    add r8, [rsp + 88]
    jc .map_capacity_error
    cmp dword [rsp + 140], 0
    jne .map_capacity_remaining_ready
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    add rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jc .map_capacity_error
    cmp rax, r8
    ja .map_capacity_error
    sub r8, rax
.map_capacity_remaining_ready:
    add r8, rdx
    jc .map_capacity_error
    cmp r8d, dword [rsp + 196]
    ja .map_capacity_error

    ; Existing recovery journals resolve exactly one durable pending page
    ; before resuming the ordinary stack-then-local mapping loops.
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY
    je .map_recover_mapping_pending
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    je .map_recover_ledger_pending

    ; Publish the transaction identity only after all validation/admission
    ; checks passed and before any callback can mutate the target page tables.
    cmp dword [rsp + 140], 0
    je .map_begin
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r13
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_context], rbp
    mov rax, [rsp + 64]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base], rax
    mov rax, [rsp + 72]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base], rax
    mov rax, [rsp + 80]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rax
    mov rax, [rsp + 88]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rax
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], rax
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0

.map_recover_mapping_pending:
    ; Re-check the durable uncertain page. Only an exact ABSENT result permits
    ; one retry of the map callback; PRESENT is ledgered without replaying PTEs.
    mov rdi, [rsp + 56]
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    je .map_recovery_pending_verified
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_ABSENT
    je .map_recovery_pending_absent
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_CONFLICT
    je .map_recovery_pending_conflict
    jmp .map_recovery_pending_blocked
.map_recovery_pending_absent:
    mov rdi, [rsp + 56]
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED
    je .map_recovery_pending_reverify
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED
    je .map_recovery_pending_failed
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING
    je .map_recovery_pending_conflict
    jmp .map_recovery_pending_blocked
.map_recovery_pending_reverify:
    mov rdi, [rsp + 56]
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .map_recovery_pending_blocked
.map_recovery_pending_verified:
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_STACK
    je .map_recovery_pending_stack_count
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    jmp .map_recovery_pending_ledger
.map_recovery_pending_stack_count:
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
.map_recovery_pending_ledger:
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov r8d, [rsp + 120]
    call ap_trampoline_resources_register_map_page
    test eax, eax
    jnz .map_ledger_failed
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_STACK
    je .map_recovery_pending_stack_ledgered
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jmp .map_recovery_pending_clear
.map_recovery_pending_stack_ledgered:
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
.map_recovery_pending_clear:
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jmp .map_begin
.map_recovery_pending_failed:
    ; Verification first proved absence and the retry failed definitely. It is
    ; now safe to discard the pending tuple and roll back prior owned pages.
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_FAILED
    mov rdi, r12
    mov rsi, r15
    mov rdx, rbx
    mov ecx, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_FAILED
    call ap_trampoline_resources_map_rollback_internal
    jmp .map_return
.map_recovery_pending_blocked:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    jmp .map_return
.map_recovery_pending_conflict:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT
    jmp .map_return

.map_recover_ledger_pending:
    ; A ledger-only retry never invokes map_page. Verify the same exact PTE
    ; immediately before publishing its one-page ownership record.
    mov rdi, [rsp + 56]
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .map_ledger_recovery_blocked
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov r8d, [rsp + 120]
    call ap_trampoline_resources_register_map_page
    test eax, eax
    jnz .map_ledger_failed
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_STACK
    je .map_ledger_recovery_stack
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jmp .map_ledger_recovery_clear
.map_ledger_recovery_stack:
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
.map_ledger_recovery_clear:
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jmp .map_begin
.map_ledger_recovery_blocked:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    jmp .map_return

.map_begin:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_STACK
    mov qword [rsp + 128], 0
.map_stack_loop:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    jae .map_local_begin
    mov [rsp + 128], rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    jc .map_invalid_after_journal
    mov [rsp + 104], rcx
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    jc .map_invalid_after_journal
    mov [rsp + 112], rcx
    mov dword [rsp + 120], PAGE_OWNER_AP_STACK
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_STACK
    mov rcx, [rsp + 104]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], rcx
    mov rcx, [rsp + 112]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], rcx
    mfence
    mov rax, [rsp + 56]
    mov rdi, rax
    mov rsi, [rsp + 104]
    mov rdx, [rsp + 112]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED
    je .map_stack_committed
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_UNCERTAIN
    je .map_uncertain
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING
    je .map_conflict
    jmp .map_failed
.map_stack_committed:
    ; A reported commit is not enough to publish ownership. Independently
    ; re-walk the target root and require the exact physical translation and
    ; requested permissions before the page enters the lifecycle ledger.
    mov rdi, [rsp + 56]
    mov rsi, [rsp + 104]
    mov rdx, [rsp + 112]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .map_uncertain
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [rsp + 104]
    mov rcx, [rsp + 112]
    mov r8d, PAGE_OWNER_AP_STACK
    call ap_trampoline_resources_register_map_page
    test eax, eax
    jnz .map_ledger_failed
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    inc qword [rsp + 128]
    jmp .map_stack_loop

.map_local_begin:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_CPU_LOCAL
    mov qword [rsp + 128], 0
.map_local_loop:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    jae .map_success
    mov [rsp + 128], rax
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base]
    jc .map_invalid_after_journal
    mov [rsp + 104], rcx
    mov rcx, rax
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    jc .map_invalid_after_journal
    mov [rsp + 112], rcx
    mov dword [rsp + 120], PAGE_OWNER_AP_CPU_LOCAL
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_CPU_LOCAL
    mov rcx, [rsp + 104]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], rcx
    mov rcx, [rsp + 112]
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], rcx
    mfence
    mov rdi, [rsp + 56]
    mov rsi, [rsp + 104]
    mov rdx, [rsp + 112]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED
    je .map_local_committed
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_UNCERTAIN
    je .map_uncertain
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING
    je .map_conflict
    jmp .map_failed
.map_local_committed:
    ; As above, do not create a ledger record until independent verification
    ; observes this exact CPU-local leaf in the inactive target root.
    mov rdi, [rsp + 56]
    mov rsi, [rsp + 104]
    mov rdx, [rsp + 112]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .map_uncertain
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [rsp + 104]
    mov rcx, [rsp + 112]
    mov r8d, PAGE_OWNER_AP_CPU_LOCAL
    call ap_trampoline_resources_register_map_page
    test eax, eax
    jnz .map_ledger_failed
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    inc qword [rsp + 128]
    jmp .map_local_loop

.map_uncertain:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    jmp .map_return

.map_ledger_failed:
    mov [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], eax
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    add rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    test rax, rax
    jz .map_ledger_state_first
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL
    jmp .map_ledger_state_done
.map_ledger_state_first:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED
.map_ledger_state_done:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_LEDGER
    jmp .map_return

.map_conflict:
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT
    mov dword [rsp + 136], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT
    jmp .map_rollback
.map_failed:
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    mov qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_FAILED
    mov dword [rsp + 136], AP_TRAMPOLINE_RESOURCE_STATUS_MAP_FAILED
.map_rollback:
    mov rdi, r12
    mov rsi, r15
    mov rdx, rbx
    mov ecx, [rsp + 136]
    call ap_trampoline_resources_map_rollback_internal
    jmp .map_return

.map_success:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_OK
    jmp .map_return

.map_invalid_after_journal:
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    mov dword [rsp + 136], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    jmp .map_rollback
.map_lock:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .map_return
.map_capacity_error:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_CAPACITY
    jmp .map_return
.map_generation:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
    jmp .map_return
.map_state:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_STATE
    jmp .map_return
.map_invalid:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
.map_return:
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.map_invalid_nostack:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    ret
