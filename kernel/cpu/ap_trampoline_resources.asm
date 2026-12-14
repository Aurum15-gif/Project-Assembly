; Project Assembly - transactional physical resource reservation for one AP.
;
; The BSP allocates a contiguous stack and CPU-local extent from the checked
; physical page allocator. Mapping is performed by a separate transaction API.
; Resource initialization independently verifies active-root writable-WB aliases
; and zeros only allocator-owned AP extents. No routine in this module changes
; CR3/TLB state or sends INIT/SIPI; AP startup remains disconnected.

BITS 64
DEFAULT REL

%include "include/ap_trampoline.inc"
%include "include/apic_info.inc"
%include "include/cpu_info.inc"
%include "include/cache_policy.inc"
%include "include/memory_info.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"
%include "include/paging_guard.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_smp.inc"
%include "include/paging_teardown.inc"

EXTERN arch_serial_write
EXTERN ap_trampoline_resources_init_debug_stage
EXTERN ap_trampoline_resources_init_debug_effective_flags
EXTERN ap_trampoline_resources_init_debug_page_size
EXTERN ap_trampoline_resources_init_debug_leaf_entry
EXTERN ap_trampoline_resources_init_debug_row_index
EXTERN ap_trampoline_resources_init_debug_row_virtual
EXTERN ap_trampoline_resources_init_debug_row_physical
EXTERN ap_trampoline_resources_init_debug_row_pages
EXTERN ap_trampoline_resources_init_debug_row_owner
EXTERN ap_trampoline_resources_init_debug_row_flags
EXTERN ap_trampoline_resources_init_debug_owner_check
EXTERN ap_trampoline_resources_init_debug_row_address
EXTERN ap_trampoline_resources_init_debug_ranges_pointer
EXTERN paging_global_lock_is_owned
EXTERN ap_startup_resource_failure_stage
EXTERN ap_startup_resource_debug_record
EXTERN ap_startup_resource_debug_free_start
EXTERN ap_startup_resource_debug_record_end
EXTERN ap_startup_resource_debug_free_end
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_smp_reclamation_allowed
EXTERN page_allocator_claim
EXTERN page_allocator_release
EXTERN page_access_owner_contains
EXTERN page_access_free_contains
EXTERN ap_trampoline_validate_root
EXTERN ap_trampoline_validate_canonical
EXTERN paging_space_validate_pair
EXTERN paging_guard_reserve
EXTERN paging_guard_release
EXTERN paging_space_validate_ledger
EXTERN paging_space_ranges_disjoint
EXTERN paging_space_register_verified
EXTERN paging_space_unmap_page
EXTERN paging_root_set_retire_inactive
EXTERN paging_root_set_finalize_retired
EXTERN paging_root_set_validate_locked
EXTERN paging_space_teardown_step
EXTERN paging_capture_context
EXTERN paging_walk_virtual
EXTERN cache_policy_range_is_wb
EXTERN page_access_init
EXTERN page_access_register_verified
EXTERN page_access_zero_owned

GLOBAL ap_trampoline_resources_allocate
GLOBAL ap_trampoline_resources_bind
GLOBAL ap_trampoline_resources_map
GLOBAL ap_trampoline_resources_map_recover
GLOBAL ap_trampoline_resources_ledger_recover
GLOBAL ap_trampoline_resources_map_rollback_recover
GLOBAL ap_trampoline_resources_initialize
GLOBAL ap_trampoline_resources_lifecycle_begin
GLOBAL ap_trampoline_resources_lifecycle_begin_teardown
GLOBAL ap_trampoline_resources_lifecycle_step
GLOBAL ap_trampoline_resources_lifecycle_dispatch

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
    mov dword [rel ap_startup_resource_failure_stage], 1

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
    mov dword [rel ap_startup_resource_failure_stage], 2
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
    mov dword [rel ap_startup_resource_failure_stage], 3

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
    mov dword [rel ap_startup_resource_failure_stage], 4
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
    mov dword [rel ap_startup_resource_failure_stage], 5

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
    mov eax, [r13 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, r8
    jc .invalid
    mov [rsp + RES_LOCAL_FREE_END], rax
    mov dword [rel ap_startup_resource_failure_stage], 6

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
    mov dword [rel ap_startup_resource_failure_stage], 7

    mov dword [rel ap_startup_resource_failure_stage], 71
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r13, [rsp + RES_LOCAL_ALLOC_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 72
    mov [rel ap_startup_resource_debug_record], r12
    mov [rel ap_startup_resource_debug_free_start], r8
    mov rax, [rsp + RES_LOCAL_RECORD_END]
    mov [rel ap_startup_resource_debug_record_end], rax
    mov rax, [rsp + RES_LOCAL_FREE_END]
    mov [rel ap_startup_resource_debug_free_end], rax
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r8, [rsp + RES_LOCAL_FREE_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 73
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 74
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], r8, [rsp + RES_LOCAL_FREE_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 75
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 76
    RES_REQUIRE_DISJOINT r8, [rsp + RES_LOCAL_FREE_END], r9, [rsp + RES_LOCAL_OWNER_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 77
    RES_REQUIRE_DISJOINT r12, [rsp + RES_LOCAL_RECORD_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 78
    RES_REQUIRE_DISJOINT r13, [rsp + RES_LOCAL_ALLOC_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 79
    RES_REQUIRE_DISJOINT r8, [rsp + RES_LOCAL_FREE_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 80
    RES_REQUIRE_DISJOINT r9, [rsp + RES_LOCAL_OWNER_END], rbp, [rsp + RES_LOCAL_REQUEST_END], .invalid
    mov dword [rel ap_startup_resource_failure_stage], 8

    mov rax, [r13 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .invalid
    cmp rax, -3                    ; reserve room below the terminal generation
    jae .generation
    mov [rsp + RES_LOCAL_INITIAL_GEN], rax
    mov dword [rel ap_startup_resource_failure_stage], 9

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
    mov dword [rel ap_startup_resource_failure_stage], 10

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
    mov dword [rel ap_startup_resource_failure_stage], 0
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
    sub rsp, 80                    ; aligned; 56-byte guard release request at +16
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
    ; Do not retire the guard reservation until every transaction-owned stack
    ; page is absent. The release helper revalidates both the root and PTEs.
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    sub rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .rollback_corrupt
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.guard_virtual_base], rax
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.stack_virtual_base], rax
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.stack_page_count], rax
    mov rax, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.generation]
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.launch_generation], rax
    mov rdx, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record]
    test rdx, rdx
    jz .rollback_corrupt
    mov eax, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.apic_id], eax
    mov dword [rsp + 16 + PAGING_GUARD_RESERVATION.owner_id], PAGING_GUARD_OWNER_AP_STACK
    mov rdx, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.space_context]
    test rdx, rdx
    jz .rollback_corrupt
    mov rdx, [rdx + PAGING_SPACE_CONTEXT.target_paging_info]
    test rdx, rdx
    jz .rollback_corrupt
    mov eax, [rdx + PAGING_INFO.virtual_address_bits]
    mov [rsp + 16 + PAGING_GUARD_RESERVATION.virtual_address_bits], eax
    mov dword [rsp + 16 + PAGING_GUARD_RESERVATION.flags], PAGING_GUARD_RESERVATION_VALID
    mov dword [rsp + 16 + PAGING_GUARD_RESERVATION.reserved], 0
    mov dword [rsp + 16 + PAGING_GUARD_RESERVATION.reserved2], 0
    mov rdi, rbp
    mov rsi, [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.space_context]
    lea rdx, [rsp + 16]
    call paging_guard_release
    test eax, eax
    jnz .rollback_guard_failed
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    mov eax, [rsp + 0]
    jmp .rollback_return
.rollback_guard_failed:
    mov [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], eax
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], AP_TRAMPOLINE_RESOURCE_STATUS_GUARD
    mov dword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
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
    add rsp, 80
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
    sub rsp, 280                   ; guard reservation ends at +264; journal slot follows
    cld
    mov [rsp + 192], r10d          ; explicit recovery entry mode
    mov r12, rdi                   ; transaction journal
    mov [rsp + 264], r12           ; retain journal pointer across adapter callbacks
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
    jnz .map_recover_rollback
    ; Zero remaining rows is legal only when the previous failure was guard
    ; release itself. This retries release without inventing an unmap operation.
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], AP_TRAMPOLINE_RESOURCE_STATUS_GUARD
    jne .map_invalid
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
    cmp dword [rsp + 192], AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    je .map_capacity_rollback
    cmp dword [rsp + 140], 0
    jne .map_capacity_remaining_ready
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    add rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jc .map_capacity_error
    cmp rax, r8
    ja .map_capacity_error
    sub r8, rax
.map_capacity_rollback:
    xor r8d, r8d                  ; rollback never admits new ledger rows
.map_capacity_remaining_ready:
    add r8, rdx
    jc .map_capacity_error
    cmp r8d, dword [rsp + 196]
    ja .map_capacity_error

    ; Reserve one unmapped guard page immediately below the AP stack before
    ; any mapping callback can publish stack leaves. Exact re-reservation is
    ; idempotent for mapping/ledger/rollback recovery of the same launch.
    lea rdi, [rsp + 208]
    xor eax, eax
    mov ecx, PAGING_GUARD_RESERVATION_size / 8
    cld
    rep stosq
    mov rax, [rsp + 64]
    sub rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_guard_error
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.guard_virtual_base], rax
    mov rax, [rsp + 64]
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.stack_virtual_base], rax
    mov rax, [rsp + 80]
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.stack_page_count], rax
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.launch_generation], rax
    mov eax, [r13 + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.apic_id], eax
    mov dword [rsp + 208 + PAGING_GUARD_RESERVATION.owner_id], PAGING_GUARD_OWNER_AP_STACK
    mov eax, [r14 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    mov [rsp + 208 + PAGING_GUARD_RESERVATION.virtual_address_bits], eax
    mov dword [rsp + 208 + PAGING_GUARD_RESERVATION.flags], PAGING_GUARD_RESERVATION_VALID
    mov rdi, r15
    mov rsi, rbp
    lea rdx, [rsp + 208]
    call paging_guard_reserve
    test eax, eax
    jnz .map_guard_error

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
    ; A freshly initialized journal has no uncertain page to recover. Start
    ; the first stack mapping directly; only an explicit recovery mode may
    ; enter the pending-page reconciliation path below.
    jmp .map_begin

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
    ; Validation and guard callbacks are not trusted to preserve the journal
    ; register. Reacquire the durable pointer saved in the entry frame before
    ; publishing state or entering either mapping loop.
    mov r12, [rsp + 264]
    mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_STACK
    mov qword [rsp + 128], 0
.map_stack_loop:
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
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
    ; Reacquire the journal after the stack-page adapter/verification/ledger
    ; callbacks before constructing the CPU-local pending mapping tuple.
    mov r12, [rsp + 264]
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
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]
    mov r12, [rsp + 264]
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
    mov rsi, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    mov r12, [rsp + 264]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .map_uncertain
    inc qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address]
    mov rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address]
    mov r8d, PAGE_OWNER_AP_CPU_LOCAL
    call ap_trampoline_resources_register_map_page
    mov r12, [rsp + 264]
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
.map_guard_error:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_GUARD
    jmp .map_return
.map_state:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_STATE
    jmp .map_return
.map_invalid:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
.map_return:
    add rsp, 280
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

; Validate and zero both AP resource extents through an alias in the live BSP
; root. This routine never installs a mapping. Both extents are fully verified
; page-by-page before any registry publication or data-page write occurs.
;
; ABI: RDI=AP_TRAMPOLINE_RESOURCE_RECORD *, RSI=AP_TRAMPOLINE_REQUEST *,
;      RDX=AP_TRAMPOLINE_MAP_TRANSACTION *,
;      RCX=AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT *.
; EAX=AP_TRAMPOLINE_RESOURCE_STATUS_*.
%define RI_LOCAL_RECORD_END          0
%define RI_LOCAL_REQUEST_END         8
%define RI_LOCAL_TXN_END            16
%define RI_LOCAL_CONTEXT_END        24
%define RI_LOCAL_STACK_COUNT        32
%define RI_LOCAL_LOCAL_COUNT        40
%define RI_LOCAL_STACK_BYTES        48
%define RI_LOCAL_LOCAL_BYTES        56
%define RI_LOCAL_STACK_ALIAS        64
%define RI_LOCAL_LOCAL_ALIAS        72
%define RI_LOCAL_ACTIVE_INFO        80
%define RI_LOCAL_CPU_INFO           88
%define RI_LOCAL_CACHE_INFO        104
%define RI_LOCAL_ACCESS_INFO       112
%define RI_LOCAL_SPACE_INFO        120
%define RI_LOCAL_SPACE_CONTEXT     128
%define RI_LOCAL_RESOLVER           136
%define RI_LOCAL_RESOLVER_COOKIE    144
%define RI_LOCAL_INDEX              152
%define RI_LOCAL_PHYSICAL           160
%define RI_LOCAL_VIRTUAL            168
%define RI_LOCAL_RESULT             176 ; 32-byte PAGING_RESULT
%define RI_LOCAL_STACK_EXISTING     208
%define RI_LOCAL_LOCAL_EXISTING      212
%define RI_LOCAL_MISSING_ROWS        216
%define RI_LOCAL_REGISTRY_COUNT      220
%define RI_LOCAL_ACCESS_RANGES       224
%define RI_LOCAL_ACCESS_BYTES        232
%define RI_LOCAL_STACK_PHYS_END      240
%define RI_LOCAL_LOCAL_PHYS_END      248
%define RI_LOCAL_ORIGINAL_ACTIVE     256
%define RI_LOCAL_CACHE_RANGES        280
%define RI_LOCAL_CACHE_BYTES         288
%define RI_LOCAL_FRAME_FREE_RANGES    296
%define RI_LOCAL_FRAME_FREE_BYTES     304
%define RI_LOCAL_FRAME_OWNERS         312
%define RI_LOCAL_FRAME_OWNER_BYTES    320
%define RI_LOCAL_SPACE_MAPPINGS       328
%define RI_LOCAL_SPACE_MAP_BYTES      336
%define RI_LOCAL_CALL_STACK_BASE      344
%define RI_LOCAL_CALL_STACK_BYTES     352
%define RI_LOCAL_CALL_STACK_END       360
%define RI_LOCAL_LOCAL_EXTENT_BYTES   368
%define RI_LOCAL_TARGET_INFO          376
%define RI_LOCAL_FRAME_SIZE           392

%macro RI_REQUIRE_DISJOINT 5
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz %5
%endmacro

%macro RI_BUFFER_DISJOINT_MAIN 2
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + %1], %2, .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, [rsp + %1], %2, .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + %1], %2, .init_invalid
    RI_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, [rsp + %1], %2, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + %1], %2, rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + %1], %2, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
%endmacro

%macro RI_ARRAY_DISJOINT_MAIN 2
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_MAPPINGS], [rsp + RI_LOCAL_SPACE_MAP_BYTES], [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_FREE_RANGES], [rsp + RI_LOCAL_FRAME_FREE_BYTES], [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_OWNERS], [rsp + RI_LOCAL_FRAME_OWNER_BYTES], [rsp + %1], [rsp + %2], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_FREE_RANGES], [rsp + RI_LOCAL_FRAME_FREE_BYTES], rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_OWNERS], [rsp + RI_LOCAL_FRAME_OWNER_BYTES], rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_MAPPINGS], [rsp + RI_LOCAL_SPACE_MAP_BYTES], rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], [rsp + %1], [rsp + %2], .init_invalid
%endmacro

%macro RI_ALIAS_DISJOINT_MAIN 2
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], rbp, AP_TRAMPOLINE_REQUEST_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], r14, PAGE_ALLOCATOR_INFO_size, .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_FRAME_FREE_RANGES], [rsp + RI_LOCAL_FRAME_FREE_BYTES], .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_FRAME_OWNERS], [rsp + RI_LOCAL_FRAME_OWNER_BYTES], .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_SPACE_MAPPINGS], [rsp + RI_LOCAL_SPACE_MAP_BYTES], .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_alias
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_ACCESS_RANGES], [rsp + RI_LOCAL_ACCESS_BYTES], .init_alias
    cmp qword [rsp + RI_LOCAL_CACHE_BYTES], 0
    je %%skip_cache_array
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], [rsp + RI_LOCAL_CACHE_RANGES], [rsp + RI_LOCAL_CACHE_BYTES], .init_alias
%%skip_cache_array:
    RI_REQUIRE_DISJOINT [rsp + %1], [rsp + %2], rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_alias
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], [rsp + %1], [rsp + %2], .init_alias
%endmacro

; Preflight every existing registry row against both complete candidate ranges.
; A row may overlap a candidate in virtual OR physical space only when it is
; the exact same mapping/owner tuple. This prevents publishing the first row
; only to discover a conflict in the second registration.
%macro RI_REGISTRY_ROW_CHECK 5
    mov rsi, [rsp + %2]             ; candidate virtual base
    mov rdi, [rsp + %1]
    shl rdi, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdx, rsi
    add rdx, rdi                    ; candidate virtual end
    jc .init_invalid
    cmp r10, rsi
    jbe %%check_physical
    cmp r9, rdx
    jae %%check_physical
    jmp %%overlap
%%check_physical:
    mov rdx, %3                     ; candidate physical base
    mov rdi, [rsp + %1]
    shl rdi, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdi, rdx                    ; candidate physical end
    jc .init_invalid
    cmp rcx, rdx
    jbe %%no_overlap
    cmp r11, rdi
    jae %%no_overlap
%%overlap:
    mov rsi, [rsp + %2]
    cmp [rax + PAGE_ACCESS_RANGE.virtual_base], rsi
    jne .init_alias
    mov rsi, %3
    cmp [rax + PAGE_ACCESS_RANGE.physical_base], rsi
    jne .init_alias
    mov rsi, [rsp + %1]
    cmp [rax + PAGE_ACCESS_RANGE.page_count], rsi
    jne .init_alias
    cmp dword [rax + PAGE_ACCESS_RANGE.owner_id], %4
    jne .init_alias
    cmp dword [rax + PAGE_ACCESS_RANGE.flags], PAGE_ACCESS_RANGE_REQUIRED
    jne .init_alias
    mov dword [rsp + %5], 1
%%no_overlap:
%endmacro

%macro RI_VERIFY_EXTENT 4
    mov dword [rel ap_trampoline_resources_init_debug_stage], %4
    mov qword [rsp + RI_LOCAL_INDEX], 0
%%page_loop:
    mov rax, [rsp + RI_LOCAL_INDEX]
    cmp rax, [rsp + %1]
    jae %%done
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, %2
    jc .init_alias
    mov [rsp + RI_LOCAL_PHYSICAL], rax
    mov rax, [rsp + RI_LOCAL_INDEX]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, %3
    jc .init_alias
    mov [rsp + RI_LOCAL_VIRTUAL], rax

    mov rdi, [rsp + RI_LOCAL_ACTIVE_INFO]
    mov rsi, [rsp + RI_LOCAL_VIRTUAL]
    mov rdx, [rsp + RI_LOCAL_RESOLVER]
    mov rcx, [rsp + RI_LOCAL_RESOLVER_COOKIE]
    lea r8, [rsp + RI_LOCAL_RESULT]
    call paging_walk_virtual
    test eax, eax
    jnz .init_alias
    mov eax, [rsp + RI_LOCAL_RESULT + PAGING_RESULT.effective_flags]
    mov [rel ap_trampoline_resources_init_debug_effective_flags], eax
    mov rax, [rsp + RI_LOCAL_RESULT + PAGING_RESULT.page_size]
    mov [rel ap_trampoline_resources_init_debug_page_size], rax
    mov rax, [rsp + RI_LOCAL_RESULT + PAGING_RESULT.leaf_entry]
    mov [rel ap_trampoline_resources_init_debug_leaf_entry], rax
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 1)
    mov rax, [rsp + RI_LOCAL_PHYSICAL]
    cmp [rsp + RI_LOCAL_RESULT + PAGING_RESULT.physical_address], rax
    jne .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 2)
    mov eax, [rsp + RI_LOCAL_RESULT + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    jne .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 3)
    test dword [rsp + RI_LOCAL_RESULT + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 4)
    ; This is an inherited active-UEFI-root alias. Its firmware PTE may be
    ; executable; startup does not rewrite that root. The AP extents themselves
    ; were independently mapped RW/NX in the inactive target root.
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 4)

    ; Require PAT index zero: PWT=PCD=PAT=0. For a large leaf, PAT is bit 12.
    mov rax, [rsp + RI_LOCAL_RESULT + PAGING_RESULT.leaf_entry]
    test rax, ((1 << 3) | (1 << 4))
    jnz .init_alias
    cmp qword [rsp + RI_LOCAL_RESULT + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    je %%four_k_leaf
    test rax, (1 << 12)
    jnz .init_alias
    jmp %%cache_check
%%four_k_leaf:
    test rax, (1 << 7)
    jnz .init_alias
%%cache_check:
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 5)
    mov rdi, [rsp + RI_LOCAL_CACHE_INFO]
    mov rsi, [rsp + RI_LOCAL_PHYSICAL]
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call cache_policy_range_is_wb
    test eax, eax
    jnz .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], (%4 + 6)
    inc qword [rsp + RI_LOCAL_INDEX]
    jmp %%page_loop
%%done:
%endmacro

ap_trampoline_resources_initialize:
    mov dword [rel ap_trampoline_resources_init_debug_stage], 0
    test rdi, rdi
    jz .init_invalid_nostack
    test rsi, rsi
    jz .init_invalid_nostack
    test rdx, rdx
    jz .init_invalid_nostack
    test rcx, rcx
    jz .init_invalid_nostack
    test rdi, 15
    jnz .init_invalid_nostack
    test rsi, 15
    jnz .init_invalid_nostack
    test rdx, 15
    jnz .init_invalid_nostack
    test rcx, 15
    jnz .init_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, RI_LOCAL_FRAME_SIZE
    cld
    mov rbx, rdi                    ; resource record
    mov rbp, rsi                    ; launch request
    mov r12, rdx                    ; map transaction
    mov r13, rcx                    ; initialization context

    ; Validate main-object extents, overflow, and pairwise separation.
    mov rax, rbx
    add rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    jc .init_invalid
    mov [rsp + RI_LOCAL_RECORD_END], rax
    mov rax, rbp
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .init_invalid
    mov [rsp + RI_LOCAL_REQUEST_END], rax
    mov rax, r12
    add rax, AP_TRAMPOLINE_MAP_TRANSACTION_size
    jc .init_invalid
    mov [rsp + RI_LOCAL_TXN_END], rax
    mov rax, r13
    add rax, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size
    jc .init_invalid
    mov [rsp + RI_LOCAL_CONTEXT_END], rax
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, rbp, AP_TRAMPOLINE_REQUEST_size, .init_invalid
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, .init_invalid
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_invalid

    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.flags], AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_VALID
    jne .init_invalid
    cmp dword [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.reserved], 0
    jne .init_invalid

    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.active_paging_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_ACTIVE_INFO], rax
    add rax, PAGING_INFO_size
    jc .init_invalid
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_CPU_INFO], rax
    add rax, CPU_INFO_size
    jc .init_invalid
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cache_policy_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_CACHE_INFO], rax
    add rax, CACHE_POLICY_INFO_size
    jc .init_invalid
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.page_access_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_ACCESS_INFO], rax
    add rax, PAGE_ACCESS_INFO_size
    jc .init_invalid
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.table_resolver]
    test rax, rax
    jz .init_invalid
    mov [rsp + RI_LOCAL_RESOLVER], rax
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.resolver_cookie]
    mov [rsp + RI_LOCAL_RESOLVER_COOKIE], rax
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.stack_alias]
    test rax, rax
    jz .init_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov [rsp + RI_LOCAL_STACK_ALIAS], rax
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_local_alias]
    test rax, rax
    jz .init_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov [rsp + RI_LOCAL_LOCAL_ALIAS], rax
    mov rax, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_base]
    test rax, rax
    jz .init_invalid
    test rax, 15
    jnz .init_invalid
    mov [rsp + RI_LOCAL_CALL_STACK_BASE], rax
    mov rdx, [r13 + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_bytes]
    cmp rdx, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jb .init_invalid
    ; Compare to a zero-extended 32-bit ceiling, not a sign-extended imm32.
    mov r11d, 0xFFFFFFFF
    cmp rdx, r11
    ja .init_invalid
    test rdx, 15
    jnz .init_invalid
    mov [rsp + RI_LOCAL_CALL_STACK_BYTES], rdx
    add rax, rdx
    jc .init_invalid
    mov [rsp + RI_LOCAL_CALL_STACK_END], rax
    ; The whole frame, saved registers, return address, and current RSP must
    ; fit inside the declared stack region. Helper call frames grow downward
    ; within this same interval and are protected from alias zeroing as a whole.
    mov rax, rsp
    sub rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .init_invalid
    cmp rax, [rsp + RI_LOCAL_CALL_STACK_BASE]
    jb .init_invalid
    mov rdx, rsp
    add rdx, (RI_LOCAL_FRAME_SIZE + 56)
    jc .init_invalid
    cmp rdx, [rsp + RI_LOCAL_CALL_STACK_END]
    ja .init_invalid
    RI_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 10

    ; Every metadata object is separate from the control records and from the
    ; other metadata objects. The active paging record is output scratch.
    RI_BUFFER_DISJOINT_MAIN RI_LOCAL_ACTIVE_INFO, PAGING_INFO_size
    RI_BUFFER_DISJOINT_MAIN RI_LOCAL_CPU_INFO, CPU_INFO_size
    RI_BUFFER_DISJOINT_MAIN RI_LOCAL_CACHE_INFO, CACHE_POLICY_INFO_size
    RI_BUFFER_DISJOINT_MAIN RI_LOCAL_ACCESS_INFO, PAGE_ACCESS_INFO_size
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, .init_invalid

    ; Validate the resource and transaction states before consulting aliases.
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .init_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .init_invalid
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    jne .init_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    jne .init_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0
    jne .init_invalid
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    test rax, rax
    jz .init_invalid
    cmp rax, [rbp + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .init_generation
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], rax
    jne .init_generation
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .init_state
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .init_invalid
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    jne .init_state
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    jne .init_state
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .init_state
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .init_state
    cmp qword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .init_state
    cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .init_invalid
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], rbx
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 20

    mov r14, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    test r14, r14
    jz .init_invalid
    test r14, 7
    jnz .init_invalid
    cmp dword [r14 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .init_invalid
    mov rax, [r14 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .init_generation
    ; Mapping page tables may advance the allocator epoch after the AP
    ; extents were claimed. The record generation is a lower bound; exact
    ; current owner-ledger proofs below establish that both claims still exist.
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation]
    jb .init_generation
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, rbp, AP_TRAMPOLINE_REQUEST_size, .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid

    ; Independently derive exact page counts from the resource and request.
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .init_invalid
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .init_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov [rsp + RI_LOCAL_STACK_BYTES], rax
    mov rcx, rax
    shr rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rcx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    jne .init_invalid
    cmp rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    jne .init_invalid
    mov [rsp + RI_LOCAL_STACK_COUNT], rcx
    mov rax, [rbp + AP_TRAMPOLINE_REQUEST.stack_top]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    cmp rax, [rsp + RI_LOCAL_STACK_BYTES]
    jb .init_invalid
    sub rax, [rsp + RI_LOCAL_STACK_BYTES]
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    jne .init_invalid

    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    test rax, rax
    jz .init_invalid
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .init_invalid
    mov [rsp + RI_LOCAL_LOCAL_BYTES], rax
    mov rcx, [rbp + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rcx, rcx
    jz .init_invalid
    mov rdx, rcx
    and edx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, rdx
    jc .init_invalid
    add rax, PAGE_ALLOCATOR_PAGE_SIZE - 1
    jc .init_invalid
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    jne .init_invalid
    cmp rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    jne .init_invalid
    cmp rax, 5
    ja .init_invalid
    mov [rsp + RI_LOCAL_LOCAL_COUNT], rax
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rsp + RI_LOCAL_LOCAL_EXTENT_BYTES], rax
    and rcx, -PAGE_ALLOCATOR_PAGE_SIZE
    cmp rcx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base]
    jne .init_invalid

    mov rax, [rsp + RI_LOCAL_STACK_COUNT]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], rax
    jne .init_state
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], rax
    jne .init_state
    mov rax, [rsp + RI_LOCAL_LOCAL_COUNT]
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], rax
    jne .init_state
    cmp [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], rax
    jne .init_state
    cmp dword [rbp + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .init_invalid
    cmp qword [rbp + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .init_invalid
    cmp qword [rbp + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 30

    ; Validate the inactive target root and the page-space ledger.
    mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_SPACE_INFO], rax
    mov dword [rel ap_trampoline_resources_init_debug_stage], 31
    mov rdx, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.space_context]
    test rdx, rdx
    jz .init_invalid
    test rdx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_SPACE_CONTEXT], rdx
    mov dword [rel ap_trampoline_resources_init_debug_stage], 32
    mov rcx, [rdx + PAGING_SPACE_CONTEXT.target_paging_info]
    test rcx, rcx
    jz .init_invalid
    test rcx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_TARGET_INFO], rcx
    mov rax, rcx
    add rax, PAGING_INFO_size
    jc .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 33
    RI_BUFFER_DISJOINT_MAIN RI_LOCAL_TARGET_INFO, PAGING_INFO_size
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_REQUEST_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 34

    mov rdi, [rsp + RI_LOCAL_SPACE_INFO]
    mov rsi, [rsp + RI_LOCAL_SPACE_CONTEXT]
    call paging_space_validate_pair
    test eax, eax
    jnz .init_invalid
    mov rdi, [rsp + RI_LOCAL_SPACE_INFO]
    mov rsi, [rsp + RI_LOCAL_SPACE_CONTEXT]
    call paging_space_validate_ledger
    test eax, eax
    jnz .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 35
    mov rax, [rsp + RI_LOCAL_SPACE_INFO]
    mov edx, [rax + PAGING_SPACE_INFO.mapping_capacity]
    imul rdx, PAGING_SPACE_MAPPING_size
    mov [rsp + RI_LOCAL_SPACE_MAP_BYTES], rdx
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov [rsp + RI_LOCAL_SPACE_MAPPINGS], rdx
    mov rax, rdx
    add rax, [rsp + RI_LOCAL_SPACE_MAP_BYTES]
    jc .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    mov rax, [rsp + RI_LOCAL_SPACE_INFO]
    mov edx, [rax + PAGING_SPACE_INFO.flags]
    test edx, PAGING_SPACE_FLAG_VALID
    jz .init_invalid
    test edx, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .init_state

    mov rax, [rbp + AP_TRAMPOLINE_REQUEST.root_physical]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov rdx, [rsp + RI_LOCAL_SPACE_INFO]
    cmp rax, [rdx + PAGING_SPACE_INFO.root_physical]
    jne .init_invalid
    mov rcx, [rsp + RI_LOCAL_TARGET_INFO]
    cmp rax, [rcx + PAGING_INFO.root_physical]
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 36
    ; active_paging_info belongs to the validated context, not space_info.
    mov rdx, [rsp + RI_LOCAL_SPACE_CONTEXT]
    mov rcx, [rdx + PAGING_SPACE_CONTEXT.active_paging_info]
    test rcx, rcx
    jz .init_invalid
    test rcx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_ORIGINAL_ACTIVE], rcx
    mov rax, rcx
    add rax, PAGING_INFO_size
    jc .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 37
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, rsp, (RI_LOCAL_FRAME_SIZE + 56), .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 58
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_CALL_STACK_BASE], [rsp + RI_LOCAL_CALL_STACK_BYTES], .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 59
    ; The declared call-stack endpoints must be canonical and remain in one
    ; canonical half under the target's current paging mode.
    mov rdi, [rsp + RI_LOCAL_CALL_STACK_BASE]
    mov rsi, [rsp + RI_LOCAL_ORIGINAL_ACTIVE]
    mov esi, [rsi + PAGING_INFO.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 60
    mov rdi, [rsp + RI_LOCAL_CALL_STACK_END]
    dec rdi
    mov rsi, [rsp + RI_LOCAL_ORIGINAL_ACTIVE]
    mov esi, [rsi + PAGING_INFO.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 61
    mov rdx, [rsp + RI_LOCAL_ORIGINAL_ACTIVE]
    mov ecx, [rdx + PAGING_INFO.virtual_address_bits]
    dec ecx
    mov rax, [rsp + RI_LOCAL_CALL_STACK_BASE]
    shr rax, cl
    and eax, 1
    mov rdx, [rsp + RI_LOCAL_CALL_STACK_END]
    dec rdx
    shr rdx, cl
    and edx, 1
    cmp eax, edx
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 62
    mov rdx, [rsp + RI_LOCAL_SPACE_CONTEXT]
    mov rax, [rdx + PAGING_SPACE_CONTEXT.table_resolver]
    cmp rax, [rsp + RI_LOCAL_RESOLVER]
    jne .init_invalid
    mov rax, [rdx + PAGING_SPACE_CONTEXT.resolver_cookie]
    cmp rax, [rsp + RI_LOCAL_RESOLVER_COOKIE]
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 39
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACTIVE_INFO], PAGING_INFO_size, [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, rbx, AP_TRAMPOLINE_RESOURCE_RECORD_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, rbp, AP_TRAMPOLINE_REQUEST_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, r12, AP_TRAMPOLINE_MAP_TRANSACTION_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, r13, AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_CPU_INFO], CPU_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_SPACE_INFO], PAGING_SPACE_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_SPACE_CONTEXT], PAGING_SPACE_CONTEXT_size, .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ORIGINAL_ACTIVE], PAGING_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    RI_REQUIRE_DISJOINT r14, PAGE_ALLOCATOR_INFO_size, [rsp + RI_LOCAL_TARGET_INFO], PAGING_INFO_size, .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 40

    ; BSP-only and stable allocator/page-table mutation conditions.
    pushfq
    pop rax
    test rax, 0x200
    jnz .init_lock
    call paging_global_lock_is_owned
    test eax, eax
    jz .init_lock
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .init_lock

    ; Capture the active root afresh and bind it to the target-space snapshot.
    mov rdi, [rsp + RI_LOCAL_ACTIVE_INFO]
    mov rsi, [rsp + RI_LOCAL_CPU_INFO]
    call paging_capture_context
    test eax, eax
    jnz .init_alias
    mov rax, [rsp + RI_LOCAL_ACTIVE_INFO]
    mov rdx, [rsp + RI_LOCAL_ORIGINAL_ACTIVE]
    mov rcx, [rax + PAGING_INFO.root_physical]
    cmp rcx, [rdx + PAGING_INFO.root_physical]
    jne .init_generation
    mov rcx, [rax + PAGING_INFO.cr3_raw]
    cmp rcx, [rdx + PAGING_INFO.cr3_raw]
    jne .init_generation
    mov rdx, [rsp + RI_LOCAL_SPACE_INFO]
    mov rcx, [rax + PAGING_INFO.root_physical]
    cmp rcx, [rdx + PAGING_SPACE_INFO.root_physical]
    je .init_state                   ; target root must not be the active root
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    cmp ecx, 48
    je .init_width_valid
    cmp ecx, 57
    jne .init_alias
.init_width_valid:
    mov ecx, [rax + PAGING_INFO.flags]
    and ecx, (PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_WRITE_PROTECT)
    cmp ecx, (PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_WRITE_PROTECT)
    jne .init_alias

    ; The aliases are caller-supplied active-root candidates, not prospective
    ; direct-map addresses. Their complete PTEs are independently verified
    ; below. Bind the cache snapshot and registry to this captured root.
    mov rdx, [rsp + RI_LOCAL_CACHE_INFO]
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, [rdx + CACHE_POLICY_INFO.physical_address_bits]
    jne .init_alias
    mov rdx, [rsp + RI_LOCAL_ACCESS_INFO]
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    cmp ecx, [rdx + PAGE_ACCESS_INFO.virtual_address_bits]
    jne .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], 50

    ; Validate allocator ownership and physical extent arithmetic.
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    test rax, rax
    jz .init_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov rcx, [rsp + RI_LOCAL_STACK_COUNT]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, rax
    jc .init_invalid
    mov [rsp + RI_LOCAL_STACK_PHYS_END], rcx
    mov rdi, r14
    mov rsi, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [rsp + RI_LOCAL_STACK_PHYS_END]
    mov ecx, PAGE_OWNER_AP_STACK
    call page_access_owner_contains
    test eax, eax
    jnz .init_invalid

    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    test rax, rax
    jz .init_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov rcx, [rsp + RI_LOCAL_LOCAL_COUNT]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rcx, rax
    jc .init_invalid
    mov [rsp + RI_LOCAL_LOCAL_PHYS_END], rcx
    mov rdi, r14
    mov rsi, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [rsp + RI_LOCAL_LOCAL_PHYS_END]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_owner_contains
    test eax, eax
    jnz .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 60

    ; Validate and retain allocator ledger backing-array extents for disjointness
    ; checks against the supplied aliases and all other mutable metadata.
    mov eax, [r14 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [r14 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .init_invalid
    mov ecx, [r14 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test ecx, ecx
    jz .init_invalid
    cmp ecx, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .init_invalid
    mov rdx, [r14 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rdx, rdx
    jz .init_invalid
    test rdx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_FRAME_FREE_RANGES], rdx
    mov eax, ecx
    imul rax, PAGE_FREE_RANGE_size
    mov [rsp + RI_LOCAL_FRAME_FREE_BYTES], rax
    add rax, rdx
    jc .init_invalid
    mov eax, [r14 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [r14 + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .init_invalid
    mov ecx, [r14 + PAGE_ALLOCATOR_INFO.owner_capacity]
    test ecx, ecx
    jz .init_invalid
    cmp ecx, PAGE_ALLOCATOR_MAX_OWNERS
    ja .init_invalid
    mov rdx, [r14 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rdx, rdx
    jz .init_invalid
    test rdx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_FRAME_OWNERS], rdx
    mov eax, ecx
    imul rax, PAGE_OWNER_RANGE_size
    mov [rsp + RI_LOCAL_FRAME_OWNER_BYTES], rax
    add rax, rdx
    jc .init_invalid

    mov rdi, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rsi, [rsp + RI_LOCAL_STACK_BYTES]
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rcx, [rsp + RI_LOCAL_LOCAL_COUNT]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_space_ranges_disjoint
    test eax, eax
    jz .init_invalid

    ; Validate cache/access backing arrays before either helper dereferences them.
    mov rax, [rsp + RI_LOCAL_CACHE_INFO]
    mov ecx, [rax + CACHE_POLICY_INFO.variable_count]
    cmp ecx, [rax + CACHE_POLICY_INFO.variable_capacity]
    ja .init_invalid
    mov ecx, [rax + CACHE_POLICY_INFO.variable_capacity]
    cmp ecx, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .init_invalid
    mov rdx, [rax + CACHE_POLICY_INFO.ranges_pointer]
    test rdx, rdx
    jz .init_invalid
    test rdx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_CACHE_RANGES], rdx
    mov eax, ecx
    imul rax, CACHE_MTRR_RANGE_size
    mov [rsp + RI_LOCAL_CACHE_BYTES], rax
    add rax, rdx
    jc .init_invalid
    cmp qword [rsp + RI_LOCAL_CACHE_BYTES], 0
    je .init_cache_array_empty
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_CACHE_INFO], CACHE_POLICY_INFO_size, [rsp + RI_LOCAL_CACHE_RANGES], [rsp + RI_LOCAL_CACHE_BYTES], .init_invalid
.init_cache_array_empty:

    mov rax, [rsp + RI_LOCAL_ACCESS_INFO]
    cmp dword [rax + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .init_invalid
    cmp dword [rax + PAGE_ACCESS_INFO.reserved], 0
    jne .init_invalid
    mov ecx, [rax + PAGE_ACCESS_INFO.mapping_capacity]
    test ecx, ecx
    jz .init_capacity
    cmp ecx, PAGE_ACCESS_MAX_MAPPINGS
    ja .init_invalid
    mov edx, [rax + PAGE_ACCESS_INFO.mapping_count]
    cmp edx, ecx
    ja .init_invalid
    mov rdx, [rax + PAGE_ACCESS_INFO.mappings_pointer]
    test rdx, rdx
    jz .init_invalid
    test rdx, 7
    jnz .init_invalid
    mov [rsp + RI_LOCAL_ACCESS_RANGES], rdx
    mov eax, ecx
    imul rax, PAGE_ACCESS_RANGE_size
    mov [rsp + RI_LOCAL_ACCESS_BYTES], rax
    add rax, rdx
    jc .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACCESS_INFO], PAGE_ACCESS_INFO_size, [rsp + RI_LOCAL_ACCESS_RANGES], [rsp + RI_LOCAL_ACCESS_BYTES], .init_invalid

    ; All three backing arrays are disjoint from control structures and one
    ; another. This prevents page zeroing or registry insertion from corrupting
    ; metadata used by this same transaction.
    cmp qword [rsp + RI_LOCAL_CACHE_BYTES], 0
    je .init_skip_cache_array_disjoint
    RI_ARRAY_DISJOINT_MAIN RI_LOCAL_CACHE_RANGES, RI_LOCAL_CACHE_BYTES
.init_skip_cache_array_disjoint:
    RI_ARRAY_DISJOINT_MAIN RI_LOCAL_ACCESS_RANGES, RI_LOCAL_ACCESS_BYTES
    cmp qword [rsp + RI_LOCAL_CACHE_BYTES], 0
    je .init_skip_cache_array_pairwise
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_ACCESS_RANGES], [rsp + RI_LOCAL_ACCESS_BYTES], [rsp + RI_LOCAL_CACHE_RANGES], [rsp + RI_LOCAL_CACHE_BYTES], .init_invalid
.init_skip_cache_array_pairwise:

    ; Resolve planner aliases, then prove every 4-KiB translation in the live
    ; active root. Planner membership alone is never accepted as a mapping.
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_FREE_RANGES], [rsp + RI_LOCAL_FRAME_FREE_BYTES], [rsp + RI_LOCAL_FRAME_OWNERS], [rsp + RI_LOCAL_FRAME_OWNER_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_FREE_RANGES], [rsp + RI_LOCAL_FRAME_FREE_BYTES], [rsp + RI_LOCAL_SPACE_MAPPINGS], [rsp + RI_LOCAL_SPACE_MAP_BYTES], .init_invalid
    RI_REQUIRE_DISJOINT [rsp + RI_LOCAL_FRAME_OWNERS], [rsp + RI_LOCAL_FRAME_OWNER_BYTES], [rsp + RI_LOCAL_SPACE_MAPPINGS], [rsp + RI_LOCAL_SPACE_MAP_BYTES], .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 70

    ; Caller-supplied aliases are checked against every protected range above.
    mov rdi, [rsp + RI_LOCAL_STACK_ALIAS]
    mov rsi, [rsp + RI_LOCAL_STACK_COUNT]
    shl rsi, PAGE_ALLOCATOR_PAGE_SHIFT
    mov rdx, [rsp + RI_LOCAL_LOCAL_ALIAS]
    mov rcx, [rsp + RI_LOCAL_LOCAL_COUNT]
    shl rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    call paging_space_ranges_disjoint
    test eax, eax
    jz .init_alias
    mov dword [rel ap_trampoline_resources_init_debug_stage], 71

    RI_ALIAS_DISJOINT_MAIN RI_LOCAL_STACK_ALIAS, RI_LOCAL_STACK_BYTES
    mov dword [rel ap_trampoline_resources_init_debug_stage], 72

    RI_ALIAS_DISJOINT_MAIN RI_LOCAL_LOCAL_ALIAS, RI_LOCAL_LOCAL_EXTENT_BYTES
    mov dword [rel ap_trampoline_resources_init_debug_stage], 73

    ; Prove every page through the currently active root before publishing any
    ; zeroing permission or changing resource contents. Both extents complete
    ; this independent walk/cache-policy pass before either registration.
    RI_VERIFY_EXTENT RI_LOCAL_STACK_COUNT, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], [rsp + RI_LOCAL_STACK_ALIAS], 100
    mov dword [rel ap_trampoline_resources_init_debug_stage], 180
    RI_VERIFY_EXTENT RI_LOCAL_LOCAL_COUNT, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], [rsp + RI_LOCAL_LOCAL_ALIAS], 200
    mov dword [rel ap_trampoline_resources_init_debug_stage], 280
    mov dword [rel ap_trampoline_resources_init_debug_stage], 80

    ; Compute how many registry rows are missing. An old allocator epoch is
    ; treated as empty because register_verified invalidates it atomically.
    mov rax, [rsp + RI_LOCAL_ACCESS_INFO]
    mov rcx, [r14 + PAGE_ALLOCATOR_INFO.generation]
    cmp rcx, [rax + PAGE_ACCESS_INFO.allocator_generation]
    jne .init_registry_stale
    mov eax, [rax + PAGE_ACCESS_INFO.mapping_count]
    mov [rsp + RI_LOCAL_REGISTRY_COUNT], eax
    mov dword [rel ap_trampoline_resources_init_debug_stage], 81
    mov dword [rsp + RI_LOCAL_STACK_EXISTING], 0
    mov dword [rsp + RI_LOCAL_LOCAL_EXISTING], 0
    mov qword [rsp + RI_LOCAL_INDEX], 0
.init_registry_loop:
    mov rax, [rsp + RI_LOCAL_INDEX]
    mov ecx, [rsp + RI_LOCAL_REGISTRY_COUNT]
    cmp rax, rcx
    jae .init_registry_current_done
    shl rax, 5
    add rax, [rsp + RI_LOCAL_ACCESS_RANGES]
    mov [rel ap_trampoline_resources_init_debug_row_address], rax
    mov rdx, [rsp + RI_LOCAL_ACCESS_RANGES]
    mov [rel ap_trampoline_resources_init_debug_ranges_pointer], rdx
    mov ecx, [rsp + RI_LOCAL_INDEX]
    mov [rel ap_trampoline_resources_init_debug_row_index], ecx
    add ecx, 0x100
    mov [rel ap_trampoline_resources_init_debug_stage], ecx
    mov rdx, [rax + PAGE_ACCESS_RANGE.virtual_base]
    mov [rel ap_trampoline_resources_init_debug_row_virtual], rdx
    mov rdx, [rax + PAGE_ACCESS_RANGE.physical_base]
    mov [rel ap_trampoline_resources_init_debug_row_physical], rdx
    mov rdx, [rax + PAGE_ACCESS_RANGE.page_count]
    mov [rel ap_trampoline_resources_init_debug_row_pages], rdx
    mov ecx, [rax + PAGE_ACCESS_RANGE.owner_id]
    mov [rel ap_trampoline_resources_init_debug_row_owner], ecx
    mov ecx, [rax + PAGE_ACCESS_RANGE.flags]
    mov [rel ap_trampoline_resources_init_debug_row_flags], ecx
    ; Validate the existing row's range arithmetic before comparing it with
    ; the two candidate ranges. Any malformed extent fails before insertion.
    mov r8, [rax + PAGE_ACCESS_RANGE.page_count]
    test r8, r8
    jz .init_invalid
    mov rdx, r8
    shr rdx, 52
    test rdx, rdx
    jnz .init_invalid
    mov r9, [rax + PAGE_ACCESS_RANGE.virtual_base]
    mov r11, [rax + PAGE_ACCESS_RANGE.physical_base]
    test r9, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    test r11, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .init_invalid
    mov rdx, r8
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    mov r10, r9
    add r10, rdx
    jc .init_invalid
    mov rcx, r11
    add rcx, rdx
    jc .init_invalid
    cmp dword [rax + PAGE_ACCESS_RANGE.owner_id], 0
    je .init_invalid
    cmp dword [rax + PAGE_ACCESS_RANGE.flags], PAGE_ACCESS_RANGE_REQUIRED
    jne .init_invalid
    mov dword [rel ap_trampoline_resources_init_debug_stage], 82
    RI_REGISTRY_ROW_CHECK RI_LOCAL_STACK_COUNT, RI_LOCAL_STACK_ALIAS, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], PAGE_OWNER_AP_STACK, RI_LOCAL_STACK_EXISTING
    mov dword [rel ap_trampoline_resources_init_debug_stage], 83
    RI_REGISTRY_ROW_CHECK RI_LOCAL_LOCAL_COUNT, RI_LOCAL_LOCAL_ALIAS, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], PAGE_OWNER_AP_CPU_LOCAL, RI_LOCAL_LOCAL_EXISTING
    mov dword [rel ap_trampoline_resources_init_debug_stage], 84
    inc qword [rsp + RI_LOCAL_INDEX]
    jmp .init_registry_loop
.init_registry_current_done:
    mov eax, 2
    cmp dword [rsp + RI_LOCAL_STACK_EXISTING], 1
    jne .init_missing_stack
    dec eax
.init_missing_stack:
    cmp dword [rsp + RI_LOCAL_LOCAL_EXISTING], 1
    jne .init_missing_done
    dec eax
.init_missing_done:
    mov [rsp + RI_LOCAL_MISSING_ROWS], eax
    mov rax, [rsp + RI_LOCAL_ACCESS_INFO]
    mov ecx, [rax + PAGE_ACCESS_INFO.mapping_capacity]
    mov edx, [rax + PAGE_ACCESS_INFO.mapping_count]
    add edx, [rsp + RI_LOCAL_MISSING_ROWS]
    jc .init_capacity
    cmp edx, ecx
    ja .init_capacity
    mov dword [rel ap_trampoline_resources_init_debug_stage], 85
    jmp .init_register
.init_registry_stale:
    mov dword [rsp + RI_LOCAL_STACK_EXISTING], 0
    mov dword [rsp + RI_LOCAL_LOCAL_EXISTING], 0
    mov dword [rsp + RI_LOCAL_MISSING_ROWS], 2
    mov rax, [rsp + RI_LOCAL_ACCESS_INFO]
    cmp dword [rax + PAGE_ACCESS_INFO.mapping_capacity], 2
    jb .init_capacity

.init_register:
    mov dword [rel ap_trampoline_resources_init_debug_stage], 90
    ; Registration is exact-idempotent. Both rows are published only after
    ; complete page-table and WB verification of both resource extents.
    mov rdi, [rsp + RI_LOCAL_ACCESS_INFO]
    mov rsi, r14
    mov rdx, [rsp + RI_LOCAL_STACK_ALIAS]
    mov rcx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov r8, [rsp + RI_LOCAL_STACK_COUNT]
    mov r9d, PAGE_OWNER_AP_STACK
    call page_access_register_verified
    test eax, eax
    jz .init_register_error
    mov rdi, [rsp + RI_LOCAL_ACCESS_INFO]
    mov rsi, r14
    mov rdx, [rsp + RI_LOCAL_LOCAL_ALIAS]
    mov rcx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov r8, [rsp + RI_LOCAL_LOCAL_COUNT]
    mov r9d, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_register_verified
    test eax, eax
    jz .init_register_error
    mov dword [rel ap_trampoline_resources_init_debug_stage], 100

    ; The two prevalidated ranges are now in the zeroing registry. The global
    ; page-table/allocator lock and IF=0 prevent ownership or translation drift.
    mov rdi, [rsp + RI_LOCAL_ACCESS_INFO]
    mov rsi, r14
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rcx, [rsp + RI_LOCAL_STACK_COUNT]
    mov r8d, PAGE_OWNER_AP_STACK
    call page_access_zero_owned
    test eax, eax
    jz .init_zero_error
    mov dword [rel ap_trampoline_resources_init_debug_stage], 110
    mov rdi, r14
    mov rsi, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [rsp + RI_LOCAL_LOCAL_PHYS_END]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_owner_contains
    mov [rel ap_trampoline_resources_init_debug_owner_check], eax
    mov rdi, [rsp + RI_LOCAL_ACCESS_INFO]
    mov rsi, r14
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rcx, [rsp + RI_LOCAL_LOCAL_COUNT]
    mov r8d, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_zero_owned
    test eax, eax
    jz .init_zero_error
    mov dword [rel ap_trampoline_resources_init_debug_stage], 120

    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_OK
    jmp .init_return
.init_register_error:
    mov rax, [rsp + RI_LOCAL_ACCESS_INFO]
    cmp dword [rax + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_CAPACITY
    je .init_capacity
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ZERO
    jmp .init_return
.init_alias:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ALIAS
    jmp .init_return
.init_zero_error:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_ZERO
    jmp .init_return
.init_capacity:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_CAPACITY
    jmp .init_return
.init_lock:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .init_return
.init_generation:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
    jmp .init_return
.init_state:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_STATE
    jmp .init_return
.init_invalid:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
.init_return:
    add rsp, RI_LOCAL_FRAME_SIZE
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.init_invalid_nostack:
    mov eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    ret

; ---------------------------------------------------------------------------
; AP resource lifecycle coordinator
; ---------------------------------------------------------------------------
;
; The coordinator runs one durable lifecycle operation per call. Its operation
; callback is the narrow adapter that invokes the existing allocation, map,
; bind, initialize, root-retirement, one-page unmap, root-finalize, and physical
; page-release APIs. A callback may report DONE/ALREADY only after independently
; proving its exact postcondition; RETRY/UNCERTAIN retain the same operation and
; cursor so a later call can safely reconcile an interrupted side effect.
;
; begin(RDI=journal, RSI=resource record, RDX=request, RCX=map transaction,
;       R8=PAGING_SPACE_INFO *) -> LIFECYCLE_STATUS.
; begin_teardown(RDI=journal, RSI=lifecycle context) -> status. Context must
; attest AP_QUIESCED; the operation callback must independently confirm it.
; step(RDI=journal, RSI=lifecycle context) -> status. One callback is invoked.
;
%macro LIFE_REQUIRE_DISJOINT 5
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz %5
%endmacro

ap_trampoline_resources_lifecycle_begin:
    test rdi, rdi
    jz .life_begin_invalid_nostack
    test rsi, rsi
    jz .life_begin_invalid_nostack
    test rdx, rdx
    jz .life_begin_invalid_nostack
    test rcx, rcx
    jz .life_begin_invalid_nostack
    test r8, r8
    jz .life_begin_invalid_nostack
    test rdi, 15
    jnz .life_begin_invalid_nostack
    test rsi, 15
    jnz .life_begin_invalid_nostack
    test rdx, 15
    jnz .life_begin_invalid_nostack
    test rcx, 15
    jnz .life_begin_invalid_nostack
    test r8, 7
    jnz .life_begin_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    sub rsp, 80                    ; aligned; derived page counts and bounds
    cld
    mov rbx, rdi                   ; lifecycle journal
    mov rbp, rsi                   ; resource record
    mov r12, rdx                   ; request
    mov r13, rcx                   ; map transaction
    mov r14, r8                    ; address-space info

    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_EMPTY
    jne .life_begin_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], 0
    jne .life_begin_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], 0
    jne .life_begin_state

    ; All five durable objects are pairwise disjoint before journal writes.
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, rbp, AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r12, AP_TRAMPOLINE_REQUEST_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r13, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r14, PAGING_SPACE_INFO_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_RECORD_size, r12, AP_TRAMPOLINE_REQUEST_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_RECORD_size, r13, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_RECORD_size, r14, PAGING_SPACE_INFO_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_REQUEST_size, r13, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_REQUEST_size, r14, PAGING_SPACE_INFO_size, .life_begin_invalid
    LIFE_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_MAP_TRANSACTION_size, r14, PAGING_SPACE_INFO_size, .life_begin_invalid

    ; The fresh resource and map journals must be in their initial state.
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    jne .life_begin_state
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .life_begin_invalid
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    jne .life_begin_invalid
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    jne .life_begin_invalid
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0
    jne .life_begin_invalid
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], 0
    je .life_begin_invalid
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    test rax, rax
    jz .life_begin_invalid
    test rax, 7
    jnz .life_begin_invalid
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation]
    or rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    or rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    or rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    or rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    test rax, rax
    jnz .life_begin_state

    cmp dword [r13 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    jne .life_begin_state
    cmp dword [r13 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], 0
    jne .life_begin_state
    cmp qword [r13 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], 0
    jne .life_begin_state
    lea rdi, [r13 + 8]
    mov ecx, (AP_TRAMPOLINE_MAP_TRANSACTION_size - 8) / 8
.life_begin_map_zero_loop:
    cmp qword [rdi], 0
    jne .life_begin_state
    add rdi, 8
    dec ecx
    jnz .life_begin_map_zero_loop

    ; Request identity and reserved fields.
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.launch_generation]
    test rax, rax
    jz .life_begin_invalid
    cmp rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .life_begin_invalid
    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.root_generation], 0
    je .life_begin_invalid
    cmp dword [r12 + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .life_begin_invalid
    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .life_begin_invalid
    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .life_begin_invalid
    mov eax, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    cmp eax, 48
    je .life_begin_va_width
    cmp eax, 57
    jne .life_begin_invalid
.life_begin_va_width:
    mov [rsp + 72], rax

    ; Derive the stack page count from the byte contract, not caller-supplied
    ; output counters. The requested top and resulting first byte must be
    ; canonical and page aligned.
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .life_begin_invalid
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .life_begin_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .life_begin_invalid
    mov rcx, rax
    shr rcx, PAGE_ALLOCATOR_PAGE_SHIFT
    mov [rsp + 0], rcx            ; expected stack pages
    mov rdx, [r12 + AP_TRAMPOLINE_REQUEST.stack_top]
    test rdx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .life_begin_invalid
    mov rdi, rdx
    mov esi, [rsp + 72]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .life_begin_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_REQUEST.stack_top]
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    cmp rdx, rax
    jb .life_begin_invalid
    sub rdx, rax
    mov [rsp + 16], rdx           ; first stack virtual page
    mov rdi, rdx
    mov esi, [rsp + 72]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .life_begin_invalid

    ; Derive the exact CPU-local backing-page count including the first-byte
    ; offset. The complete object range must remain canonical and nonwrapping.
    mov rdi, [r12 + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rdi, rdi
    jz .life_begin_invalid
    mov esi, [rsp + 72]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .life_begin_invalid
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    test rax, rax
    jz .life_begin_invalid
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .life_begin_invalid
    mov [rsp + 24], rax
    mov rdx, [r12 + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov rcx, rdx
    and ecx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, rcx
    jc .life_begin_invalid
    add rax, PAGE_ALLOCATOR_PAGE_SIZE - 1
    jc .life_begin_invalid
    shr rax, PAGE_ALLOCATOR_PAGE_SHIFT
    test rax, rax
    jz .life_begin_invalid
    cmp rax, 5
    ja .life_begin_invalid
    mov [rsp + 8], rax            ; expected CPU-local pages
    mov rdx, [r12 + AP_TRAMPOLINE_REQUEST.cpu_local]
    add rdx, [rsp + 24]
    jc .life_begin_invalid
    dec rdx
    mov rdi, rdx
    mov esi, [rsp + 72]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .life_begin_invalid

    ; A lifecycle may only own an inactive, never-activated PCID-0 space.
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_VALID
    jz .life_begin_invalid
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .life_begin_state
    test eax, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .life_begin_invalid
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .life_begin_invalid
    mov rax, [r14 + PAGING_SPACE_INFO.root_physical]
    test rax, rax
    jz .life_begin_invalid
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .life_begin_invalid
    mov [rsp + 32], rax           ; root physical identity
    cmp rax, [r12 + AP_TRAMPOLINE_REQUEST.root_physical]
    jne .life_begin_invalid

    ; Initialize the journal only after every precondition has passed.
    mov rdi, rbx
    xor eax, eax
    mov ecx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size / 8
    rep stosq
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID
    mov eax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id], eax
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation], rax
    mov rax, [rsp + 32]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical], rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.resource_record], rbp
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.request], r12
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.map_transaction], r13
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info], r14
    mov rax, [rsp + 0]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count], rax
    mov rax, [rsp + 8]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count], rax
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index], rax
    mov rax, [rsp + 0]
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index], rax
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    mov qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], 1
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], 0
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], 0
    xor eax, eax
    jmp .life_begin_return
.life_begin_state:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_STATE
    jmp .life_begin_return
.life_begin_invalid:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
.life_begin_return:
    add rsp, 80
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.life_begin_invalid_nostack:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
    ret

; Start teardown only from READY, after the AP launch manager has independently
; established that this AP was never launched on the target root. The explicit
; AP_QUIESCED context bit is a caller assertion, not a hardware observation;
; the RETIRE_ROOT callback must validate the authoritative launch record before
; publishing root retirement. Live-AP hot removal is not supported here.
ap_trampoline_resources_lifecycle_begin_teardown:
    test rdi, rdi
    jz .life_teardown_invalid_nostack
    test rsi, rsi
    jz .life_teardown_invalid_nostack
    test rdi, 15
    jnz .life_teardown_invalid_nostack
    test rsi, 7
    jnz .life_teardown_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov rbp, rsi
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, .life_teardown_context
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], (AP_TRAMPOLINE_LIFECYCLE_CONTEXT_VALID | AP_TRAMPOLINE_LIFECYCLE_CONTEXT_AP_QUIESCED)
    jne .life_teardown_context
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.reserved], 0
    jne .life_teardown_context
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback], 0
    je .life_teardown_context
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.cookie], 0
    je .life_teardown_context
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_READY
    jne .life_teardown_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID
    jne .life_teardown_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], 0x0F
    jne .life_teardown_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], 0
    jne .life_teardown_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count], 0
    je .life_teardown_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count], 0
    je .life_teardown_state
    mov r12, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.resource_record]
    mov r13, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.request]
    mov r14, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.map_transaction]
    mov r15, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info]
    test r12, r12
    jz .life_teardown_state
    test r13, r13
    jz .life_teardown_state
    test r14, r14
    jz .life_teardown_state
    test r15, r15
    jz .life_teardown_state
    test r12, 15
    jnz .life_teardown_state
    test r13, 15
    jnz .life_teardown_state
    test r14, 15
    jnz .life_teardown_state
    test r15, 7
    jnz .life_teardown_state
    ; The journal, context, resource/request/map records and PAGING_SPACE_INFO
    ; remain pairwise disjoint for the whole lifecycle, not just at begin.
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r15, PAGING_SPACE_INFO_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r15, PAGING_SPACE_INFO_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r15, PAGING_SPACE_INFO_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_REQUEST_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_REQUEST_size, r15, PAGING_SPACE_INFO_size, .life_teardown_state
    LIFE_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, r15, PAGING_SPACE_INFO_size, .life_teardown_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.reserved], 0
    jne .life_teardown_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], 0
    je .life_teardown_generation
    mov eax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id], eax
    jne .life_teardown_state
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .life_teardown_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_teardown_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_teardown_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .life_teardown_state
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .life_teardown_state
    cmp rax, [r13 + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .life_teardown_state
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .life_teardown_state
    cmp qword [r13 + AP_TRAMPOLINE_REQUEST.root_generation], 0
    je .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    cmp [r13 + AP_TRAMPOLINE_REQUEST.root_physical], rdx
    jne .life_teardown_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation]
    jne .life_teardown_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_teardown_state
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], rax
    jne .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rdx
    jne .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rdx
    jne .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], rdx
    jne .life_teardown_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], rdx
    jne .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], rdx
    jne .life_teardown_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], rdx
    jne .life_teardown_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_teardown_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_teardown_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_teardown_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    jne .life_teardown_state
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info]
    test rax, rax
    jz .life_teardown_state
    cmp qword [rax + PAGING_SPACE_INFO.root_physical], 0
    je .life_teardown_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rdx
    jne .life_teardown_state
    mov edx, [rax + PAGING_SPACE_INFO.flags]
    test edx, PAGING_SPACE_FLAG_VALID
    jz .life_teardown_state
    test edx, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED)
    jnz .life_teardown_state
    test edx, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .life_teardown_state
    cmp dword [r15 + PAGING_SPACE_INFO.pcid], 0
    jne .life_teardown_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], -64
    jae .life_teardown_generation
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_TEARDOWN
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    mov qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], 0
    inc qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation]
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], 0
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], 0
    xor eax, eax
    jmp .life_teardown_return
.life_teardown_context:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_CONTEXT
    jmp .life_teardown_return
.life_teardown_generation:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_GENERATION
    jmp .life_teardown_return
.life_teardown_state:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_STATE
.life_teardown_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.life_teardown_invalid_nostack:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
    ret

; Execute one operation. A completed operation advances exactly one durable
; phase; a retryable/uncertain outcome leaves state, operation, and cursor intact.
ap_trampoline_resources_lifecycle_step:
    test rdi, rdi
    jz .life_step_invalid_nostack
    test rsi, rsi
    jz .life_step_invalid_nostack
    test rdi, 15
    jnz .life_step_invalid_nostack
    test rsi, 7
    jnz .life_step_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    push r10                       ; alignment slot, callback may clobber it
    sub rsp, 160                   ; aligned; durable journal snapshot + object pointers
    mov rbx, rdi                   ; journal
    mov rbp, rsi                   ; callback context
    mov r12, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback]
    mov r13, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.cookie]
    mov r14d, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state]
    mov [rsp + 72], r14          ; preserve operation before any helper calls
    mov r15, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index]
    mov [rsp + 0], r15             ; pending page index
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation]
    mov [rsp + 8], rax             ; expected journal generation
    mov [rsp + 16], r13            ; callback cookie
    mov [rsp + 24], r12            ; callback function

    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], AP_TRAMPOLINE_LIFECYCLE_CONTEXT_VALID
    je .life_step_context_valid
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], (AP_TRAMPOLINE_LIFECYCLE_CONTEXT_VALID | AP_TRAMPOLINE_LIFECYCLE_CONTEXT_AP_QUIESCED)
    jne .life_step_context
.life_step_context_valid:
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.reserved], 0
    jne .life_step_context
    test r12, r12
    jz .life_step_context
    test r13, r13
    jz .life_step_context
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID
    je .life_step_create_context
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], (AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID | AP_TRAMPOLINE_LIFECYCLE_FLAG_TEARDOWN)
    jne .life_step_state
    test dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], AP_TRAMPOLINE_LIFECYCLE_CONTEXT_AP_QUIESCED
    jz .life_step_context
    jmp .life_step_context_ok
.life_step_create_context:
    test dword [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], AP_TRAMPOLINE_LIFECYCLE_CONTEXT_AP_QUIESCED
    jnz .life_step_context
.life_step_context_ok:
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.reserved], 0
    jne .life_step_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_FAILED
    jae .life_step_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID
    jne .life_step_range_teardown
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    jb .life_step_state
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    ja .life_step_state
    jmp .life_step_range_done
.life_step_range_teardown:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    jb .life_step_state
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    ja .life_step_state
.life_step_range_done:
    ; The completion bitmap is monotonic and must exactly match the phase.
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID
    jne .life_step_teardown_mask
    mov eax, 0
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    je .life_step_check_mask
    mov eax, 1
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    je .life_step_check_mask
    mov eax, 3
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    je .life_step_check_mask
    mov eax, 7
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    je .life_step_check_mask
    jmp .life_step_state
.life_step_teardown_mask:
    mov eax, 0x0F
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    je .life_step_check_mask
    mov eax, 0x1F
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    je .life_step_check_mask
    mov eax, 0x3F
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    je .life_step_check_mask
    mov eax, 0x7F
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    je .life_step_check_mask
    mov eax, 0xFF
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    je .life_step_check_mask
    mov eax, 0x1FF
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    jne .life_step_state
.life_step_check_mask:
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], eax
    jne .life_step_state
    mov edx, [rsp + 72]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], edx
    jne .life_step_state
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], 0
    je .life_step_generation
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], -32
    jae .life_step_generation

    ; All callback-visible control objects must be separate. The callback may
    ; use the opaque cookie for its own additional range checks.
    mov rdi, rbx
    mov esi, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size
    mov rdx, rbp
    mov ecx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .life_step_context
    mov r12, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.resource_record]
    mov r13, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.request]
    mov r14, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.map_transaction]
    mov r15, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info]
    mov [rsp + 40], r12            ; resource record
    mov [rsp + 48], r13            ; request
    mov [rsp + 56], r14            ; map transaction
    mov [rsp + 64], r15            ; space info
    mov eax, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags]
    mov [rsp + 32], eax           ; callback context flags
    mov eax, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.reserved]
    mov [rsp + 152], eax         ; callback context reserved field
    test r12, r12
    jz .life_step_state
    test r13, r13
    jz .life_step_state
    test r14, r14
    jz .life_step_state
    test r15, r15
    jz .life_step_state
    test r12, 15
    jnz .life_step_state
    test r13, 15
    jnz .life_step_state
    test r14, 15
    jnz .life_step_state
    test r15, 7
    jnz .life_step_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, r15, PAGING_SPACE_INFO_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_step_state
    LIFE_REQUIRE_DISJOINT rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, r15, PAGING_SPACE_INFO_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r13, AP_TRAMPOLINE_REQUEST_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_RECORD_size, r15, PAGING_SPACE_INFO_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_REQUEST_size, r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r13, AP_TRAMPOLINE_REQUEST_size, r15, PAGING_SPACE_INFO_size, .life_step_state
    LIFE_REQUIRE_DISJOINT r14, AP_TRAMPOLINE_MAP_TRANSACTION_size, r15, PAGING_SPACE_INFO_size, .life_step_state

    ; Rebind every invocation to the exact launch, root, and record identities.
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    test rax, rax
    jz .life_step_state
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .life_step_state
    cmp rax, [r13 + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .life_step_state
    ; The map journal is EMPTY during allocation and may be EMPTY or in a
    ; recoverable mapping state during MAP. All later stages require LEDGERED.
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    je .life_step_check_empty_map_journal
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    je .life_step_check_map_journal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_step_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation]
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rdx
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rdx
    jne .life_step_state
    ; BIND, INITIALIZE and teardown are legal only after the transaction is
    ; fully ledgered and its pending tuple has been cleared.
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], rdx
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], rdx
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], rdx
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], rdx
    jne .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    jne .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .life_step_state
    jmp .life_step_map_journal_valid
.life_step_check_empty_map_journal:
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    jne .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], 0
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], 0
    jne .life_step_state
    lea rdi, [r14 + 8]
    mov ecx, (AP_TRAMPOLINE_MAP_TRANSACTION_size - 8) / 8
.life_step_empty_map_zero_loop:
    cmp qword [rdi], 0
    jne .life_step_state
    add rdi, 8
    dec ecx
    jnz .life_step_empty_map_zero_loop
    jmp .life_step_map_journal_valid
.life_step_check_map_journal:
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    je .life_step_check_empty_map_journal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    je .life_step_check_rollback_map_journal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    ja .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_step_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation]
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rdx
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rdx
    jne .life_step_state
    ; A MAP retry may observe any consistent partial prefix. Counters may
    ; never exceed their extents, ledgered pages may never exceed committed
    ; pages, and an optional pending tuple must name a known extent kind.
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    ja .life_step_state
    mov rdx, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    cmp rdx, rax
    ja .life_step_state
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    ja .life_step_state
    mov rdx, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    cmp rdx, rax
    ja .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_CPU_LOCAL
    ja .life_step_state
.life_step_check_rollback_map_journal:
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_step_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation]
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_step_state
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rdx
    jne .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rdx
    jne .life_step_state
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count]
    ja .life_step_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    jne .life_step_state
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count]
    ja .life_step_state
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jne .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_step_state
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], 0
    je .life_step_state
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .life_step_state
.life_step_map_journal_valid:
    mov eax, [rsp + 72]
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    jae .life_step_expect_destroyed_space
    cmp qword [r15 + PAGING_SPACE_INFO.root_physical], 0
    je .life_step_state
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    cmp [r15 + PAGING_SPACE_INFO.root_physical], rdx
    jne .life_step_state
    jmp .life_step_space_identity_valid
.life_step_expect_destroyed_space:
    cmp dword [r15 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_step_state
    cmp qword [r15 + PAGING_SPACE_INFO.root_physical], 0
    jne .life_step_state
    cmp dword [r15 + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_step_state
    cmp dword [r15 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_step_state
.life_step_space_identity_valid:
    mov eax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id], eax
    jne .life_step_state
    mov eax, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags]
    mov [rsp + 32], eax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation]
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    je .life_step_check_local_index
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    je .life_step_check_stack_index
    cmp qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], 0
    jne .life_step_state
    jmp .life_step_dispatch
.life_step_check_local_index:
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index]
    jne .life_step_state
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    jae .life_step_state
    jmp .life_step_dispatch
.life_step_check_stack_index:
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index]
    jne .life_step_state
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    jae .life_step_state
.life_step_dispatch:
    ; Snapshot every coordinator-owned journal field. The operation callback
    ; may update resource/space records, but must not mutate this journal.
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask]
    mov [rsp + 80], eax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags]
    mov [rsp + 84], eax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id]
    mov [rsp + 88], eax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.reserved]
    mov [rsp + 92], eax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    mov [rsp + 96], rax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    mov [rsp + 104], rax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    mov [rsp + 112], rax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    mov [rsp + 120], rax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index]
    mov [rsp + 128], rax
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index]
    mov [rsp + 136], rax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status]
    mov [rsp + 144], eax
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error]
    mov [rsp + 148], eax
    mov r14d, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state]
    mov [rsp + 72], r14
    mov r12, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback]
    mov r13, [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.cookie]
    mov r15, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index]
    mov rdi, rbx
    mov rsi, rbp
    mov edx, r14d
    mov rcx, r15
    mov r8, r13
    call r12
    mov [rsp + 4], eax            ; callback outcome
    mov [rsp + 12], edx           ; callback-specific error

    ; Restore the stable objects before postcondition checks. The callback is
    ; forbidden to mutate coordinator state, identity, or its own code/cookie.
    mov r12, [rsp + 40]            ; resource record
    mov r13, [rsp + 48]            ; request
    mov r14, [rsp + 56]            ; map transaction
    mov r15, [rsp + 64]            ; space info
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.resource_record], r12
    jne .life_step_callback_fatal
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.request], r13
    jne .life_step_callback_fatal
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.map_transaction], r14
    jne .life_step_callback_fatal
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info], r15
    jne .life_step_callback_fatal
    mov eax, [rsp + 80]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], eax
    jne .life_step_callback_fatal
    mov eax, [rsp + 84]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.flags], eax
    jne .life_step_callback_fatal
    mov eax, [rsp + 88]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id], eax
    jne .life_step_callback_fatal
    mov eax, [rsp + 92]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.reserved], eax
    jne .life_step_callback_fatal
    mov rax, [rsp + 96]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 104]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 112]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 120]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 128]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 136]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index], rax
    jne .life_step_callback_fatal
    mov eax, [rsp + 144]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], eax
    jne .life_step_callback_fatal
    mov eax, [rsp + 148]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], eax
    jne .life_step_callback_fatal
    mov rax, [rsp + 72]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], eax
    jne .life_step_callback_fatal
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], eax
    jne .life_step_callback_fatal
    mov rax, [rsp + 0]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 8]
    cmp [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 16]
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.cookie], rax
    jne .life_step_callback_fatal
    mov rax, [rsp + 24]
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback], rax
    jne .life_step_callback_fatal
    mov eax, [rsp + 32]
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.flags], eax
    jne .life_step_callback_fatal
    mov eax, [rsp + 152]
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.reserved], eax
    jne .life_step_callback_fatal

    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .life_step_callback_fatal
    cmp rax, [r13 + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .life_step_callback_fatal
    mov eax, [rsp + 72]
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    jae .life_step_post_destroyed_space
    cmp qword [r15 + PAGING_SPACE_INFO.root_physical], 0
    je .life_step_callback_fatal
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    cmp [r15 + PAGING_SPACE_INFO.root_physical], rdx
    jne .life_step_callback_fatal
    jmp .life_step_post_space_identity_valid
.life_step_post_destroyed_space:
    cmp dword [r15 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_step_callback_fatal
    cmp qword [r15 + PAGING_SPACE_INFO.root_physical], 0
    jne .life_step_callback_fatal
    cmp dword [r15 + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_step_callback_fatal
    cmp dword [r15 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_step_callback_fatal
.life_step_post_space_identity_valid:

    mov eax, [rsp + 4]
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_DONE
    je .life_step_callback_success
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_ALREADY
    je .life_step_callback_success
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_RETRY
    je .life_step_callback_retry
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_UNCERTAIN
    je .life_step_callback_uncertain
    cmp eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    je .life_step_callback_fatal
    jmp .life_step_callback_fatal

.life_step_callback_success:
    cmp dword [rsp + 12], 0
    jne .life_step_callback_fatal
    ; Every operation after MAP must preserve the fully ledgered transaction.
    ; ALLOCATE must leave the fresh map journal untouched; MAP has its own
    ; stronger postcondition below because it creates the journal.
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    je .life_step_post_map_empty
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    je .life_step_post_map_dispatch
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], rax
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rax
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], rax
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], rax
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rax
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], rax
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], rax
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    jne .life_step_callback_fatal
    jmp .life_step_post_map_dispatch
.life_step_post_map_empty:
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], 0
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], 0
    jne .life_step_callback_fatal
    lea rdi, [r14 + 8]
    mov ecx, (AP_TRAMPOLINE_MAP_TRANSACTION_size - 8) / 8
.life_step_post_map_empty_loop:
    cmp qword [rdi], 0
    jne .life_step_callback_fatal
    add rdi, 8
    dec ecx
    jnz .life_step_post_map_empty_loop
.life_step_post_map_dispatch:
    ; Verify the side effect's key durable postconditions before changing phase.
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    jne .life_step_check_map
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .life_step_callback_fatal
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    jne .life_step_callback_fatal
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    jne .life_step_callback_fatal
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    je .life_step_callback_fatal
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], 0
    je .life_step_callback_fatal
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], 0
    je .life_step_callback_fatal
    jmp .life_step_advance
.life_step_check_map:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    jne .life_step_check_bind
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.resource_record], r12
    jne .life_step_callback_fatal
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.space_info], r15
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.generation], rax
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rax
    jne .life_step_callback_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rax
    jne .life_step_callback_fatal
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    jne .life_step_callback_fatal
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]
    jne .life_step_callback_fatal
    mov rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    jne .life_step_callback_fatal
    cmp rax, [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count]
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_step_callback_fatal
    cmp qword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.last_error], 0
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0
    jne .life_step_callback_fatal
    jmp .life_step_advance
.life_step_check_bind:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    jne .life_step_check_initialize
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_step_callback_fatal
    jmp .life_step_advance
.life_step_check_initialize:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    jne .life_step_check_retire
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .life_step_callback_fatal
    cmp dword [r14 + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    jne .life_step_callback_fatal
    jmp .life_step_advance
.life_step_check_retire:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    jne .life_step_check_finalize
    test dword [r15 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_RETIRING
    jz .life_step_callback_fatal
    jmp .life_step_advance
.life_step_check_finalize:
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    jne .life_step_advance
    cmp dword [r15 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_step_callback_fatal
    cmp qword [r15 + PAGING_SPACE_INFO.root_physical], 0
    jne .life_step_callback_fatal
    cmp dword [r15 + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_step_callback_fatal
    cmp dword [r15 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_step_callback_fatal

.life_step_advance:
    inc qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.generation]
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], 0
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], 0
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    je .life_step_to_map
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    je .life_step_to_bind
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    je .life_step_to_initialize
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    je .life_step_to_ready
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    je .life_step_to_unmap_local
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    je .life_step_unmap_local_done
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    je .life_step_unmap_stack_done
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    je .life_step_to_release_local
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    je .life_step_to_release_stack
    cmp dword [rsp + 72], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    je .life_step_to_complete
    jmp .life_step_callback_fatal

.life_step_to_map:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 0)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    jmp .life_step_ok
.life_step_to_bind:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 1)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    jmp .life_step_ok
.life_step_to_initialize:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 2)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    jmp .life_step_ok
.life_step_to_ready:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 3)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_READY
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], 0
    jmp .life_step_ok
.life_step_to_unmap_local:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 4)
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index], rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], rax
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    jmp .life_step_ok
.life_step_unmap_local_done:
    mov rax, [rsp + 0]
    test rax, rax
    jz .life_step_local_finished
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_unmap_index], rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], rax
    jmp .life_step_ok
.life_step_local_finished:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 5)
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index], rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], rax
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    jmp .life_step_ok
.life_step_unmap_stack_done:
    mov rax, [rsp + 0]
    test rax, rax
    jz .life_step_stack_finished
    dec rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_unmap_index], rax
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], rax
    jmp .life_step_ok
.life_step_stack_finished:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 6)
    mov qword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_index], 0
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    jmp .life_step_ok
.life_step_to_release_local:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 7)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    jmp .life_step_ok
.life_step_to_release_stack:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 8)
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    jmp .life_step_ok
.life_step_to_complete:
    or dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.completed_mask], (1 << 9)
    mov dword [r12 + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_RELEASED
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_COMPLETE
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], 0
    jmp .life_step_ok
.life_step_callback_retry:
    mov eax, [rsp + 4]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], eax
    mov eax, [rsp + 12]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], eax
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_RETRY
    jmp .life_step_return
.life_step_callback_uncertain:
    mov eax, [rsp + 4]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], eax
    mov eax, [rsp + 12]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], eax
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_UNCERTAIN
    jmp .life_step_return
.life_step_callback_fatal:
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], AP_TRAMPOLINE_LIFECYCLE_STATE_FAILED
    mov dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_status], AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    mov eax, [rsp + 12]
    mov [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.last_error], eax
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_FATAL
    jmp .life_step_return
.life_step_ok:
    xor eax, eax
    jmp .life_step_return
.life_step_generation:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_GENERATION
    jmp .life_step_return
.life_step_context:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_CONTEXT
    jmp .life_step_return
.life_step_state:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_STATE
.life_step_return:
    add rsp, 160
    pop r10
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.life_step_invalid_nostack:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
    ret

%undef LIFE_REQUIRE_DISJOINT

%macro LIFE_DISPATCH_REQUIRE_DISJOINT 5
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz %5
%endmacro

; Concrete, retry-safe dispatcher for AP_TRAMPOLINE_RESOURCE_LIFECYCLE.
; This routine is the only supported adapter for the built-in lifecycle path.
; It deliberately returns RETRY/UNCERTAIN rather than guessing when any
; low-level postcondition cannot be independently established.
;
; RDI=journal, RSI=lifecycle context, EDX=phase, RCX=page index, R8=adapter.
; EAX=AP_TRAMPOLINE_LIFECYCLE_CALLBACK_*, EDX=diagnostic status.
ap_trampoline_resources_lifecycle_dispatch:
    test rdi, rdi
    jz .life_dispatch_invalid_nostack
    test rsi, rsi
    jz .life_dispatch_invalid_nostack
    test r8, r8
    jz .life_dispatch_invalid_nostack
    test rdi, 15
    jnz .life_dispatch_invalid_nostack
    test rsi, 7
    jnz .life_dispatch_invalid_nostack
    test r8, 15
    jnz .life_dispatch_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88                    ; aligned; includes PAGE_WALK result scratch
    cld
    mov rbx, rdi                   ; lifecycle journal
    mov rbp, rsi                   ; lifecycle callback context
    mov r12, r8                    ; concrete adapter
    mov r13d, edx                  ; durable phase
    mov r14, rcx                   ; page index
    mov qword [rsp + 16], 0        ; diagnostic status
    mov qword [rsp + 24], 0        ; lock ownership flag

    ; The adapter must be exactly the cookie of this callback context.
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.cookie], r12
    jne .life_dispatch_invalid
    lea rax, [rel ap_trampoline_resources_lifecycle_dispatch]
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback], rax
    jne .life_dispatch_invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.flags], AP_TRAMPOLINE_LIFECYCLE_ADAPTER_VALID
    jne .life_dispatch_invalid
    cmp dword [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.reserved], 0
    jne .life_dispatch_invalid
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.state], r13d
    jne .life_dispatch_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.pending_operation], r13d
    jne .life_dispatch_state
    cmp dword [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.reserved], 0
    jne .life_dispatch_invalid

    ; Complete concrete bundle and cross-object identity checks. The low-level
    ; routines perform their own detailed interval/ledger checks before writes.
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 15
    jnz .life_dispatch_invalid
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.resource_record]
    jne .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 15
    jnz .life_dispatch_invalid
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.request]
    jne .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 15
    jnz .life_dispatch_invalid
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.map_transaction]
    jne .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.space_info]
    jne .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.validate_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.initialize_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 15
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.teardown_context]
    test rax, rax
    jz .life_dispatch_invalid
    test rax, 7
    jnz .life_dispatch_invalid
    cmp qword [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.launch_state_validate], 0
    je .life_dispatch_invalid

    ; The stable adapter bundle must not overlap the journal, callback context,
    ; or any operation-specific control object that it points to.
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, rbx, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, rbp, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record], AP_TRAMPOLINE_RESOURCE_RECORD_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request], AP_TRAMPOLINE_REQUEST_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction], AP_TRAMPOLINE_MAP_TRANSACTION_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info], PAGING_SPACE_INFO_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context], PAGING_SPACE_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.validate_context], AP_TRAMPOLINE_VALIDATE_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context], AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.initialize_context], AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context], PAGING_SPACE_UNMAP_CONTEXT_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set], PAGING_ROOT_SET_INFO_size, .life_dispatch_invalid
    LIFE_DISPATCH_REQUIRE_DISJOINT r12, AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.teardown_context], PAGING_SPACE_TEARDOWN_CONTEXT_size, .life_dispatch_invalid

    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    test rax, rax
    jz .life_dispatch_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    cmp rax, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    jne .life_dispatch_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    cmp rax, [rdx + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .life_dispatch_invalid
    mov rdx, [rdx + AP_TRAMPOLINE_REQUEST.apic_info]
    test rdx, rdx
    jz .life_dispatch_invalid
    test rdx, 7
    jnz .life_dispatch_invalid
    mov eax, [rdx + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .life_dispatch_invalid
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    jne .life_dispatch_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    mov rdx, [rdx + AP_TRAMPOLINE_REQUEST.apic_info]
    mov eax, [rdx + APIC_INFO.bsp_apic_id]
    cmp eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id]
    je .life_dispatch_invalid         ; the target AP must differ from the BSP ID
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id]
    cmp eax, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    jne .life_dispatch_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    cmp rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context] ; pointer identity must not alias
    je .life_dispatch_invalid
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    cmp dword [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.flags], AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_VALID
    jne .life_dispatch_invalid
    cmp dword [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.reserved], 0
    jne .life_dispatch_invalid
    cmp qword [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page], 0
    je .life_dispatch_invalid
    cmp qword [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page], 0
    je .life_dispatch_invalid
    mov rax, [rdx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.unmap_context]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context]
    jne .life_dispatch_invalid

    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context]
    cmp dword [rdx + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    jne .life_dispatch_invalid
    cmp dword [rdx + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_SPACE_UNMAP_CONTEXT.space_context]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    jne .life_dispatch_invalid

    ; The bounded teardown controller must bind these exact child contexts.
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.teardown_context]
    cmp dword [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.flags], PAGING_SPACE_TEARDOWN_CONTEXT_VALID
    jne .life_dispatch_invalid
    cmp dword [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.reserved], 0
    jne .life_dispatch_invalid
    mov eax, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.page_budget]
    test eax, eax
    jz .life_dispatch_invalid
    cmp eax, PAGING_SPACE_TEARDOWN_MAX_PAGES_PER_STEP
    ja .life_dispatch_invalid
    cmp qword [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.space_info], 0
    je .life_dispatch_invalid
    mov rax, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.space_info]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.space_context]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.unmap_context]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context]
    jne .life_dispatch_invalid
    mov eax, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.state]
    cmp eax, PAGING_TEARDOWN_STATE_COMPLETE
    ja .life_dispatch_invalid
    mov rdx, [rdx + PAGING_SPACE_TEARDOWN_CONTEXT.finalize_context]
    test rdx, rdx
    jz .life_dispatch_invalid
    test rdx, 7
    jnz .life_dispatch_invalid
    cmp dword [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.flags], PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
    jne .life_dispatch_invalid
    cmp dword [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved], 0
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context]
    cmp rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    jne .life_dispatch_invalid
    mov rax, [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    jne .life_dispatch_invalid
    cmp qword [rdx + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page], 0
    je .life_dispatch_invalid

    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.initialize_context]
    cmp dword [rdx + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.flags], AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_VALID
    jne .life_dispatch_invalid
    cmp dword [rdx + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.reserved], 0
    jne .life_dispatch_invalid

    ; All callbacks and the paging backends are BSP/IF=0 interfaces.
    pushfq
    pop rax
    test rax, 0x200
    jnz .life_dispatch_retry

    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE
    je .life_dispatch_allocate
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_MAP
    je .life_dispatch_map
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_BIND
    je .life_dispatch_bind
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE
    je .life_dispatch_initialize
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT
    je .life_dispatch_retire
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL
    je .life_dispatch_unmap_local
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK
    je .life_dispatch_unmap_stack
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT
    je .life_dispatch_finalize
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL
    je .life_dispatch_release_local
    cmp r13d, AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK
    je .life_dispatch_release_stack
    jmp .life_dispatch_state

; ALLOCATE is serialized with the shared page-table mutation lock. A READY
; record is ALREADY only when both complete physical extents still have the
; exact AP owner identity.
.life_dispatch_allocate:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    cmp dword [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    je .life_dispatch_allocate_new
    cmp dword [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .life_dispatch_fatal
    mov eax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id]
    cmp [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id], eax
    jne .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    cmp [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], rax
    jne .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], rax
    jne .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], rax
    jne .life_dispatch_fatal
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rax, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .life_dispatch_alloc_owner_fail_locked
    mov rdx, rax
    mov rdi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov ecx, PAGE_OWNER_AP_STACK
    call page_access_owner_contains
    test eax, eax
    jnz .life_dispatch_alloc_owner_fail_locked
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rax, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .life_dispatch_alloc_owner_fail_locked
    mov rdx, rax
    mov rdi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_owner_contains
    test eax, eax
    jnz .life_dispatch_alloc_owner_fail_locked
    call .life_dispatch_release_lock
    jmp .life_dispatch_already
.life_dispatch_allocate_new:
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    call ap_trampoline_resources_allocate
    mov [rsp + 16], rax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], AP_TRAMPOLINE_RESOURCE_STATUS_OK
    je .life_dispatch_done
    cmp dword [rsp + 16], AP_TRAMPOLINE_RESOURCE_STATUS_NO_SPACE
    je .life_dispatch_retry
    cmp dword [rsp + 16], AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    je .life_dispatch_retry
    jmp .life_dispatch_fatal_saved
.life_dispatch_alloc_owner_fail_locked:
    call .life_dispatch_release_lock
    jmp .life_dispatch_fatal

; MAP routes the durable map-journal state to its only legal recovery entry.
; LEDGERED is ALREADY only after every PTE is independently verified PRESENT.
.life_dispatch_map:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov eax, [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state]
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    je .life_dispatch_map_verify
    mov r10d, AP_TRAMPOLINE_MAP_MODE_INITIAL
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY
    je .life_dispatch_map_invoke
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    je .life_dispatch_map_invoke
    mov r10d, AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    je .life_dispatch_map_invoke
    mov r10d, AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED
    je .life_dispatch_map_invoke
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL
    je .life_dispatch_map_invoke
    mov r10d, AP_TRAMPOLINE_MAP_MODE_ROLLBACK
    cmp eax, AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    je .life_dispatch_map_invoke
    jmp .life_dispatch_fatal
.life_dispatch_map_invoke:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    mov rcx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov r8, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov r9, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    cmp r10d, AP_TRAMPOLINE_MAP_MODE_INITIAL
    je .life_dispatch_map_call_initial
    cmp r10d, AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY
    je .life_dispatch_map_call_mapping_recovery
    cmp r10d, AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY
    je .life_dispatch_map_call_ledger_recovery
    call ap_trampoline_resources_map_rollback_recover
    jmp .life_dispatch_map_result
.life_dispatch_map_call_initial:
    call ap_trampoline_resources_map
    jmp .life_dispatch_map_result
.life_dispatch_map_call_mapping_recovery:
    call ap_trampoline_resources_map_recover
    jmp .life_dispatch_map_result
.life_dispatch_map_call_ledger_recovery:
    call ap_trampoline_resources_ledger_recover
.life_dispatch_map_result:
    mov [rsp + 16], rax
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED
    je .life_dispatch_map_verify
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY
    je .life_dispatch_uncertain
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED
    je .life_dispatch_retry_saved
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED
    je .life_dispatch_retry_saved
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED
    je .life_dispatch_retry_saved
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.state], AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL
    je .life_dispatch_retry_saved
    jmp .life_dispatch_fatal_saved
.life_dispatch_map_verify:
    ; Even a replayed LEDGERED transaction must still bind the same target
    ; PAGING_INFO/root pair before its ledger or page translations are trusted.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_pair
    test eax, eax
    jnz .life_dispatch_fatal
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_ledger
    test eax, eax
    jnz .life_dispatch_fatal
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.flags], AP_TRAMPOLINE_MAP_TXN_FLAG_VALID
    jne .life_dispatch_fatal
    cmp qword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], 0
    je .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.stack_page_count], rax
    jne .life_dispatch_fatal
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count], rax
    jne .life_dispatch_fatal
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count], rax
    jne .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_page_count], rax
    jne .life_dispatch_fatal
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count], rax
    jne .life_dispatch_fatal
    cmp [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_ledgered_count], rax
    jne .life_dispatch_fatal
    cmp dword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.pending_kind], AP_TRAMPOLINE_MAP_TXN_PENDING_NONE
    jne .life_dispatch_fatal
    cmp qword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.pending_virtual_address], 0
    jne .life_dispatch_fatal
    cmp qword [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.pending_physical_address], 0
    jne .life_dispatch_fatal
    ; Verify each stack mapping with the adapter's independent exact-page probe.
    mov qword [rsp + 0], 0
.life_dispatch_map_verify_stack:
    mov rax, [rsp + 0]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    jae .life_dispatch_map_verify_local_begin
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rsi, [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    mov rdx, rax
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rsi, rdx
    jc .life_dispatch_fatal
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdx, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rax, [rsp + 0]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .life_dispatch_fatal
    mov r11, rdx
    mov rdi, rsi
    mov rsi, r11
    mov edx, PAGE_OWNER_AP_STACK
    call .life_dispatch_verify_ledger_page
    cmp eax, 1
    jne .life_dispatch_fatal
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rdi, [rdx + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdx, r11
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r8, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    mov r8, [r8 + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    mov r9, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    call qword [r9 + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .life_dispatch_fatal
    inc qword [rsp + 0]
    jmp .life_dispatch_map_verify_stack
.life_dispatch_map_verify_local_begin:
    mov qword [rsp + 0], 0
.life_dispatch_map_verify_local:
    mov rax, [rsp + 0]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    jae .life_dispatch_already
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rsi, [rdi + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base]
    mov rdx, rax
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rsi, rdx
    jc .life_dispatch_fatal
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdx, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rax, [rsp + 0]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .life_dispatch_fatal
    mov r11, rdx
    mov rdi, rsi
    mov rsi, r11
    mov edx, PAGE_OWNER_AP_CPU_LOCAL
    call .life_dispatch_verify_ledger_page
    cmp eax, 1
    jne .life_dispatch_fatal
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rdi, [rdx + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdx, r11
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov r9, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_adapter_context]
    mov r8, [r9 + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie]
    call qword [r9 + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]
    cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jne .life_dispatch_fatal
    inc qword [rsp + 0]
    jmp .life_dispatch_map_verify_local

.life_dispatch_bind:
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.validate_context]
    call ap_trampoline_resources_bind
    mov [rsp + 16], rax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], 1
    jne .life_dispatch_fatal_saved
    jmp .life_dispatch_done

.life_dispatch_initialize:
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.request]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rcx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.initialize_context]
    call ap_trampoline_resources_initialize
    mov [rsp + 16], rax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], AP_TRAMPOLINE_RESOURCE_STATUS_OK
    je .life_dispatch_done
    cmp dword [rsp + 16], AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    je .life_dispatch_retry_saved
    jmp .life_dispatch_fatal_saved

.life_dispatch_retire:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    ; An already-retiring root is ALREADY only when exactly one descriptor and
    ; the address-space flags agree on the same inactive root identity.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    test dword [rdi + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_RETIRING
    jz .life_dispatch_retire_new
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_pair
    test eax, eax
    jnz .life_dispatch_retire_check_fail_locked
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_ledger
    test eax, eax
    jnz .life_dispatch_retire_check_fail_locked
    call .life_dispatch_check_retiring
    mov [rsp + 16], eax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], 1
    je .life_dispatch_already
    jmp .life_dispatch_fatal_saved
.life_dispatch_retire_new:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    mov rsi, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rcx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_root_set_retire_inactive
    test eax, eax
    jnz .life_dispatch_retire_status
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_pair
    test eax, eax
    jnz .life_dispatch_retire_new_check_fail_locked
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_ledger
    test eax, eax
    jnz .life_dispatch_retire_new_check_fail_locked
    call .life_dispatch_check_retiring
    mov [rsp + 16], eax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], 1
    je .life_dispatch_done
    jmp .life_dispatch_fatal_saved
.life_dispatch_retire_status:
    cmp eax, PAGING_ROOT_SET_STATUS_LOCKED
    je .life_dispatch_retry
    jmp .life_dispatch_fatal
.life_dispatch_retire_check_fail_locked:
    mov [rsp + 16], eax
    call .life_dispatch_release_lock
    jmp .life_dispatch_fatal_saved
.life_dispatch_retire_new_check_fail_locked:
    mov [rsp + 16], eax
    call .life_dispatch_release_lock
    jmp .life_dispatch_fatal_saved

.life_dispatch_unmap_local:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    mov rdi, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.cpu_local_page_count]
    cmp r14, rdi
    jae .life_dispatch_fatal
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rsi, [rax + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_virtual_base]
    mov rdx, r14
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rsi, rdx
    jc .life_dispatch_fatal
    mov [rsp + 72], rsi
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rax, [rax + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, r14
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rdx
    jc .life_dispatch_fatal
    mov [rsp + 64], rax
    mov r14d, PAGE_OWNER_AP_CPU_LOCAL
    jmp .life_dispatch_unmap_common
.life_dispatch_unmap_stack:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    mov rdi, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.stack_page_count]
    cmp r14, rdi
    jae .life_dispatch_fatal
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.map_transaction]
    mov rsi, [rax + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    mov rdx, r14
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rsi, rdx
    jc .life_dispatch_fatal
    mov [rsp + 72], rsi
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rax, [rax + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, r14
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rdx
    jc .life_dispatch_fatal
    mov [rsp + 64], rax
    mov r14d, PAGE_OWNER_AP_STACK
.life_dispatch_unmap_common:
    ; Exact state 0=both absent, 1=both present and matching, 2=disagreement.
    call .life_dispatch_unmap_state
    cmp eax, 0
    je .life_dispatch_already
    cmp eax, 1
    jne .life_dispatch_fatal
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.unmap_context]
    mov rdx, [rsp + 72]
    mov ecx, r14d
    call paging_space_unmap_page
    mov [rsp + 16], rax
    test eax, eax
    jz .life_dispatch_unmap_verify_after
    call .life_dispatch_unmap_state
    cmp eax, 0
    je .life_dispatch_unmap_maybe_already
    cmp eax, 1
    je .life_dispatch_retry_saved
    jmp .life_dispatch_fatal_saved
.life_dispatch_unmap_verify_after:
    call .life_dispatch_unmap_state
    cmp eax, 0
    jne .life_dispatch_fatal
.life_dispatch_unmap_maybe_already:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    cmp dword [rdi + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_dispatch_fatal
    cmp dword [rsp + 16], 0
    jne .life_dispatch_already
    jmp .life_dispatch_done

.life_dispatch_finalize:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    test dword [rdi + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jnz .life_dispatch_finalized_root_absent
    ; This existing bounded executor drains any remaining ledger-backed 4-KiB
    ; mappings and invokes the root finalizer only after the ledger is empty.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.teardown_context]
    call paging_space_teardown_step
    mov [rsp + 16], rax
    cmp eax, PAGING_TEARDOWN_STATUS_COMPLETE
    je .life_dispatch_finalize_verify
    cmp eax, PAGING_TEARDOWN_STATUS_IN_PROGRESS
    je .life_dispatch_retry_saved
    cmp eax, PAGING_TEARDOWN_STATUS_LOCKED
    je .life_dispatch_retry_saved
    cmp eax, PAGING_TEARDOWN_STATUS_UNMAP
    je .life_dispatch_retry_saved
    cmp eax, PAGING_TEARDOWN_STATUS_LEAKED
    je .life_dispatch_retry_saved
    cmp eax, PAGING_TEARDOWN_STATUS_FINALIZE
    je .life_dispatch_retry_saved
    cmp eax, PAGING_TEARDOWN_STATUS_RESIDUAL
    je .life_dispatch_fatal_saved
    cmp eax, PAGING_TEARDOWN_STATUS_UNSUPPORTED
    je .life_dispatch_fatal_saved
    ; Malformed controller state is a hard barrier. Keep resources owned; do
    ; not report a false teardown success.
    jmp .life_dispatch_fatal_saved
.life_dispatch_finalize_verify:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    cmp dword [rdi + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_dispatch_fatal
    cmp qword [rdi + PAGING_SPACE_INFO.root_physical], 0
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_dispatch_fatal
.life_dispatch_finalized_root_absent:
    ; Require the exact terminal space state even when this callback is being
    ; replayed after a lost lifecycle-journal update.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    cmp dword [rdi + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_dispatch_fatal
    cmp qword [rdi + PAGING_SPACE_INFO.root_physical], 0
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_dispatch_fatal
    ; Root-set finalization has already removed the descriptor. Check the
    ; header shape and ensure the old target root is not still inventoried.
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    cmp dword [r15 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .life_dispatch_fatal
    mov eax, [r15 + PAGING_ROOT_SET_INFO.count]
    cmp eax, [r15 + PAGING_ROOT_SET_INFO.capacity]
    ja .life_dispatch_fatal
    cmp eax, PAGING_ROOT_SET_MAX_ROOTS
    ja .life_dispatch_fatal
    mov rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    mov [rsp + 80], rax
    mov rdi, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    test rdi, rdi
    jz .life_dispatch_fatal
    test rdi, 7
    jnz .life_dispatch_fatal
    xor ecx, ecx
.life_dispatch_root_absent_scan:
    cmp ecx, [r15 + PAGING_ROOT_SET_INFO.count]
    jae .life_dispatch_already
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, rdi
    mov rdx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rdx, rdx
    jz .life_dispatch_fatal
    mov rax, [rdx + PAGING_INFO.root_physical]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    je .life_dispatch_fatal
    inc ecx
    jmp .life_dispatch_root_absent_scan

.life_dispatch_release_local:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    jmp .life_dispatch_release_common_local
.life_dispatch_release_stack:
    call .life_dispatch_launch_proof
    test eax, eax
    jz .life_dispatch_fatal
    ; Stack release is last: the complete CPU-local extent must already be
    ; present in the allocator free ledger with no owner overlap.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [rsi + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdx, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rsi
    jc .life_dispatch_fatal
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdi, [rdi + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rsi, [rsi + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdx, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rsi
    jc .life_dispatch_release_bad
    call page_access_free_contains
    test eax, eax
    jnz .life_dispatch_release_bad
    call .life_dispatch_release_lock
    mov r14d, PAGE_OWNER_AP_STACK
    jmp .life_dispatch_release_common
.life_dispatch_release_common_local:
    mov r14d, PAGE_OWNER_AP_CPU_LOCAL
.life_dispatch_release_common:
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    cmp dword [rdi + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.mapping_count], 0
    jne .life_dispatch_fatal
    cmp dword [rdi + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .life_dispatch_fatal
    call .life_dispatch_acquire
    test eax, eax
    jz .life_dispatch_retry
    ; Revalidate the entire root inventory under its mutation lock for every
    ; physical release. A previously finalized root must not have been
    ; reinserted or replaced between FINALIZE_ROOT and either extent release.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    call paging_root_set_validate_locked
    test eax, eax
    jz .life_dispatch_release_bad
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    mov eax, [r15 + PAGING_ROOT_SET_INFO.count]
    mov rdi, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    xor ecx, ecx
.life_dispatch_release_root_scan:
    cmp ecx, eax
    jae .life_dispatch_release_root_absent
    mov edx, ecx
    imul rdx, PAGING_ROOT_DESCRIPTOR_size
    add rdx, rdi
    jc .life_dispatch_release_bad
    mov rdx, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rdx, rdx
    jz .life_dispatch_release_bad
    mov rdx, [rdx + PAGING_INFO.root_physical]
    cmp rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    je .life_dispatch_release_bad
    inc ecx
    jmp .life_dispatch_release_root_scan
.life_dispatch_release_root_absent:
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.resource_record]
    mov rdi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    cmp r14d, PAGE_OWNER_AP_CPU_LOCAL
    je .life_dispatch_release_compute_end
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
.life_dispatch_release_compute_end:
    mov rax, rdx
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .life_dispatch_release_bad
    mov [rsp + 72], rax
    mov rdx, rax
    mov ecx, r14d
    call page_access_owner_contains
    test eax, eax
    jz .life_dispatch_release_owned
    mov rdi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    cmp r14d, PAGE_OWNER_AP_CPU_LOCAL
    je .life_dispatch_release_free_check
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
.life_dispatch_release_free_check:
    mov rdx, [rsp + 72]
    call page_access_free_contains
    test eax, eax
    jz .life_dispatch_release_already_locked
    jmp .life_dispatch_release_bad
.life_dispatch_release_owned:
    mov rdi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    cmp r14d, PAGE_OWNER_AP_CPU_LOCAL
    je .life_dispatch_release_api
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
.life_dispatch_release_api:
    mov ecx, r14d
    call page_allocator_release
    test eax, eax
    jz .life_dispatch_release_reconcile
    call .life_dispatch_release_lock
    jmp .life_dispatch_done
.life_dispatch_release_reconcile:
    ; A failed release is retryable only if neither the owned nor free ledger
    ; currently proves the whole interval. Partial/coalescing disagreement is
    ; fatal rather than being silently treated as released.
    mov rdi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    cmp r14d, PAGE_OWNER_AP_CPU_LOCAL
    je .life_dispatch_release_reconcile_end
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
.life_dispatch_release_reconcile_end:
    mov rax, rdx
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .life_dispatch_release_bad
    mov rdx, rax
    call page_access_free_contains
    test eax, eax
    jz .life_dispatch_release_reconcile_free
    ; If release did not publish a free range, retry only when the exact owner
    ; record still owns the complete extent. Partial/disagreeing ledgers fail.
    mov rdi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    cmp r14d, PAGE_OWNER_AP_CPU_LOCAL
    je .life_dispatch_release_reconcile_owner_end
    mov rsi, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rdx, [r15 + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
.life_dispatch_release_reconcile_owner_end:
    mov rax, rdx
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, rsi
    jc .life_dispatch_release_bad
    mov rdx, rax
    mov ecx, r14d
    call page_access_owner_contains
    mov [rsp + 16], eax
    call .life_dispatch_release_lock
    cmp dword [rsp + 16], 0
    je .life_dispatch_retry
    jmp .life_dispatch_fatal
.life_dispatch_release_reconcile_free:
    call .life_dispatch_release_lock
    jmp .life_dispatch_already
.life_dispatch_release_already_locked:
    call .life_dispatch_release_lock
    jmp .life_dispatch_already
.life_dispatch_release_bad:
    call .life_dispatch_release_lock
    jmp .life_dispatch_fatal

; Helpers ------------------------------------------------------------------
; Local helpers are called with IF=0 and the dispatcher frame aligned.
.life_dispatch_acquire:
    sub rsp, 8                    ; helper entry is misaligned by the return address
    pushfq
    pop rax
    test rax, 0x200
    jnz .life_dispatch_acquire_no
    call paging_global_lock_try_acquire
    test eax, eax
    jz .life_dispatch_acquire_no
    mov qword [rsp + 40], 1       ; helper's aligned frame maps to outer [rsp+24]
    mov eax, 1
    add rsp, 8
    ret
.life_dispatch_acquire_no:
    xor eax, eax
    add rsp, 8
    ret
.life_dispatch_release_lock:
    sub rsp, 8
    cmp qword [rsp + 40], 0       ; helper's aligned frame maps to outer [rsp+24]
    je .life_dispatch_release_lock_done
    mov qword [rsp + 40], 0
    call paging_global_lock_release
.life_dispatch_release_lock_done:
    add rsp, 8
    ret
.life_dispatch_verify_ledger_page:
    ; RDI=virtual page, RSI=physical page, EDX=owner. The ledger validator has
    ; already checked global ordering/overlap; this exact-key scan proves one
    ; one-page AP-owned ledger row binds the same virtual and physical page.
    push r15
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov r8, [r15 + PAGING_SPACE_INFO.mappings_pointer]
    mov ecx, [r15 + PAGING_SPACE_INFO.mapping_count]
    xor r10d, r10d
.life_dispatch_verify_ledger_scan:
    test ecx, ecx
    jz .life_dispatch_verify_ledger_done
    cmp [r8 + PAGING_SPACE_MAPPING.virtual_base], rdi
    jne .life_dispatch_verify_ledger_next
    inc r10d
    cmp qword [r8 + PAGING_SPACE_MAPPING.page_count], 1
    jne .life_dispatch_verify_ledger_bad
    cmp [r8 + PAGING_SPACE_MAPPING.physical_base], rsi
    jne .life_dispatch_verify_ledger_bad
    cmp [r8 + PAGING_SPACE_MAPPING.owner_id], edx
    jne .life_dispatch_verify_ledger_bad
.life_dispatch_verify_ledger_next:
    add r8, PAGING_SPACE_MAPPING_size
    dec ecx
    jmp .life_dispatch_verify_ledger_scan
.life_dispatch_verify_ledger_done:
    cmp r10d, 1
    jne .life_dispatch_verify_ledger_bad
    mov eax, 1
    pop r15
    ret
.life_dispatch_verify_ledger_bad:
    xor eax, eax
    pop r15
    ret

.life_dispatch_launch_proof:
    sub rsp, 8
    mov edi, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.apic_id]
    mov rsi, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.launch_generation]
    mov rdx, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    mov rcx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.launch_cookie]
    call qword [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.launch_state_validate]
    cmp eax, 1
    sete al
    movzx eax, al
    add rsp, 8
    ret
.life_dispatch_check_retiring:
    ; Called only when PAGING_SPACE_FLAG_RETIRING is already set. This is an
    ; immutable read-only proof; exactly one descriptor must bind the root PA
    ; to the same target PAGING_INFO and carry the exact RETIRING flag set.
    push r15
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.root_set]
    cmp dword [r15 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .life_dispatch_retiring_bad
    cmp dword [r15 + PAGING_ROOT_SET_INFO.reserved0], 0
    jne .life_dispatch_retiring_bad
    cmp qword [r15 + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .life_dispatch_retiring_bad
    mov r9d, [r15 + PAGING_ROOT_SET_INFO.count]
    test r9d, r9d
    jz .life_dispatch_retiring_bad
    cmp r9d, [r15 + PAGING_ROOT_SET_INFO.capacity]
    ja .life_dispatch_retiring_bad
    cmp r9d, PAGING_ROOT_SET_MAX_ROOTS
    ja .life_dispatch_retiring_bad
    mov rdi, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    test rdi, rdi
    jz .life_dispatch_retiring_bad
    test rdi, 7
    jnz .life_dispatch_retiring_bad
    xor r9d, r9d                 ; descriptor index
    xor r10d, r10d               ; exact matching descriptor count
.life_dispatch_retiring_scan:
    cmp r9d, [r15 + PAGING_ROOT_SET_INFO.count]
    jae .life_dispatch_retiring_done
    mov eax, r9d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea r11, [rdi + rax]
    mov rdx, [r11 + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rdx, rdx
    jz .life_dispatch_retiring_bad
    mov rax, [rdx + PAGING_INFO.root_physical]
    cmp rax, [rbx + AP_TRAMPOLINE_RESOURCE_LIFECYCLE.root_physical]
    jne .life_dispatch_retiring_next
    inc r10d
    cmp dword [r11 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE | PAGING_ROOT_FLAG_RETIRING)
    jne .life_dispatch_retiring_bad
    cmp dword [r11 + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .life_dispatch_retiring_bad
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rax, [rax + PAGING_SPACE_CONTEXT.target_paging_info]
    cmp [r11 + PAGING_ROOT_DESCRIPTOR.paging_info], rax
    jne .life_dispatch_retiring_bad
.life_dispatch_retiring_next:
    inc r9d
    jmp .life_dispatch_retiring_scan
.life_dispatch_retiring_done:
    cmp r10d, 1
    jne .life_dispatch_retiring_bad
    mov rax, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING)
    jne .life_dispatch_retiring_bad
    mov eax, 1
    pop r15
    ret
.life_dispatch_retiring_bad:
    xor eax, eax
    pop r15
    ret
.life_dispatch_unmap_state:
    sub rsp, 72                   ; aligned private scratch plus helper call slot
    ; Outer VA/PA are [rsp+152]/[rsp+144]; result scratch is private at +40.
    ; The validated ledger and PTE must agree exactly: both absent (0), both
    ; present and exact (1), or any mismatch/error (2).
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_pair
    test eax, eax
    jnz .life_dispatch_unmap_state_bad
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rsi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    call paging_space_validate_ledger
    test eax, eax
    jnz .life_dispatch_unmap_state_bad
    mov r15, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_info]
    mov rdi, [r15 + PAGING_SPACE_INFO.mappings_pointer]
    mov ecx, [r15 + PAGING_SPACE_INFO.mapping_count]
    xor r10d, r10d                ; matching ledger rows
.life_dispatch_unmap_ledger_scan:
    test ecx, ecx
    jz .life_dispatch_unmap_ledger_done
    mov rax, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    mov rdx, [rdi + PAGING_SPACE_MAPPING.page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .life_dispatch_unmap_state_bad
    cmp [rsp + 152], rax
    jb .life_dispatch_unmap_ledger_next
    cmp [rsp + 152], rdx
    jae .life_dispatch_unmap_ledger_next
    inc r10d
    cmp qword [rdi + PAGING_SPACE_MAPPING.page_count], 1
    jne .life_dispatch_unmap_state_bad
    cmp dword [rdi + PAGING_SPACE_MAPPING.owner_id], r14d
    jne .life_dispatch_unmap_state_bad
    mov rdx, [rsp + 152]
    sub rdx, rax
    add rdx, [rdi + PAGING_SPACE_MAPPING.physical_base]
    jc .life_dispatch_unmap_state_bad
    cmp rdx, [rsp + 144]
    jne .life_dispatch_unmap_state_bad
.life_dispatch_unmap_ledger_next:
    add rdi, PAGING_SPACE_MAPPING_size
    dec ecx
    jmp .life_dispatch_unmap_ledger_scan
.life_dispatch_unmap_ledger_done:
    mov [rsp + 0], r10d
    ; PTE presence/identity must agree with the ledger row.
    mov rdi, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rdi, [rdi + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rsi, [rsp + 152]
    mov rdx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rdx, [rdx + PAGING_SPACE_CONTEXT.table_resolver]
    mov rcx, [r12 + AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER.space_context]
    mov rcx, [rcx + PAGING_SPACE_CONTEXT.resolver_cookie]
    lea r8, [rsp + 40]
    call paging_walk_virtual
    test eax, eax
    jz .life_dispatch_unmap_pte_present
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .life_dispatch_unmap_state_bad
    cmp dword [rsp + 0], 0
    jne .life_dispatch_unmap_state_bad
    xor eax, eax
    add rsp, 72
    ret
.life_dispatch_unmap_pte_present:
    cmp dword [rsp + 0], 1
    jne .life_dispatch_unmap_state_bad
    cmp qword [rsp + 40 + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .life_dispatch_unmap_state_bad
    mov rax, [rsp + 40 + PAGING_RESULT.physical_address]
    and rax, -PAGE_ALLOCATOR_PAGE_SIZE
    cmp rax, [rsp + 144]
    jne .life_dispatch_unmap_state_bad
    mov rax, [rsp + 40 + PAGING_RESULT.effective_flags]
    test eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jz .life_dispatch_unmap_state_bad
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .life_dispatch_unmap_state_bad
    test qword [rsp + 40 + PAGING_RESULT.effective_flags], PAGING_RESULT_USER
    jnz .life_dispatch_unmap_state_bad
    mov eax, 1
    add rsp, 72
    ret
.life_dispatch_unmap_state_bad:
    mov eax, 2
    add rsp, 72
    ret
.life_dispatch_retry_saved:
    mov edx, [rsp + 16]
    jmp .life_dispatch_retry
.life_dispatch_fatal_saved:
    mov edx, [rsp + 16]
    jmp .life_dispatch_fatal
.life_dispatch_done:
    xor eax, eax
    xor edx, edx
    jmp .life_dispatch_return
.life_dispatch_already:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_ALREADY
    xor edx, edx
    jmp .life_dispatch_return
.life_dispatch_retry:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_RETRY
    mov edx, [rsp + 16]
    test edx, edx
    jnz .life_dispatch_return
    mov edx, AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .life_dispatch_return
.life_dispatch_uncertain:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_UNCERTAIN
    mov edx, [rsp + 16]
    test edx, edx
    jnz .life_dispatch_return
    mov edx, AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN
    jmp .life_dispatch_return
.life_dispatch_fatal:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    mov edx, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    jmp .life_dispatch_return
.life_dispatch_invalid:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    mov edx, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
    jmp .life_dispatch_return
.life_dispatch_state:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    mov edx, AP_TRAMPOLINE_LIFECYCLE_STATUS_STATE
.life_dispatch_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.life_dispatch_invalid_nostack:
    mov eax, AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL
    mov edx, AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID
    ret

%undef LIFE_DISPATCH_REQUIRE_DISJOINT


; Live BSP runtime smoke for the transactional AP stack/CPU-local reservation.
;
; RDI = initialized PAGE_ALLOCATOR_INFO *
; RSI = caller-owned 16-byte-aligned AP_TRAMPOLINE_RESOURCE_RECORD *
; RDX = caller-owned 16-byte-aligned AP_TRAMPOLINE_REQUEST *
; RCX = PAGE_ACCESS_INFO *, R8 = PAGE_ACCESS_RANGE storage, R9D = VA width
; EAX = 0 on success, nonzero internal stage on failure.
;
; The caller supplies disjoint BSS metadata. IF must be clear. The smoke owns
; the shared mutation lock, rejects a noncanonical request, then allocates a
; one-page stack and a 4-KiB CPU-local object whose 0x123 VA offset requires two
; physical pages. It proves page_access_zero_owned refuses both newly owned
; extents while the verified-access registry is empty, then releases the
; extents and rebases the empty registry to the restored allocator generation.
; No returned physical page is dereferenced, mapped, zeroed, or inspected.
;
%define AP_RES_SMOKE_LOCAL_FREE        0
%define AP_RES_SMOKE_LOCAL_OWNED       8
%define AP_RES_SMOKE_LOCAL_TOTAL      16
%define AP_RES_SMOKE_LOCAL_GENERATION 24
%define AP_RES_SMOKE_LOCAL_FREE_COUNT 32
%define AP_RES_SMOKE_LOCAL_OWNER_COUNT 36
%define AP_RES_SMOKE_LOCAL_ACCESS_INFO 40
%define AP_RES_SMOKE_LOCAL_ACCESS_RANGES 48
%define AP_RES_SMOKE_LOCAL_ACCESS_INFO_END 56
%define AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END 64
%define AP_RES_SMOKE_LOCAL_RECORD_END 72
%define AP_RES_SMOKE_LOCAL_REQUEST_END 80
%define AP_RES_SMOKE_LOCAL_ALLOC_END 88
%define AP_RES_SMOKE_LOCAL_FREE_END 96
%define AP_RES_SMOKE_LOCAL_OWNERS_END 104
%define AP_RES_SMOKE_LOCAL_FREE_PTR 112
%define AP_RES_SMOKE_LOCAL_OWNERS_PTR 120
%define AP_RES_SMOKE_LOCAL_ACCESS_WIDTH 128
%define AP_RES_SMOKE_LOCAL_FRAME_END 136

%define AP_RES_SMOKE_CPU_LOCAL_VA 0xFFFF800000001123
%define AP_RES_SMOKE_BAD_CANONICAL_VA 0x0000800000000000
%define AP_RES_SMOKE_LAUNCH_GENERATION 0x0000000000000166

GLOBAL ap_trampoline_resources_runtime_smoke
ap_trampoline_resources_runtime_smoke:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 152                   ; aligned; includes allocator and access-registry bounds
    cld

    mov rbx, rdi                    ; page allocator
    mov rbp, rsi                    ; resource record
    mov r12, rdx                    ; AP request
    mov [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], rcx
    mov [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], r8
    mov [rsp + AP_RES_SMOKE_LOCAL_ACCESS_WIDTH], r9d
    xor r13d, r13d                 ; result stage
    xor r14d, r14d                 ; shared lock held
    xor r15d, r15d                 ; bit 0=stack owned, bit 1=CPU-local owned

    test rbx, rbx
    jz .ap_res_smoke_bad_input
    test rbx, 7
    jnz .ap_res_smoke_bad_input
    test rbp, rbp
    jz .ap_res_smoke_bad_input
    test rbp, 15
    jnz .ap_res_smoke_bad_input
    test r12, r12
    jz .ap_res_smoke_bad_input
    test r12, 15
    jnz .ap_res_smoke_bad_input
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    test rax, rax
    jz .ap_res_smoke_bad_input
    test rax, 7
    jnz .ap_res_smoke_bad_input
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES]
    test rax, rax
    jz .ap_res_smoke_bad_input
    test rax, 7
    jnz .ap_res_smoke_bad_input
    mov eax, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_WIDTH]
    cmp eax, 48
    je .ap_res_smoke_access_width_valid
    cmp eax, 57
    jne .ap_res_smoke_bad_input
.ap_res_smoke_access_width_valid:
    cmp dword [rbx + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .ap_res_smoke_bad_input

    ; Bound every region page_access_init will clear and exclude allocator,
    ; request, resource, and this routine's live stack before doing any write.
    mov rax, rbp
    add rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_RECORD_END], rax
    mov rax, r12
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_REQUEST_END], rax
    mov rax, rbx
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_ALLOC_END], rax
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    add rax, PAGE_ACCESS_INFO_size
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], rax
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES]
    mov rdx, PAGE_ACCESS_MAX_MAPPINGS
    shl rdx, 5
    add rax, rdx
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], rax
    mov rax, rsp
    add rax, 208                ; local frame + saved registers + return address
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_FRAME_END], rax

    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    test eax, eax
    jz .ap_res_smoke_bad_input
    cmp eax, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .ap_res_smoke_bad_input
    mov rdx, [rbx + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rdx, rdx
    jz .ap_res_smoke_bad_input
    test rdx, 7
    jnz .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_FREE_PTR], rdx
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_capacity]
    shl rax, 4
    add rax, rdx
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_FREE_END], rax

    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    test eax, eax
    jz .ap_res_smoke_bad_input
    cmp eax, PAGE_ALLOCATOR_MAX_OWNERS
    ja .ap_res_smoke_bad_input
    mov rdx, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rdx, rdx
    jz .ap_res_smoke_bad_input
    test rdx, 7
    jnz .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_OWNERS_PTR], rdx
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_capacity]
    imul rax, PAGE_OWNER_RANGE_size
    add rax, rdx
    jc .ap_res_smoke_bad_input
    mov [rsp + AP_RES_SMOKE_LOCAL_OWNERS_END], rax

    RES_REQUIRE_DISJOINT rbp, [rsp + AP_RES_SMOKE_LOCAL_RECORD_END], r12, [rsp + AP_RES_SMOKE_LOCAL_REQUEST_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT rbx, [rsp + AP_RES_SMOKE_LOCAL_ALLOC_END], rbp, [rsp + AP_RES_SMOKE_LOCAL_RECORD_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT rbx, [rsp + AP_RES_SMOKE_LOCAL_ALLOC_END], r12, [rsp + AP_RES_SMOKE_LOCAL_REQUEST_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], rbp, [rsp + AP_RES_SMOKE_LOCAL_RECORD_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], r12, [rsp + AP_RES_SMOKE_LOCAL_REQUEST_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], rbp, [rsp + AP_RES_SMOKE_LOCAL_RECORD_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], r12, [rsp + AP_RES_SMOKE_LOCAL_REQUEST_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], rbx, [rsp + AP_RES_SMOKE_LOCAL_ALLOC_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], rbx, [rsp + AP_RES_SMOKE_LOCAL_ALLOC_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], [rsp + AP_RES_SMOKE_LOCAL_FREE_PTR], [rsp + AP_RES_SMOKE_LOCAL_FREE_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], [rsp + AP_RES_SMOKE_LOCAL_OWNERS_PTR], [rsp + AP_RES_SMOKE_LOCAL_OWNERS_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], [rsp + AP_RES_SMOKE_LOCAL_FREE_PTR], [rsp + AP_RES_SMOKE_LOCAL_FREE_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], [rsp + AP_RES_SMOKE_LOCAL_OWNERS_PTR], [rsp + AP_RES_SMOKE_LOCAL_OWNERS_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO_END], rsp, [rsp + AP_RES_SMOKE_LOCAL_FRAME_END], .ap_res_smoke_bad_input
    RES_REQUIRE_DISJOINT [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES], [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES_END], rsp, [rsp + AP_RES_SMOKE_LOCAL_FRAME_END], .ap_res_smoke_bad_input

    ; Seed every resource-record input/output field. The request only needs the
    ; CPU-local VA, launch generation, canonical width, and zero reserved flags.
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id], 0x7E
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], AP_RES_SMOKE_LAUNCH_GENERATION
    mov [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info], rbx
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], 0
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes], PAGE_ALLOCATOR_PAGE_SIZE
    mov qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes], PAGE_ALLOCATOR_PAGE_SIZE
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0

    mov rax, AP_RES_SMOKE_BAD_CANONICAL_VA
    mov [r12 + AP_TRAMPOLINE_REQUEST.cpu_local], rax
    mov qword [r12 + AP_TRAMPOLINE_REQUEST.launch_generation], AP_RES_SMOKE_LAUNCH_GENERATION
    mov dword [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits], 48
    mov dword [r12 + AP_TRAMPOLINE_REQUEST.flags], 0
    mov qword [r12 + AP_TRAMPOLINE_REQUEST.reserved], 0
    mov qword [r12 + AP_TRAMPOLINE_REQUEST.reserved2], 0

    ; The kernel's normal startup path is CLI-only. Acquire the same lock used
    ; by the allocator and the resource allocator's checked mutation API.
    pushfq
    pop rax
    test rax, 0x200
    jnz .ap_res_smoke_lock_failure
    call paging_global_lock_try_acquire
    test eax, eax
    jz .ap_res_smoke_lock_failure
    mov r14d, 1
    lea rdi, [rel ap_res_smoke_diag_lock]
    call arch_serial_write

    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    mov [rsp + AP_RES_SMOKE_LOCAL_FREE], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    mov [rsp + AP_RES_SMOKE_LOCAL_OWNED], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    mov [rsp + AP_RES_SMOKE_LOCAL_TOTAL], rax
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    mov [rsp + AP_RES_SMOKE_LOCAL_GENERATION], rax
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    mov [rsp + AP_RES_SMOKE_LOCAL_FREE_COUNT], eax
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT], eax

    ; The resource allocator must reject noncanonical CPU-local addresses
    ; before setting CLAIMING or changing allocator metadata.
    mov rdi, rbp
    mov rsi, r12
    call ap_trampoline_resources_allocate
    cmp eax, AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    je .ap_res_smoke_invalid_request_rejected
    test eax, eax
    jz .ap_res_smoke_invalid_request_unexpected_success
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .ap_res_smoke_invalid_request_abort
.ap_res_smoke_invalid_request_unexpected_success:
    mov r15d, 7                ; an unexpectedly READY allocation must be cleaned up
.ap_res_smoke_invalid_request_abort:
    mov r13d, 3
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_invalid_request_rejected:
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    jne .ap_res_smoke_invalid_request_mutated_record
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], 0
    jne .ap_res_smoke_invalid_request_mutated_record
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    jne .ap_res_smoke_invalid_request_mutated_record
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_FREE]
    jne .ap_res_smoke_invalid_request_mutated_allocator
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_OWNED]
    jne .ap_res_smoke_invalid_request_mutated_allocator
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_GENERATION]
    jne .ap_res_smoke_invalid_request_mutated_allocator
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT]
    jne .ap_res_smoke_invalid_request_mutated_allocator
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rsp + AP_RES_SMOKE_LOCAL_FREE_COUNT]
    jne .ap_res_smoke_invalid_request_mutated_allocator

    ; A 4-KiB object at offset 0x123 spans two physical pages.
    mov rax, AP_RES_SMOKE_CPU_LOCAL_VA
    mov [r12 + AP_TRAMPOLINE_REQUEST.cpu_local], rax
    mov rdi, rbp
    mov rsi, r12
    call ap_trampoline_resources_allocate
    test eax, eax
    jz .ap_res_smoke_allocation_ready
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .ap_res_smoke_allocate_failed
    mov r15d, 7                ; clean up an unexpectedly successful allocation
    jmp .ap_res_smoke_allocate_failed
.ap_res_smoke_allocation_ready:
    mov r15d, 7                ; two owned extents plus a successful READY allocation
    lea rdi, [rel ap_res_smoke_diag_alloc]
    call arch_serial_write

    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .ap_res_smoke_record_failed
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .ap_res_smoke_record_failed
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info], rbx
    jne .ap_res_smoke_record_failed
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 1
    jne .ap_res_smoke_record_failed
    cmp qword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], 2
    jne .ap_res_smoke_record_failed
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_OK
    jne .ap_res_smoke_record_failed
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    jne .ap_res_smoke_record_failed

    mov rax, [rsp + AP_RES_SMOKE_LOCAL_GENERATION]
    add rax, 2
    jc .ap_res_smoke_accounting_failed
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    jne .ap_res_smoke_accounting_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.generation], rax
    jne .ap_res_smoke_accounting_failed
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_FREE]
    sub rax, 3
    jc .ap_res_smoke_accounting_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.free_pages], rax
    jne .ap_res_smoke_accounting_failed
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_OWNED]
    add rax, 3
    jc .ap_res_smoke_accounting_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.owned_pages], rax
    jne .ap_res_smoke_accounting_failed
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_TOTAL]
    jne .ap_res_smoke_accounting_failed

    ; The first appended row must be AP_STACK and the second AP_CPU_LOCAL.
    mov eax, [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT]
    add eax, 2
    jc .ap_res_smoke_accounting_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.owner_count], eax
    jne .ap_res_smoke_accounting_failed
    mov eax, [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT]
    imul rax, PAGE_OWNER_RANGE_size
    mov rdi, [rbx + PAGE_ALLOCATOR_INFO.owners_pointer]
    add rdi, rax
    jc .ap_res_smoke_owner_failed
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    cmp [rdi + PAGE_OWNER_RANGE.base], rax
    jne .ap_res_smoke_owner_failed
    cmp qword [rdi + PAGE_OWNER_RANGE.page_count], 1
    jne .ap_res_smoke_owner_failed
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_AP_STACK
    jne .ap_res_smoke_owner_failed
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .ap_res_smoke_owner_failed

    add rdi, PAGE_OWNER_RANGE_size
    jc .ap_res_smoke_owner_failed
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    cmp [rdi + PAGE_OWNER_RANGE.base], rax
    jne .ap_res_smoke_owner_failed
    cmp qword [rdi + PAGE_OWNER_RANGE.page_count], 2
    jne .ap_res_smoke_owner_failed
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_AP_CPU_LOCAL
    jne .ap_res_smoke_owner_failed
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .ap_res_smoke_owner_failed

    ; The two physical extents must be aligned, nonempty, and disjoint.
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .ap_res_smoke_record_failed
    mov rdx, rax
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .ap_res_smoke_record_failed
    mov rax, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .ap_res_smoke_record_failed
    mov rcx, rax
    add rcx, 2 * PAGE_ALLOCATOR_PAGE_SIZE
    jc .ap_res_smoke_record_failed
    cmp rdx, rax
    jbe .ap_res_smoke_extents_disjoint
    cmp rcx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    jbe .ap_res_smoke_extents_disjoint
    jmp .ap_res_smoke_record_failed
.ap_res_smoke_extents_disjoint:

    ; Capture the just-allocated epoch with an empty verified-access registry.
    ; No caller-supplied alias is registered: this specifically checks that an
    ; AP-owned extent cannot be zeroed merely because its physical owner is known.
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    mov rsi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES]
    mov edx, PAGE_ACCESS_MAX_MAPPINGS
    mov rcx, rbx
    mov r8d, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_WIDTH]
    call page_access_init
    test eax, eax
    jz .ap_res_smoke_access_init_failed
    lea rdi, [rel ap_res_smoke_diag_access_init]
    call arch_serial_write
    or r15d, 8
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    ; Check the registry epoch through its field, not the pointer value.
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    cmp [rdi + PAGE_ACCESS_INFO.allocator_generation], rax
    jne .ap_res_smoke_access_registry_failed
    cmp dword [rdi + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .ap_res_smoke_access_registry_failed
    cmp dword [rdi + PAGE_ACCESS_INFO.mapping_count], 0
    jne .ap_res_smoke_access_registry_failed

    ; The stack owner is valid, but no independently verified writable-WB
    ; alias exists. zero_owned must reject before its first memory store.
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    mov rsi, rbx
    mov rdx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov rcx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    mov r8d, PAGE_OWNER_AP_STACK
    call page_access_zero_owned
    test eax, eax
    jnz .ap_res_smoke_zero_gate_accepted
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    cmp dword [rdi + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NOT_MAPPED
    jne .ap_res_smoke_zero_gate_error
    cmp dword [rdi + PAGE_ACCESS_INFO.mapping_count], 0
    jne .ap_res_smoke_access_registry_failed
    lea rdi, [rel ap_res_smoke_diag_stack_rejected]
    call arch_serial_write

    ; Repeat for the offset-rounded CPU-local extent. It too remains owned but
    ; inaccessible until the trusted initializer proves every active-root PTE.
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    mov rsi, rbx
    mov rdx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov rcx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    mov r8d, PAGE_OWNER_AP_CPU_LOCAL
    call page_access_zero_owned
    test eax, eax
    jnz .ap_res_smoke_zero_gate_accepted
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    cmp dword [rdi + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_NOT_MAPPED
    jne .ap_res_smoke_zero_gate_error
    cmp dword [rdi + PAGE_ACCESS_INFO.mapping_count], 0
    jne .ap_res_smoke_access_registry_failed
    lea rdi, [rel ap_res_smoke_diag_local_rejected]
    call arch_serial_write

    ; The rejected writes must be metadata-only: the generation and ownership
    ; totals must still describe both complete AP extents exactly.
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_GENERATION]
    add rax, 2
    jc .ap_res_smoke_access_registry_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.generation], rax
    jne .ap_res_smoke_access_registry_failed
    cmp [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], rax
    jne .ap_res_smoke_access_registry_failed
    mov eax, [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT]
    add eax, 2
    jc .ap_res_smoke_access_registry_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.owner_count], eax
    jne .ap_res_smoke_access_registry_failed

    ; Release in reverse acquisition order, matching the AP lifecycle contract.
    mov rdi, rbx
    mov rsi, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov edx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_allocator_release
    test eax, eax
    jz .ap_res_smoke_release_local_failed
    and r15d, ~2

    mov rdi, rbx
    mov rsi, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov edx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    mov ecx, PAGE_OWNER_AP_STACK
    call page_allocator_release
    test eax, eax
    jz .ap_res_smoke_release_stack_failed
    and r15d, ~1

    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_RELEASED
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_FREE]
    jne .ap_res_smoke_final_accounting_failed
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_OWNED]
    jne .ap_res_smoke_final_accounting_failed
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]
    cmp rax, [rsp + AP_RES_SMOKE_LOCAL_TOTAL]
    jne .ap_res_smoke_final_accounting_failed
    mov rax, [rsp + AP_RES_SMOKE_LOCAL_GENERATION]
    add rax, 4
    jc .ap_res_smoke_final_accounting_failed
    cmp [rbx + PAGE_ALLOCATOR_INFO.generation], rax
    jne .ap_res_smoke_final_accounting_failed
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [rsp + AP_RES_SMOKE_LOCAL_FREE_COUNT]
    jne .ap_res_smoke_final_accounting_failed
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [rsp + AP_RES_SMOKE_LOCAL_OWNER_COUNT]
    jne .ap_res_smoke_final_accounting_failed
    cmp dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_RELEASED
    jne .ap_res_smoke_final_accounting_failed
    xor r13d, r13d
    jmp .ap_res_smoke_cleanup

.ap_res_smoke_bad_input:
    mov r13d, 1
    jmp .ap_res_smoke_return
.ap_res_smoke_lock_failure:
    mov r13d, 2
    jmp .ap_res_smoke_return
.ap_res_smoke_invalid_request_accepted:
    mov r13d, 3
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_invalid_request_mutated_record:
    mov r13d, 4
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_invalid_request_mutated_allocator:
    mov r13d, 5
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_allocate_failed:
    mov r13d, 6
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_record_failed:
    mov r13d, 7
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_access_init_failed:
    mov r13d, 13
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_access_registry_failed:
    mov r13d, 14
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_zero_gate_accepted:
    mov r13d, 15
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_zero_gate_error:
    mov r13d, 16
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_accounting_failed:
    mov r13d, 8
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_owner_failed:
    mov r13d, 9
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_release_local_failed:
    mov r13d, 10
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_release_stack_failed:
    mov r13d, 11
    jmp .ap_res_smoke_cleanup
.ap_res_smoke_final_accounting_failed:
    mov r13d, 12

.ap_res_smoke_cleanup:
    ; Reclaim only extents whose successful allocation was recorded in the
    ; local ownership mask. A failed AP resource allocation with
    ; ROLLBACK_REQUIRED is deliberately not guessed at or auto-released.
    test r15d, 2
    jz .ap_res_smoke_cleanup_stack
    mov rdi, rbx
    mov rsi, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov edx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    call page_allocator_release
    test eax, eax
    jz .ap_res_smoke_cleanup_stack
    and r15d, ~2
.ap_res_smoke_cleanup_stack:
    test r15d, 1
    jz .ap_res_smoke_cleanup_done
    mov rdi, rbx
    mov rsi, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov edx, [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    mov ecx, PAGE_OWNER_AP_STACK
    call page_allocator_release
    test eax, eax
    jz .ap_res_smoke_cleanup_done
    and r15d, ~1
.ap_res_smoke_cleanup_done:
    test r15d, 3
    jnz .ap_res_smoke_cleanup_unrecovered
    test r15d, 8
    jz .ap_res_smoke_cleanup_access_done
    ; Allocator releases advanced the epoch. Reinitialize the empty registry
    ; so later startup observes the final epoch, never the smoke's stale one.
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    mov rsi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_RANGES]
    mov edx, PAGE_ACCESS_MAX_MAPPINGS
    mov rcx, rbx
    mov r8d, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_WIDTH]
    call page_access_init
    test eax, eax
    jz .ap_res_smoke_cleanup_access_failed
    mov rdi, [rsp + AP_RES_SMOKE_LOCAL_ACCESS_INFO]
    cmp dword [rdi + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .ap_res_smoke_cleanup_access_failed
    cmp dword [rdi + PAGE_ACCESS_INFO.mapping_count], 0
    jne .ap_res_smoke_cleanup_access_failed
    mov rax, [rbx + PAGE_ALLOCATOR_INFO.generation]
    cmp [rdi + PAGE_ACCESS_INFO.allocator_generation], rax
    jne .ap_res_smoke_cleanup_access_failed
    and r15d, ~8
    jmp .ap_res_smoke_cleanup_access_done
.ap_res_smoke_cleanup_access_failed:
    and r15d, ~8
    test r13d, r13d
    jnz .ap_res_smoke_cleanup_access_done
    mov r13d, 17
.ap_res_smoke_cleanup_access_done:
    test r15d, 4                 ; only a successful allocation can be marked RELEASED
    jz .ap_res_smoke_unlock
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_RELEASED
    jmp .ap_res_smoke_unlock
.ap_res_smoke_cleanup_unrecovered:
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED
    mov dword [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK
    mov eax, [rbx + PAGE_ALLOCATOR_INFO.last_error]
    mov [rbp + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], eax
.ap_res_smoke_unlock:
    test r14d, r14d
    jz .ap_res_smoke_return
    xor eax, eax
    call paging_global_lock_release
.ap_res_smoke_return:
    mov eax, r13d
    add rsp, 152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

SECTION .rodata
ap_res_smoke_diag_lock:
    db 'Project Assembly: M166 AP smoke lock acquired', 13, 10, 0
ap_res_smoke_diag_alloc:
    db 'Project Assembly: M166 AP resources allocated', 13, 10, 0
ap_res_smoke_diag_access_init:
    db 'Project Assembly: M166 empty access registry initialized', 13, 10, 0
ap_res_smoke_diag_stack_rejected:
    db 'Project Assembly: M166 stack zero request rejected as unmapped', 13, 10, 0
ap_res_smoke_diag_local_rejected:
    db 'Project Assembly: M166 CPU-local zero request rejected as unmapped', 13, 10, 0

