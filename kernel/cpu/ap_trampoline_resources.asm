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
EXTERN page_allocator_release
EXTERN page_access_owner_contains
EXTERN ap_trampoline_validate_root
EXTERN ap_trampoline_resources_allocate
EXTERN ap_trampoline_validate_canonical
EXTERN paging_space_ranges_disjoint
EXTERN ap_trampoline_resources_init_verify_alias_extent
EXTERN ap_trampoline_resources_init_publish_zero_aliases
EXTERN ap_trampoline_resources_init_validate_caller_stack
EXTERN ap_trampoline_resources_init_validate_lock
EXTERN ap_trampoline_resources_runtime_smoke_try_acquire_lock
EXTERN ap_trampoline_resources_runtime_smoke_release_lock
EXTERN paging_root_set_finalize_retired
EXTERN ap_trampoline_resources_init_validate_active_root
EXTERN ap_trampoline_resources_init_validate_space_context
EXTERN ap_trampoline_resources_init_scan_registry_rows
EXTERN ap_trampoline_resources_init_registry_rows_fit
EXTERN ap_trampoline_resources_init_derive_resource_extents
EXTERN ap_trampoline_resources_init_validate_ready_state
EXTERN ap_trampoline_resources_init_capture_input_bundle
EXTERN ap_trampoline_resources_init_validate_allocator_context
EXTERN ap_trampoline_resources_init_validate_registry_capacity
EXTERN ap_trampoline_resources_init_validate_resource_owners
EXTERN ap_trampoline_resources_init_validate_allocator_arrays
EXTERN ap_trampoline_resources_init_validate_backing_arrays
EXTERN ap_trampoline_resources_init_validate_alias_disjoint
EXTERN ap_trampoline_resources_init_validate_alias_pair
EXTERN ap_trampoline_resources_init_validate_buffer_disjoint
EXTERN page_access_init
EXTERN page_access_zero_owned


%define AP_TRAMPOLINE_MAP_MODE_INITIAL          0
%define AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY 1
%define AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY  2
%define AP_TRAMPOLINE_MAP_MODE_ROLLBACK         3

SECTION .text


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

; Validate and zero both AP resource extents through an alias in the live BSP
; root. This routine never installs a mapping. Both extents are fully verified
; page-by-page before any registry publication or data-page write occurs.
;
; ABI: RDI=AP_TRAMPOLINE_RESOURCE_RECORD *, RSI=AP_TRAMPOLINE_REQUEST *,
;      RDX=AP_TRAMPOLINE_MAP_TRANSACTION *,
;      RCX=AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT *.
; EAX=AP_TRAMPOLINE_RESOURCE_STATUS_*.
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

; Execute one operation. A completed operation advances exactly one durable
; phase; a retryable/uncertain outcome leaves state, operation, and cursor intact.
%macro LIFE_DISPATCH_REQUIRE_DISJOINT 5
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz %5
%endmacro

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

    ; Rust enforces the same CLI-only lock rule used by production dispatch.
    call ap_trampoline_resources_runtime_smoke_try_acquire_lock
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
    mov edi, r14d
    call ap_trampoline_resources_runtime_smoke_release_lock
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

