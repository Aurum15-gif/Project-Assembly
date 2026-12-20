; Project Assembly - bounded physical page allocator metadata.
;
; Rust owns allocator initialization, claim/allocation/release transactions,
; owner validation, alias verification and startup smoke entry points. The
; metadata APIs manipulate physical addresses as numbers; the inactive-root
; smoke is a separate verified composition through page-access and paging
; lifecycle services. NASM retains only the inactive-mapping smoke glue.
;
; System V AMD64 ABI:
;   page_allocator_init(
;       RDI = valid MEMORY_USABLE_INFO,
;       RSI = PAGE_ALLOCATOR_INFO output,
;       RDX = PAGE_FREE_RANGE storage,
;       ECX = free-range capacity,
;       R8  = PAGE_OWNER_RANGE storage,
;       R9D = owner-record capacity)
;     EAX = 1 on success, 0 on failure.
;
;   page_allocator_claim(
;       RDI = initialized PAGE_ALLOCATOR_INFO,
;       RSI = physical base address,
;       RDX = page count,
;       ECX = nonzero owner ID)
;     EAX = 1 on success, 0 on failure.
;
; A claim must fit wholly within one free extent. It splits that extent when
; needed and appends one owner record. The caller must serialize metadata
; mutations; the current kernel is single-CPU with interrupts disabled.

BITS 64
DEFAULT REL

%include "include/memory_info.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/cache_policy.inc"
%include "include/direct_map.inc"
%include "include/direct_map_install.inc"

EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release
EXTERN paging_global_mutation_lock
EXTERN paging_smp_reclamation_allowed
EXTERN page_access_init
EXTERN page_access_register_verified
EXTERN page_access_zero_owned
EXTERN page_access_owner_contains
EXTERN paging_walk_virtual
EXTERN paging_resolve_uefi_identity
EXTERN cache_policy_range_is_wb
EXTERN direct_map_plan_address
EXTERN direct_map_resolve_table
EXTERN paging_root_set_register_inactive
EXTERN paging_root_set_unregister_inactive
EXTERN paging_root_set_validate_locked
EXTERN paging_space_init
EXTERN paging_space_checked_table_resolver
EXTERN paging_space_register_verified
EXTERN paging_commit_map_full
EXTERN paging_plan_map_4k
EXTERN paging_space_unmap_page

EXTERN page_allocator_init
EXTERN page_allocator_runtime_smoke
EXTERN page_allocator_claim
EXTERN page_allocator_allocate
EXTERN page_allocator_validate_table_owner
EXTERN page_allocator_validate_table_owner_claim
EXTERN page_allocator_validate_mapping_owner
EXTERN page_allocator_mapping_resolve_writable_alias
EXTERN page_allocator_mapping_resolve_direct_alias
EXTERN page_allocator_mapping_table_allocate
EXTERN page_allocator_mapping_table_release
EXTERN page_allocator_mapping_resolve_direct_alias_one
EXTERN page_allocator_validate_mapping_owner_claim
EXTERN page_allocator_mapping_refresh_access
EXTERN page_allocator_inactive_mapping_data_base
EXTERN page_allocator_inactive_root_smoke

SECTION .text

; Allocator APIs and the runtime smoke are implemented in Rust.

; Inactive-root allocator bootstrap is implemented in Rust.

; PAGE_OWNER_USER_IMAGE target validator independent of PAGE_ACCESS generation.
; Page-table allocations change the allocator generation after M208 has sealed
; the image access registry, so mapping plans and commits must validate the
; authoritative owner ledger directly. RDI=PA, RSI=owner, RDX=map flags,
; RCX=PAGE_ALLOCATOR_INFO cookie -> EAX=1 only for one full-page user-image claim.
; Rebase PAGE_ACCESS_INFO and register every still-owned page whose active-root
; identity alias has just been re-proved. RDI=root smoke context, RSI=alias
; context, RDX=data extent base (zero to omit), RCX=table allocation cookie,
; R9=contiguous data-page count.
; M173 startup smoke: build two disjoint two-page mapping ranges in the inactive
; root, then remove one complete range while preserving the other. Reclaim the
; shared child-table chain only after the final range is unmapped.
; RDI=PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT *, EAX=0 on success.
%define MAP_SMOKE_PAGE_COUNT         PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
%define MAP_SMOKE_TARGET_PA          0
%define MAP_SMOKE_STAGE              8
%define MAP_SMOKE_COMMITTED         12
%define MAP_SMOKE_RFLAGS            16
%define MAP_SMOKE_ALIAS             32
%define MAP_SMOKE_EDIT              64
%define MAP_SMOKE_PLAN             128
%define MAP_SMOKE_COMMIT           240
%define MAP_SMOKE_ALLOC_CTX        352
%define MAP_SMOKE_TABLE_COOKIE     400
%define MAP_SMOKE_TABLES           432
%define MAP_SMOKE_REQUEST          464
%define MAP_SMOKE_WALK             496
%define MAP_SMOKE_TABLE_INDEX      528
%define MAP_SMOKE_RELEASE_RESULT   532
%define MAP_SMOKE_RESULT           536
%define MAP_SMOKE_TEMP_PA          544
%define MAP_SMOKE_UNMAP             560

GLOBAL page_allocator_inactive_mapping_smoke
page_allocator_inactive_mapping_smoke:
    test rdi, rdi
    jz .map_input_nostack
    test rdi, 7
    jnz .map_input_nostack
    mov rax, rdi
    add rax, PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size
    jc .map_input_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 648
    cld
    mov r12, rdi
    mov qword [rsp + MAP_SMOKE_TARGET_PA], 0
    mov qword [rel page_allocator_inactive_mapping_data_base], 0
    mov dword [rsp + MAP_SMOKE_STAGE], 1
    mov dword [rsp + MAP_SMOKE_COMMITTED], 0
    mov dword [rsp + MAP_SMOKE_RESULT], 1
    pushfq
    pop rax
    mov [rsp + MAP_SMOKE_RFLAGS], rax
    cli

    cmp dword [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_VALID
    jne .map_validation_fail
    cmp dword [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.reserved], 0
    jne .map_validation_fail
    mov r13, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.root_context]
    test r13, r13
    jz .map_validation_fail
    test r13, 7
    jnz .map_validation_fail
    cmp dword [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_VALID
    jne .map_validation_fail
    cmp qword [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.reserved], 0
    jne .map_validation_fail

    mov r15, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.allocator_info]
    test r15, r15
    jz .map_validation_fail
    mov rbx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.active_paging_info]
    test rbx, rbx
    jz .map_validation_fail
    mov rbp, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info]
    test rbp, rbp
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    test rax, rax
    jz .map_validation_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    test rax, rax
    jz .map_validation_fail
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .map_validation_fail
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 0
    jne .map_validation_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 1
    jne .map_validation_fail
    mov rdx, [rbp + PAGING_INFO.root_physical]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rdx
    jne .map_validation_fail
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.mmio_registry]
    test rax, rax
    jz .map_validation_fail
    test rax, 7
    jnz .map_validation_fail
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.virtual_address]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_validation_fail
    test rax, rax
    jz .map_validation_fail
    mov r14, rax

    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.active_paging_info], rbx
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.resolver_cookie], rax
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    mov [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.cache_policy_info], rax
    mov dword [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_ALIAS_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_ALIAS + PAGE_ALLOCATOR_ALIAS_CONTEXT.reserved], 0

    ; The callback journal is ready before the first allocator mutation.
    mov [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info], r15
    lea rax, [rsp + MAP_SMOKE_TABLES]
    mov [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer], rax
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity], PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    mov dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0
    lea rdi, [rsp + MAP_SMOKE_TABLES]
    xor eax, eax
    mov ecx, PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    cld
    rep stosq

    ; Allocate one contiguous four-page data extent for two disjoint mappings.
    mov dword [rsp + MAP_SMOKE_STAGE], 2
    call paging_global_lock_try_acquire
    test eax, eax
    jz .map_fail
    mov rdi, r15
    mov esi, MAP_SMOKE_PAGE_COUNT
    mov edx, 1
    mov ecx, PAGE_OWNER_GENERIC
    lea r8, [rsp + MAP_SMOKE_TARGET_PA]
    call page_allocator_allocate
    mov [rsp + MAP_SMOKE_RELEASE_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + MAP_SMOKE_RELEASE_RESULT], 1
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    test rax, rax
    jz .map_fail
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_fail

    ; Prepare the target-root edit context. Each page is planned immediately
    ; before its own commit so the second plan must observe the first page's
    ; already-published parent chain.
    mov dword [rsp + MAP_SMOKE_STAGE], 3
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.paging_info], rbp
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.table_resolver], rax
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel page_allocator_validate_mapping_owner]
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_validator], rax
    mov [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_cookie], r15
    mov dword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.target_owner_id], PAGE_OWNER_GENERIC
    mov dword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rsp + MAP_SMOKE_EDIT + PAGING_EDIT_CONTEXT.reserved], 0

    ; Bind allocator-backed child-table ownership, active aliases, WB policy,
    ; the shared lock, and the initialized MMIO registry.
    lea rax, [rsp + MAP_SMOKE_EDIT]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.edit_context], rax
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.active_paging_info], rbx
    lea rax, [rel page_allocator_validate_table_owner]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_cookie], r15
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rsp + MAP_SMOKE_ALIAS]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.reserved], 0
    mov rax, [r12 + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.mmio_registry]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info]
    mov [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rsp + MAP_SMOKE_COMMIT + PAGING_COMMIT_CONTEXT.reserved2], 0

    lea rax, [rel page_allocator_mapping_table_allocate]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.release_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.release_cookie], rax
    mov dword [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_ALLOC_CTX + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0

    ; Commit four physical pages into two virtual ranges: pages 0-1 at the base,
    ; pages 2-3 at base+3 pages. The one-page virtual hole keeps the two ledger
    ; records distinct while all leaves share the same PT and upper-level chain.
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_page_commit_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_page_commits_done
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, 2
    jb .map_commit_va_offset_ready
    inc eax
.map_commit_va_offset_ready:
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r14
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax

    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x40
    mov [rsp + MAP_SMOKE_STAGE], eax
    lea rdi, [rsp + MAP_SMOKE_EDIT]
    mov rsi, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base]
    mov rdx, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    ; The first two pages model a read-only executable PT_LOAD segment.
    ; The second range models writable, non-executable user data.
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_segment_rw_flags
    mov ecx, PAGING_MAP_FLAG_USER
    jmp .map_segment_flags_ready
.map_segment_rw_flags:
    mov ecx, (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
.map_segment_flags_ready:
    lea r8, [rsp + MAP_SMOKE_PLAN]
    call paging_plan_map_4k
    test eax, eax
    jz .map_plan_returned
    mov [rsp + MAP_SMOKE_STAGE], eax ; expose exact PAGING_ERROR_* on failure
    jmp .map_fail
.map_plan_returned:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x70
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
    jne .map_existing_parent_chain
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x80
    mov [rsp + MAP_SMOKE_STAGE], eax
    mov eax, [rbp + PAGING_INFO.level_count]
    cmp [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], eax
    jne .map_fail
    jmp .map_plan_ready
.map_existing_parent_chain:
    ; No intermediate parent is missing now, so the planner reports VALID only.
    ; The full backend dispatches this zero-table case to the existing 4-KiB
    ; commit path, preserving the same inactive-root serialization checks.
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x80
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], 0
    jne .map_fail
.map_plan_ready:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x90
    mov [rsp + MAP_SMOKE_STAGE], eax
    ; Every missing table is allocated, alias-verified and zeroed before the
    ; backend publishes a link. Any failure rolls back only unlinked tables.
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x50
    mov [rsp + MAP_SMOKE_STAGE], eax
    lea rdi, [rsp + MAP_SMOKE_COMMIT]
    lea rsi, [rsp + MAP_SMOKE_PLAN]
    lea rdx, [rsp + MAP_SMOKE_ALLOC_CTX]
    call paging_commit_map_full
    test eax, eax
    jnz .map_fail
    mov dword [rsp + MAP_SMOKE_COMMITTED], 1
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    add eax, 0x60
    mov [rsp + MAP_SMOKE_STAGE], eax
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_COMMITTED)
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_PLAN + PAGING_EDIT_PLAN.missing_level], 0
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_page_commit_loop

.map_page_commits_done:
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; Register the first two-page range at the low virtual base.
    mov dword [rsp + MAP_SMOKE_STAGE], 5
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], r14
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.page_count], 2
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.owner_id], PAGE_OWNER_GENERIC
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.map_flags], PAGING_MAP_FLAG_USER
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rsi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea rdx, [rsp + MAP_SMOKE_REQUEST]
    call paging_space_register_verified
    test eax, eax
    jnz .map_fail

    ; Register the second range after one unmapped virtual page.
    mov rax, r14
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.page_count], 2
    mov dword [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.map_flags], (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rsi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea rdx, [rsp + MAP_SMOKE_REQUEST]
    call paging_space_register_verified
    test eax, eax
    jnz .map_fail

    ; Both separately registered ranges must be sorted and generation-stamped.
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 2
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 3
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], r14
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_GENERIC
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.map_flags], PAGING_MAP_FLAG_USER
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.reserved], 0
    jne .map_fail
    add rdx, PAGING_SPACE_MAPPING_size
    mov rax, r14
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rax
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rax
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_GENERIC
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.map_flags], (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .map_fail
    cmp dword [rdx + PAGING_SPACE_MAPPING.reserved], 0
    jne .map_fail

    ; Walk every mapped leaf at virtual offsets 0,1,3,4 and physical offsets
    ; 0,1,2,3. The one-page virtual hole at offset 2 remains absent.
    mov dword [rsp + MAP_SMOKE_STAGE], 6
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_leaf_verify_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_leaves_verified
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, 2
    jb .map_verify_va_offset_ready
    inc eax
.map_verify_va_offset_ready:
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, r14
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov rdi, rbp
    mov rsi, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.virtual_base]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    jne .map_fail
    cmp qword [rsp + MAP_SMOKE_WALK + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .map_fail
    mov rax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.leaf_entry]
    test rax, 1
    jz .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_leaf_rw_flags
    ; RX user leaf: present, U/S=1, R/W=0, NX=0.
    test rax, 2
    jnz .map_fail
    test rax, 4
    jz .map_fail
    bt rax, 63
    jc .map_fail
    jmp .map_leaf_flags_verified
.map_leaf_rw_flags:
    ; RW+NX user leaf: present, U/S=1, R/W=1, NX=1.
    test rax, 2
    jz .map_fail
    test rax, 4
    jz .map_fail
    bt rax, 63
    jnc .map_fail
.map_leaf_flags_verified:
    test rax, ((1 << 3) | (1 << 4) | (1 << 7) | (1 << 8))
    jnz .map_fail
    mov rcx, rax
    mov rdx, 0x000FFFFFFFFFF000
    and rcx, rdx
    cmp rcx, [rsp + MAP_SMOKE_REQUEST + PAGING_SPACE_MAP_REQUEST.physical_base]
    jne .map_fail
    mov eax, [rsp + MAP_SMOKE_WALK + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_INDEX], 2
    jae .map_effective_rw_flags
    ; Effective RX user permissions must survive every ancestor entry.
    test eax, PAGING_RESULT_WRITABLE
    jnz .map_fail
    test eax, PAGING_RESULT_USER
    jz .map_fail
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .map_fail
    jmp .map_effective_flags_verified
.map_effective_rw_flags:
    ; Effective RW+NX user permissions must also survive every ancestor.
    test eax, PAGING_RESULT_WRITABLE
    jz .map_fail
    test eax, PAGING_RESULT_USER
    jz .map_fail
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .map_fail
.map_effective_flags_verified:
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_leaf_verify_loop
.map_leaves_verified:

    ; Recheck every child table's exact PAGE_OWNER_PAGE_TABLE claim and its
    ; separately walked writable/WB alias before refreshing page-access metadata.
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_table_verify:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    jae .map_access_refresh
    mov rdx, [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer]
    mov rsi, [rdx + rax * 8]
    test rsi, rsi
    jz .map_fail
    mov [rsp + MAP_SMOKE_TEMP_PA], rsi
    mov rdi, rsi
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, r15
    call page_allocator_validate_table_owner
    cmp eax, 1
    jne .map_fail
    mov rdi, [rsp + MAP_SMOKE_TEMP_PA]
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    call page_allocator_mapping_resolve_writable_alias
    cmp rax, [rsp + MAP_SMOKE_TEMP_PA]
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_table_verify

.map_access_refresh:
    ; M173: prepare checked unmap callbacks for the two disjoint ledger ranges.
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.space_context], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], rax
    lea rax, [rsp + MAP_SMOKE_ALIAS]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], rax
    lea rax, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.release_cookie], rax
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    mov dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0

    ; Remove the first page of range A. It trims that row to one page while
    ; range B and the common page-table path remain untouched.
    mov dword [rsp + MAP_SMOKE_STAGE], 8
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_a_first_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_a_first_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 2
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 4
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 1
    jne .map_fail
    add rdx, PAGING_SPACE_MAPPING_size
    mov rcx, r14
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail

    ; Prove A0 is absent, A1 remains mapped, the virtual hole is absent, and
    ; both translations in range B remain exact.
    mov dword [rsp + MAP_SMOKE_STAGE], 9
    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail
    mov rsi, r14
    add rsi, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove A's final page. Exactly one ledger record (B) must remain.
    mov dword [rsp + MAP_SMOKE_STAGE], 10
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_a_final_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_a_final_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 1
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 5
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 2
    jne .map_fail
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; A is fully absent. Both leaves in B remain independently translatable.
    mov dword [rsp + MAP_SMOKE_STAGE], 11
    mov rdi, rbp
    mov rsi, r14
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (2 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail
    mov rsi, r14
    add rsi, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove the first page of B. Its row trims to the final page.
    mov dword [rsp + MAP_SMOKE_STAGE], 12
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_range_b_first_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_range_b_first_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 1
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 6
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    mov rdx, [rax + PAGING_SPACE_INFO.mappings_pointer]
    mov rcx, r14
    add rcx, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.virtual_base], rcx
    jne .map_fail
    mov rcx, [rsp + MAP_SMOKE_TARGET_PA]
    add rcx, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rdx + PAGING_SPACE_MAPPING.physical_base], rcx
    jne .map_fail
    cmp qword [rdx + PAGING_SPACE_MAPPING.page_count], 1
    jne .map_fail
    mov eax, [rbp + PAGING_INFO.level_count]
    dec eax
    cmp [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], eax
    jne .map_fail

    ; Only B1 remains mapped.
    mov dword [rsp + MAP_SMOKE_STAGE], 13
    mov rdi, rbp
    mov rsi, r14
    add rsi, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .map_fail
    mov rsi, r14
    add rsi, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov rdi, rbp
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context]
    lea r8, [rsp + MAP_SMOKE_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .map_fail
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    add rax, (3 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    cmp [rsp + MAP_SMOKE_WALK + PAGING_RESULT.physical_address], rax
    jne .map_fail

    ; Remove B1, empty the ledger, and reclaim the shared child-table chain.
    mov dword [rsp + MAP_SMOKE_STAGE], 14
    mov rdi, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    lea rsi, [rsp + MAP_SMOKE_UNMAP]
    mov rdx, r14
    add rdx, (4 * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .map_fail
    mov ecx, PAGE_OWNER_GENERIC
    call paging_space_unmap_page
    test eax, eax
    jz .map_final_unmap_ok
    mov [rsp + MAP_SMOKE_STAGE], eax
    jmp .map_fail
.map_final_unmap_ok:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.mapping_count], 0
    jne .map_fail
    cmp qword [rax + PAGING_SPACE_INFO.generation], 7
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .map_fail
    mov ecx, [rbp + PAGING_INFO.level_count]
    dec ecx
    cmp [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], ecx
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_UNMAP + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .map_fail
    cmp dword [rsp + MAP_SMOKE_TABLE_COOKIE + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    jne .map_fail

    lea rdx, [rsp + MAP_SMOKE_TABLES]
    xor ecx, ecx
.map_reclaimed_slots:
    cmp ecx, PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES
    jae .map_reclaimed_slots_done
    cmp qword [rdx + rcx * 8], 0
    jne .map_fail
    inc ecx
    jmp .map_reclaimed_slots
.map_reclaimed_slots_done:
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info]
    mov rcx, [rbp + PAGING_INFO.root_physical]
    cmp [rax + PAGING_SPACE_INFO.root_physical], rcx
    jne .map_fail
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .map_fail

    ; Unmapping never releases caller data. Revalidate all four owner claims.
    mov dword [rsp + MAP_SMOKE_STAGE], 15
    mov dword [rsp + MAP_SMOKE_TABLE_INDEX], 0
.map_data_owner_loop:
    mov eax, [rsp + MAP_SMOKE_TABLE_INDEX]
    cmp eax, MAP_SMOKE_PAGE_COUNT
    jae .map_data_owner_done
    shl rax, PAGE_ALLOCATOR_PAGE_SHIFT
    add rax, [rsp + MAP_SMOKE_TARGET_PA]
    jc .map_fail
    mov rdi, rax
    mov esi, PAGE_OWNER_GENERIC
    mov edx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    mov rcx, r15
    call page_allocator_validate_mapping_owner
    cmp eax, 1
    jne .map_fail
    inc dword [rsp + MAP_SMOKE_TABLE_INDEX]
    jmp .map_data_owner_loop
.map_data_owner_done:
    mov rax, [rsp + MAP_SMOKE_TARGET_PA]
    mov [rel page_allocator_inactive_mapping_data_base], rax
    mov dword [rsp + MAP_SMOKE_STAGE], 16
    mov rdi, r13
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    mov rdx, [rsp + MAP_SMOKE_TARGET_PA]
    lea rcx, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov r9d, MAP_SMOKE_PAGE_COUNT
    call page_allocator_mapping_refresh_access
    cmp eax, 1
    jne .map_fail
    mov rax, [r13 + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info]
    cmp dword [rax + PAGE_ACCESS_INFO.mapping_count], 5
    jne .map_fail
    mov rcx, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp [rax + PAGE_ACCESS_INFO.allocator_generation], rcx
    jne .map_fail

    xor eax, eax
    jmp .map_return

.map_fail:
    mov eax, [rsp + MAP_SMOKE_STAGE]
    mov [rsp + MAP_SMOKE_RESULT], eax
    cmp dword [rsp + MAP_SMOKE_COMMITTED], 0
    jne .map_refresh_failure
    cmp qword [rsp + MAP_SMOKE_TARGET_PA], 0
    je .map_refresh_failure
    ; A failed full commit has published no links. Return the target data page
    ; only after its exact owner is still known and the shared lock is acquired.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .map_refresh_failure
    mov rdi, r15
    mov rsi, [rsp + MAP_SMOKE_TARGET_PA]
    mov edx, MAP_SMOKE_PAGE_COUNT
    mov ecx, PAGE_OWNER_GENERIC
    call page_allocator_release
    mov [rsp + MAP_SMOKE_RELEASE_RESULT], eax
    call paging_global_lock_release
    cmp dword [rsp + MAP_SMOKE_RELEASE_RESULT], 1
    jne .map_refresh_failure
    mov qword [rsp + MAP_SMOKE_TARGET_PA], 0

.map_refresh_failure:
    ; On post-commit failures, preserve every reachable page. On rollback
    ; failures, retain and register the callback journal's still-owned pages.
    mov rdi, r13
    lea rsi, [rsp + MAP_SMOKE_ALIAS]
    mov rdx, [rsp + MAP_SMOKE_TARGET_PA]
    lea rcx, [rsp + MAP_SMOKE_TABLE_COOKIE]
    mov r9d, MAP_SMOKE_PAGE_COUNT
    call page_allocator_mapping_refresh_access
    cmp eax, 1
    je .map_return_error
    mov dword [rsp + MAP_SMOKE_RESULT], 0xFF
.map_return_error:
    mov eax, [rsp + MAP_SMOKE_RESULT]
    jmp .map_return

.map_validation_fail:
    mov eax, 1
    jmp .map_return

.map_return:
    mov edx, [rsp + MAP_SMOKE_RFLAGS]
    push rdx
    popfq
    add rsp, 648
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.map_input_nostack:
    mov eax, 1
    ret

