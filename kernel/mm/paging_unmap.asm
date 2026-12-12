; Project Assembly - one-page unmap for a private, never-activated address space.
;
; The target root must be inactive, exclusive, unsealed, and never activated.
; The routine clears one verified 4-KiB PTE, prunes only empty intermediate
; tables, and splits/removes the corresponding address-space ledger record.
; PCID 0 is reserved and the target has never been loaded, so no target TLB
; translations can exist; this routine does not issue INVLPG/INVPCID. Global
; entries are rejected. Data-page ownership is intentionally retained.
; Whole-row deletion scrubs the newly unused ledger slot after compaction.
;
; ABI:
;   paging_space_unmap_page(
;       RDI = PAGING_SPACE_INFO *,
;       RSI = PAGING_SPACE_UNMAP_CONTEXT *,
;       RDX = one 4-KiB-aligned virtual address,
;       RCX = expected mapping owner ID)
;   EAX = PAGING_SPACE_ERROR_* (zero on success).
;
; The context's read-only resolver and table-owner validator must prove that
; every table page belongs exclusively to this address-space tree. The
; writable-alias callback must provide a stable supervisor-RW normal-WB alias
; through the active root. The release callback may release only detached,
; exclusively owned PAGE_OWNER_PAGE_TABLE pages. Callback contracts must not
; alter CR0/CR3/CR4/EFER or page-table contents. The shared global paging
; mutation lock/IF=0 contract remains in force; APs and concurrent address-space
; writers are unsupported.
;
; All callbacks and every possible failure are completed before the first PTE
; store. Once unmap starts, only aligned stores, ledger updates, fences, and
; best-effort release callbacks remain. A failed table-page release is reported
; as a leak count; the detached page remains owned and is never reused silently.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/page_allocator.inc"

EXTERN paging_walk_virtual
EXTERN paging_global_mutation_lock
EXTERN paging_space_validate_pair
EXTERN paging_space_validate_ledger
EXTERN paging_space_check_active_snapshot
EXTERN paging_space_checked_table_resolver
EXTERN paging_space_ranges_disjoint
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_release

SECTION .text
GLOBAL paging_space_unmap_page

%define UNMAP_LOCAL_LOCK          0
%define UNMAP_LOCAL_SPACE_CTX     8
%define UNMAP_LOCAL_TARGET_INFO  16
%define UNMAP_LOCAL_ACTIVE_INFO  24
%define UNMAP_LOCAL_MAPS         32
%define UNMAP_LOCAL_COUNT        40
%define UNMAP_LOCAL_RECORD       48
%define UNMAP_LOCAL_RECORD_PTR   56
%define UNMAP_LOCAL_BASE_VA      64
%define UNMAP_LOCAL_BASE_PA      72
%define UNMAP_LOCAL_PAGE_COUNT   80
%define UNMAP_LOCAL_OWNER        88
%define UNMAP_LOCAL_MAP_FLAGS    92
%define UNMAP_LOCAL_VA           96
%define UNMAP_LOCAL_PA          104
%define UNMAP_LOCAL_OFFSET      112
%define UNMAP_LOCAL_GENERATION  120
%define UNMAP_LOCAL_WALK        128 ; PAGING_RESULT, 32 bytes
%define UNMAP_LOCAL_LEVELS      160
%define UNMAP_LOCAL_DEPTH       164
%define UNMAP_LOCAL_CURRENT_PA  168
%define UNMAP_LOCAL_PHYS_MASK   176
%define UNMAP_LOCAL_INDEX       184
%define UNMAP_LOCAL_ENTRY       192
%define UNMAP_LOCAL_PRUNE_COUNT 200
%define UNMAP_LOCAL_LEAK_COUNT  204
%define UNMAP_LOCAL_RECLAIMED   208
%define UNMAP_LOCAL_ERROR       212
%define UNMAP_LOCAL_TEMP        216
%define UNMAP_LOCAL_PATH_PA     224 ; 5 qwords
%define UNMAP_LOCAL_PATH_RO     264 ; 5 qwords
%define UNMAP_LOCAL_PATH_RW     304 ; 5 qwords
%define UNMAP_LOCAL_PATH_INDEX  344 ; 5 qwords
%define UNMAP_LOCAL_PATH_ENTRY  384 ; 5 qwords
%define UNMAP_LOCAL_PATH_PRUNE  424 ; 5 qwords
%define UNMAP_LOCAL_ALIAS_WALK  464 ; PAGING_RESULT, 32 bytes
%define UNMAP_LOCAL_RO_ALIAS    496 ; read-only alias for current table
%define UNMAP_LOCAL_FRAME       520 ; 8 mod 16, leaves RSP aligned before calls

; Verify one callback-supplied writable alias.
; RDI=table physical page, RSI=virtual alias, RDX=UNMAP_CONTEXT *.
; EAX=0 only if the active page tables translate the alias to this exact page
; with present, effective RW, supervisor permissions.
paging_unmap_verify_writable_alias:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 40
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx

    test rbx, 0xFFF
    jnz .bad
    test rbp, 0xFFF
    jnz .bad
    mov r13, [r12 + PAGING_SPACE_UNMAP_CONTEXT.space_context]
    test r13, r13
    jz .bad
    mov rdi, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rdi, rdi
    jz .bad
    mov [rsp + 0], rdi

    ; Walk the alias through the current active root using the trusted read-only
    ; resolver. The writable-alias callback separately attests its WB policy.
    mov rsi, rbp
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.table_resolver]
    test rdx, rdx
    jz .bad
    mov rcx, [r13 + PAGING_SPACE_CONTEXT.resolver_cookie]
    lea r8, [rsp + 8]
    call paging_walk_virtual
    test eax, eax
    jnz .bad
    mov rax, [rsp + 8 + PAGING_RESULT.physical_address]
    cmp rax, rbx
    jne .bad
    ; A verified identity alias may be covered by any supported active-root
    ; leaf size. The exact physical-address comparison above proves that this
    ; virtual page resolves to the requested table frame even in a large leaf.
    mov rax, [rsp + 8 + PAGING_RESULT.page_size]
    cmp rax, PAGE_ALLOCATOR_PAGE_SIZE
    je .alias_leaf_size_valid
    cmp rax, 0x200000
    je .alias_leaf_size_valid
    cmp rax, 0x40000000
    jne .bad
.alias_leaf_size_valid:
    mov rax, [rsp + 8 + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .bad
    test eax, PAGING_RESULT_WRITABLE
    jz .bad
    test eax, PAGING_RESULT_USER
    jnz .bad
    xor eax, eax
    jmp .done
.bad:
    mov eax, PAGING_SPACE_ERROR_UNMAP_ALIAS
.done:
    add rsp, 40
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

paging_space_unmap_page:
    test rdi, rdi
    jz .input
    test rsi, rsi
    jz .input
    test rdx, rdx
    jz .input
    test rdi, 7
    jnz .input
    test rsi, 7
    jnz .input
    mov rax, rdi
    add rax, PAGING_SPACE_INFO_size
    jc .input
    mov rax, rsi
    add rax, PAGING_SPACE_UNMAP_CONTEXT_size
    jc .input
    test rdx, 0xFFF
    jnz .input
    test ecx, ecx
    jz .input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, UNMAP_LOCAL_FRAME
    mov r12, rdi                    ; space info
    mov r13, rsi                    ; unmap context
    mov [rsp + UNMAP_LOCAL_VA], rdx
    mov [rsp + UNMAP_LOCAL_OWNER], ecx
    mov qword [rsp + UNMAP_LOCAL_LOCK], 0
    mov dword [rsp + UNMAP_LOCAL_PRUNE_COUNT], 0
    mov dword [rsp + UNMAP_LOCAL_RECLAIMED], 0
    mov dword [rsp + UNMAP_LOCAL_LEAK_COUNT], 0
    lea rdi, [rsp + UNMAP_LOCAL_PATH_PRUNE]
    xor eax, eax
    mov ecx, 5
    cld
    rep stosq

    cmp dword [r13 + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    jne .context_error
    cmp dword [r13 + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0
    jne .context_error
    mov r14, [r13 + PAGING_SPACE_UNMAP_CONTEXT.space_context]
    test r14, r14
    jz .context_error
    test r14, 7
    jnz .context_error
    mov rax, r14
    add rax, PAGING_SPACE_CONTEXT_size
    jc .context_error
    cmp qword [r13 + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], 0
    je .context_error
    cmp qword [r13 + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], 0
    je .context_error

    ; Validate the space/context pair before following embedded pointers.
    mov rdi, r12
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed

    ; The unmap context is mutable output metadata. It must not overlap any
    ; object the transaction reads or modifies.
    mov rdi, r12
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error
    mov rdi, r14
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov rdi, rax
    mov esi, PAGING_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    mov rdi, rax
    mov esi, PAGING_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error
    mov rax, [r14 + PAGING_SPACE_CONTEXT.serialization_lock]
    test rax, rax
    jz .context_error
    mov rdi, rax
    mov esi, 8
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error

    pushfq
    pop rax
    test rax, 0x200
    jnz .if_enabled
    mov rbx, [r14 + PAGING_SPACE_CONTEXT.serialization_lock]
    test rbx, rbx
    jz .context_error
    test rbx, 7
    jnz .context_error
    lea rax, [rel paging_global_mutation_lock]
    cmp rbx, rax
    jne .context_error
    call paging_global_lock_try_acquire
    test eax, eax
    jz .locked
    mov [rsp + UNMAP_LOCAL_LOCK], rbx
    ; Initialize callback result counters only after the context range has been
    ; proven disjoint and this operation owns the serialization lock.
    mov dword [r13 + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    mov dword [r13 + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0

    ; Revalidate and validate the complete sorted ledger while serialized.
    mov rdi, r12
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed
    mov rdi, r12
    mov rsi, r14
    call paging_space_validate_ledger
    test eax, eax
    jnz .fail_code

    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    mov [rsp + UNMAP_LOCAL_TARGET_INFO], rax
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    mov [rsp + UNMAP_LOCAL_ACTIVE_INFO], rax
    mov rax, [r12 + PAGING_SPACE_INFO.generation]
    cmp rax, -1
    je .overflow
    mov [rsp + UNMAP_LOCAL_GENERATION], rax
    mov r15, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    mov [rsp + UNMAP_LOCAL_COUNT], rax
    mov rdi, r15
    mov esi, [r12 + PAGING_SPACE_INFO.mapping_capacity]
    imul rsi, PAGING_SPACE_MAPPING_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_UNMAP_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .context_error

    ; Locate the one ledger extent containing the requested virtual page.
    mov qword [rsp + UNMAP_LOCAL_RECORD], -1
    xor ecx, ecx
.find_mapping:
    cmp rcx, [rsp + UNMAP_LOCAL_COUNT]
    jae .mapping_missing
    mov rax, rcx
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdi, [r15 + rax]
    mov r8, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    mov r9, [rdi + PAGING_SPACE_MAPPING.page_count]
    mov rax, r9
    shl rax, 12
    add rax, r8
    jc .ledger_error
    mov rdx, [rsp + UNMAP_LOCAL_VA]
    cmp rdx, r8
    jb .find_next
    cmp rdx, rax
    jae .find_next
    mov eax, [rdi + PAGING_SPACE_MAPPING.owner_id]
    cmp eax, [rsp + UNMAP_LOCAL_OWNER]
    jne .owner_error
    mov [rsp + UNMAP_LOCAL_RECORD], rcx
    mov [rsp + UNMAP_LOCAL_RECORD_PTR], rdi
    mov [rsp + UNMAP_LOCAL_BASE_VA], r8
    mov rax, [rdi + PAGING_SPACE_MAPPING.physical_base]
    mov [rsp + UNMAP_LOCAL_BASE_PA], rax
    mov [rsp + UNMAP_LOCAL_PAGE_COUNT], r9
    mov eax, [rdi + PAGING_SPACE_MAPPING.map_flags]
    mov [rsp + UNMAP_LOCAL_MAP_FLAGS], eax
    jmp .mapping_found
.find_next:
    inc rcx
    jmp .find_mapping
.mapping_missing:
    mov eax, PAGING_SPACE_ERROR_MAPPING
    jmp .fail_code
.mapping_found:
    mov rax, [rsp + UNMAP_LOCAL_VA]
    sub rax, [rsp + UNMAP_LOCAL_BASE_VA]
    test rax, 0xFFF
    jnz .input_locked
    shr rax, 12
    mov [rsp + UNMAP_LOCAL_OFFSET], rax
    cmp rax, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    jae .ledger_error
    mov rcx, rax
    shl rcx, 12
    add rcx, [rsp + UNMAP_LOCAL_BASE_PA]
    jc .overflow
    mov [rsp + UNMAP_LOCAL_PA], rcx

    ; Validate data-page ownership before walking the target page table.
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_validator]
    mov rdi, [rsp + UNMAP_LOCAL_PA]
    mov esi, [rsp + UNMAP_LOCAL_OWNER]
    mov edx, [rsp + UNMAP_LOCAL_MAP_FLAGS]
    mov rcx, [r14 + PAGING_SPACE_CONTEXT.target_cookie]
    call rax
    cmp eax, 1
    jne .owner_error

    ; Confirm this is an exact present 4-KiB translation with matching policy.
    mov rdi, [rsp + UNMAP_LOCAL_TARGET_INFO]
    mov rsi, [rsp + UNMAP_LOCAL_VA]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r14
    lea r8, [rsp + UNMAP_LOCAL_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .mapping_error
    cmp qword [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .mapping_error
    mov rax, [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + UNMAP_LOCAL_PA]
    jne .mapping_error
    mov rax, [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.leaf_entry]
    test rax, (1 << 8)              ; Global translations cannot be purged here.
    jnz .policy_error
    mov eax, [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .mapping_error
    test dword [rsp + UNMAP_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_WRITE
    jz .verify_read_only
    test eax, PAGING_RESULT_WRITABLE
    jz .mapping_error
    jmp .verify_user
.verify_read_only:
    test eax, PAGING_RESULT_WRITABLE
    jnz .mapping_error
.verify_user:
    test dword [rsp + UNMAP_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_USER
    jz .verify_supervisor
    test eax, PAGING_RESULT_USER
    jz .mapping_error
    jmp .verify_nx
.verify_supervisor:
    test eax, PAGING_RESULT_USER
    jnz .mapping_error
.verify_nx:
    test dword [rsp + UNMAP_LOCAL_MAP_FLAGS], PAGING_MAP_FLAG_NX
    jz .verify_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .mapping_error
    jmp .walk_verified
.verify_exec:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .mapping_error
.walk_verified:

    ; Calculate the MAXPHYADDR mask and walk root->PT, recording every table
    ; page, both aliases, the link indices, and the exact entries observed.
    mov rax, [rsp + UNMAP_LOCAL_TARGET_INFO]
    mov ecx, [rax + PAGING_INFO.level_count]
    cmp ecx, 4
    je .levels_valid
    cmp ecx, 5
    jne .context_error
.levels_valid:
    mov [rsp + UNMAP_LOCAL_LEVELS], ecx
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .context_error
    cmp ecx, 52
    ja .context_error
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov [rsp + UNMAP_LOCAL_PHYS_MASK], rdx
    mov rdx, [rax + PAGING_INFO.root_physical]
    mov [rsp + UNMAP_LOCAL_CURRENT_PA], rdx
    mov dword [rsp + UNMAP_LOCAL_DEPTH], 0
.collect_path:
    mov eax, [rsp + UNMAP_LOCAL_DEPTH]
    cmp eax, [rsp + UNMAP_LOCAL_LEVELS]
    jae .path_done
    ; Resolve the table page through the owner-checking read-only wrapper.
    mov rdi, [rsp + UNMAP_LOCAL_CURRENT_PA]
    mov rsi, r14
    call paging_space_checked_table_resolver
    test rax, rax
    jz .table_error
    test rax, 0xFFF
    jnz .table_error
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    mov edx, [rsp + UNMAP_LOCAL_LEVELS]
    sub edx, ecx
    dec edx
    imul edx, 9
    add edx, 12
    mov [rsp + UNMAP_LOCAL_RO_ALIAS], rax
    mov r8, [rsp + UNMAP_LOCAL_CURRENT_PA]
    mov r9d, [rsp + UNMAP_LOCAL_DEPTH] ; zero-extend the dword depth index
    mov [rsp + UNMAP_LOCAL_PATH_PA + r9 * 8], r8
    mov [rsp + UNMAP_LOCAL_PATH_RO + r9 * 8], rax

    ; Obtain and independently verify the writable alias before any edit.
    mov rax, [r13 + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver]
    mov rdi, [rsp + UNMAP_LOCAL_CURRENT_PA]
    mov rsi, [r13 + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie]
    call rax
    test rax, rax
    jz .alias_error
    mov [rsp + UNMAP_LOCAL_TEMP], rax
    mov rdi, [rsp + UNMAP_LOCAL_CURRENT_PA]
    mov rsi, rax
    mov rdx, r13
    call paging_unmap_verify_writable_alias
    test eax, eax
    jnz .fail_code
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    mov rax, [rsp + UNMAP_LOCAL_TEMP]
    mov [rsp + UNMAP_LOCAL_PATH_RW + rcx * 8], rax

    ; Calculate this level's index and save the exact entry.
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    mov edx, [rsp + UNMAP_LOCAL_LEVELS]
    sub edx, ecx
    dec edx
    imul edx, 9
    add edx, 12
    mov rax, [rsp + UNMAP_LOCAL_VA]
    mov ecx, edx
    shr rax, cl
    and eax, 0x1FF
    mov [rsp + UNMAP_LOCAL_INDEX], rax
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    mov [rsp + UNMAP_LOCAL_PATH_INDEX + rcx * 8], rax
    mov rdx, [rsp + UNMAP_LOCAL_RO_ALIAS]
    mov rax, [rdx + rax * 8]
    mov [rsp + UNMAP_LOCAL_ENTRY], rax
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    mov [rsp + UNMAP_LOCAL_PATH_ENTRY + rcx * 8], rax
    mov edx, [rsp + UNMAP_LOCAL_LEVELS]
    dec edx
    cmp ecx, edx
    je .path_leaf
    test rax, 1
    jz .table_error
    test rax, 0x80                  ; Do not demote or split huge leaves.
    jnz .policy_error
    and rax, [rsp + UNMAP_LOCAL_PHYS_MASK]
    test rax, 0xFFF
    jnz .table_error
    test rax, rax
    jz .table_error
    ; Cyclic table paths are malformed and must never be edited.
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    xor edx, edx
.check_cycle:
    cmp edx, ecx
    jae .cycle_clear
    cmp rax, [rsp + UNMAP_LOCAL_PATH_PA + rdx * 8]
    je .table_error
    inc edx
    jmp .check_cycle
.cycle_clear:
    mov [rsp + UNMAP_LOCAL_CURRENT_PA], rax
    inc dword [rsp + UNMAP_LOCAL_DEPTH]
    jmp .collect_path
.path_leaf:
    mov rax, [rsp + UNMAP_LOCAL_ENTRY]
    cmp rax, [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.leaf_entry]
    jne .table_error
    test rax, 1
    jz .table_error
    test rax, (1 << 8)
    jnz .policy_error
.path_done:
    ; Determine which intermediate pages will be empty after removing the
    ; requested leaf. Scan from PT upward, stopping at the first nonempty table.
    mov eax, [rsp + UNMAP_LOCAL_LEVELS]
    dec eax
    mov [rsp + UNMAP_LOCAL_DEPTH], eax
    mov dword [rsp + UNMAP_LOCAL_PRUNE_COUNT], 0
.scan_empty_tables:
    mov eax, [rsp + UNMAP_LOCAL_DEPTH]
    test eax, eax
    jz .prune_scan_done               ; Never reclaim the root page.
    mov rdx, [rsp + UNMAP_LOCAL_PATH_RO + rax * 8]
    mov rcx, [rsp + UNMAP_LOCAL_PATH_INDEX + rax * 8]
    xor r8d, r8d
.scan_table_entries:
    cmp r8d, 512
    jae .table_is_empty_after_change
    cmp r8, rcx
    je .scan_table_next
    cmp qword [rdx + r8 * 8], 0
    jne .prune_scan_done
.scan_table_next:
    inc r8d
    jmp .scan_table_entries
.table_is_empty_after_change:
    mov eax, [rsp + UNMAP_LOCAL_DEPTH]
    mov qword [rsp + UNMAP_LOCAL_PATH_PRUNE + rax * 8], 1
    inc dword [rsp + UNMAP_LOCAL_PRUNE_COUNT]
    dec dword [rsp + UNMAP_LOCAL_DEPTH]
    jmp .scan_empty_tables
.prune_scan_done:
    ; An interior ledger removal needs one spare row. Check before any PTE store.
    mov rax, [rsp + UNMAP_LOCAL_OFFSET]
    test rax, rax
    jz .no_split_capacity
    mov rcx, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    dec rcx
    cmp rax, rcx
    jae .no_split_capacity
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [r12 + PAGING_SPACE_INFO.mapping_capacity]
    jae .capacity
.no_split_capacity:
    cmp qword [r12 + PAGING_SPACE_INFO.generation], -1
    je .overflow

    ; Recheck every stateful precondition and captured path before publication.
    mov rdi, r12
    mov rsi, r14
    call paging_space_validate_pair
    test eax, eax
    jnz .fail_code
    mov rdi, [rsp + UNMAP_LOCAL_ACTIVE_INFO]
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .fail_code
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jnz .sealed
    mov rax, [r12 + PAGING_SPACE_INFO.generation]
    cmp rax, [rsp + UNMAP_LOCAL_GENERATION]
    jne .stale
    mov rdi, r12
    mov rsi, r14
    call paging_space_validate_ledger
    test eax, eax
    jnz .fail_code

    ; Confirm the selected ledger record was not changed under this lock.
    mov rax, [rsp + UNMAP_LOCAL_RECORD]
    imul rax, PAGING_SPACE_MAPPING_size
    mov rdi, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    add rdi, rax
    cmp rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    jne .ledger_error
    mov rax, [rdi + PAGING_SPACE_MAPPING.virtual_base]
    cmp rax, [rsp + UNMAP_LOCAL_BASE_VA]
    jne .stale
    mov rax, [rdi + PAGING_SPACE_MAPPING.physical_base]
    cmp rax, [rsp + UNMAP_LOCAL_BASE_PA]
    jne .stale
    mov rax, [rdi + PAGING_SPACE_MAPPING.page_count]
    cmp rax, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    jne .stale
    mov eax, [rdi + PAGING_SPACE_MAPPING.owner_id]
    cmp eax, [rsp + UNMAP_LOCAL_OWNER]
    jne .stale
    mov eax, [rdi + PAGING_SPACE_MAPPING.map_flags]
    cmp eax, [rsp + UNMAP_LOCAL_MAP_FLAGS]
    jne .stale

    ; Revalidate data ownership and active writable aliases one final time.
    mov rax, [r14 + PAGING_SPACE_CONTEXT.target_validator]
    mov rdi, [rsp + UNMAP_LOCAL_PA]
    mov esi, [rsp + UNMAP_LOCAL_OWNER]
    mov edx, [rsp + UNMAP_LOCAL_MAP_FLAGS]
    mov rcx, [r14 + PAGING_SPACE_CONTEXT.target_cookie]
    call rax
    cmp eax, 1
    jne .owner_error
    mov dword [rsp + UNMAP_LOCAL_DEPTH], 0
.recheck_tables:
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    cmp ecx, [rsp + UNMAP_LOCAL_LEVELS]
    jae .recheck_walk
    mov rax, [rsp + UNMAP_LOCAL_PATH_PA + rcx * 8]
    mov rdi, rax
    mov rsi, r14
    call paging_space_checked_table_resolver
    test rax, rax
    jz .table_error
    ; The resolver is an external callback and may clobber RCX. Reload depth
    ; before indexing any of the path arrays.
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    cmp rax, [rsp + UNMAP_LOCAL_PATH_RO + rcx * 8]
    jne .stale
    mov rdx, [rsp + UNMAP_LOCAL_PATH_INDEX + rcx * 8]
    mov r8, [rax + rdx * 8]
    cmp r8, [rsp + UNMAP_LOCAL_PATH_ENTRY + rcx * 8]
    jne .stale

    ; Re-run the writable-alias callback immediately before mutation and
    ; require the exact same alias that was independently verified earlier.
    mov rax, [r13 + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver]
    mov rdi, [rsp + UNMAP_LOCAL_PATH_PA + rcx * 8]
    mov rsi, [r13 + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie]
    call rax
    test rax, rax
    jz .alias_error
    mov ecx, [rsp + UNMAP_LOCAL_DEPTH]
    cmp rax, [rsp + UNMAP_LOCAL_PATH_RW + rcx * 8]
    jne .stale
    mov rdi, [rsp + UNMAP_LOCAL_PATH_PA + rcx * 8]
    mov rsi, rax
    mov rdx, r13
    call paging_unmap_verify_writable_alias
    test eax, eax
    jnz .fail_code
    inc dword [rsp + UNMAP_LOCAL_DEPTH]
    jmp .recheck_tables
.recheck_walk:
    mov rdi, [rsp + UNMAP_LOCAL_TARGET_INFO]
    mov rsi, [rsp + UNMAP_LOCAL_VA]
    lea rdx, [rel paging_space_checked_table_resolver]
    mov rcx, r14
    lea r8, [rsp + UNMAP_LOCAL_ALIAS_WALK]
    call paging_walk_virtual
    test eax, eax
    jnz .fail_code
    mov rax, [rsp + UNMAP_LOCAL_ALIAS_WALK + PAGING_RESULT.physical_address]
    cmp rax, [rsp + UNMAP_LOCAL_PA]
    jne .stale
    mov rax, [rsp + UNMAP_LOCAL_ALIAS_WALK + PAGING_RESULT.leaf_entry]
    cmp rax, [rsp + UNMAP_LOCAL_WALK + PAGING_RESULT.leaf_entry]
    jne .stale
    cmp qword [rsp + UNMAP_LOCAL_ALIAS_WALK + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .stale
    mov rdi, [rsp + UNMAP_LOCAL_ACTIVE_INFO]
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .fail_code

    ; All callbacks and all failure paths are now complete. Since this root is
    ; provably inactive and has never been activated, no TLB invalidation is
    ; required. Non-global leaves only are admitted by the address-space ledger.
    mfence
    mov eax, [rsp + UNMAP_LOCAL_LEVELS]
    dec eax
    mov rdx, [rsp + UNMAP_LOCAL_PATH_RW + rax * 8]
    mov rcx, [rsp + UNMAP_LOCAL_PATH_INDEX + rax * 8]
    mov qword [rdx + rcx * 8], 0       ; Clear the one verified leaf PTE.

    ; Detach empty child tables from PT toward the root. The root itself is
    ; never removed. All writable aliases and parent slots were prevalidated.
    mov eax, [rsp + UNMAP_LOCAL_LEVELS]
    dec eax
    mov [rsp + UNMAP_LOCAL_DEPTH], eax
.detach_empty_tables:
    mov eax, [rsp + UNMAP_LOCAL_DEPTH]
    test eax, eax
    jz .tables_detached
    cmp qword [rsp + UNMAP_LOCAL_PATH_PRUNE + rax * 8], 1
    jne .tables_detached
    dec eax
    mov rdx, [rsp + UNMAP_LOCAL_PATH_RW + rax * 8]
    mov rcx, [rsp + UNMAP_LOCAL_PATH_INDEX + rax * 8]
    mov qword [rdx + rcx * 8], 0       ; Unlink the now-empty child table.
    dec dword [rsp + UNMAP_LOCAL_DEPTH]
    jmp .detach_empty_tables
.tables_detached:
    mfence

    ; Remove/split the exact mapping ledger row. This has no callback or failure
    ; path: first/last page trims in place, full removal compacts, interior
    ; removal splits one record into left and right records.
    mov rax, [rsp + UNMAP_LOCAL_OFFSET]
    test rax, rax
    jnz .ledger_not_first
    mov rax, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    cmp rax, 1
    je .ledger_delete_row
    mov rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    add qword [rdi + PAGING_SPACE_MAPPING.virtual_base], PAGE_ALLOCATOR_PAGE_SIZE
    add qword [rdi + PAGING_SPACE_MAPPING.physical_base], PAGE_ALLOCATOR_PAGE_SIZE
    dec qword [rdi + PAGING_SPACE_MAPPING.page_count]
    jmp .ledger_done
.ledger_not_first:
    mov rax, [rsp + UNMAP_LOCAL_OFFSET]
    mov rcx, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    dec rcx
    cmp rax, rcx
    je .ledger_trim_last

    ; Interior split: shift the sorted tail one row right before writing suffix.
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    mov rcx, [rsp + UNMAP_LOCAL_RECORD]
    inc rcx
    cmp rcx, rax
    jae .split_tail_shifted
    sub rax, rcx                    ; tail record count
    mov rcx, rax
    imul rax, PAGING_SPACE_MAPPING_size
    mov rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    lea rsi, [rdi + rax + PAGING_SPACE_MAPPING_size - 8] ; last source qword
    lea rdi, [rsi + PAGING_SPACE_MAPPING_size] ; matching last destination qword
    imul ecx, PAGING_SPACE_MAPPING_size / 8
    std
    rep movsq
    cld
.split_tail_shifted:
    mov rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    mov rax, [rsp + UNMAP_LOCAL_OFFSET]
    mov [rdi + PAGING_SPACE_MAPPING.page_count], rax
    lea rdi, [rdi + PAGING_SPACE_MAPPING_size]
    mov rax, [rsp + UNMAP_LOCAL_VA]
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    mov [rdi + PAGING_SPACE_MAPPING.virtual_base], rax
    mov rax, [rsp + UNMAP_LOCAL_PA]
    add rax, PAGE_ALLOCATOR_PAGE_SIZE
    mov [rdi + PAGING_SPACE_MAPPING.physical_base], rax
    mov rax, [rsp + UNMAP_LOCAL_PAGE_COUNT]
    sub rax, [rsp + UNMAP_LOCAL_OFFSET]
    dec rax
    mov [rdi + PAGING_SPACE_MAPPING.page_count], rax
    mov eax, [rsp + UNMAP_LOCAL_OWNER]
    mov [rdi + PAGING_SPACE_MAPPING.owner_id], eax
    mov eax, [rsp + UNMAP_LOCAL_MAP_FLAGS]
    mov [rdi + PAGING_SPACE_MAPPING.map_flags], eax
    mov dword [rdi + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    mov dword [rdi + PAGING_SPACE_MAPPING.reserved], 0
    inc dword [r12 + PAGING_SPACE_INFO.mapping_count]
    jmp .ledger_done
.ledger_trim_last:
    mov rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    dec qword [rdi + PAGING_SPACE_MAPPING.page_count]
    jmp .ledger_done
.ledger_delete_row:
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    mov rcx, [rsp + UNMAP_LOCAL_RECORD]
    inc rcx
    cmp rcx, rax
    jae .delete_tail_done
    sub rax, rcx
    imul rcx, rax, PAGING_SPACE_MAPPING_size / 8
    mov rdi, [rsp + UNMAP_LOCAL_RECORD_PTR]
    mov rsi, rdi
    add rsi, PAGING_SPACE_MAPPING_size
    cld
    rep movsq
.delete_tail_done:
    dec dword [r12 + PAGING_SPACE_INFO.mapping_count]

    ; Keep the first unused ledger slot deterministic after row compaction.
    ; The active count is already reduced, so this address is exactly the
    ; vacated final row and remains within the caller's allocated capacity.
    mov rdi, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_count]
    imul rax, PAGING_SPACE_MAPPING_size
    add rdi, rax
    xor eax, eax
    mov ecx, PAGING_SPACE_MAPPING_size / 8
    cld
    rep stosq
.ledger_done:
    inc qword [r12 + PAGING_SPACE_INFO.generation]
    mov dword [r12 + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE

    ; Release only detached table pages. A release failure is a safe owned leak;
    ; the mapping and page-table unlink remain completed and are not retried.
    mov dword [rsp + UNMAP_LOCAL_RECLAIMED], 0
    mov eax, [rsp + UNMAP_LOCAL_LEVELS]
    dec eax
    mov [rsp + UNMAP_LOCAL_DEPTH], eax
.release_detached_tables:
    mov eax, [rsp + UNMAP_LOCAL_DEPTH]
    test eax, eax
    jz .release_done
    cmp qword [rsp + UNMAP_LOCAL_PATH_PRUNE + rax * 8], 1
    jne .release_next_depth
    mov rdi, [rsp + UNMAP_LOCAL_PATH_PA + rax * 8]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [r13 + PAGING_SPACE_UNMAP_CONTEXT.release_cookie]
    mov rax, [r13 + PAGING_SPACE_UNMAP_CONTEXT.release_table_page]
    call rax
    cmp eax, 1
    jne .release_leaked
    inc dword [rsp + UNMAP_LOCAL_RECLAIMED]
    jmp .release_next_depth
.release_leaked:
    ; Preserve a per-address-space, saturating failure count. A later root
    ; finalizer refuses to reclaim the root while any detached table page is
    ; known to remain allocator-owned and unreclaimed.
    cmp dword [r12 + PAGING_SPACE_INFO.table_page_release_failures], -1
    je .release_leak_counted
    inc dword [r12 + PAGING_SPACE_INFO.table_page_release_failures]
.release_leak_counted:
    inc dword [rsp + UNMAP_LOCAL_LEAK_COUNT]
.release_next_depth:
    dec dword [rsp + UNMAP_LOCAL_DEPTH]
    jmp .release_detached_tables
.release_done:
    mov eax, [rsp + UNMAP_LOCAL_RECLAIMED]
    mov [r13 + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], eax
    mov eax, [rsp + UNMAP_LOCAL_LEAK_COUNT]
    mov [r13 + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], eax
    xor eax, eax
    jmp .unlock

.input_locked:
    mov eax, PAGING_SPACE_ERROR_INPUT
    jmp .fail_code
.context_error:
    mov eax, PAGING_SPACE_ERROR_UNMAP_CONTEXT
    jmp .fail_code
.sealed:
    mov eax, PAGING_SPACE_ERROR_SEALED
    jmp .fail_code
.if_enabled:
    mov eax, PAGING_SPACE_ERROR_IF_ENABLED
    jmp .unlock
.locked:
    mov eax, PAGING_SPACE_ERROR_LOCKED
    jmp .unlock
.owner_error:
    mov eax, PAGING_SPACE_ERROR_OWNER
    jmp .fail_code
.mapping_error:
    mov eax, PAGING_SPACE_ERROR_MAPPING
    jmp .fail_code
.policy_error:
    mov eax, PAGING_SPACE_ERROR_UNMAP_POLICY
    jmp .fail_code
.alias_error:
    mov eax, PAGING_SPACE_ERROR_UNMAP_ALIAS
    jmp .fail_code
.table_error:
    mov eax, PAGING_SPACE_ERROR_UNMAP_TABLE
    jmp .fail_code
.ledger_error:
    mov eax, PAGING_SPACE_ERROR_LEDGER
    jmp .fail_code
.capacity:
    mov eax, PAGING_SPACE_ERROR_CAPACITY
    jmp .fail_code
.overflow:
    mov eax, PAGING_SPACE_ERROR_OVERFLOW
    jmp .fail_code
.stale:
    mov eax, PAGING_SPACE_ERROR_STALE
    jmp .fail_code
.fail_code:
    mov [rsp + UNMAP_LOCAL_ERROR], eax
    cmp qword [rsp + UNMAP_LOCAL_LOCK], 0
    je .unlock
    mov [r12 + PAGING_SPACE_INFO.last_error], eax
.unlock:
    mov rbx, [rsp + UNMAP_LOCAL_LOCK]
    test rbx, rbx
    jz .return
    call paging_global_lock_release
.return:
    add rsp, UNMAP_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.input:
    mov eax, PAGING_SPACE_ERROR_INPUT
    ret
