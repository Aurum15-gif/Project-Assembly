; Project Assembly mapping publication policy gate.
;
; paging_mapping_policy_validate(RDI=PAGING_COMMIT_CONTEXT *,
;                                 RSI=PAGING_EDIT_PLAN *) -> EAX error.
; This helper runs while paging_global_mutation_lock is held and IF=0. It
; requires an initialized MMIO registry and refuses every mapping whose
; physical interval intersects a registered resource unless a matching live
; handle is supplied. Resource mappings must be supervisor, NX, select PAT
; index 3, and pass a fresh PAT[3]=UC proof before the caller publishes PTEs.
; Normal mappings are WB-only, require a fresh PAT[0]/MTRR effective-WB proof for the
; complete leaf, and may not overlap any claimed resource. The sole no-handle
; UC exception is the inherited GOP framebuffer validated by boot_map.
;
; It performs no page-table stores, CR/MSR writes, TLB invalidation, or MMIO
; dereference. The underlying registry check uses its own inner lock, while
; claim/release are required to be inside the same global mutation transaction.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/mmio_registry.inc"
%include "include/paging_alias_guard.inc"
%include "include/cache_policy.inc"

EXTERN mmio_registry_authorize_mapping
EXTERN paging_global_mutation_lock
EXTERN paging_global_lock_is_owned
EXTERN paging_smp_mutations_allowed
EXTERN paging_root_set_info_record
EXTERN paging_root_set_validate_locked
EXTERN boot_map_target_validate
EXTERN cache_policy_range_is_uc
EXTERN cache_policy_range_is_wb

%define PAGING_POLICY_BOOT_MAP_OWNER_FRAMEBUFFER 0x46524246

SECTION .text
GLOBAL paging_mapping_policy_validate


; RDI=PAGING_EDIT_CONTEXT *. Called under paging_global_mutation_lock.
; A registered root marked RETIRING remains in the alias-scan inventory but
; may no longer receive new mappings. An unregistered target is allowed only
; for the construction phase before address_space_build_seal publishes it.
paging_mapping_target_retirement_check:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    test rbx, rbx
    jz .retirement_no
    test rbx, 7
    jnz .retirement_no
    mov r12, [rbx + PAGING_EDIT_CONTEXT.paging_info]
    test r12, r12
    jz .retirement_no
    test r12, 7
    jnz .retirement_no
    mov rax, r12
    add rax, PAGING_INFO_size
    jc .retirement_no
    lea rdi, [rel paging_root_set_info_record]
    call paging_root_set_validate_locked
    test eax, eax
    jz .retirement_no
    mov rax, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.count]
    xor edx, edx
.retirement_scan:
    cmp edx, ecx
    jae .retirement_yes
    mov r13, rdx
    imul r13, PAGING_ROOT_DESCRIPTOR_size
    add r13, rax
    mov rsi, [r13 + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rsi, rsi
    jz .retirement_no
    mov r8, [r12 + PAGING_INFO.root_physical]
    cmp r8, [rsi + PAGING_INFO.root_physical]
    je .retirement_match
    inc edx
    jmp .retirement_scan
.retirement_match:
    test dword [r13 + PAGING_ROOT_DESCRIPTOR.flags], PAGING_ROOT_FLAG_RETIRING
    jnz .retirement_no
.retirement_yes:
    mov eax, 1
    jmp .retirement_return
.retirement_no:
    xor eax, eax
.retirement_return:
    pop r13
    pop r12
    pop rbx
    ret

paging_mapping_policy_validate:
    test rdi, rdi
    jz .context
    test rsi, rsi
    jz .context
    test rdi, 7
    jnz .context
    test rsi, 7
    jnz .context
    mov rax, rdi
    add rax, PAGING_COMMIT_CONTEXT_size
    jc .context
    mov rax, rsi
    add rax, PAGING_EDIT_PLAN_size
    jc .context

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                   ; aligned; fixed local slots for interval ends

    mov rbx, rdi
    mov rbp, rsi
    cmp dword [rbx + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    jne .context_pop
    ; Ordinary commits require a zero reserved pointer. Aperture commits
    ; may carry the paired PAGING_SPACE_INFO pointer, but only when the edit
    ; context carries a nonzero opaque aperture capability. This is plumbing,
    ; not authorization: the sealed aperture authorizer still validates the
    ; exact row/manifest/space tuple immediately before publication.
    cmp qword [rbx + PAGING_COMMIT_CONTEXT.reserved2], 0
    jne .context_pop
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.reserved]
    test rax, rax
    jz .reserved_pointer_valid
    test rax, 7
    jnz .context_pop
    mov rdx, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test rdx, rdx
    jz .context_pop
    test rdx, 7
    jnz .context_pop
    mov rcx, rdx
    add rcx, PAGING_EDIT_CONTEXT_size
    jc .context_pop
    cmp qword [rdx + PAGING_EDIT_CONTEXT.reserved], 0
    je .context_pop
.reserved_pointer_valid:
    lea rax, [rel paging_global_mutation_lock]
    cmp [rbx + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    jne .context_pop
    ; Lock state alone is insufficient on SMP: only the APIC-ID owner may
    ; publish page-table entries or authorize allocator/cache-policy changes.
    call paging_global_lock_is_owned
    test eax, eax
    jz .context_pop
    call paging_smp_mutations_allowed
    test eax, eax
    jz .policy_pop

    ; The immutable commit context and mapping plan must be disjoint records.
    mov rax, rbx
    add rax, PAGING_COMMIT_CONTEXT_size
    jc .context_pop
    mov [rsp + 16], rax
    mov rdx, rbp
    add rdx, PAGING_EDIT_PLAN_size
    jc .context_pop
    mov [rsp + 24], rdx
    cmp rbx, rdx
    jae .context_plan_disjoint
    cmp rbp, rax
    jb .context_pop
.context_plan_disjoint:
    mov r12, [rbx + PAGING_COMMIT_CONTEXT.mmio_registry]
    test r12, r12
    jz .context_pop
    test r12, 7
    jnz .context_pop
    mov rax, r12
    add rax, MMIO_REGISTRY_INFO_size
    jc .context_pop
    mov [rsp + 32], rax
    ; The registry header cannot alias either immutable transaction record.
    cmp r12, [rsp + 16]
    jae .registry_context_disjoint
    cmp rax, rbx
    ja .context_pop
.registry_context_disjoint:
    cmp r12, [rsp + 24]
    jae .registry_plan_disjoint
    cmp rax, rbp
    ja .context_pop
.registry_plan_disjoint:

    mov rdi, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test rdi, rdi
    jz .context_pop
    test rdi, 7
    jnz .context_pop
    call paging_mapping_target_retirement_check
    test eax, eax
    jz .policy_pop

    mov r13, [rbx + PAGING_COMMIT_CONTEXT.mmio_handle]
    mov r14, [rbx + PAGING_COMMIT_CONTEXT.cache_policy]
    test r13, r13
    jz .no_resource_handle

    ; A claimed MMIO mapping requires a stable handle and live UC snapshot.
    test r13, 7
    jnz .context_pop
    mov rax, r13
    add rax, MMIO_REGISTRY_HANDLE_size
    jc .context_pop
    test r14, r14
    jz .context_pop
    test r14, 7
    jnz .context_pop
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .context_pop
    ; Handle and cache records must be disjoint from both immutable inputs.
    mov rdx, r13
    add rdx, MMIO_REGISTRY_HANDLE_size
    jc .context_pop
    cmp r13, [rsp + 16]
    jae .handle_context_disjoint
    cmp rdx, rbx
    ja .context_pop
.handle_context_disjoint:
    cmp r13, [rsp + 24]
    jae .handle_plan_disjoint
    cmp rdx, rbp
    ja .context_pop
.handle_plan_disjoint:
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .context_pop
    cmp r14, [rsp + 16]
    jae .cache_context_disjoint
    cmp rax, rbx
    ja .context_pop
.cache_context_disjoint:
    cmp r14, [rsp + 24]
    jae .cache_plan_disjoint
    cmp rax, rbp
    ja .context_pop
.cache_plan_disjoint:
    cmp r14, [rsp + 32]
    jae .cache_registry_disjoint
    cmp rax, r12
    ja .context_pop
.cache_registry_disjoint:
    mov rdx, r13
    add rdx, MMIO_REGISTRY_HANDLE_size
    jc .context_pop
    cmp r14, rdx
    jae .cache_handle_disjoint
    cmp rax, r13
    jbe .cache_handle_disjoint
    jmp .context_pop
.cache_handle_disjoint:
    mov dword [rsp + 32], 1       ; requires PAT[3]=UC proof
    jmp .mapping_context_ready

.no_resource_handle:
    ; The only UC mapping without a registry handle is the already-inherited
    ; GOP framebuffer being carried into the inactive boot-continuity root.
    ; Tie this exception to the exact boot-map owner and target validator.
    mov eax, [rbp + PAGING_EDIT_PLAN.map_flags]
    and eax, PAGING_MAP_FLAG_CACHE_MASK
    test eax, eax
    jz .unhandled_wb_mapping
    cmp eax, PAGING_MAP_FLAG_CACHE_MASK
    jne .policy_pop
    cmp dword [rbp + PAGING_EDIT_PLAN.map_flags], (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    jne .policy_pop
    cmp dword [rbp + PAGING_EDIT_PLAN.owner_id], PAGING_POLICY_BOOT_MAP_OWNER_FRAMEBUFFER
    jne .policy_pop
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.edit_context]
    test rax, rax
    jz .context_pop
    lea rdx, [rel boot_map_target_validate]
    cmp [rax + PAGING_EDIT_CONTEXT.target_validator], rdx
    jne .policy_pop
    cmp dword [rax + PAGING_EDIT_CONTEXT.target_owner_id], PAGING_POLICY_BOOT_MAP_OWNER_FRAMEBUFFER
    jne .policy_pop
    cmp qword [rax + PAGING_EDIT_CONTEXT.target_cookie], 0
    je .policy_pop
    test r14, r14
    jz .context_pop
    test r14, 7
    jnz .context_pop
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .context_pop
    cmp r14, [rsp + 16]
    jae .inherited_uc_context_disjoint
    cmp rax, rbx
    ja .context_pop
.inherited_uc_context_disjoint:
    cmp r14, [rsp + 24]
    jae .inherited_uc_plan_disjoint
    cmp rax, rbp
    ja .context_pop
.inherited_uc_plan_disjoint:
    mov rdx, r12
    add rdx, MMIO_REGISTRY_INFO_size
    jc .context_pop
    cmp r14, rdx
    jae .inherited_uc_registry_disjoint
    cmp rax, r12
    ja .context_pop
.inherited_uc_registry_disjoint:
    mov dword [rsp + 32], 1       ; unclaimed firmware framebuffer UC path
    jmp .mapping_context_ready

.unhandled_wb_mapping:
    ; PAT index 0 and the effective MTRR type must still prove WB at commit
    ; time; a non-null, immutable cache-policy record is mandatory.
    test r14, r14
    jz .context_pop
    test r14, 7
    jnz .context_pop
    mov rax, r14
    add rax, CACHE_POLICY_INFO_size
    jc .context_pop
    cmp r14, [rsp + 16]
    jae .wb_context_disjoint
    cmp rax, rbx
    ja .context_pop
.wb_context_disjoint:
    cmp r14, [rsp + 24]
    jae .wb_plan_disjoint
    cmp rax, rbp
    ja .context_pop
.wb_plan_disjoint:
    mov rdx, r12
    add rdx, MMIO_REGISTRY_INFO_size
    jc .context_pop
    cmp r14, rdx
    jae .wb_registry_disjoint
    cmp rax, r12
    ja .context_pop
.wb_registry_disjoint:
    mov dword [rsp + 32], 0

.mapping_context_ready:
    mov r15, [rbp + PAGING_EDIT_PLAN.physical_address]
    test r15, 0xFFF
    jnz .policy_pop
    mov eax, [rbp + PAGING_EDIT_PLAN.map_flags]
    test eax, PAGING_MAP_FLAG_LARGE_2M
    jz .size_4k
    test r15, 0x1FFFFF
    jnz .policy_pop
    mov rax, 0x200000
    jmp .size_ready
.size_4k:
    mov eax, 0x1000
.size_ready:
    mov rdx, r15
    add rdx, rax
    jc .policy_pop
    mov [rsp], rax                ; exact mapped byte length
    mov [rsp + 8], rdx            ; exclusive physical end

    ; Prove the complete leaf interval fits MAXPHYADDR, not only its base.
    mov rax, [rbx + PAGING_COMMIT_CONTEXT.active_paging_info]
    test rax, rax
    jz .context_pop
    test rax, 7
    jnz .context_pop
    mov rdx, rax
    add rdx, PAGING_INFO_size
    jc .context_pop
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .context_pop
    cmp dword [rax + PAGING_INFO.reserved], 0
    jne .context_pop
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, [r14 + CACHE_POLICY_INFO.physical_address_bits]
    jne .context_pop
    cmp ecx, 32
    jb .context_pop
    cmp ecx, 52
    ja .context_pop
.maxphyaddr_ready:
    mov edx, ecx
    mov rax, 1
    shl rax, cl
    cmp [rsp + 8], rax
    ja .policy_pop

    ; The registry query is serialized against claim/release by the outer lock.
    mov rdi, r12
    mov rsi, r13
    mov rdx, r15
    mov rcx, [rsp]
    mov r8d, [rbp + PAGING_EDIT_PLAN.map_flags]
    mov r9, r14
    call mmio_registry_authorize_mapping
    test eax, eax
    jnz .policy_pop

    ; Re-read IA32_PAT and validate effective UC for registered MMIO and the
    ; narrow, independently validated inherited-framebuffer exception.
    mov rdi, r14
    mov rsi, r15
    mov rdx, [rsp]
    cmp dword [rsp + 32], 1
    jne .verify_write_back
    call cache_policy_range_is_uc
    jmp .cache_policy_result
.verify_write_back:
    call cache_policy_range_is_wb
.cache_policy_result:
    test eax, eax
    jnz .policy_pop
.success_pop:
    xor eax, eax
    jmp .return_pop
.policy_pop:
    mov eax, PAGING_ERROR_COMMIT_POLICY
    jmp .return_pop
.context_pop:
    mov eax, PAGING_ERROR_COMMIT_CONTEXT
.return_pop:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.context:
    mov eax, PAGING_ERROR_COMMIT_CONTEXT
    ret
