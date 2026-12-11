; Project Assembly - fail-closed ECAM validation and exclusive ownership claim.
;
; pcie_ecam_authorize_resource(RDI=PCIE_ECAM_AUTH_CONTEXT *) -> EAX status.
; On success, handle_output contains an MMIO_REGISTRY_HANDLE for the selected
; MCFG aperture. On failure, no new claim is returned.
;
; This routine validates MAXPHYADDR/UC policy and UEFI MMIO ownership, then
; uses a mandatory alias-guard callback to serialize the no-alias proof with
; page-table mutations while the exclusive registry claim is installed.
; It never maps, dereferences, or accesses PCI configuration space. The
; standalone callback is implemented in paging_alias_guard.asm, but startup
; does not construct its complete sealed root inventory. Resource authorization
; is not permission to install a mapping; all mapping paths must consult the
; MMIO registry under the same global lock before publishing an alias. That
; registry enforcement remains incomplete.

BITS 64
DEFAULT REL

%include "include/pcie_ecam_auth.inc"
%include "include/mmio_registry.inc"
%include "include/mcfg_info.inc"
%include "include/cpu_info.inc"
%include "include/cache_policy.inc"
%include "include/memory_info.inc"

EXTERN pcie_ecam_validate_uc_aperture
EXTERN pcie_ecam_validate_resource_ownership
EXTERN mmio_registry_claim
EXTERN paging_alias_guard_callback

GLOBAL pcie_ecam_authorize_resource

; Reject overlap between [handle, handle+24) and [object, object+size).
; The handle must not overwrite any fixed input record or the auth context.
%macro ECAM_AUTH_HANDLE_DISJOINT 2
    mov r10, [rsp + 0]               ; output handle
    mov r11, r10
    add r11, MMIO_REGISTRY_HANDLE_size
    jc .invalid
    mov rax, %1
    mov rdx, rax
    add rdx, %2
    jc .invalid
    cmp r10, rdx
    jae %%safe
    cmp rax, r11
    jae %%safe
    jmp .invalid
%%safe:
%endmacro

; Reject overlap between the output token and a validated dynamic storage array.
; Arguments are registers containing array base and byte length.
%macro ECAM_AUTH_HANDLE_DISJOINT_RANGE 2
    mov r10, [rsp + 0]
    mov r11, r10
    add r11, MMIO_REGISTRY_HANDLE_size
    jc .invalid
    mov rax, %1
    mov rdx, %2
    test rax, rax
    jz .invalid
    test rdx, rdx
    jz .invalid
    add rdx, rax
    jc .invalid
    cmp r10, rdx
    jae %%safe
    cmp rax, r11
    jae %%safe
    jmp .invalid
%%safe:
%endmacro

SECTION .text

pcie_ecam_authorize_resource:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104                    ; 16-byte aligned before every nested call

    mov rbx, rdi                    ; authorization context
    test rbx, rbx
    jz .invalid
    test rbx, 7
    jnz .invalid
    mov rax, rbx
    add rax, PCIE_ECAM_AUTH_CONTEXT_size
    jc .invalid
    cmp dword [rbx + PCIE_ECAM_AUTH_CONTEXT.reserved0], 0
    jne .invalid

    mov r12, [rbx + PCIE_ECAM_AUTH_CONTEXT.mcfg_info]
    mov r13, [rbx + PCIE_ECAM_AUTH_CONTEXT.cpu_info]
    mov r14, [rbx + PCIE_ECAM_AUTH_CONTEXT.cache_policy_info]
    mov r15, [rbx + PCIE_ECAM_AUTH_CONTEXT.memory_map_info]
    mov rbp, [rbx + PCIE_ECAM_AUTH_CONTEXT.mmio_registry]
    mov rax, [rbx + PCIE_ECAM_AUTH_CONTEXT.alias_guard]
    test r12, r12
    jz .invalid
    test r13, r13
    jz .invalid
    test r14, r14
    jz .invalid
    test r15, r15
    jz .invalid
    test rbp, rbp
    jz .invalid
    test rax, rax
    jz .invalid
    test r12, 7
    jnz .invalid
    test r13, 7
    jnz .invalid
    test r14, 7
    jnz .invalid
    test r15, 7
    jnz .invalid
    test rbp, 7
    jnz .invalid

    mov rax, [rbx + PCIE_ECAM_AUTH_CONTEXT.handle_output]
    test rax, rax
    jz .invalid
    test rax, 7
    jnz .invalid
    mov [rsp + 0], rax             ; output token pointer
    mov rax, [rbx + PCIE_ECAM_AUTH_CONTEXT.owner_key]
    test rax, rax
    jz .invalid
    mov [rsp + 8], rax             ; owner key
    mov eax, [rbx + PCIE_ECAM_AUTH_CONTEXT.allocation_index]
    mov [rsp + 16], rax            ; allocation index
    mov rax, [rbx + PCIE_ECAM_AUTH_CONTEXT.alias_guard]
    mov [rsp + 24], rax            ; callback
    mov rax, [rbx + PCIE_ECAM_AUTH_CONTEXT.alias_cookie]
    mov [rsp + 32], rax            ; callback cookie
    ; Resource claims are synchronized with the same concrete global guard
    ; that mapping commits use. A caller-supplied imitation is not sufficient.
    lea rax, [rel paging_alias_guard_callback]
    cmp [rsp + 24], rax
    jne .invalid
    mov qword [rsp + 40], 0        ; aperture base
    mov qword [rsp + 48], 0        ; aperture length
    mov qword [rsp + 56], 0        ; registry status
    mov qword [rsp + 64], 0        ; guard-held flag

    ; The output token must not alias any fixed input record. The registry
    ; independently checks its own header and entry-array storage.
    ECAM_AUTH_HANDLE_DISJOINT rbx, PCIE_ECAM_AUTH_CONTEXT_size
    ECAM_AUTH_HANDLE_DISJOINT r12, MCFG_INFO_size
    ECAM_AUTH_HANDLE_DISJOINT r13, CPU_INFO_size
    ECAM_AUTH_HANDLE_DISJOINT r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_HANDLE_DISJOINT r15, MEMORY_MAP_INFO_size

    ; Reject overlapping fixed input records as well. These records have
    ; distinct lifetimes and must not be writable aliases of one another.
%macro ECAM_AUTH_RANGE_DISJOINT 4
    mov rax, %1
    mov rdx, rax
    add rdx, %2
    jc .invalid
    mov r10, %3
    mov r11, r10
    add r11, %4
    jc .invalid
    cmp rax, r11
    jae %%safe
    cmp r10, rdx
    jae %%safe
    jmp .invalid
%%safe:
%endmacro

%macro ECAM_AUTH_INPUT_DISJOINT 4
    mov rax, %1
    mov rdx, rax
    add rdx, %2
    jc .invalid
    mov r10, %3
    mov r11, r10
    add r11, %4
    jc .invalid
    cmp rax, r11
    jae %%safe
    cmp r10, rdx
    jae %%safe
    jmp .invalid
%%safe:
%endmacro
    ; Context is 80 bytes; the remaining records use their native sizes.
    ECAM_AUTH_INPUT_DISJOINT rbx, PCIE_ECAM_AUTH_CONTEXT_size, r12, MCFG_INFO_size
    ECAM_AUTH_INPUT_DISJOINT rbx, PCIE_ECAM_AUTH_CONTEXT_size, r13, CPU_INFO_size
    ECAM_AUTH_INPUT_DISJOINT rbx, PCIE_ECAM_AUTH_CONTEXT_size, r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_INPUT_DISJOINT rbx, PCIE_ECAM_AUTH_CONTEXT_size, r15, MEMORY_MAP_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r12, MCFG_INFO_size, r13, CPU_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r12, MCFG_INFO_size, r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r12, MCFG_INFO_size, r15, MEMORY_MAP_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r13, CPU_INFO_size, r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r13, CPU_INFO_size, r15, MEMORY_MAP_INFO_size
    ECAM_AUTH_INPUT_DISJOINT r14, CACHE_POLICY_INFO_size, r15, MEMORY_MAP_INFO_size
%unmacro ECAM_AUTH_INPUT_DISJOINT 4

    ; The output token must not overwrite caller-owned variable-MTRR or UEFI
    ; inventory arrays. Validate the bounded extents before using them here.
    mov r9, [r14 + CACHE_POLICY_INFO.ranges_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    mov r10d, [r14 + CACHE_POLICY_INFO.variable_capacity]
    test r10d, r10d
    jz .invalid
    cmp r10d, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .invalid
    imul r10, r10, CACHE_MTRR_RANGE_size
    ECAM_AUTH_HANDLE_DISJOINT_RANGE r9, r10

    mov r9, [r15 + MEMORY_MAP_INFO.ranges_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    mov r10d, [r15 + MEMORY_MAP_INFO.stored_count]
    test r10d, r10d
    jz .invalid
    cmp r10d, MEMORY_MAP_MAX_RANGES
    ja .invalid
    imul r10, r10, MEMORY_RANGE_size
    ECAM_AUTH_HANDLE_DISJOINT_RANGE r9, r10

    mov r9, [r15 + MEMORY_MAP_INFO.reservations_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    mov r10d, [r15 + MEMORY_MAP_INFO.reservations_capacity]
    cmp r10d, MEMORY_MAP_MAX_RESERVATIONS
    jne .invalid
    imul r10, r10, MEMORY_RESERVATION_size
    ECAM_AUTH_HANDLE_DISJOINT_RANGE r9, r10

    ; Validate registry header/storage disjointness before the claim routine
    ; can mutate it. Its own public checks repeat these invariants under lock.
    cmp dword [rbp + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    jne .invalid
    cmp qword [rbp + MMIO_REGISTRY_INFO.reserved0], 0
    jne .invalid
    mov r10d, [rbp + MMIO_REGISTRY_INFO.capacity]
    cmp r10d, 1
    jb .invalid
    cmp r10d, MMIO_REGISTRY_MAX_ENTRIES
    ja .invalid
    mov r9, [rbp + MMIO_REGISTRY_INFO.entries_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    imul r10, r10, MMIO_REGISTRY_ENTRY_size
    mov [rsp + 80], r9
    mov [rsp + 96], r10
    mov rax, r9
    add rax, r10
    jc .invalid
    mov [rsp + 88], rax
    mov rax, rbp
    add rax, MMIO_REGISTRY_INFO_size
    jc .invalid
    cmp r9, rax
    jae .registry_storage_disjoint
    cmp rbp, [rsp + 88]
    jb .invalid
.registry_storage_disjoint:
    ; Registry entries must not alias the fixed records or output token.
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, rbx, PCIE_ECAM_AUTH_CONTEXT_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r12, MCFG_INFO_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r13, CPU_INFO_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r15, MEMORY_MAP_INFO_size
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], rbx, PCIE_ECAM_AUTH_CONTEXT_size
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r12, MCFG_INFO_size
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r13, CPU_INFO_size
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r14, CACHE_POLICY_INFO_size
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r15, MEMORY_MAP_INFO_size

    ; The registry storage must also stay separate from the variable-MTRR and
    ; memory-map arrays, since claim mutates the entry array in place.
    mov r9, [r14 + CACHE_POLICY_INFO.ranges_pointer]
    mov r10d, [r14 + CACHE_POLICY_INFO.variable_capacity]
    imul r10, r10, CACHE_MTRR_RANGE_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r9, r10
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r9, r10

    mov r9, [r15 + MEMORY_MAP_INFO.ranges_pointer]
    mov r10d, [r15 + MEMORY_MAP_INFO.stored_count]
    imul r10, r10, MEMORY_RANGE_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r9, r10
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r9, r10

    mov r9, [r15 + MEMORY_MAP_INFO.reservations_pointer]
    mov r10d, [r15 + MEMORY_MAP_INFO.reservations_capacity]
    imul r10, r10, MEMORY_RESERVATION_size
    ECAM_AUTH_RANGE_DISJOINT rbp, MMIO_REGISTRY_INFO_size, r9, r10
    ECAM_AUTH_RANGE_DISJOINT [rsp + 80], [rsp + 96], r9, r10
%unmacro ECAM_AUTH_RANGE_DISJOINT 4

    ; Validate the selected MCFG allocation envelope before deriving its range.
    mov eax, [r12 + MCFG_INFO.entry_count]
    test eax, eax
    jz .invalid
    cmp eax, MCFG_MAX_ALLOCATIONS
    ja .invalid
    mov rcx, [rsp + 16]
    cmp rcx, rax
    jae .invalid
    shl rcx, 4
    lea rdi, [r12 + MCFG_INFO.allocations + rcx]
    mov [rsp + 72], rdi            ; selected MCFG record
    mov rax, [rdi + MCFG_ALLOCATION.base_address]
    test rax, rax
    jz .invalid
    test rax, 0xFFFFF
    jnz .invalid
    mov [rsp + 40], rax
    movzx ecx, byte [rdi + MCFG_ALLOCATION.start_bus]
    movzx edx, byte [rdi + MCFG_ALLOCATION.end_bus]
    cmp ecx, edx
    ja .invalid
    cmp dword [rdi + MCFG_ALLOCATION.reserved], 0
    jne .invalid
    sub edx, ecx
    inc edx
    shl rdx, 20
    test rdx, rdx
    jz .invalid
    mov [rsp + 48], rdx
    add rax, rdx
    jc .invalid

    ; Full-aperture CPU-width and live PAT[3]=UC proof.
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov ecx, [rsp + 16]
    call pcie_ecam_validate_uc_aperture
    cmp eax, 1
    jne .uc_error

    ; The whole aperture must be owned by exactly one UEFI MMIO descriptor,
    ; with all reservations and conflicting descriptors excluded.
    mov rdi, r12
    mov rsi, r15
    mov edx, [rsp + 16]
    call pcie_ecam_validate_resource_ownership
    cmp eax, 1
    jne .ownership_error

    ; BEGIN holds the shared global map-mutation lock and proves that no
    ; virtual alias exists in any root for this exact physical aperture.
    mov rdi, PCIE_ECAM_ALIAS_GUARD_BEGIN
    mov rsi, [rsp + 40]
    mov rdx, [rsp + 48]
    mov rcx, r14
    mov r8, [rsp + 32]
    call qword [rsp + 24]
    cmp eax, 1
    jne .alias_error
    mov qword [rsp + 64], 1

    ; Claim only while the alias/mapping serialization guard remains held.
    mov rdi, rbp
    mov rsi, [rsp + 40]
    mov rdx, [rsp + 48]
    mov rcx, [rsp + 8]
    mov r8d, MMIO_RESOURCE_KIND_ECAM
    mov r9, [rsp + 0]
    call mmio_registry_claim
    mov [rsp + 56], rax

    ; The guard is released on both claim success and claim failure.
    mov rdi, PCIE_ECAM_ALIAS_GUARD_END
    mov rsi, [rsp + 40]
    mov rdx, [rsp + 48]
    mov rcx, r14
    mov r8, [rsp + 32]
    call qword [rsp + 24]
    mov qword [rsp + 64], 0
    cmp eax, 1
    jne .guard_end_error

    cmp qword [rsp + 56], MMIO_REGISTRY_STATUS_OK
    jne .claim_error
    xor eax, eax
    jmp .return

.uc_error:
    mov eax, PCIE_ECAM_AUTH_STATUS_UC
    jmp .return
.ownership_error:
    mov eax, PCIE_ECAM_AUTH_STATUS_OWNERSHIP
    jmp .return
.alias_error:
    mov eax, PCIE_ECAM_AUTH_STATUS_ALIAS
    jmp .return
.claim_error:
    mov eax, [rsp + 56]
    add eax, PCIE_ECAM_AUTH_STATUS_CLAIM_BASE
    jmp .return
.guard_end_error:
    mov eax, PCIE_ECAM_AUTH_STATUS_GUARD_END
    jmp .return
.invalid:
    mov eax, PCIE_ECAM_AUTH_STATUS_INVALID
.return:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
