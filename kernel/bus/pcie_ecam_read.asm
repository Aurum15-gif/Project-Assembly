; Project Assembly - verified, read-only PCIe ECAM configuration access.
;
; This is an access primitive, not a mapper or PCI enumerator. The selected
; MCFG aperture must already have a live MMIO registry claim and a contiguous
; virtual mapping installed with the normal page-table commit backend.
; All accesses require IF=0 and the global page-table mutation lock.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/mcfg_info.inc"
%include "include/cache_policy.inc"
%include "include/paging.inc"
%include "include/mmio_registry.inc"
%include "include/pcie_ecam_auth.inc"

EXTERN pcie_ecam_calculate_address
EXTERN pcie_ecam_validate_uc_aperture
EXTERN paging_capture_context
EXTERN paging_walk_virtual
EXTERN paging_global_lock_is_owned
EXTERN mmio_registry_authorize_mapping
EXTERN cache_policy_range_is_uc

GLOBAL pcie_ecam_read32

; Reject overlapping fixed records before using them as independent inputs.
%macro ECAM_READ_DISJOINT 4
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

; Compare a validated dynamic array interval with one fixed record.
%macro ECAM_READ_ARRAY_DISJOINT 4
    mov rax, %3
    mov rdx, rax
    add rdx, %4
    jc .invalid
    cmp %1, rdx
    jae %%safe
    cmp %3, %2
    jae %%safe
    jmp .invalid
%%safe:
%endmacro

SECTION .text

; Stack-local layout (216 bytes):
;   0..63   freshly captured PAGING_INFO
;   64..95  PAGING_RESULT
;   96      current physical page/leaf base
;   104     current aperture/page length
;   112     requested physical ECAM address
;   120     requested virtual alias
;   128     table resolver
;   136     resolver cookie
;   144     MCFG_INFO
;   152     CPU_INFO
;   160     CACHE_POLICY_INFO
;   168     MMIO_REGISTRY_INFO
;   176     MMIO_REGISTRY_HANDLE
;   184     virtual alias corresponding to MCFG base
;   192     allocation index
;   196..212 BDF and register inputs
pcie_ecam_read32:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 216

    mov rbx, rdi                    ; context
    mov edi, edx                    ; preserve bus while validation macros use RDX
    test rbx, rbx
    jz .invalid
    test rbx, 7
    jnz .invalid
    mov rax, rbx
    add rax, PCIE_ECAM_READ_CONTEXT_size
    jc .invalid

    ; The callee's 216-byte scratch frame is writable by this routine. No
    ; caller-owned input record or registry array may alias it. Check the
    ; context before storing even the BDF arguments into local slots.
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, rsp, 216
    cmp dword [rbx + PCIE_ECAM_READ_CONTEXT.reserved0], 0
    jne .invalid
    cmp qword [rbx + PCIE_ECAM_READ_CONTEXT.reserved1], 0
    jne .invalid

    cmp esi, 0xFFFF
    ja .invalid
    cmp edi, 0xFF
    ja .invalid
    cmp ecx, 31
    ja .invalid
    cmp r8d, 7
    ja .invalid
    cmp r9d, 4092
    ja .invalid
    test r9d, 3
    jnz .invalid

    mov r12, [rbx + PCIE_ECAM_READ_CONTEXT.mcfg_info]
    mov r13, [rbx + PCIE_ECAM_READ_CONTEXT.cpu_info]
    mov r14, [rbx + PCIE_ECAM_READ_CONTEXT.cache_policy_info]
    mov r15, [rbx + PCIE_ECAM_READ_CONTEXT.mmio_registry]
    mov rbp, [rbx + PCIE_ECAM_READ_CONTEXT.mmio_handle]

    test r12, r12
    jz .invalid
    test r12, 7
    jnz .invalid
    test r13, r13
    jz .invalid
    test r13, 7
    jnz .invalid
    test r14, r14
    jz .invalid
    test r14, 7
    jnz .invalid
    test r15, r15
    jz .invalid
    test r15, 7
    jnz .invalid
    test rbp, rbp
    jz .invalid
    test rbp, 7
    jnz .invalid

    ; Every fixed record must be disjoint from the writable scratch frame
    ; before any context values or arguments are copied into that frame.
    ECAM_READ_DISJOINT r12, MCFG_INFO_size, rsp, 216
    ECAM_READ_DISJOINT r13, CPU_INFO_size, rsp, 216
    ECAM_READ_DISJOINT r14, CACHE_POLICY_INFO_size, rsp, 216
    ECAM_READ_DISJOINT r15, MMIO_REGISTRY_INFO_size, rsp, 216
    ECAM_READ_DISJOINT rbp, MMIO_REGISTRY_HANDLE_size, rsp, 216

    ; Fixed caller records must also be distinct from each other.
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, r12, MCFG_INFO_size
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, r13, CPU_INFO_size
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, r14, CACHE_POLICY_INFO_size
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, r15, MMIO_REGISTRY_INFO_size
    ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, rbp, MMIO_REGISTRY_HANDLE_size
    ECAM_READ_DISJOINT r12, MCFG_INFO_size, r13, CPU_INFO_size
    ECAM_READ_DISJOINT r12, MCFG_INFO_size, r14, CACHE_POLICY_INFO_size
    ECAM_READ_DISJOINT r12, MCFG_INFO_size, r15, MMIO_REGISTRY_INFO_size
    ECAM_READ_DISJOINT r12, MCFG_INFO_size, rbp, MMIO_REGISTRY_HANDLE_size
    ECAM_READ_DISJOINT r13, CPU_INFO_size, r14, CACHE_POLICY_INFO_size
    ECAM_READ_DISJOINT r13, CPU_INFO_size, r15, MMIO_REGISTRY_INFO_size
    ECAM_READ_DISJOINT r13, CPU_INFO_size, rbp, MMIO_REGISTRY_HANDLE_size
    ECAM_READ_DISJOINT r14, CACHE_POLICY_INFO_size, r15, MMIO_REGISTRY_INFO_size
    ECAM_READ_DISJOINT r14, CACHE_POLICY_INFO_size, rbp, MMIO_REGISTRY_HANDLE_size
    ECAM_READ_DISJOINT r15, MMIO_REGISTRY_INFO_size, rbp, MMIO_REGISTRY_HANDLE_size

    ; Resolver cookie is opaque, but it must not point into the local scratch
    ; frame that subsequent paging snapshots and translations overwrite.
    mov rax, [rbx + PCIE_ECAM_READ_CONTEXT.resolver_cookie]
    test rax, rax
    jz .invalid
    lea rdx, [rsp]
    cmp rax, rdx
    jb .resolver_cookie_stack_disjoint
    lea rdx, [rsp + 216]
    cmp rax, rdx
    jae .resolver_cookie_stack_disjoint
    jmp .invalid
.resolver_cookie_stack_disjoint:
    cmp qword [rbx + PCIE_ECAM_READ_CONTEXT.table_resolver], 0
    je .invalid
    mov rax, [rbx + PCIE_ECAM_READ_CONTEXT.mapping_virtual_base]
    test rax, rax
    jz .invalid
    test rax, 0xFFF
    jnz .invalid

    ; Validate the dynamic registry entry array and keep it separate from
    ; every fixed record and from this routine's writable stack frame.
    mov edx, [r15 + MMIO_REGISTRY_INFO.capacity]
    cmp edx, 1
    jb .invalid
    cmp edx, MMIO_REGISTRY_MAX_ENTRIES
    ja .invalid
    mov r10, [r15 + MMIO_REGISTRY_INFO.entries_pointer]
    test r10, r10
    jz .invalid
    test r10, 7
    jnz .invalid
    mov r11, rdx
    imul r11, MMIO_REGISTRY_ENTRY_size
    add r11, r10
    jc .invalid
    ECAM_READ_ARRAY_DISJOINT r10, r11, rsp, 216
    ECAM_READ_ARRAY_DISJOINT r10, r11, rbx, PCIE_ECAM_READ_CONTEXT_size
    ECAM_READ_ARRAY_DISJOINT r10, r11, r12, MCFG_INFO_size
    ECAM_READ_ARRAY_DISJOINT r10, r11, r13, CPU_INFO_size
    ECAM_READ_ARRAY_DISJOINT r10, r11, r14, CACHE_POLICY_INFO_size
    ECAM_READ_ARRAY_DISJOINT r10, r11, r15, MMIO_REGISTRY_INFO_size
    ECAM_READ_ARRAY_DISJOINT r10, r11, rbp, MMIO_REGISTRY_HANDLE_size
%unmacro ECAM_READ_ARRAY_DISJOINT 4
%unmacro ECAM_READ_DISJOINT 4

    ; Only now is it safe to write the private scratch frame.
    mov [rsp + 196], esi            ; segment
    mov [rsp + 200], edi            ; bus
    mov [rsp + 204], ecx            ; device
    mov [rsp + 208], r8d            ; function
    mov [rsp + 212], r9d            ; register offset
    mov rax, [rbx + PCIE_ECAM_READ_CONTEXT.table_resolver]
    mov [rsp + 128], rax
    mov rax, [rbx + PCIE_ECAM_READ_CONTEXT.resolver_cookie]
    mov [rsp + 136], rax
    mov rax, [rbx + PCIE_ECAM_READ_CONTEXT.mapping_virtual_base]
    mov [rsp + 184], rax
    mov eax, [rbx + PCIE_ECAM_READ_CONTEXT.allocation_index]
    mov [rsp + 192], eax

    ; Reads are serialized against claim/release, mapping publication, and
    ; root mutation. Never spin or proceed with interrupts enabled.
    pushfq
    pop rax
    test rax, 0x200
    jnz .busy
    call paging_global_lock_is_owned
    test eax, eax
    jz .busy

    ; Capture the live CR0/CR3/CR4/EFER snapshot into a private local record.
    lea rdi, [rsp]
    mov rsi, r13
    call paging_capture_context
    test eax, eax
    jnz .paging_error

    ; Recheck the selected complete MCFG aperture against MAXPHYADDR and the
    ; current PAT[3]=UC snapshot before trusting either the claim or the map.
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov ecx, [rsp + 192]
    call pcie_ecam_validate_uc_aperture
    cmp eax, 1
    jne .aperture_error

    ; Derive and retain the exact half-open allocation interval.
    mov eax, [rsp + 192]
    shl rax, 4
    lea r10, [r12 + MCFG_INFO.allocations]
    add r10, rax
    jc .invalid
    mov rax, [r10 + MCFG_ALLOCATION.base_address]
    test rax, rax
    jz .invalid
    test rax, 0xFFFFF
    jnz .invalid
    cmp dword [r10 + MCFG_ALLOCATION.reserved], 0
    jne .invalid
    mov [rsp + 96], rax             ; aperture physical base
    movzx ecx, byte [r10 + MCFG_ALLOCATION.start_bus]
    movzx edx, byte [r10 + MCFG_ALLOCATION.end_bus]
    cmp ecx, edx
    ja .invalid
    sub edx, ecx
    inc edx
    shl rdx, 20
    test rdx, rdx
    jz .invalid
    mov [rsp + 104], rdx            ; aperture byte length
    add rax, rdx
    jc .invalid

    ; Resolve the requested BDF/register dword using the validated MCFG row.
    mov rdi, r12
    mov esi, [rsp + 196]
    mov edx, [rsp + 200]
    mov ecx, [rsp + 204]
    mov r8d, [rsp + 208]
    mov r9d, [rsp + 212]
    call pcie_ecam_calculate_address
    test rax, rax
    jz .invalid
    mov [rsp + 112], rax
    mov rcx, [rsp + 96]
    cmp rax, rcx
    jb .invalid
    add rcx, [rsp + 104]
    jc .invalid
    cmp rax, rcx
    jae .invalid

    ; First prove that the caller's live handle covers this entire MCFG
    ; allocation with the required supervisor/RW/NX/PAT[3] mapping policy.
    mov rdi, r15
    mov rsi, rbp
    mov rdx, [rsp + 96]
    mov rcx, [rsp + 104]
    mov r8d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    mov r9, r14
    call mmio_registry_authorize_mapping
    test eax, eax
    jnz .handle_error

    ; A generic resource claim is not an ECAM authorization. Require that the
    ; exact live token names this exact MCFG aperture and ECAM resource kind.
    mov eax, [rbp + MMIO_REGISTRY_HANDLE.slot_index]
    cmp dword [rbp + MMIO_REGISTRY_HANDLE.reserved0], 0
    jne .handle_error
    cmp eax, [r15 + MMIO_REGISTRY_INFO.capacity]
    jae .handle_error
    mov r10, [r15 + MMIO_REGISTRY_INFO.entries_pointer]
    imul rdx, rax, MMIO_REGISTRY_ENTRY_size
    add r10, rdx
    jc .handle_error
    cmp dword [r10 + MMIO_REGISTRY_ENTRY.flags], MMIO_REGISTRY_ENTRY_ACTIVE
    jne .handle_error
    cmp dword [r10 + MMIO_REGISTRY_ENTRY.kind], MMIO_RESOURCE_KIND_ECAM
    jne .handle_error
    mov rax, [rbp + MMIO_REGISTRY_HANDLE.generation]
    cmp [r10 + MMIO_REGISTRY_ENTRY.generation], rax
    jne .handle_error
    mov rax, [rbp + MMIO_REGISTRY_HANDLE.owner]
    test rax, rax
    jz .handle_error
    cmp [r10 + MMIO_REGISTRY_ENTRY.owner], rax
    jne .handle_error
    mov rax, [rsp + 96]
    cmp [r10 + MMIO_REGISTRY_ENTRY.base], rax
    jne .handle_error
    mov rax, [rsp + 104]
    cmp [r10 + MMIO_REGISTRY_ENTRY.length], rax
    jne .handle_error

    ; The supplied VA is a base for the selected MCFG physical base. The
    ; per-function offset is applied only after checking the physical extent.
    mov rax, [rsp + 112]
    sub rax, [rsp + 96]
    cmp rax, [rsp + 104]
    jae .invalid
    add rax, [rsp + 184]
    jc .invalid
    mov [rsp + 120], rax

    ; Walk the live root, not a caller-supplied stale paging snapshot. The
    ; translation must identify the exact ECAM dword and be supervisor/RW/NX.
    lea rdi, [rsp]
    mov rsi, [rsp + 120]
    mov rdx, [rsp + 128]
    mov rcx, [rsp + 136]
    lea r8, [rsp + 64]
    call paging_walk_virtual
    test eax, eax
    jnz .mapping_error
    mov rax, [rsp + 64 + PAGING_RESULT.physical_address]
    cmp rax, [rsp + 112]
    jne .mapping_error
    mov rax, [rsp + 64 + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .mapping_error

    ; Only 4-KiB and 2-MiB leaves are accepted. The PAT selector is
    ; PWT=1, PCD=1, PAT=0 (index 3) for each supported leaf size.
    mov rcx, [rsp + 64 + PAGING_RESULT.page_size]
    cmp rcx, 4096
    je .leaf_4k
    cmp rcx, 2097152
    jne .leaf_error
    mov rdx, [rsp + 64 + PAGING_RESULT.leaf_entry]
    test rdx, ((1 << 3) | (1 << 4))
    jz .cache_error
    mov rax, rdx
    and eax, ((1 << 3) | (1 << 4))
    cmp eax, ((1 << 3) | (1 << 4))
    jne .cache_error
    test rdx, (1 << 12)             ; large-page PAT bit
    jnz .cache_error
    jmp .leaf_selector_valid

.leaf_4k:
    mov rdx, [rsp + 64 + PAGING_RESULT.leaf_entry]
    mov rax, rdx
    and eax, ((1 << 3) | (1 << 4))
    cmp eax, ((1 << 3) | (1 << 4))
    jne .cache_error
    test rdx, (1 << 7)              ; 4-KiB PAT bit
    jnz .cache_error

.leaf_selector_valid:
    ; A large leaf may straddle the MCFG boundary even when the requested
    ; dword is inside it. Require the complete physical leaf to be in the
    ; authorized claim before permitting the volatile access.
    mov rax, [rsp + 112]
    mov rcx, [rsp + 64 + PAGING_RESULT.page_size]
    mov rdx, rcx
    dec rdx
    not rdx
    and rax, rdx
    mov [rsp + 96], rax             ; complete leaf physical base
    mov [rsp + 104], rcx            ; complete leaf length
    mov rdi, r15
    mov rsi, rbp
    mov rdx, rax
    mov rcx, [rsp + 104]
    mov r8d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    mov r9, r14
    call mmio_registry_authorize_mapping
    test eax, eax
    jnz .handle_error

    ; Re-read live PAT[3] and validate the effective UC policy over the whole
    ; mapped leaf, including bytes outside the requested dword.
    mov rdi, r14
    mov rsi, [rsp + 96]
    mov rdx, [rsp + 104]
    call cache_policy_range_is_uc
    test eax, eax
    jnz .cache_error

    ; The only ECAM dereference in this module. It is a naturally aligned
    ; 32-bit load; no PCI configuration write or command/BAR mutation occurs.
    mov rax, [rsp + 120]
    mov edx, [rax]
    xor eax, eax
    jmp .return

.invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
    xor edx, edx
    jmp .return
.busy:
    mov eax, PCIE_ECAM_READ_STATUS_BUSY
    xor edx, edx
    jmp .return
.paging_error:
    mov eax, PCIE_ECAM_READ_STATUS_PAGING
    xor edx, edx
    jmp .return
.aperture_error:
    mov eax, PCIE_ECAM_READ_STATUS_APERTURE
    xor edx, edx
    jmp .return
.handle_error:
    mov eax, PCIE_ECAM_READ_STATUS_HANDLE
    xor edx, edx
    jmp .return
.mapping_error:
    mov eax, PCIE_ECAM_READ_STATUS_MAPPING
    xor edx, edx
    jmp .return
.cache_error:
    mov eax, PCIE_ECAM_READ_STATUS_CACHE
    xor edx, edx
    jmp .return
.leaf_error:
    mov eax, PCIE_ECAM_READ_STATUS_LEAF
    xor edx, edx
.return:
    add rsp, 216
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Read the first three standard configuration dwords for one function.
; ABI: RDI=context, RSI=segment, RDX=bus, RCX=device, R8=function.
; Returns EAX=status; on success EDX=vendor/device, ECX=class/revision,
; R8D=header dword at 0x0C. A missing vendor ID returns NOT_PRESENT.
; The caller must hold the global paging lock with interrupts disabled; this
; helper never acquires locks, maps memory, writes configuration, or scans buses.
GLOBAL pcie_ecam_read_function_header

%macro ECAM_FUNCTION_READ_BDF 0
    mov rdi, rbx
    mov esi, r12d
    and esi, 0xFFFF
    mov edx, r12d
    shr edx, 16
    and edx, 0xFF
    mov ecx, r12d
    shr ecx, 24
    and ecx, 0x1F
    mov r8d, r12d
    shr r8d, 29
%endmacro

%macro ECAM_FUNCTION_PREPUSH_RECORD 2
    mov rax, [rdi + %1]
    test rax, rax
    jz .function_pre_invalid
    test rax, 7
    jnz .function_pre_invalid
    mov rdx, rax
    add rdx, %2
    jc .function_pre_invalid
    lea r10, [rsp - 40]             ; five callee-saved pushes below entry RSP
    cmp rax, rsp
    jae %%safe
    cmp r10, rdx
    jae %%safe
    jmp .function_pre_invalid
%%safe:
%endmacro

pcie_ecam_read_function_header:
    ; Check the context before touching the future save area.
    mov r9d, edx                    ; preserve bus while RDX is scratch
    test rdi, rdi
    jz .function_pre_invalid
    test rdi, 7
    jnz .function_pre_invalid
    mov rax, rdi
    add rax, PCIE_ECAM_READ_CONTEXT_size
    jc .function_pre_invalid
    lea r10, [rsp - 40]
    cmp rdi, rsp
    jae .function_context_stack_disjoint
    cmp r10, rax
    jae .function_context_stack_disjoint
    jmp .function_pre_invalid
.function_context_stack_disjoint:

    ; All fixed records must survive the wrapper's callee-saved pushes.
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mcfg_info, MCFG_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.cpu_info, CPU_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.cache_policy_info, CACHE_POLICY_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mmio_registry, MMIO_REGISTRY_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mmio_handle, MMIO_REGISTRY_HANDLE_size

    ; The opaque resolver cookie is also caller-owned storage.
    mov rax, [rdi + PCIE_ECAM_READ_CONTEXT.resolver_cookie]
    test rax, rax
    jz .function_pre_invalid
    lea r10, [rsp - 40]
    cmp rax, rsp
    jae .function_cookie_stack_disjoint
    cmp rax, r10
    jae .function_pre_invalid
.function_cookie_stack_disjoint:
    cmp qword [rdi + PCIE_ECAM_READ_CONTEXT.table_resolver], 0
    je .function_pre_invalid

    ; Protect the dynamic registry ledger from the wrapper's save area too.
    mov rax, [rdi + PCIE_ECAM_READ_CONTEXT.mmio_registry]
    mov edx, [rax + MMIO_REGISTRY_INFO.capacity]
    cmp edx, 1
    jb .function_pre_invalid
    cmp edx, MMIO_REGISTRY_MAX_ENTRIES
    ja .function_pre_invalid
    mov r11, [rax + MMIO_REGISTRY_INFO.entries_pointer]
    test r11, r11
    jz .function_pre_invalid
    test r11, 7
    jnz .function_pre_invalid
    imul rdx, MMIO_REGISTRY_ENTRY_size
    add rdx, r11
    jc .function_pre_invalid
    lea r10, [rsp - 40]
    cmp r11, rsp
    jae .function_entries_stack_disjoint
    cmp r10, rdx
    jae .function_entries_stack_disjoint
    jmp .function_pre_invalid
.function_entries_stack_disjoint:

    push rbx
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi                    ; read context
    cmp esi, 0xFFFF
    ja .function_invalid
    cmp r9d, 0xFF
    ja .function_invalid
    cmp ecx, 31
    ja .function_invalid
    cmp r8d, 7
    ja .function_invalid
    mov r12d, esi
    mov eax, r9d
    shl eax, 16
    or r12d, eax
    mov eax, ecx
    shl eax, 24
    or r12d, eax
    mov eax, r8d
    shl eax, 29
    or r12d, eax

    ECAM_FUNCTION_READ_BDF
    xor r9d, r9d
    call pcie_ecam_read32
    test eax, eax
    jnz .function_error
    mov r13d, edx
    cmp dx, 0xFFFF
    je .function_absent

    ECAM_FUNCTION_READ_BDF
    mov r9d, 0x08
    call pcie_ecam_read32
    test eax, eax
    jnz .function_error
    mov r14d, edx

    ECAM_FUNCTION_READ_BDF
    mov r9d, 0x0C
    call pcie_ecam_read32
    test eax, eax
    jnz .function_error
    mov r15d, edx

    xor eax, eax
    mov edx, r13d
    mov ecx, r14d
    mov r8d, r15d
    jmp .function_exit

.function_absent:
    mov eax, PCIE_ECAM_READ_STATUS_NOT_PRESENT
    jmp .function_clear_outputs
.function_invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
    jmp .function_clear_outputs
.function_error:
    ; Preserve the failing read status returned by pcie_ecam_read32.
.function_clear_outputs:
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
.function_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.function_pre_invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    ret



; Probe function zero, then use its multifunction bit to decide whether to
; inspect functions 1..7. Returns EAX=status and EDX=presence bitmap.
; Bit N is set only when function N has a vendor ID other than 0xFFFF.
; The caller must hold the global paging lock with interrupts disabled.
GLOBAL pcie_ecam_scan_device_functions

pcie_ecam_scan_device_functions:
    ; Preserve the bus in R9D while the pre-push validation uses RDX.
    mov r9d, edx
    test rdi, rdi
    jz .device_pre_invalid
    test rdi, 7
    jnz .device_pre_invalid
    mov rax, rdi
    add rax, PCIE_ECAM_READ_CONTEXT_size
    jc .device_pre_invalid
    lea r10, [rsp - 40]
    cmp rdi, rsp
    jae .device_context_stack_disjoint
    cmp r10, rax
    jae .device_context_stack_disjoint
    jmp .device_pre_invalid
.device_context_stack_disjoint:

    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mcfg_info, MCFG_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.cpu_info, CPU_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.cache_policy_info, CACHE_POLICY_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mmio_registry, MMIO_REGISTRY_INFO_size
    ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mmio_handle, MMIO_REGISTRY_HANDLE_size

    mov rax, [rdi + PCIE_ECAM_READ_CONTEXT.resolver_cookie]
    test rax, rax
    jz .device_pre_invalid
    lea r10, [rsp - 40]
    cmp rax, rsp
    jae .device_cookie_stack_disjoint
    cmp rax, r10
    jae .device_pre_invalid
.device_cookie_stack_disjoint:
    cmp qword [rdi + PCIE_ECAM_READ_CONTEXT.table_resolver], 0
    je .device_pre_invalid

    mov rax, [rdi + PCIE_ECAM_READ_CONTEXT.mmio_registry]
    mov edx, [rax + MMIO_REGISTRY_INFO.capacity]
    cmp edx, 1
    jb .device_pre_invalid
    cmp edx, MMIO_REGISTRY_MAX_ENTRIES
    ja .device_pre_invalid
    mov r11, [rax + MMIO_REGISTRY_INFO.entries_pointer]
    test r11, r11
    jz .device_pre_invalid
    test r11, 7
    jnz .device_pre_invalid
    imul rdx, MMIO_REGISTRY_ENTRY_size
    add rdx, r11
    jc .device_pre_invalid
    lea r10, [rsp - 40]
    cmp r11, rsp
    jae .device_entries_stack_disjoint
    cmp r10, rdx
    jae .device_entries_stack_disjoint
    jmp .device_pre_invalid
.device_entries_stack_disjoint:

    push rbx
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi
    cmp esi, 0xFFFF
    ja .device_invalid
    cmp r9d, 0xFF
    ja .device_invalid
    cmp ecx, 31
    ja .device_invalid

    ; Pack segment:bus:device; the function index is supplied separately.
    mov r12d, esi
    mov eax, r9d
    shl eax, 16
    or r12d, eax
    mov eax, ecx
    shl eax, 24
    or r12d, eax

    ; Function zero provides presence and the multifunction capability bit.
    mov rdi, rbx
    mov esi, r12d
    and esi, 0xFFFF
    mov edx, r12d
    shr edx, 16
    and edx, 0xFF
    mov ecx, r12d
    shr ecx, 24
    and ecx, 0x1F
    xor r8d, r8d
    call pcie_ecam_read_function_header
    cmp eax, PCIE_ECAM_READ_STATUS_NOT_PRESENT
    je .device_absent
    test eax, eax
    jnz .device_error

    mov r15d, r8d
    mov r14d, 1
    test r15d, 0x00800000       ; header type byte bit 7 = multifunction
    jz .device_success

    mov r13d, 1
.device_function_loop:
    mov rdi, rbx
    mov esi, r12d
    and esi, 0xFFFF
    mov edx, r12d
    shr edx, 16
    and edx, 0xFF
    mov ecx, r12d
    shr ecx, 24
    and ecx, 0x1F
    mov r8d, r13d
    xor r9d, r9d                ; vendor/device dword at offset zero
    call pcie_ecam_read32
    test eax, eax
    jnz .device_error
    cmp dx, 0xFFFF
    je .device_next_function
    bts r14d, r13d
.device_next_function:
    inc r13d
    cmp r13d, 8
    jb .device_function_loop

.device_success:
    xor eax, eax
    mov edx, r14d
    jmp .device_exit
.device_absent:
    xor eax, eax
    xor edx, edx
    jmp .device_exit
.device_invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
.device_error:
    xor edx, edx               ; never publish a partial function bitmap
.device_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.function_pre_invalid:
.device_pre_invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
    xor edx, edx
    ret

%unmacro ECAM_FUNCTION_PREPUSH_RECORD 2
%unmacro ECAM_FUNCTION_READ_BDF 0
