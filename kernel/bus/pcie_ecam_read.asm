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

EXTERN pcie_ecam_records_disjoint
EXTERN pcie_ecam_read_checked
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

; Preserve the original 216-byte exclusion interval. Only the last 20
; bytes store the five dword request fields consumed by Rust.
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
%unmacro ECAM_READ_ARRAY_DISJOINT 4
%unmacro ECAM_READ_DISJOINT 4

    ; Only now is it safe to write the private scratch frame.
    mov [rsp + 196], esi            ; segment
    mov [rsp + 200], edi            ; bus
    mov [rsp + 204], ecx            ; device
    mov [rsp + 208], r8d            ; function
    mov [rsp + 212], r9d            ; register offset
    ; R10/R11 still hold the checked registry storage interval. The frame
    ; is disjoint from all inputs, and the BDF arguments are now saved.
    mov rdi, rbx
    mov rsi, r10
    mov rdx, r11
    call pcie_ecam_records_disjoint
    test eax, eax
    jz .invalid

    mov rdi, rbx
    lea rsi, [rsp + 196]
    call pcie_ecam_read_checked
    jmp .return

.invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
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

EXTERN ecam_probe_header
EXTERN ecam_probe_device

%macro ECAM_FUNCTION_PREPUSH_RECORD 2
    mov rax, [rdi + %1]
    test rax, rax
    jz .function_pre_invalid
    test rax, 7
    jnz .function_pre_invalid
    mov rdx, rax
    add rdx, %2
    jc .function_pre_invalid
    lea r10, [rsp - 40]             ; reserved shim frame below entry RSP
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

    ; All fixed records must survive the wrapper's frame reservation.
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
    mov edx, r9d
    sub rsp, 40                     ; checked frame, 16-byte aligned call
    call ecam_probe_header
    add rsp, 40
    mov ecx, edx                    ; class/revision
    mov r8, rdx
    shr r8, 32                      ; header dword
    mov rdx, rax
    shr rdx, 32                     ; vendor/device
    mov eax, eax                    ; status only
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
    mov edx, r9d
    sub rsp, 40
    call ecam_probe_device          ; SysV pair already in RAX/RDX
    add rsp, 40
    ret

.function_pre_invalid:
.device_pre_invalid:
    mov eax, PCIE_ECAM_READ_STATUS_INVALID
    xor edx, edx
    ret

%unmacro ECAM_FUNCTION_PREPUSH_RECORD 2
