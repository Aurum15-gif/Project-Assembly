; Project Assembly - owner-aware SMP paging synchronization and TLB shootdown.
;
; The global page-table mutation lock is an atomic, non-blocking try-lock. Its
; owner is the full xAPIC/x2APIC ID plus one, stored separately so every
; protected helper can prove that the current CPU (not merely some CPU) owns it.
; A contender returns BUSY; no CPU spins with interrupts disabled.
;
; The CPU inventory is populated from the validated MADT. Only the BSP starts
; ONLINE in this milestone. APs remain PRESENT/OFFLINE until an architecture
; AP-start path has installed the IPI vector and sender callback, then calls
; paging_smp_cpu_online. Context-switch code must call set_root in the same
; global-lock transaction as its future CR3 write.
;
; Shootdown mailboxes are generation based. The future IPI handler runs without
; taking the global lock, performs INVLPG / CR3 reload / PGE flush locally, and
; publishes its generation acknowledgement. A timeout leaves a global pending
; barrier; map publication and physical page allocator mutations are blocked
; until poll observes every target acknowledgement.
;
; BSP startup now installs the architecture's bounded fixed TLB-IPI sender
; and vector 0xF1. This coordinator still performs no AP startup or CR3
; activation; APs remain offline until per-CPU descriptor/resource setup passes.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_smp.inc"
%include "include/madt_info.inc"

EXTERN paging_global_mutation_lock
EXTERN paging_root_set_validate_locked
EXTERN paging_space_ranges_disjoint
EXTERN paging_smp_ipi_last_error

SECTION .text
GLOBAL paging_smp_current_apic_id
GLOBAL paging_global_lock_try_acquire
GLOBAL paging_global_lock_is_owned
GLOBAL paging_global_lock_is_held_by
GLOBAL paging_global_lock_release
GLOBAL paging_smp_init
GLOBAL paging_smp_init_failure_stage
GLOBAL paging_smp_init_failure_status
GLOBAL paging_smp_find_cpu
GLOBAL paging_smp_set_ipi_sender
GLOBAL paging_smp_bsp_root_handoff
GLOBAL paging_smp_cpu_online
GLOBAL paging_smp_cpu_set_root
GLOBAL paging_smp_cpu_offline
GLOBAL paging_smp_tlb_shootdown
GLOBAL paging_smp_tlb_shootdown_poll
GLOBAL paging_smp_handle_tlb_ipi
GLOBAL paging_smp_reclamation_allowed
GLOBAL paging_smp_mutations_allowed
GLOBAL paging_smp_root_quiescent
GLOBAL paging_smp_is_canonical

; Current full APIC ID. Prefer architectural topology leaves (0x1F, then
; 0x0B); use the legacy 8-bit leaf-1 ID only when neither is available. AMD
; extended topology leaf 0x8000001E is a final fallback.
paging_smp_current_apic_id:
    push rbx
    push rcx
    push rdx
    xor eax, eax
    cpuid
    cmp eax, 0x1F
    jb .try_leaf_b
    mov eax, 0x1F
    xor ecx, ecx
    cpuid
    test ebx, ebx
    jz .try_leaf_b
    mov eax, edx                 ; CPUID.1F.0: x2APIC ID is EDX
    jmp .id_ready
.try_leaf_b:
    xor eax, eax
    cpuid
    cmp eax, 0x0B
    jb .legacy_id
    mov eax, 0x0B
    xor ecx, ecx
    cpuid
    test ebx, ebx
    jz .legacy_id
    mov eax, edx                 ; CPUID.0B.0: x2APIC ID is EDX
    jmp .id_ready
.legacy_id:
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov eax, ebx
    shr eax, 24
    ; A hypervisor may expose only a legacy APIC ID. Try the architectural
    ; extended topology leaf before accepting the 8-bit value.
    mov r10d, eax
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x8000001E
    jb .legacy_ready
    mov eax, 0x8000001E
    xor ecx, ecx
    cpuid
    jmp .id_ready
.legacy_ready:
    mov eax, r10d
.id_ready:
    pop rdx
    pop rcx
    pop rbx
    ret

; Lock helpers preserve every GPR except RAX. Lock state remains the legacy
; aligned qword 0/1; the owner sidecar is APIC_ID+1 (zero means unpublished or
; released). The owner store follows successful cmpxchg before this routine
; returns, and is cleared before the lock's release store.
paging_global_lock_try_acquire:
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    pushfq
    pop rax
    test rax, 0x200
    jnz .lock_busy
    call paging_smp_current_apic_id
    cmp eax, 0xFFFFFFFF
    je .lock_busy
    mov r10, rax
    inc r10
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [rel paging_global_mutation_lock], rdx
    jne .lock_busy
    mov [rel paging_global_mutation_lock_owner], r10
    mfence
    mov eax, 1
    jmp .lock_done
.lock_busy:
    xor eax, eax
.lock_done:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    ret

paging_global_lock_is_owned:
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    pushfq
    pop rax
    test rax, 0x200
    jnz .not_owned
    cmp qword [rel paging_global_mutation_lock], 1
    jne .not_owned
    call paging_smp_current_apic_id
    cmp eax, 0xFFFFFFFF
    je .not_owned
    inc rax
    cmp [rel paging_global_mutation_lock_owner], rax
    jne .not_owned
    mov eax, 1
    jmp .owned_done
.not_owned:
    xor eax, eax
.owned_done:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    ret

; Read-only cross-CPU lock query for protocols where the BSP deliberately
; retains the mutation lock while another CPU performs a bounded read-only
; validation. RDI is the expected owner APIC ID. IF must be clear on the
; querying CPU; EAX=1 only while the lock and owner sidecar identify that owner.
paging_global_lock_is_held_by:
    push r12
    mov r12, rdi
    pushfq
    pop rax
    test rax, 0x200
    jnz .held_by_no
    mov r11d, 0xFFFFFFFE
    cmp r12, r11
    ja .held_by_no
    cmp qword [rel paging_global_mutation_lock], 1
    jne .held_by_no
    inc r12                         ; sidecar stores APIC ID plus one
    cmp [rel paging_global_mutation_lock_owner], r12
    jne .held_by_no
    mov eax, 1
    jmp .held_by_done
.held_by_no:
    xor eax, eax
.held_by_done:
    pop r12
    ret

paging_global_lock_release:
    ; Preserve the caller's RAX/EAX status while still meeting call alignment.
    push rax
    push r12
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    pushfq
    pop r12
    test r12, 0x200
    jnz .release_not_owner
    cmp qword [rel paging_global_mutation_lock], 1
    jne .release_not_owner
    call paging_smp_current_apic_id
    cmp eax, 0xFFFFFFFF
    je .release_not_owner
    inc rax
    cmp [rel paging_global_mutation_lock_owner], rax
    jne .release_not_owner
    mov qword [rel paging_global_mutation_lock_owner], 0
    mfence
    mov qword [rel paging_global_mutation_lock], 0
    mov eax, 1
    jmp .release_done
.release_not_owner:
    xor eax, eax
.release_done:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop r12
    pop rax
    ret

; RDI=initialized SMP info, RSI=APIC ID -> RAX=descriptor or zero.
; Read-only lookup; callers modifying a descriptor must own the global lock.
paging_smp_find_cpu:
    xor eax, eax
    test rdi, rdi
    jz .find_done
    test rdi, 7
    jnz .find_done
    mov eax, [rdi + PAGING_SMP_INFO.flags]
    and eax, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    cmp eax, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .find_done
    mov rcx, [rdi + PAGING_SMP_INFO.cpus_pointer]
    test rcx, rcx
    jz .find_done
    test rcx, (PAGING_SMP_CPU_size - 1)
    jnz .find_done
    mov edx, [rdi + PAGING_SMP_INFO.cpu_count]
    test edx, edx
    jz .find_done
    cmp edx, PAGING_SMP_MAX_CPUS
    ja .find_done
    mov r8d, [rdi + PAGING_SMP_INFO.capacity]
    cmp r8d, PAGING_SMP_MAX_CPUS
    ja .find_done
    cmp edx, r8d
    ja .find_done
    mov rax, rdx
    imul rax, PAGING_SMP_CPU_size
    add rax, rcx
    jc .find_done
    xor r8d, r8d
.find_loop:
    cmp r8d, edx
    jae .find_done
    mov r9, r8
    imul r9, PAGING_SMP_CPU_size
    lea rax, [rcx + r9]
    cmp [rax + PAGING_SMP_CPU.apic_id], esi
    je .find_found
    inc r8d
    jmp .find_loop
.find_found:
    ret
.find_done:
    xor eax, eax
    ret

; Validate that a physical root and generation name one live descriptor in the
; trusted root set. Returns EAX=1 or zero. Caller owns global lock.
; RDI=SMP_INFO, RSI=root physical, RDX=root-set generation.
paging_smp_root_registered_locked:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    call paging_global_lock_is_owned
    test eax, eax
    jz .root_reg_bad
    mov rdi, [rbx + PAGING_SMP_INFO.root_set]
    call paging_root_set_validate_locked
    test eax, eax
    jz .root_reg_bad
    mov rdi, [rbx + PAGING_SMP_INFO.root_set]
    cmp [rdi + PAGING_ROOT_SET_INFO.generation], r13
    jne .root_reg_bad
    mov rax, [rdi + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rdi + PAGING_ROOT_SET_INFO.count]
    xor r8d, r8d
.root_reg_loop:
    cmp r8d, ecx
    jae .root_reg_bad
    mov r9, r8
    imul r9, PAGING_ROOT_DESCRIPTOR_size
    lea rdx, [rax + r9]
    mov rsi, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rsi, rsi
    jz .root_reg_bad
    cmp [rsi + PAGING_INFO.root_physical], r12
    jne .root_reg_next
    mov eax, [rdx + PAGING_ROOT_DESCRIPTOR.flags]
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    je .root_reg_good
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    je .root_reg_good
    jmp .root_reg_bad
.root_reg_next:
    inc r8d
    jmp .root_reg_loop
.root_reg_good:
    mov eax, 1
    jmp .root_reg_done
.root_reg_bad:
    xor eax, eax
.root_reg_done:
    pop r13
    pop r12
    pop rbx
    ret


; Test canonicality for a 48-bit or 57-bit virtual address.
; RDI=virtual address, ESI=virtual address width -> EAX=1/0.
paging_smp_is_canonical:
    cmp esi, 48
    je .canonical_width_ok
    cmp esi, 57
    jne .canonical_no
.canonical_width_ok:
    mov rax, rdi
    mov ecx, 64
    sub ecx, esi
    shl rax, cl
    sar rax, cl
    cmp rax, rdi
    jne .canonical_no
    mov eax, 1
    ret
.canonical_no:
    xor eax, eax
    ret

; RDI=SMP info, RSI=root PA, RDX=root-set generation.
; Caller must own the global mutation lock. Returns RAX=PAGING_INFO* or zero.
paging_smp_find_root_info_locked:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov rdi, rbx
    call paging_global_lock_is_owned
    test eax, eax
    jz .find_root_info_no
    mov rdi, [rbx + PAGING_SMP_INFO.root_set]
    call paging_root_set_validate_locked
    test eax, eax
    jz .find_root_info_no
    mov rdi, [rbx + PAGING_SMP_INFO.root_set]
    cmp [rdi + PAGING_ROOT_SET_INFO.generation], r13
    jne .find_root_info_no
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rdi + PAGING_ROOT_SET_INFO.count]
    xor r8d, r8d
.find_root_info_loop:
    cmp r8d, ecx
    jae .find_root_info_no
    mov r9, r8
    imul r9, PAGING_ROOT_DESCRIPTOR_size
    lea rax, [rdx + r9]
    mov rsi, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rsi, rsi
    jz .find_root_info_no
    cmp [rsi + PAGING_INFO.root_physical], r12
    jne .find_root_info_next
    mov ecx, [rax + PAGING_ROOT_DESCRIPTOR.flags]
    cmp ecx, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    je .find_root_info_yes
    cmp ecx, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    je .find_root_info_yes
    jmp .find_root_info_no
.find_root_info_yes:
    mov rax, rsi
    jmp .find_root_info_done
.find_root_info_next:
    inc r8d
    jmp .find_root_info_loop
.find_root_info_no:
    xor eax, eax
.find_root_info_done:
    pop r13
    pop r12
    pop rbx
    ret

; Init caller-owned CPU array and SMP header from validated MADT inventory.
; RDI=PAGING_SMP_INIT_CONTEXT *. The BSS/output records must still be zero.
%define SI_LOCAL_MADT       0
%define SI_LOCAL_INFO       8
%define SI_LOCAL_CPUS      16
%define SI_LOCAL_CAP       24
%define SI_LOCAL_ROOTSET   32
%define SI_LOCAL_BSP_ID    40
%define SI_LOCAL_ROOT_PA   48
%define SI_LOCAL_ROOT_GEN  56
%define SI_LOCAL_COUNT     64
%define SI_LOCAL_MATCHES   68
%define SI_LOCAL_INDEX     72
%define SI_LOCAL_SLOT      76
%define SI_LOCAL_LOCK      80
%define SI_LOCAL_FRAME    104

paging_smp_init:
    test rdi, rdi
    jz .smp_init_invalid_nostack
    test rdi, 7
    jnz .smp_init_invalid_nostack
    mov rax, rdi
    add rax, PAGING_SMP_INIT_CONTEXT_size
    jc .smp_init_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, SI_LOCAL_FRAME
    mov rbp, rdi
    mov dword [rel paging_smp_init_failure_stage], 1
    mov dword [rel paging_smp_init_failure_status], 0
    mov qword [rsp + SI_LOCAL_LOCK], 0

    cmp dword [rbp + PAGING_SMP_INIT_CONTEXT.flags], PAGING_SMP_INIT_CONTEXT_VALID
    jne .smp_init_invalid
    cmp qword [rbp + PAGING_SMP_INIT_CONTEXT.reserved], 0
    jne .smp_init_invalid
    mov r12, [rbp + PAGING_SMP_INIT_CONTEXT.madt_info]
    mov r13, [rbp + PAGING_SMP_INIT_CONTEXT.smp_info]
    mov r14, [rbp + PAGING_SMP_INIT_CONTEXT.cpus_pointer]
    mov r15, [rbp + PAGING_SMP_INIT_CONTEXT.root_set]
    mov eax, [rbp + PAGING_SMP_INIT_CONTEXT.capacity]
    mov [rsp + SI_LOCAL_CAP], rax
    test r12, r12
    jz .smp_init_invalid
    test r13, r13
    jz .smp_init_invalid
    test r14, r14
    jz .smp_init_invalid
    test r15, r15
    jz .smp_init_invalid
    test r12, 7
    jnz .smp_init_invalid
    test r13, 7
    jnz .smp_init_invalid
    test r14, 63
    jnz .smp_init_invalid
    test r15, 7
    jnz .smp_init_invalid
    cmp dword [rsp + SI_LOCAL_CAP], 1
    jb .smp_init_capacity
    cmp dword [rsp + SI_LOCAL_CAP], PAGING_SMP_MAX_CPUS
    ja .smp_init_capacity
    cmp dword [r13 + PAGING_SMP_INFO.flags], 0
    jne .smp_init_state
    cmp qword [rel paging_smp_global_info_pointer], 0
    jne .smp_init_state
    mov rax, r12
    add rax, MADT_INFO_size
    jc .smp_init_invalid
    mov rax, r13
    add rax, PAGING_SMP_INFO_size
    jc .smp_init_invalid
    mov rax, [rsp + SI_LOCAL_CAP]
    imul rax, PAGING_SMP_CPU_size
    jc .smp_init_invalid
    add rax, r14
    jc .smp_init_invalid

    ; Caller metadata must be disjoint before any output is zeroed.
    mov rdi, rbp
    mov esi, PAGING_SMP_INIT_CONTEXT_size
    mov rdx, r12
    mov ecx, MADT_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, rbp
    mov esi, PAGING_SMP_INIT_CONTEXT_size
    mov rdx, r13
    mov ecx, PAGING_SMP_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, rbp
    mov esi, PAGING_SMP_INIT_CONTEXT_size
    mov rdx, r14
    mov rcx, [rsp + SI_LOCAL_CAP]
    imul rcx, PAGING_SMP_CPU_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, rbp
    mov esi, PAGING_SMP_INIT_CONTEXT_size
    mov rdx, r15
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r13
    mov esi, PAGING_SMP_INFO_size
    mov rdx, r12
    mov ecx, MADT_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r12
    mov esi, MADT_INFO_size
    mov rdx, r14
    mov rcx, [rsp + SI_LOCAL_CAP]
    imul rcx, PAGING_SMP_CPU_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r12
    mov esi, MADT_INFO_size
    mov rdx, r15
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r13
    mov esi, PAGING_SMP_INFO_size
    mov rdx, r15
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r13
    mov esi, PAGING_SMP_INFO_size
    mov rdx, r14
    mov rcx, [rsp + SI_LOCAL_CAP]
    imul rcx, PAGING_SMP_CPU_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdi, r15
    mov esi, PAGING_ROOT_SET_INFO_size
    mov rdx, r14
    mov rcx, [rsp + SI_LOCAL_CAP]
    imul rcx, PAGING_SMP_CPU_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid

    mov dword [rel paging_smp_init_failure_stage], 2
    ; MADT_INFO.flags also carries defined optional table attributes. Require
    ; VALID, permit PCAT compatibility and LAPIC-address override, and reject
    ; any unknown bits. TRUNCATED is checked separately below and is fatal.
    mov eax, [r12 + MADT_INFO.flags]
    test eax, (1 << MADT_FLAG_VALID)
    jz .smp_init_state
    test eax, ~((1 << MADT_FLAG_VALID) | (1 << MADT_FLAG_PCAT_COMPAT) | (1 << MADT_FLAG_LAPIC_OVERRIDE) | (1 << MADT_FLAG_TRUNCATED))
    jnz .smp_init_state
    cmp dword [r12 + MADT_INFO.reserved], 0
    jne .smp_init_state
    cmp dword [r12 + MADT_INFO.processor_count], MADT_MAX_PROCESSORS
    ja .smp_init_state
    cmp dword [r12 + MADT_INFO.processor_count], 0
    je .smp_init_state
    test dword [r12 + MADT_INFO.flags], (1 << MADT_FLAG_TRUNCATED)
    jnz .smp_init_state

    mov dword [rel paging_smp_init_failure_stage], 3
    ; Preflight the MADT processor set, including duplicate APIC IDs and exactly
    ; one current/BSP ID. Disabled, non-online-capable entries are ignored.
    call paging_smp_current_apic_id
    cmp eax, 0xFFFFFFFF
    je .smp_init_state
    mov [rsp + SI_LOCAL_BSP_ID], rax
    mov dword [rel paging_smp_init_failure_stage], 4
    cmp dword [r15 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .smp_init_state
    cmp dword [r15 + PAGING_ROOT_SET_INFO.reserved0], 0
    jne .smp_init_state
    cmp qword [r15 + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .smp_init_state
    cmp dword [r15 + PAGING_ROOT_SET_INFO.count], 1
    jb .smp_init_state
    mov eax, [r15 + PAGING_ROOT_SET_INFO.count]
    cmp eax, PAGING_ROOT_SET_MAX_ROOTS
    ja .smp_init_state
    cmp eax, [r15 + PAGING_ROOT_SET_INFO.capacity]
    ja .smp_init_state
    cmp dword [r15 + PAGING_ROOT_SET_INFO.capacity], PAGING_ROOT_SET_MAX_ROOTS
    ja .smp_init_state
    mov rax, [r15 + PAGING_ROOT_SET_INFO.generation]
    test rax, rax
    jz .smp_init_state
    mov [rsp + SI_LOCAL_ROOT_GEN], rax
    mov dword [rel paging_smp_init_failure_stage], 5
    mov rax, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    test rax, rax
    jz .smp_init_state
    test rax, 7
    jnz .smp_init_state
    mov edx, [r15 + PAGING_ROOT_SET_INFO.capacity]
    imul rdx, PAGING_ROOT_DESCRIPTOR_size
    add rdx, rax
    jc .smp_init_state
    mov [rsp + SI_LOCAL_FRAME - 8], rdx
    mov rdx, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rdi, rbp
    mov esi, PAGING_SMP_INIT_CONTEXT_size
    mov rcx, [rsp + SI_LOCAL_FRAME - 8]
    sub rcx, rdx
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdx, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rdi, r12
    mov esi, MADT_INFO_size
    mov rcx, [rsp + SI_LOCAL_FRAME - 8]
    sub rcx, rdx
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdx, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rdi, r13
    mov esi, PAGING_SMP_INFO_size
    mov rcx, [rsp + SI_LOCAL_FRAME - 8]
    sub rcx, rdx
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rdx, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rdi, r14
    mov rax, [rsp + SI_LOCAL_CAP]
    imul rsi, rax, PAGING_SMP_CPU_size
    mov rcx, [rsp + SI_LOCAL_FRAME - 8]
    sub rcx, rdx
    call paging_space_ranges_disjoint
    test eax, eax
    jz .smp_init_invalid
    mov rax, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rax, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rax, rax
    jz .smp_init_state
    mov rax, [rax + PAGING_INFO.root_physical]
    test rax, rax
    jz .smp_init_state
    mov [rsp + SI_LOCAL_ROOT_PA], rax
    mov rax, cr3
    and rax, -4096
    cmp rax, [rsp + SI_LOCAL_ROOT_PA]
    jne .smp_init_state

    mov dword [rel paging_smp_init_failure_stage], 6
    mov dword [rsp + SI_LOCAL_COUNT], 0
    mov dword [rsp + SI_LOCAL_MATCHES], 0
    mov dword [rsp + SI_LOCAL_INDEX], 0
.smp_init_scan:
    mov eax, [rsp + SI_LOCAL_INDEX]
    cmp eax, [r12 + MADT_INFO.processor_count]
    jae .smp_init_scan_done
    shl rax, 4
    lea rbx, [r12 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rbx + 8]
    test eax, ~3
    jnz .smp_init_state
    test eax, 3
    jz .smp_init_scan_next
    mov eax, [rsp + SI_LOCAL_COUNT]
    cmp eax, [rsp + SI_LOCAL_CAP]
    jae .smp_init_capacity
    mov r8d, [rbx + 4]
    cmp r8d, 0xFFFFFFFF
    je .smp_init_state
    mov eax, [rbx + 12]
    cmp eax, 0
    je .smp_init_type_ok
    cmp eax, 9
    jne .smp_init_state
.smp_init_type_ok:
    ; Check this ID against every included earlier record.
    mov dword [rsp + SI_LOCAL_SLOT], 0
.smp_init_duplicate_scan:
    mov eax, [rsp + SI_LOCAL_SLOT]
    cmp eax, [rsp + SI_LOCAL_INDEX]
    jae .smp_init_unique
    shl rax, 4
    lea rdx, [r12 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rdx + 8]
    test eax, 3
    jz .smp_init_duplicate_next
    cmp [rdx + 4], r8d
    je .smp_init_duplicate
.smp_init_duplicate_next:
    inc dword [rsp + SI_LOCAL_SLOT]
    jmp .smp_init_duplicate_scan
.smp_init_unique:
    inc dword [rsp + SI_LOCAL_COUNT]
    cmp r8d, [rsp + SI_LOCAL_BSP_ID]
    jne .smp_init_scan_next
    inc dword [rsp + SI_LOCAL_MATCHES]
.smp_init_scan_next:
    inc dword [rsp + SI_LOCAL_INDEX]
    jmp .smp_init_scan
.smp_init_scan_done:
    cmp dword [rsp + SI_LOCAL_MATCHES], 1
    jne .smp_init_state
    mov eax, [rsp + SI_LOCAL_COUNT]
    test eax, eax
    jz .smp_init_state

    mov dword [rel paging_smp_init_failure_stage], 7
    ; Acquire the shared lock and revalidate the root inventory before publish.
    pushfq
    pop rax
    test rax, 0x200
    jnz .smp_init_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .smp_init_locked
    mov qword [rsp + SI_LOCAL_LOCK], 1
    mov dword [rel paging_smp_init_failure_stage], 8
    mov rdi, r15
    call paging_root_set_validate_locked
    test eax, eax
    jz .smp_init_state_locked
    mov dword [rel paging_smp_init_failure_stage], 9
    ; Recheck the generation against the preflight snapshot.
    mov rax, [r15 + PAGING_ROOT_SET_INFO.generation]
    cmp rax, [rsp + SI_LOCAL_ROOT_GEN]
    jne .smp_init_state_locked

    mov dword [rel paging_smp_init_failure_stage], 10
    ; Clear caller CPU slots only after the full inventory and root preflight.
    mov rdi, r14
    mov rcx, [rsp + SI_LOCAL_CAP]
    imul rcx, PAGING_SMP_CPU_size / 8
    xor eax, eax
    cld
    rep stosq
    mov qword [rsp + SI_LOCAL_SLOT], 0
    mov dword [rsp + SI_LOCAL_INDEX], 0
.smp_init_copy:
    mov eax, [rsp + SI_LOCAL_INDEX]
    cmp eax, [r12 + MADT_INFO.processor_count]
    jae .smp_init_copy_done
    shl rax, 4
    lea rbx, [r12 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rbx + 8]
    test eax, 3
    jz .smp_init_copy_next
    mov eax, [rsp + SI_LOCAL_SLOT]
    imul rax, PAGING_SMP_CPU_size
    lea rdi, [r14 + rax]
    mov eax, [rbx + 4]
    mov [rdi + PAGING_SMP_CPU.apic_id], eax
    mov dword [rdi + PAGING_SMP_CPU.flags], (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT)
    cmp eax, [rsp + SI_LOCAL_BSP_ID]
    jne .smp_init_copy_next_slot
    or dword [rdi + PAGING_SMP_CPU.flags], (PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE)
    mov rax, [rsp + SI_LOCAL_ROOT_PA]
    mov [rdi + PAGING_SMP_CPU.active_root_physical], rax
    mov rax, [rsp + SI_LOCAL_ROOT_GEN]
    mov [rdi + PAGING_SMP_CPU.active_root_generation], rax
    mov rdx, [r15 + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rdx, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov eax, [rdx + PAGING_INFO.virtual_address_bits]
    mov [rdi + PAGING_SMP_CPU.virtual_address_bits], eax
    mov eax, [rdx + PAGING_INFO.level_count]
    mov [rdi + PAGING_SMP_CPU.level_count], eax
    mov eax, [rdx + PAGING_INFO.flags]
    mov [rdi + PAGING_SMP_CPU.paging_flags], eax
.smp_init_copy_next_slot:
    inc qword [rsp + SI_LOCAL_SLOT]
.smp_init_copy_next:
    inc dword [rsp + SI_LOCAL_INDEX]
    jmp .smp_init_copy
.smp_init_copy_done:
    ; Publish a fully initialized single-BSP online set.
    mov rdi, r13
    xor eax, eax
    mov ecx, PAGING_SMP_INFO_size / 8
    cld
    rep stosq
    mov dword [r13 + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    mov eax, [rsp + SI_LOCAL_SLOT]
    mov [r13 + PAGING_SMP_INFO.cpu_count], eax
    mov eax, [rsp + SI_LOCAL_CAP]
    mov [r13 + PAGING_SMP_INFO.capacity], eax
    mov dword [r13 + PAGING_SMP_INFO.online_count], 1
    mov [r13 + PAGING_SMP_INFO.cpus_pointer], r14
    mov [r13 + PAGING_SMP_INFO.root_set], r15
    mov qword [r13 + PAGING_SMP_INFO.generation], 1
    mov qword [r13 + PAGING_SMP_INFO.next_shootdown_generation], 0
    mov qword [rel paging_smp_global_info_pointer], r13
    call paging_global_lock_release
    mov qword [rsp + SI_LOCAL_LOCK], 0
    mov dword [rel paging_smp_init_failure_stage], 0
    mov dword [rel paging_smp_init_failure_status], 0
    mov eax, PAGING_SMP_STATUS_OK
    jmp .smp_init_return

.smp_init_duplicate:
    mov eax, PAGING_SMP_STATUS_DUPLICATE
    jmp .smp_init_fail
.smp_init_capacity:
    mov eax, PAGING_SMP_STATUS_CAPACITY
    jmp .smp_init_fail
.smp_init_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    jmp .smp_init_fail
.smp_init_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .smp_init_fail
.smp_init_state_locked:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .smp_init_fail
.smp_init_locked:
    mov eax, PAGING_SMP_STATUS_BUSY
.smp_init_fail:
    mov [rel paging_smp_init_failure_status], eax
    cmp qword [rsp + SI_LOCAL_LOCK], 0
    je .smp_init_return
    call paging_global_lock_release
    mov qword [rsp + SI_LOCAL_LOCK], 0
.smp_init_return:
    add rsp, SI_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.smp_init_invalid_nostack:
    mov dword [rel paging_smp_init_failure_stage], 0
    mov dword [rel paging_smp_init_failure_status], PAGING_SMP_STATUS_INVALID
    mov eax, PAGING_SMP_STATUS_INVALID
    ret

; Install the architecture IPI sender once the local APIC and vector are ready.
; RDI=info, RSI=callback, RDX=cookie. This is write-once and requires exactly
; one online CPU (the BSP); the callback cannot be replaced after AP admission.
paging_smp_set_ipi_sender:
    mov dword [rel paging_smp_ipi_last_error], 101
    test rdi, rdi
    jz .sender_invalid
    test rsi, rsi
    jz .sender_invalid
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov [rsp], rdx
    mov dword [rel paging_smp_ipi_last_error], 102
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .sender_state
    pushfq
    pop rax
    test rax, 0x200
    jnz .sender_busy
    mov dword [rel paging_smp_ipi_last_error], 103
    call paging_global_lock_is_owned
    test eax, eax
    jz .sender_busy
    mov dword [rel paging_smp_ipi_last_error], 104
    cmp dword [rbx + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .sender_state
    cmp dword [rbx + PAGING_SMP_INFO.online_count], 1
    jne .sender_state
    mov dword [rel paging_smp_ipi_last_error], 105
    cmp qword [rbx + PAGING_SMP_INFO.send_ipi], 0
    jne .sender_state
    cmp qword [rbx + PAGING_SMP_INFO.send_cookie], 0
    jne .sender_state
    mov dword [rel paging_smp_ipi_last_error], 106
    call paging_smp_current_apic_id
    mov rdi, rbx
    mov esi, eax
    call paging_smp_find_cpu
    test rax, rax
    jz .sender_state
    mov dword [rel paging_smp_ipi_last_error], 107
    mov edx, [rax + PAGING_SMP_CPU.flags]
    and edx, (PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE)
    cmp edx, (PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE)
    jne .sender_state
    mov dword [rel paging_smp_ipi_last_error], 108
    test dword [rbx + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_HAS_IPI | PAGING_SMP_FLAG_SHOOTDOWN_PENDING)
    jnz .sender_state
    mov dword [rel paging_smp_ipi_last_error], 109
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .sender_state
    cmp qword [rbx + PAGING_SMP_INFO.generation], -1
    je .sender_generation
.sender_publish:
    mov dword [rel paging_smp_ipi_last_error], 110
    mov [rbx + PAGING_SMP_INFO.send_ipi], r12
    mov rax, [rsp]
    mov [rbx + PAGING_SMP_INFO.send_cookie], rax
    or dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_HAS_IPI
    inc qword [rbx + PAGING_SMP_INFO.generation]
    xor eax, eax
    jmp .sender_done
.sender_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .sender_done
.sender_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .sender_done
.sender_state:
    mov eax, PAGING_SMP_STATUS_STATE
.sender_done:
    add rsp, 8
    pop r12
    pop rbx
    ret
.sender_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    ret

; CPU online is deliberately gated on installed IPI transport. AP startup must
; not publish ONLINE until its IPI vector can service shootdown requests.
paging_smp_cpu_online:
    test rdi, rdi
    jz .online_invalid
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov rbx, rdi
    mov ebp, esi
    mov r12, rdx
    mov r13, rcx
    pushfq
    pop rax
    test rax, 0x200
    jnz .online_busy
    call paging_smp_current_apic_id
    cmp eax, ebp
    jne .online_owner
    mov rax, cr3
    and rax, -4096
    cmp rax, r12
    jne .online_root
    call paging_global_lock_try_acquire
    test eax, eax
    jz .online_busy
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .online_state_locked
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .online_state_locked
    cmp dword [rbx + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY | PAGING_SMP_FLAG_HAS_IPI)
    jne .online_state_locked
    cmp qword [rbx + PAGING_SMP_INFO.send_ipi], 0
    je .online_state_locked
    test dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_SHOOTDOWN_PENDING
    jnz .online_state_locked
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call paging_smp_find_root_info_locked
    test rax, rax
    jz .online_root
    mov r14, rax
    mov rdi, rbx
    mov esi, ebp
    call paging_smp_find_cpu
    test rax, rax
    jz .online_missing
    mov rdx, [rax + PAGING_SMP_CPU.flags]
    test edx, PAGING_SMP_CPU_FLAG_PRESENT
    jz .online_state_locked
    test edx, PAGING_SMP_CPU_FLAG_ONLINE
    jnz .online_state_locked
    test edx, PAGING_SMP_CPU_FLAG_BSP
    jnz .online_state_locked
    cmp qword [rbx + PAGING_SMP_INFO.generation], -1
    je .online_generation
    mov [rax + PAGING_SMP_CPU.active_root_physical], r12
    mov [rax + PAGING_SMP_CPU.active_root_generation], r13
    mov edx, [r14 + PAGING_INFO.virtual_address_bits]
    mov [rax + PAGING_SMP_CPU.virtual_address_bits], edx
    mov edx, [r14 + PAGING_INFO.level_count]
    mov [rax + PAGING_SMP_CPU.level_count], edx
    mov edx, [r14 + PAGING_INFO.flags]
    mov [rax + PAGING_SMP_CPU.paging_flags], edx
    mov qword [rax + PAGING_SMP_CPU.request_generation], 0
    mov qword [rax + PAGING_SMP_CPU.acknowledge_generation], 0
    or dword [rax + PAGING_SMP_CPU.flags], PAGING_SMP_CPU_FLAG_ONLINE
    inc dword [rbx + PAGING_SMP_INFO.online_count]
    inc qword [rbx + PAGING_SMP_INFO.generation]
    mov eax, PAGING_SMP_STATUS_OK
    jmp .online_release
.online_state_locked:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .online_release
.online_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .online_release
.online_root:
    mov eax, PAGING_SMP_STATUS_ROOT
    jmp .online_release
.online_missing:
    mov eax, PAGING_SMP_STATUS_NOT_FOUND
.online_release:
    call paging_global_lock_release
    jmp .online_done
.online_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .online_done
.online_owner:
    mov eax, PAGING_SMP_STATUS_OWNER
.online_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.online_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    ret

; Change one online CPU's root membership as part of a future serialized CR3
; switch. This routine does not execute MOV CR3. RDI=info, RSI=APIC ID,
; RDX=new root PA, RCX=root-set generation.
; One-time BSP handoff immediately after the kernel root becomes live.
; Unlike ordinary root changes, the CPU record still names the now-inactive
; firmware root, so the general reclamation gate cannot be used recursively.
; This narrow path requires a single online BSP, no installed transport, an
; empty mailbox, the owned mutation lock, and a live CR3 matching a registered
; active kernel-covered root.
; RDI=PAGING_SMP_INFO*, ESI=BSP APIC ID, RDX=live root physical, RCX=root generation.
paging_smp_bsp_root_handoff:
    test rdi, rdi
    jz .bsp_handoff_invalid_nostack
    test rdi, 7
    jnz .bsp_handoff_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov rbx, rdi
    mov ebp, esi
    mov r12, rdx
    mov r13, rcx
    pushfq
    pop rax
    test rax, 0x200
    jnz .bsp_handoff_busy
    call paging_smp_current_apic_id
    cmp eax, ebp
    jne .bsp_handoff_owner
    mov rax, cr3
    and rax, -4096
    cmp rax, r12
    jne .bsp_handoff_root
    call paging_global_lock_is_owned
    test eax, eax
    jz .bsp_handoff_busy
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .bsp_handoff_state
    cmp dword [rbx + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .bsp_handoff_state
    cmp dword [rbx + PAGING_SMP_INFO.online_count], 1
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.send_ipi], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.send_cookie], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_generation], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_root_physical], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_root_generation], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_virtual_address], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_target_mask], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.pending_ack_mask], 0
    jne .bsp_handoff_state
    cmp dword [rbx + PAGING_SMP_INFO.pending_scope], 0
    jne .bsp_handoff_state
    cmp dword [rbx + PAGING_SMP_INFO.pending_count], 0
    jne .bsp_handoff_state
    cmp qword [rbx + PAGING_SMP_INFO.generation], -1
    je .bsp_handoff_generation

    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call paging_smp_find_root_info_locked
    test rax, rax
    jz .bsp_handoff_root
    mov r14, rax
    mov rdi, rbx
    mov esi, ebp
    call paging_smp_find_cpu
    test rax, rax
    jz .bsp_handoff_missing
    cmp dword [rax + PAGING_SMP_CPU.flags], (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_BSP | PAGING_SMP_CPU_FLAG_ONLINE)
    jne .bsp_handoff_state
    cmp dword [rax + PAGING_SMP_CPU.reserved], 0
    jne .bsp_handoff_state
    mov [rax + PAGING_SMP_CPU.active_root_physical], r12
    mov [rax + PAGING_SMP_CPU.active_root_generation], r13
    mov edx, [r14 + PAGING_INFO.virtual_address_bits]
    mov [rax + PAGING_SMP_CPU.virtual_address_bits], edx
    mov edx, [r14 + PAGING_INFO.level_count]
    mov [rax + PAGING_SMP_CPU.level_count], edx
    mov edx, [r14 + PAGING_INFO.flags]
    mov [rax + PAGING_SMP_CPU.paging_flags], edx
    inc qword [rbx + PAGING_SMP_INFO.generation]
    xor eax, eax
    jmp .bsp_handoff_done
.bsp_handoff_root:
    mov eax, PAGING_SMP_STATUS_ROOT
    jmp .bsp_handoff_done
.bsp_handoff_missing:
    mov eax, PAGING_SMP_STATUS_NOT_FOUND
    jmp .bsp_handoff_done
.bsp_handoff_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .bsp_handoff_done
.bsp_handoff_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .bsp_handoff_done
.bsp_handoff_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .bsp_handoff_done
.bsp_handoff_owner:
    mov eax, PAGING_SMP_STATUS_OWNER
.bsp_handoff_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.bsp_handoff_invalid_nostack:
    mov eax, PAGING_SMP_STATUS_INVALID
    ret

paging_smp_cpu_set_root:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    mov rbx, rdi
    mov ebp, esi
    mov r12, rdx
    mov r13, rcx
    pushfq
    pop rax
    test rax, 0x200
    jnz .setroot_busy
    call paging_smp_current_apic_id
    cmp eax, ebp
    jne .setroot_owner
    mov rax, cr3
    and rax, -4096
    cmp rax, r12
    jne .setroot_root
    call paging_global_lock_is_owned
    test eax, eax
    jz .setroot_busy
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .setroot_state
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .setroot_state
    cmp dword [rbx + PAGING_SMP_INFO.flags], (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY | PAGING_SMP_FLAG_HAS_IPI)
    jne .setroot_state
    cmp qword [rbx + PAGING_SMP_INFO.send_ipi], 0
    je .setroot_state
    test dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_SHOOTDOWN_PENDING
    jnz .setroot_state
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call paging_smp_find_root_info_locked
    test rax, rax
    jz .setroot_root
    mov r14, rax
    mov rdi, rbx
    mov esi, ebp
    call paging_smp_find_cpu
    test rax, rax
    jz .setroot_missing
    test dword [rax + PAGING_SMP_CPU.flags], PAGING_SMP_CPU_FLAG_ONLINE
    jz .setroot_state
    cmp qword [rbx + PAGING_SMP_INFO.generation], -1
    je .setroot_generation
    mov [rax + PAGING_SMP_CPU.active_root_physical], r12
    mov [rax + PAGING_SMP_CPU.active_root_generation], r13
    mov edx, [r14 + PAGING_INFO.virtual_address_bits]
    mov [rax + PAGING_SMP_CPU.virtual_address_bits], edx
    mov edx, [r14 + PAGING_INFO.level_count]
    mov [rax + PAGING_SMP_CPU.level_count], edx
    mov edx, [r14 + PAGING_INFO.flags]
    mov [rax + PAGING_SMP_CPU.paging_flags], edx
    inc qword [rbx + PAGING_SMP_INFO.generation]
    xor eax, eax
    jmp .setroot_done
.setroot_root:
    mov eax, PAGING_SMP_STATUS_ROOT
    jmp .setroot_done
.setroot_missing:
    mov eax, PAGING_SMP_STATUS_NOT_FOUND
    jmp .setroot_done
.setroot_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .setroot_done
.setroot_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .setroot_done
.setroot_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .setroot_done
.setroot_owner:
    mov eax, PAGING_SMP_STATUS_OWNER
.setroot_done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Offline only a non-BSP CPU that has no request in flight. The caller promises
; it has stopped scheduling work on the CPU. RDI=info, RSI=APIC ID.
paging_smp_cpu_offline:
    push rbx
    push rbp
    push r12
    mov rbx, rdi
    mov ebp, esi
    pushfq
    pop rax
    test rax, 0x200
    jnz .offline_busy
    call paging_smp_current_apic_id
    cmp eax, ebp
    jne .offline_owner
    call paging_global_lock_try_acquire
    test eax, eax
    jz .offline_busy
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .offline_state
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .offline_state
    mov eax, [rbx + PAGING_SMP_INFO.flags]
    and eax, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    cmp eax, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .offline_state
    test dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_SHOOTDOWN_PENDING
    jnz .offline_pending
    mov rdi, rbx
    mov esi, ebp
    call paging_smp_find_cpu
    test rax, rax
    jz .offline_missing
    mov r12, rax
    mov eax, [r12 + PAGING_SMP_CPU.flags]
    test eax, PAGING_SMP_CPU_FLAG_BSP
    jnz .offline_state
    test eax, PAGING_SMP_CPU_FLAG_ONLINE
    jz .offline_state
    ; An online CPU may only leave membership after moving to the permanent
    ; firmware root (descriptor zero). This prevents clearing the last record
    ; of a root that the processor is still executing.
    mov rax, [rbx + PAGING_SMP_INFO.root_set]
    mov rax, [rax + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rax, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov rax, [rax + PAGING_INFO.root_physical]
    cmp [r12 + PAGING_SMP_CPU.active_root_physical], rax
    jne .offline_state
    mov rdx, cr3
    and rdx, -4096
    cmp rdx, rax
    jne .offline_state
    mov rax, [r12 + PAGING_SMP_CPU.request_generation]
    cmp rax, [r12 + PAGING_SMP_CPU.acknowledge_generation]
    jne .offline_pending
    cmp qword [rbx + PAGING_SMP_INFO.generation], -1
    je .offline_generation
    and dword [r12 + PAGING_SMP_CPU.flags], ~PAGING_SMP_CPU_FLAG_ONLINE
    mov qword [r12 + PAGING_SMP_CPU.active_root_physical], 0
    mov qword [r12 + PAGING_SMP_CPU.active_root_generation], 0
    mov dword [r12 + PAGING_SMP_CPU.virtual_address_bits], 0
    mov dword [r12 + PAGING_SMP_CPU.level_count], 0
    mov dword [r12 + PAGING_SMP_CPU.paging_flags], 0
    dec dword [rbx + PAGING_SMP_INFO.online_count]
    inc qword [rbx + PAGING_SMP_INFO.generation]
    xor eax, eax
    jmp .offline_release
.offline_pending:
    mov eax, PAGING_SMP_STATUS_PENDING
    jmp .offline_release
.offline_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .offline_release
.offline_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .offline_release
.offline_missing:
    mov eax, PAGING_SMP_STATUS_NOT_FOUND
.offline_release:
    call paging_global_lock_release
    jmp .offline_done
.offline_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .offline_done
.offline_owner:
    mov eax, PAGING_SMP_STATUS_OWNER
.offline_done:
    pop r12
    pop rbp
    pop rbx
    ret

; Invalidate translations on the current CPU. RDI=scope, RSI=VA.
paging_smp_invalidate_local:
    cmp edi, PAGING_SMP_SCOPE_PAGE
    je .invalidate_page
    cmp edi, PAGING_SMP_SCOPE_ROOT
    je .invalidate_root
    cmp edi, PAGING_SMP_SCOPE_GLOBAL
    je .invalidate_global
    mov eax, PAGING_SMP_STATUS_INVALID
    ret
.invalidate_page:
    invlpg [rsi]
    mfence
    xor eax, eax
    ret
.invalidate_root:
    mov rax, cr3
    btr rax, 63                   ; force a flush even if CR3.NOFLUSH was set
    mov cr3, rax                  ; reload current PCID/root context
    mfence
    xor eax, eax
    ret
.invalidate_global:
    ; With PCID disabled there is only one non-global context: toggle PGE to
    ; invalidate global translations, then reload CR3 for the non-global set.
    ; With PCID enabled, a CR3 reload cannot invalidate other PCID contexts;
    ; require INVPCID type 2 rather than silently providing a partial flush.
    push rbx
    mov rax, cr4
    test rax, (1 << 17)          ; CR4.PCIDE
    jnz .invalidate_global_pcid
    mov rbx, rax
    test rax, (1 << 7)           ; CR4.PGE
    jz .invalidate_global_reload
    and rax, ~(1 << 7)
    mov cr4, rax                 ; transition PGE 1 -> 0 invalidates globals
.invalidate_global_reload:
    mov rax, cr3
    btr rax, 63                  ; bit 63 is reserved when PCIDE=0, harmlessly clear it
    mov cr3, rax                 ; with PCID disabled, flush all non-global
    mov rax, rbx
    test rbx, (1 << 7)
    jz .invalidate_global_done
    mov cr4, rax                 ; restore original PGE state
.invalidate_global_done:
    mfence
    pop rbx
    xor eax, eax
    ret
.invalidate_global_pcid:
    ; CPUID.(EAX=7,ECX=0):EBX[10] advertises INVPCID. Type 2 invalidates
    ; every context, including global translations. Fail closed otherwise.
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .invalidate_global_unsupported
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, (1 << 10)
    jz .invalidate_global_unsupported
    sub rsp, 16
    mov qword [rsp], 0           ; descriptor ignored for type 2
    mov qword [rsp + 8], 0
    mov ecx, 2
    invpcid rcx, [rsp]
    add rsp, 16
    mfence
    pop rbx
    xor eax, eax
    ret
.invalidate_global_unsupported:
    pop rbx
    mov eax, PAGING_SMP_STATUS_UNSUPPORTED
    ret

; Initiate a bounded shootdown. The caller has changed PTE(s) under the
; owner-verified global lock; RDI=info, RSI=rootPA, RDX=root generation,
; RCX=VA, R8=scope, R9=spin budget. A timeout never clears the pending barrier.
%define SD_LOCAL_INFO       0
%define SD_LOCAL_ROOT       8
%define SD_LOCAL_ROOTGEN   16
%define SD_LOCAL_VA        24
%define SD_LOCAL_SCOPE     32
%define SD_LOCAL_BUDGET    36
%define SD_LOCAL_APIC      40
%define SD_LOCAL_GEN       48
%define SD_LOCAL_TARGETS   56
%define SD_LOCAL_INDEX     64
%define SD_LOCAL_CPU       72
%define SD_LOCAL_MASK      80
%define SD_LOCAL_SENTFAIL  88
%define SD_LOCAL_FRAME    104

paging_smp_tlb_shootdown:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, SD_LOCAL_FRAME
    mov [rsp + SD_LOCAL_INFO], rdi
    mov [rsp + SD_LOCAL_ROOT], rsi
    mov [rsp + SD_LOCAL_ROOTGEN], rdx
    mov [rsp + SD_LOCAL_VA], rcx
    mov [rsp + SD_LOCAL_SCOPE], r8d
    mov [rsp + SD_LOCAL_BUDGET], r9d
    mov qword [rsp + SD_LOCAL_SENTFAIL], 0

    pushfq
    pop rax
    test rax, 0x200
    jnz .shoot_busy
    call paging_global_lock_is_owned
    test eax, eax
    jz .shoot_busy
    mov rbx, [rsp + SD_LOCAL_INFO]
    test rbx, rbx
    jz .shoot_invalid
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .shoot_state
    mov eax, [rbx + PAGING_SMP_INFO.flags]
    mov edx, eax
    and edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    cmp edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .shoot_state
    test eax, (PAGING_SMP_FLAG_SHOOTDOWN_PENDING | PAGING_SMP_FLAG_POISONED)
    jnz .shoot_pending
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .shoot_state
    cmp dword [rbx + PAGING_SMP_INFO.online_count], 1
    jbe .shoot_transport_ready
    test dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_HAS_IPI
    jz .shoot_state
    cmp qword [rbx + PAGING_SMP_INFO.send_ipi], 0
    je .shoot_state
.shoot_transport_ready:
    mov rax, [rsp + SD_LOCAL_ROOT]
    test rax, rax
    jz .shoot_invalid
    test rax, 0xFFF
    jnz .shoot_invalid
    cmp qword [rsp + SD_LOCAL_ROOTGEN], 0
    je .shoot_invalid
    mov eax, [rsp + SD_LOCAL_SCOPE]
    cmp eax, PAGING_SMP_SCOPE_PAGE
    jb .shoot_invalid
    cmp eax, PAGING_SMP_SCOPE_GLOBAL
    ja .shoot_invalid
    mov eax, [rsp + SD_LOCAL_BUDGET]
    test eax, eax
    jz .shoot_invalid
    cmp eax, 10000000
    ja .shoot_invalid
    mov rdi, rbx
    mov rsi, [rsp + SD_LOCAL_ROOT]
    mov rdx, [rsp + SD_LOCAL_ROOTGEN]
    call paging_smp_find_root_info_locked
    test rax, rax
    jz .shoot_root
    mov r12, rax
    mov eax, [rsp + SD_LOCAL_SCOPE]
    cmp eax, PAGING_SMP_SCOPE_PAGE
    jne .shoot_scope_not_page
    mov rdi, [rsp + SD_LOCAL_VA]
    mov esi, [r12 + PAGING_INFO.virtual_address_bits]
    call paging_smp_is_canonical
    test eax, eax
    jz .shoot_invalid
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_GLOBAL_PAGES
    jnz .shoot_invalid
    jmp .shoot_scope_valid
.shoot_scope_not_page:
    cmp dword [rsp + SD_LOCAL_SCOPE], PAGING_SMP_SCOPE_ROOT
    jne .shoot_scope_valid
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_GLOBAL_PAGES
    jnz .shoot_invalid
.shoot_scope_valid:
    call paging_smp_current_apic_id
    mov [rsp + SD_LOCAL_APIC], eax
    mov rax, [rbx + PAGING_SMP_INFO.next_shootdown_generation]
    cmp rax, -1
    je .shoot_generation
    inc rax
    test rax, rax
    jz .shoot_generation
    mov [rsp + SD_LOCAL_GEN], rax
    mov [rbx + PAGING_SMP_INFO.next_shootdown_generation], rax
    mov [rbx + PAGING_SMP_INFO.pending_generation], rax
    mov rdx, [rsp + SD_LOCAL_ROOT]
    mov [rbx + PAGING_SMP_INFO.pending_root_physical], rdx
    mov rdx, [rsp + SD_LOCAL_ROOTGEN]
    mov [rbx + PAGING_SMP_INFO.pending_root_generation], rdx
    mov rdx, [rsp + SD_LOCAL_VA]
    mov [rbx + PAGING_SMP_INFO.pending_virtual_address], rdx
    mov eax, [rsp + SD_LOCAL_SCOPE]
    mov [rbx + PAGING_SMP_INFO.pending_scope], eax
    mov qword [rbx + PAGING_SMP_INFO.pending_target_mask], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_ack_mask], 0
    mov dword [rbx + PAGING_SMP_INFO.pending_count], 0
    or dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_SHOOTDOWN_PENDING

    ; Publish one immutable request in every online CPU that advertises this
    ; exact root/generation. Offline CPUs cannot execute on the target root.
    mov r12, [rbx + PAGING_SMP_INFO.cpus_pointer]
    mov r13d, [rbx + PAGING_SMP_INFO.cpu_count]
    xor r14d, r14d
.shoot_publish_loop:
    cmp r14d, r13d
    jae .shoot_publish_done
    mov rax, r14
    imul rax, PAGING_SMP_CPU_size
    lea r15, [r12 + rax]
    mov eax, [r15 + PAGING_SMP_CPU.flags]
    test eax, PAGING_SMP_CPU_FLAG_ONLINE
    jz .shoot_publish_next
    cmp dword [rsp + SD_LOCAL_SCOPE], PAGING_SMP_SCOPE_GLOBAL
    je .shoot_publish_root_match
    mov rax, [rsp + SD_LOCAL_ROOT]
    cmp [r15 + PAGING_SMP_CPU.active_root_physical], rax
    jne .shoot_publish_next
.shoot_publish_root_match:
    bts qword [rbx + PAGING_SMP_INFO.pending_target_mask], r14
    inc dword [rbx + PAGING_SMP_INFO.pending_count]
    mov rax, [rsp + SD_LOCAL_GEN]
    mov [r15 + PAGING_SMP_CPU.request_generation], rax
    mov rax, [rsp + SD_LOCAL_ROOT]
    mov [r15 + PAGING_SMP_CPU.request_root_physical], rax
    mov rax, [rsp + SD_LOCAL_ROOTGEN]
    mov [r15 + PAGING_SMP_CPU.request_root_generation], rax
    mov rax, [rsp + SD_LOCAL_VA]
    mov [r15 + PAGING_SMP_CPU.request_virtual_address], rax
    mov eax, [rsp + SD_LOCAL_SCOPE]
    mov [r15 + PAGING_SMP_CPU.request_scope], eax
    mov dword [r15 + PAGING_SMP_CPU.last_error], 0
    mov eax, [r15 + PAGING_SMP_CPU.apic_id]
    cmp eax, [rsp + SD_LOCAL_APIC]
    jne .shoot_publish_next
    ; The initiating CPU services its own mailbox synchronously.
    mov rdi, r15
    call paging_smp_handle_tlb_ipi
    test eax, eax
    jnz .shoot_local_fail
.shoot_publish_next:
    inc r14d
    jmp .shoot_publish_loop
.shoot_local_fail:
    mov qword [rsp + SD_LOCAL_SENTFAIL], 1
    jmp .shoot_publish_next
.shoot_publish_done:
    mfence                         ; publish every target mailbox before dispatch
    cmp qword [rbx + PAGING_SMP_INFO.pending_target_mask], 0
    je .shoot_complete
    ; Queue IPI requests for every remote target. A failed send leaves the
    ; mailbox pending and therefore blocks mapping edits and physical release.
    mov rax, [rbx + PAGING_SMP_INFO.send_ipi]
    mov [rsp + SD_LOCAL_CPU], rax
    mov qword [rsp + SD_LOCAL_INDEX], 0
.shoot_send_loop:
    mov ecx, [rsp + SD_LOCAL_INDEX]
    cmp ecx, r13d
    jae .shoot_wait
    bt qword [rbx + PAGING_SMP_INFO.pending_target_mask], rcx
    jnc .shoot_send_next
    mov rax, rcx
    imul rax, PAGING_SMP_CPU_size
    lea rdx, [r12 + rax]
    mov eax, [rdx + PAGING_SMP_CPU.apic_id]
    cmp eax, [rsp + SD_LOCAL_APIC]
    je .shoot_send_next
    cmp qword [rsp + SD_LOCAL_CPU], 0
    je .shoot_send_fail
    mov r11, rdx                 ; preserve the destination CPU descriptor
    mov rdi, rax
    mov esi, PAGING_SMP_VECTOR_TLB
    mov rdx, [rsp + SD_LOCAL_GEN]
    mov rcx, r11
    mov r8, [rbx + PAGING_SMP_INFO.send_cookie]
    call qword [rsp + SD_LOCAL_CPU]
    cmp eax, 1
    jne .shoot_send_fail
    jmp .shoot_send_next
.shoot_send_fail:
    mov qword [rsp + SD_LOCAL_SENTFAIL], 1
.shoot_send_next:
    inc dword [rsp + SD_LOCAL_INDEX]
    jmp .shoot_send_loop

.shoot_wait:
    mov r15d, [rsp + SD_LOCAL_BUDGET]
.shoot_wait_loop:
    mov rax, [rbx + PAGING_SMP_INFO.pending_target_mask]
    mov [rsp + SD_LOCAL_TARGETS], rax
    mov rax, [rbx + PAGING_SMP_INFO.pending_ack_mask]
    mov [rsp + SD_LOCAL_MASK], rax
    xor r14d, r14d
.shoot_ack_scan:
    cmp r14d, r13d
    jae .shoot_ack_scan_done
    bt qword [rsp + SD_LOCAL_TARGETS], r14
    jnc .shoot_ack_next
    bt qword [rsp + SD_LOCAL_MASK], r14
    jc .shoot_ack_next
    mov rax, r14
    imul rax, PAGING_SMP_CPU_size
    lea rdx, [r12 + rax]
    mov rax, [rsp + SD_LOCAL_GEN]
    cmp [rdx + PAGING_SMP_CPU.request_generation], rax
    jne .shoot_ack_next
    cmp [rdx + PAGING_SMP_CPU.acknowledge_generation], rax
    jne .shoot_ack_next
    bts qword [rbx + PAGING_SMP_INFO.pending_ack_mask], r14
.shoot_ack_next:
    inc r14d
    jmp .shoot_ack_scan
.shoot_ack_scan_done:
    mov rax, [rbx + PAGING_SMP_INFO.pending_ack_mask]
    cmp rax, [rbx + PAGING_SMP_INFO.pending_target_mask]
    je .shoot_complete
    dec r15d
    jnz .shoot_wait_loop
    mov eax, PAGING_SMP_STATUS_TIMEOUT
    cmp qword [rsp + SD_LOCAL_SENTFAIL], 0
    je .shoot_return
    mov eax, PAGING_SMP_STATUS_TRANSPORT
    jmp .shoot_return

.shoot_complete:
    lock btr dword [rbx + PAGING_SMP_INFO.flags], 2 ; preserve concurrent IPI poison publication
    mov qword [rbx + PAGING_SMP_INFO.pending_generation], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_root_physical], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_root_generation], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_virtual_address], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_target_mask], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_ack_mask], 0
    mov dword [rbx + PAGING_SMP_INFO.pending_scope], 0
    mov dword [rbx + PAGING_SMP_INFO.pending_count], 0
    mov eax, PAGING_SMP_STATUS_OK
    jmp .shoot_return
.shoot_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    jmp .shoot_return
.shoot_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .shoot_return
.shoot_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .shoot_return
.shoot_pending:
    mov eax, PAGING_SMP_STATUS_PENDING
    jmp .shoot_return
.shoot_root:
    mov eax, PAGING_SMP_STATUS_ROOT
    jmp .shoot_return
.shoot_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
.shoot_return:
    add rsp, SD_LOCAL_FRAME
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Poll/retry a pending shootdown after an earlier send/ack timeout.
; RDI=info, RSI=exact generation, RDX=bounded spin budget. Caller owns lock.
paging_smp_tlb_shootdown_poll:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov [rsp + 0], rsi
    mov [rsp + 8], edx
    pushfq
    pop rax
    test rax, 0x200
    jnz .poll_busy
    call paging_global_lock_is_owned
    test eax, eax
    jz .poll_busy
    test rbx, rbx
    jz .poll_invalid
    test rbx, 7
    jnz .poll_invalid
    cmp [rel paging_smp_global_info_pointer], rbx
    jne .poll_state
    mov eax, [rbx + PAGING_SMP_INFO.flags]
    mov edx, eax
    and edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY | PAGING_SMP_FLAG_SHOOTDOWN_PENDING)
    cmp edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY | PAGING_SMP_FLAG_SHOOTDOWN_PENDING)
    jne .poll_state
    test eax, PAGING_SMP_FLAG_POISONED
    jnz .poll_state
    cmp [rbx + PAGING_SMP_INFO.pending_generation], rsi
    jne .poll_generation
    test rsi, rsi
    jz .poll_generation
    mov rax, [rbx + PAGING_SMP_INFO.cpus_pointer]
    test rax, rax
    jz .poll_state
    test rax, 63
    jnz .poll_state
    mov eax, [rbx + PAGING_SMP_INFO.cpu_count]
    test eax, eax
    jz .poll_state
    cmp eax, PAGING_SMP_MAX_CPUS
    ja .poll_state
    mov edx, [rbx + PAGING_SMP_INFO.capacity]
    cmp edx, PAGING_SMP_MAX_CPUS
    ja .poll_state
    cmp eax, edx
    ja .poll_state
    mov rax, [rbx + PAGING_SMP_INFO.pending_target_mask]
    test rax, rax
    jz .poll_state
    mov rdx, [rbx + PAGING_SMP_INFO.pending_ack_mask]
    mov rcx, rax
    not rcx
    test rdx, rcx
    jnz .poll_state
    cmp dword [rsp + 8], 0
    je .poll_invalid
    cmp dword [rsp + 8], 10000000
    ja .poll_invalid
    test dword [rbx + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_HAS_IPI
    jz .poll_transport
    mov rax, [rbx + PAGING_SMP_INFO.send_ipi]
    test rax, rax
    jz .poll_transport
    mov [rsp + 16], rax
    mov rax, [rbx + PAGING_SMP_INFO.cpus_pointer]
    mov [rsp + 24], rax
    mov eax, [rbx + PAGING_SMP_INFO.cpu_count]
    mov [rsp + 32], eax
    call paging_smp_current_apic_id
    mov r14d, eax
    ; Collect acknowledgements that arrived after the initiating wait timed
    ; out. The IPI handler publishes ack_generation; the polling CPU owns the
    ; global lock and is solely responsible for folding those into ack_mask.
    mfence
    call .poll_collect_acks
    xor r15d, r15d
.poll_send_loop:
    cmp r15d, [rsp + 32]
    jae .poll_wait_start
    bt qword [rbx + PAGING_SMP_INFO.pending_target_mask], r15
    jnc .poll_send_next
    bt qword [rbx + PAGING_SMP_INFO.pending_ack_mask], r15
    jc .poll_send_next
    mov rax, r15
    imul rax, PAGING_SMP_CPU_size
    mov r12, [rsp + 24]
    lea r13, [r12 + rax]
    mov eax, [r13 + PAGING_SMP_CPU.apic_id]
    cmp eax, r14d
    je .poll_send_next
    mov rdi, rax
    mov esi, PAGING_SMP_VECTOR_TLB
    mov rdx, [rsp + 0]
    mov rcx, r13
    mov r8, [rbx + PAGING_SMP_INFO.send_cookie]
    call qword [rsp + 16]
    cmp eax, 1
    jne .poll_transport
.poll_send_next:
    inc r15d
    jmp .poll_send_loop
.poll_wait_start:
    mov r15d, [rsp + 8]
.poll_wait:
    mfence
    call .poll_collect_acks
    mov rax, [rbx + PAGING_SMP_INFO.pending_ack_mask]
    cmp rax, [rbx + PAGING_SMP_INFO.pending_target_mask]
    je .poll_complete
    dec r15d
    jnz .poll_wait
    mov eax, PAGING_SMP_STATUS_TIMEOUT
    jmp .poll_done
.poll_complete:
    lock btr dword [rbx + PAGING_SMP_INFO.flags], 2 ; preserve concurrent IPI poison publication
    mov qword [rbx + PAGING_SMP_INFO.pending_generation], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_root_physical], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_root_generation], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_virtual_address], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_target_mask], 0
    mov qword [rbx + PAGING_SMP_INFO.pending_ack_mask], 0
    mov dword [rbx + PAGING_SMP_INFO.pending_scope], 0
    mov dword [rbx + PAGING_SMP_INFO.pending_count], 0
    mov eax, PAGING_SMP_STATUS_OK
    jmp .poll_done
.poll_transport:
    mov eax, PAGING_SMP_STATUS_TRANSPORT
    jmp .poll_done
.poll_generation:
    mov eax, PAGING_SMP_STATUS_GENERATION
    jmp .poll_done
.poll_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    jmp .poll_done
.poll_state:
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .poll_done
.poll_busy:
    mov eax, PAGING_SMP_STATUS_BUSY
    jmp .poll_done
; Fold descriptor acknowledgements into the shared target mask. No nested
; calls; R10 is scratch and the caller's saved budget/current APIC remain intact.
.poll_collect_acks:
    mov rax, [rbx + PAGING_SMP_INFO.pending_target_mask]
    mov [rsp + 40], rax
    xor r10d, r10d
.poll_collect_loop:
    cmp r10d, [rsp + 32]
    jae .poll_collect_done
    bt qword [rsp + 40], r10
    jnc .poll_collect_next
    bt qword [rbx + PAGING_SMP_INFO.pending_ack_mask], r10
    jc .poll_collect_next
    mov rcx, r10
    imul rcx, PAGING_SMP_CPU_size
    mov rax, [rsp + 24]
    lea rdx, [rax + rcx]
    mov ecx, [rdx + PAGING_SMP_CPU.flags]
    and ecx, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    cmp ecx, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    jne .poll_collect_next
    mov rax, [rsp + 0]
    cmp [rdx + PAGING_SMP_CPU.request_generation], rax
    jne .poll_collect_next
    cmp [rdx + PAGING_SMP_CPU.acknowledge_generation], rax
    jne .poll_collect_next
    bts qword [rbx + PAGING_SMP_INFO.pending_ack_mask], r10
.poll_collect_next:
    inc r10d
    jmp .poll_collect_loop
.poll_collect_done:
    ret
.poll_done:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; IPI-side handler. RDI=the descriptor for the current CPU. No global lock is
; acquired, because the sender intentionally holds it while waiting for ACKs.
paging_smp_handle_tlb_ipi:
    test rdi, rdi
    jz .ipi_invalid
    test rdi, 63
    jnz .ipi_invalid
    push rbx
    push r12
    push r13
    mov rbx, rdi
    pushfq
    pop rax
    test rax, 0x200
    jnz .ipi_state
    mov eax, [rbx + PAGING_SMP_CPU.flags]
    mov edx, eax
    and eax, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    cmp eax, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    jne .ipi_state
    test edx, ~PAGING_SMP_CPU_FLAG_MASK
    jnz .ipi_state
    call paging_smp_current_apic_id
    cmp eax, [rbx + PAGING_SMP_CPU.apic_id]
    jne .ipi_wrong_cpu
    mov r13, [rel paging_smp_global_info_pointer]
    test r13, r13
    jz .ipi_state
    mov rdi, r13
    mov esi, [rbx + PAGING_SMP_CPU.apic_id]
    call paging_smp_find_cpu
    cmp rax, rbx                 ; reject a forged/stale descriptor pointer
    jne .ipi_owner
    mov eax, [r13 + PAGING_SMP_INFO.flags]
    test eax, PAGING_SMP_FLAG_SHOOTDOWN_PENDING
    jz .ipi_state
    test eax, PAGING_SMP_FLAG_POISONED
    jnz .ipi_state
    mov r12, [rbx + PAGING_SMP_CPU.request_generation]
    test r12, r12
    jz .ipi_state
    cmp r12, [rbx + PAGING_SMP_CPU.acknowledge_generation]
    je .ipi_state
    cmp r12, [r13 + PAGING_SMP_INFO.pending_generation]
    jne .ipi_state
    mov rax, [rbx + PAGING_SMP_CPU.request_root_physical]
    cmp rax, [r13 + PAGING_SMP_INFO.pending_root_physical]
    jne .ipi_root
    mov rax, [rbx + PAGING_SMP_CPU.request_root_generation]
    cmp rax, [r13 + PAGING_SMP_INFO.pending_root_generation]
    jne .ipi_root
    mov rax, [rbx + PAGING_SMP_CPU.request_virtual_address]
    cmp rax, [r13 + PAGING_SMP_INFO.pending_virtual_address]
    jne .ipi_state
    mov eax, [rbx + PAGING_SMP_CPU.request_scope]
    cmp eax, [r13 + PAGING_SMP_INFO.pending_scope]
    jne .ipi_state
    mov rdx, [r13 + PAGING_SMP_INFO.cpus_pointer]
    mov rcx, rbx
    sub rcx, rdx
    jc .ipi_owner
    test rcx, (PAGING_SMP_CPU_size - 1)
    jnz .ipi_owner
    shr rcx, 7
    cmp ecx, [r13 + PAGING_SMP_INFO.cpu_count]
    jae .ipi_owner
    bt qword [r13 + PAGING_SMP_INFO.pending_target_mask], rcx
    jnc .ipi_state
    ; The root-set epoch must remain unchanged for every scope, including a
    ; GLOBAL shootdown. Root inventory mutators are barred while this mailbox
    ; generation is pending, so a mismatch proves stale/corrupt coordination.
    mov rax, [r13 + PAGING_SMP_INFO.root_set]
    mov rdx, [r13 + PAGING_SMP_INFO.pending_root_generation]
    cmp [rax + PAGING_ROOT_SET_INFO.generation], rdx
    jne .ipi_root
    mov eax, [rbx + PAGING_SMP_CPU.request_scope]
    cmp eax, PAGING_SMP_SCOPE_GLOBAL
    je .ipi_global_root_match
    mov rax, [rbx + PAGING_SMP_CPU.active_root_physical]
    cmp rax, [rbx + PAGING_SMP_CPU.request_root_physical]
    jne .ipi_root
    mov rax, cr3
    and rax, -4096
    cmp rax, [rbx + PAGING_SMP_CPU.request_root_physical]
    jne .ipi_root
.ipi_global_root_match:
    mov eax, [rbx + PAGING_SMP_CPU.request_scope]
    cmp eax, PAGING_SMP_SCOPE_PAGE
    jne .ipi_scope_not_page
    mov rdi, [rbx + PAGING_SMP_CPU.request_virtual_address]
    mov esi, [rbx + PAGING_SMP_CPU.virtual_address_bits]
    call paging_smp_is_canonical
    test eax, eax
    jz .ipi_runtime_invalid
    test dword [rbx + PAGING_SMP_CPU.paging_flags], PAGING_FLAG_GLOBAL_PAGES
    jnz .ipi_runtime_invalid
    jmp .ipi_scope_valid
.ipi_scope_not_page:
    cmp eax, PAGING_SMP_SCOPE_ROOT
    jne .ipi_scope_valid
    test dword [rbx + PAGING_SMP_CPU.paging_flags], PAGING_FLAG_GLOBAL_PAGES
    jnz .ipi_runtime_invalid
.ipi_scope_valid:
    mov eax, [rbx + PAGING_SMP_CPU.request_scope]
    mov rsi, [rbx + PAGING_SMP_CPU.request_virtual_address]
    mov rdi, rax
    call paging_smp_invalidate_local
    test eax, eax
    jnz .ipi_invalidation_failed
    mfence
    mov [rbx + PAGING_SMP_CPU.acknowledge_generation], r12
    mfence
    xor eax, eax
    jmp .ipi_done
.ipi_wrong_cpu:
    mov eax, PAGING_SMP_STATUS_OWNER
    jmp .ipi_done
.ipi_root:
    lock or dword [r13 + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_POISONED
    mfence
    mov dword [rbx + PAGING_SMP_CPU.last_error], PAGING_SMP_STATUS_ROOT
    mov eax, PAGING_SMP_STATUS_ROOT
    jmp .ipi_done
.ipi_owner:
    lock or dword [r13 + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_POISONED
    mfence
    mov dword [rbx + PAGING_SMP_CPU.last_error], PAGING_SMP_STATUS_OWNER
    mov eax, PAGING_SMP_STATUS_OWNER
    jmp .ipi_done
.ipi_state:
    mov dword [rbx + PAGING_SMP_CPU.last_error], PAGING_SMP_STATUS_STATE
    mov eax, PAGING_SMP_STATUS_STATE
    jmp .ipi_done
.ipi_invalidation_failed:
    lock or dword [r13 + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_POISONED
    mfence
    mov [rbx + PAGING_SMP_CPU.last_error], eax
    jmp .ipi_done
.ipi_runtime_invalid:
    lock or dword [r13 + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_POISONED
    mfence
    mov dword [rbx + PAGING_SMP_CPU.last_error], PAGING_SMP_STATUS_INVALID
    mov eax, PAGING_SMP_STATUS_INVALID
.ipi_done:
    pop r13
    pop r12
    pop rbx
    ret
.ipi_invalid:
    mov eax, PAGING_SMP_STATUS_INVALID
    ret

; These gates are called by the page allocator and mapping-policy layer. An
; uninitialized registry or any outstanding shootdown forbids reuse/publication.
paging_smp_reclamation_allowed:
    mov dword [rel paging_smp_ipi_last_error], 1
    ; This gate is called by mapping and allocator writers while the same
    ; owner-verified global mutation lock is held. It validates the stable CPU
    ; inventory before allowing physical reuse or new page-table publication.
    push rbp
    push r12
    push r13
    push r14
    push r15
    pushfq
    pop rax
    test rax, 0x200
    jnz .reclaim_denied
    call paging_global_lock_is_owned
    test eax, eax
    jz .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 2
    mov rax, [rel paging_smp_global_info_pointer]
    test rax, rax
    jz .reclaim_denied
    test rax, 7
    jnz .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 3
    mov rdi, [rax + PAGING_SMP_INFO.root_set]
    test rdi, rdi
    jz .reclaim_denied
    test rdi, 7
    jnz .reclaim_denied
    call paging_root_set_validate_locked
    test eax, eax
    jz .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 4
    mov rax, [rel paging_smp_global_info_pointer]
    mov rbp, [rax + PAGING_SMP_INFO.root_set]
    mov r15, [rbp + PAGING_ROOT_SET_INFO.generation]
    mov r13, [rbp + PAGING_ROOT_SET_INFO.roots_pointer]
    test r13, r13
    jz .reclaim_denied
    mov ecx, [rax + PAGING_SMP_INFO.flags]
    test ecx, ~PAGING_SMP_FLAG_MASK
    jnz .reclaim_denied
    mov edx, ecx
    and edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    cmp edx, (PAGING_SMP_FLAG_VALID | PAGING_SMP_FLAG_READY)
    jne .reclaim_denied
    test ecx, (PAGING_SMP_FLAG_SHOOTDOWN_PENDING | PAGING_SMP_FLAG_POISONED)
    jnz .reclaim_denied
    test ecx, PAGING_SMP_FLAG_HAS_IPI
    jz .reclaim_no_ipi
    cmp qword [rax + PAGING_SMP_INFO.send_ipi], 0
    je .reclaim_denied
    jmp .reclaim_ipi_consistent
.reclaim_no_ipi:
    cmp qword [rax + PAGING_SMP_INFO.send_ipi], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.send_cookie], 0
    jne .reclaim_denied
.reclaim_ipi_consistent:
    mov dword [rel paging_smp_ipi_last_error], 5
    ; An idle set must have no residual mailbox state.
    cmp qword [rax + PAGING_SMP_INFO.pending_generation], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.pending_target_mask], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.pending_ack_mask], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.pending_root_physical], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.pending_root_generation], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.pending_virtual_address], 0
    jne .reclaim_denied
    cmp dword [rax + PAGING_SMP_INFO.pending_scope], 0
    jne .reclaim_denied
    cmp dword [rax + PAGING_SMP_INFO.pending_count], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_INFO.generation], 0
    je .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 6
    mov r9, [rax + PAGING_SMP_INFO.cpus_pointer]
    test r9, r9
    jz .reclaim_denied
    test r9, 63
    jnz .reclaim_denied
    mov edx, [rax + PAGING_SMP_INFO.cpu_count]
    test edx, edx
    jz .reclaim_denied
    cmp edx, PAGING_SMP_MAX_CPUS
    ja .reclaim_denied
    mov r11d, [rax + PAGING_SMP_INFO.capacity]
    cmp r11d, PAGING_SMP_MAX_CPUS
    ja .reclaim_denied
    cmp edx, r11d
    ja .reclaim_denied
    mov r15d, r11d
    mov rcx, r11
    imul rcx, PAGING_SMP_CPU_size
    add rcx, r9
    jc .reclaim_denied
    mov r10d, [rax + PAGING_SMP_INFO.online_count]
    test r10d, r10d
    jz .reclaim_denied
    cmp r10d, edx
    ja .reclaim_denied
    cmp r10d, 1
    jbe .reclaim_transport_ok
    test dword [rax + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_HAS_IPI
    jz .reclaim_denied
.reclaim_transport_ok:
    mov dword [rel paging_smp_ipi_last_error], 7
    xor r8d, r8d
    xor r11d, r11d
    xor edi, edi                 ; exactly one BSP must remain online
.reclaim_cpu_loop:
    cmp r8d, edx
    jae .reclaim_cpu_done
    mov rcx, r8
    imul rcx, PAGING_SMP_CPU_size
    lea rax, [r9 + rcx]
    mov ecx, [rax + PAGING_SMP_CPU.flags]
    mov r14d, ecx                 ; preserve descriptor flags across generation checks
    test r14d, ~PAGING_SMP_CPU_FLAG_MASK
    jnz .reclaim_denied
    mov esi, r14d
    and esi, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT)
    cmp esi, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT)
    jne .reclaim_denied
    cmp dword [rax + PAGING_SMP_CPU.reserved], 0
    jne .reclaim_denied
    mov r12d, [rax + PAGING_SMP_CPU.apic_id]
    cmp r12d, 0xFFFFFFFF
    je .reclaim_denied
    mov esi, r8d
    inc esi
.reclaim_unique_id_loop:
    cmp esi, edx
    jae .reclaim_unique_id_done
    mov rcx, rsi
    imul rcx, PAGING_SMP_CPU_size
    lea rcx, [r9 + rcx]
    cmp [rcx + PAGING_SMP_CPU.apic_id], r12d
    je .reclaim_denied
    inc esi
    jmp .reclaim_unique_id_loop
.reclaim_unique_id_done:
    mov rcx, [rax + PAGING_SMP_CPU.request_generation]
    cmp rcx, [rax + PAGING_SMP_CPU.acknowledge_generation]
    jne .reclaim_denied
    test r14d, PAGING_SMP_CPU_FLAG_BSP
    jz .reclaim_not_bsp
    inc edi
    test r14d, PAGING_SMP_CPU_FLAG_ONLINE
    jz .reclaim_denied
.reclaim_not_bsp:
    test r14d, PAGING_SMP_CPU_FLAG_ONLINE
    jz .reclaim_cpu_offline
    inc r11d
    cmp qword [rax + PAGING_SMP_CPU.active_root_physical], 0
    je .reclaim_denied
    ; active_root_generation is the inventory epoch observed when this CPU
    ; joined or last changed roots. Unrelated insertion/removal of another
    ; inactive root may advance the root-set generation without changing the
    ; CPU's actual CR3 membership, so only require a nonzero snapshot here.
    cmp qword [rax + PAGING_SMP_CPU.active_root_generation], 0
    je .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 8
    ; The executing root may be any active descriptor in the sealed set.
    ; Do not assume the active kernel root is descriptor zero: inactive roots
    ; can precede it after registration. Reuse the locked exact-membership scan.
    push rdi
    push rdx
    push r8
    push r9
    push r10
    push r11
    mov rdi, [rel paging_smp_global_info_pointer]
    mov rsi, [rax + PAGING_SMP_CPU.active_root_physical]
    mov rdx, [rbp + PAGING_ROOT_SET_INFO.generation]
    call paging_smp_find_root_info_locked
    mov r12, rax
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rdi
    test r12, r12
    jz .reclaim_denied
    jmp .reclaim_cpu_next
.reclaim_cpu_offline:
    cmp qword [rax + PAGING_SMP_CPU.active_root_physical], 0
    jne .reclaim_denied
    cmp qword [rax + PAGING_SMP_CPU.active_root_generation], 0
    jne .reclaim_denied
.reclaim_cpu_next:
    inc r8d
    jmp .reclaim_cpu_loop
.reclaim_cpu_done:
    cmp r11d, r10d
    jne .reclaim_denied
    cmp edi, 1
    jne .reclaim_denied
    mov dword [rel paging_smp_ipi_last_error], 9
    ; Capacity beyond cpu_count is initialized to zero and must remain unused.
    mov r8d, edx
.reclaim_unused_cpu_loop:
    cmp r8d, r15d
    jae .reclaim_unused_cpu_done
    mov rcx, r8
    imul rcx, PAGING_SMP_CPU_size
    lea rax, [r9 + rcx]
    mov ecx, PAGING_SMP_CPU_size / 8
.reclaim_unused_cpu_words:
    cmp qword [rax], 0
    jne .reclaim_denied
    add rax, 8
    dec ecx
    jnz .reclaim_unused_cpu_words
    inc r8d
    jmp .reclaim_unused_cpu_loop
.reclaim_unused_cpu_done:
    mov dword [rel paging_smp_ipi_last_error], 10
    mov eax, 1
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.reclaim_denied:
    xor eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

paging_smp_mutations_allowed:
    jmp paging_smp_reclamation_allowed

; Root finalization gate: returns EAX=1 only if the initialized CPU registry
; proves that no online CPU currently advertises the target root.
; RSI=root physical. It is read-only and should be called while global lock held.
paging_smp_root_quiescent:
    ; Reuse the full locked CPU/root inventory integrity check, including active
    ; root-set membership, duplicate APIC IDs, callback consistency, mailbox
    ; equality, BSP uniqueness, and IF=0.
    push r12
    mov r12, rsi
    test r12, r12
    jz .quiescent_no
    call paging_smp_reclamation_allowed
    test eax, eax
    jz .quiescent_no
    mov rax, [rel paging_smp_global_info_pointer]
    mov rdx, [rax + PAGING_SMP_INFO.cpus_pointer]
    mov ecx, [rax + PAGING_SMP_INFO.cpu_count]
    xor r8d, r8d
.quiescent_loop:
    cmp r8d, ecx
    jae .quiescent_yes
    mov r9, r8
    imul r9, PAGING_SMP_CPU_size
    lea rax, [rdx + r9]
    test dword [rax + PAGING_SMP_CPU.flags], PAGING_SMP_CPU_FLAG_ONLINE
    jz .quiescent_next
    cmp [rax + PAGING_SMP_CPU.active_root_physical], r12
    je .quiescent_no
.quiescent_next:
    inc r8d
    jmp .quiescent_loop
.quiescent_yes:
    mov eax, 1
    pop r12
    ret
.quiescent_no:
    xor eax, eax
    pop r12
    ret

SECTION .bss
align 4
paging_smp_init_failure_stage:
    resd 1
paging_smp_init_failure_status:
    resd 1
align 8
paging_global_mutation_lock_owner:
    resq 1
align 8
paging_smp_global_info_pointer:
    resq 1
