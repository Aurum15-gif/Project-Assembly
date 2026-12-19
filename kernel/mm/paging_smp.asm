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
EXTERN paging_smp_find_root_info_locked
EXTERN paging_space_ranges_disjoint

SECTION .text
EXTERN paging_smp_current_apic_id
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_is_held_by
EXTERN paging_global_lock_release
GLOBAL paging_smp_init
GLOBAL paging_smp_init_failure_stage
GLOBAL paging_smp_init_failure_status
GLOBAL paging_smp_reclamation_allowed
GLOBAL paging_smp_mutations_allowed
GLOBAL paging_smp_global_info_pointer

; Lock helpers preserve every GPR except RAX. Lock state remains the legacy
; aligned qword 0/1; the owner sidecar is APIC_ID+1 (zero means unpublished or
; released). The owner store follows successful cmpxchg before this routine
; returns, and is cleared before the lock's release store.
; Owner-aware mutation-lock entry points and owner sidecar are implemented in Rust (kernel/rust/src/mm/paging_smp_lock.rs).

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

; These gates are called by the page allocator and mapping-policy layer. An
; uninitialized registry or any outstanding shootdown forbids reuse/publication.
paging_smp_reclamation_allowed:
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
    mov rax, [rel paging_smp_global_info_pointer]
    test rax, rax
    jz .reclaim_denied
    test rax, 7
    jnz .reclaim_denied
    mov rdi, [rax + PAGING_SMP_INFO.root_set]
    test rdi, rdi
    jz .reclaim_denied
    test rdi, 7
    jnz .reclaim_denied
    call paging_root_set_validate_locked
    test eax, eax
    jz .reclaim_denied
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

SECTION .bss
align 4
paging_smp_init_failure_stage:
    resd 1
paging_smp_init_failure_status:
    resd 1
; Mutation-lock owner sidecar is Rust-owned.
align 8
paging_smp_global_info_pointer:
    resq 1
