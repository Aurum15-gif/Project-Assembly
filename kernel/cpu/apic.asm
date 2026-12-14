; Project Assembly - Local APIC discovery, fixed-IPI, INIT, and SIPI transport.
;
; Discovery and startup planning are read-only. AP-local setup explicitly
; enables and verifies the executing AP's TPR/SVR before online admission. The
; fixed TLB-IPI sender writes only the enabled BSP's xAPIC/x2APIC ICR. INIT and
; SIPI senders require the owner-verified global paging lock, IF clear, and a
; BSP-only online inventory.
; SIPI additionally requires a READY mailbox published by trampoline prepare.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/madt_info.inc"
%include "include/apic_info.inc"
%include "include/paging_smp.inc"
%include "include/ap_trampoline.inc"

SECTION .text
GLOBAL apic_probe_bsp
GLOBAL apic_enable_local
GLOBAL apic_start_local_timer
GLOBAL apic_prepare_startup_sequence
GLOBAL apic_send_fixed_ipi
GLOBAL apic_send_init_sequence
GLOBAL apic_send_startup_sequence
GLOBAL apic_tlb_ipi_eoi
GLOBAL apic_send_tlb_ipi
EXTERN paging_global_lock_is_owned
EXTERN paging_smp_info_record
EXTERN apic_info_record
EXTERN lapic_mapping_status

; Enable the executing AP's local APIC software interface before it is
; admitted ONLINE. INIT may leave SVR software-enable clear even though the
; BSP's local APIC is already enabled. Timer programming is a separate call.
; Returns APIC_STATUS_*.
apic_enable_local:
    push rbx
    mov ecx, APIC_MSR_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rbx, rax
    bt rbx, 11
    jnc .local_apic_state
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC
    je .local_apic_x2
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .local_apic_state
    bt rbx, 10
    jc .local_apic_state
    mov rax, rbx
    mov rdx, APIC_BASE_PHYSICAL_MASK
    and rax, rdx
    cmp rax, [rel apic_info_record + APIC_INFO.local_apic_base]
    jne .local_apic_base
    mov rbx, [rel apic_info_record + APIC_INFO.local_apic_base]
    test rbx, rbx
    jz .local_apic_state
    mov dword [rbx + 0x080], 0
    mov dword [rbx + 0x0F0], 0x1FF
    cmp dword [rbx + 0x080], 0
    jne .local_apic_state
    cmp dword [rbx + 0x0F0], 0x1FF
    jne .local_apic_state
    xor eax, eax
    pop rbx
    ret
.local_apic_x2:
    mov rax, rbx
    mov rdx, APIC_BASE_PHYSICAL_MASK
    and rax, rdx
    cmp rax, [rel apic_info_record + APIC_INFO.local_apic_base]
    jne .local_apic_base
    bt rbx, 10
    jc .local_apic_x2_ready
    ; IA32_APIC_BASE is per logical processor. INIT may leave this AP in
    ; xAPIC mode even when the BSP uses x2APIC, so enable x2APIC locally.
    mov eax, 1
    xor ecx, ecx
    cpuid
    bt ecx, 21
    jnc .local_apic_unsupported
    mov ecx, APIC_MSR_BASE
    rdmsr
    or eax, (1 << 10)
    wrmsr
    mov ecx, APIC_MSR_BASE
    rdmsr
    test eax, (1 << 11)
    jz .local_apic_state
    test eax, (1 << 10)
    jz .local_apic_state
.local_apic_x2_ready:
    mov ecx, 0x808
    xor eax, eax
    xor edx, edx
    wrmsr
    mov ecx, 0x80F
    mov eax, 0x1FF
    xor edx, edx
    wrmsr
    mov ecx, 0x808
    rdmsr
    test eax, eax
    jnz .local_apic_state
    test edx, edx
    jnz .local_apic_state
    mov ecx, 0x80F
    rdmsr
    cmp eax, 0x1FF
    jne .local_apic_state
    test edx, edx
    jnz .local_apic_state
    xor eax, eax
    pop rbx
    ret
.local_apic_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
    pop rbx
    ret
.local_apic_base:
    mov eax, APIC_STATUS_BASE_MISMATCH
    pop rbx
    ret
.local_apic_state:
    mov eax, APIC_STATUS_STATE
    pop rbx
    ret

; Program the executing AP's periodic local timer on vector 33. The BSP's
; vector-32 timer and scheduler remain isolated from this per-CPU tick source.
; The caller must have enabled the local APIC and installed the shared IDT.
; EAX=APIC_STATUS_*.
apic_start_local_timer:
    push rbx
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_XAPIC
    je .local_timer_xapic
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC
    jne .local_timer_state
    mov ecx, 0x832
    mov eax, 0x10021
    xor edx, edx
    wrmsr
    mov ecx, 0x83E
    mov eax, 0x3
    xor edx, edx
    wrmsr
    mov ecx, 0x838
    mov eax, 100000
    xor edx, edx
    wrmsr
    mov ecx, 0x832
    mov eax, 0x20021
    xor edx, edx
    wrmsr
    mov ecx, 0x832
    rdmsr
    cmp eax, 0x20021
    jne .local_timer_state
    test edx, edx
    jnz .local_timer_state
    mov ecx, 0x83E
    rdmsr
    cmp eax, 0x3
    jne .local_timer_state
    test edx, edx
    jnz .local_timer_state
    xor eax, eax
    pop rbx
    ret
.local_timer_xapic:
    cmp dword [rel lapic_mapping_status], 1
    jne .local_timer_state
    mov rbx, [rel apic_info_record + APIC_INFO.local_apic_base]
    test rbx, rbx
    jz .local_timer_state
    mov dword [rbx + 0x320], 0x10021
    mov dword [rbx + 0x3E0], 0x3
    mov dword [rbx + 0x380], 100000
    mov dword [rbx + 0x320], 0x20021
    cmp dword [rbx + 0x320], 0x20021
    jne .local_timer_state
    cmp dword [rbx + 0x3E0], 0x3
    jne .local_timer_state
    xor eax, eax
    pop rbx
    ret
.local_timer_state:
    mov eax, APIC_STATUS_STATE
    pop rbx
    ret

; RDI=CPU_INFO*, RSI=MADT_INFO*, RDX=APIC_INFO*.
; EAX=APIC_STATUS_*.
apic_probe_bsp:
    test rdi, rdi
    jz .probe_invalid_nostack
    test rsi, rsi
    jz .probe_invalid_nostack
    test rdx, rdx
    jz .probe_invalid_nostack
    test rdi, 7
    jnz .probe_invalid_nostack
    test rsi, 7
    jnz .probe_invalid_nostack
    test rdx, 7
    jnz .probe_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                      ; retain the validated physical APIC base
    mov r12, rdi                    ; CPU_INFO
    mov r13, rsi                    ; MADT_INFO
    mov r14, rdx                    ; APIC_INFO output

    ; All three fixed records must be non-wrapping and pairwise disjoint.
    mov rax, r12
    add rax, CPU_INFO_size
    jc .probe_invalid
    mov r15, rax                    ; CPU end
    mov rax, r13
    add rax, MADT_INFO_size
    jc .probe_invalid
    mov rbp, rax                    ; MADT end
    mov rax, r14
    add rax, APIC_INFO_size
    jc .probe_invalid
    cmp r12, rbp
    jae .probe_cpu_madt_disjoint
    cmp r13, r15
    jb .probe_invalid
.probe_cpu_madt_disjoint:
    cmp r12, rax
    jae .probe_cpu_out_disjoint
    cmp r14, r15
    jb .probe_invalid
.probe_cpu_out_disjoint:
    cmp r13, rax
    jae .probe_records_disjoint
    cmp r14, rbp
    jb .probe_invalid
.probe_records_disjoint:

    ; Output is deterministic only after caller-storage validation.
    mov rdi, r14
    xor eax, eax
    mov ecx, APIC_INFO_size / 8
    cld
    rep stosq

    ; CPUID must advertise both Local APIC and RDMSR support.
    mov rax, [r12 + CPU_INFO.features]
    bt rax, CPU_FEAT_APIC
    jnc .probe_unsupported
    bt rax, CPU_FEAT_MSR
    jnc .probe_unsupported
    movzx ecx, byte [r12 + CPU_INFO.physical_address_bits]
    cmp ecx, 36
    jb .probe_invalid
    cmp ecx, 52
    ja .probe_invalid
    cmp word [r12 + CPU_INFO.reserved], 0
    jne .probe_invalid

    ; The complete MADT must be valid, non-truncated, and structurally bounded.
    mov eax, [r13 + MADT_INFO.flags]
    test eax, (1 << MADT_FLAG_VALID)
    jz .probe_state
    test eax, (1 << MADT_FLAG_TRUNCATED)
    jnz .probe_capacity
    cmp dword [r13 + MADT_INFO.reserved], 0
    jne .probe_invalid
    mov ebx, [r13 + MADT_INFO.processor_count]
    test ebx, ebx
    jz .probe_state
    cmp ebx, MADT_MAX_PROCESSORS
    ja .probe_capacity
    mov rax, [r13 + MADT_INFO.local_apic_address]
    test rax, 0xFFF
    jnz .probe_invalid
    test rax, rax
    jz .probe_invalid

    ; Read the processor's current APIC mode. No WRMSR is issued here.
    mov ecx, APIC_MSR_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rbx, rax                    ; IA32_APIC_BASE snapshot
    mov rcx, APIC_BASE_ALLOWED_MASK
    not rcx
    and rax, rcx
    test rax, rax
    jnz .probe_invalid              ; reject reserved MSR bits
    bt rbx, 11                      ; APIC global enable
    jnc .probe_state
    bt rbx, 8                       ; executing processor must be the BSP
    jnc .probe_state
    mov r8, rbx
    mov rax, APIC_BASE_PHYSICAL_MASK
    and r8, rax
    mov [rsp], r8                  ; preserve base across CPUID/RDMSR and topology scan
    cmp r8, [r13 + MADT_INFO.local_apic_address]
    jne .probe_base_mismatch
    movzx ecx, byte [r12 + CPU_INFO.physical_address_bits]
    mov eax, 1
    shl rax, cl
    sub rax, 4096
    cmp r8, rax
    ja .probe_invalid

    ; Determine the currently enabled APIC mode and read the full BSP ID.
    bt rbx, 10
    jc .probe_x2apic
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov r9d, ebx
    shr r9d, 24                   ; xAPIC mode uses the legacy 8-bit ID
    mov r10d, APIC_MODE_XAPIC
    jmp .probe_validate_topology
.probe_x2apic:
    mov rax, [r12 + CPU_INFO.features]
    bt rax, CPU_FEAT_X2APIC
    jnc .probe_unsupported
    mov ecx, APIC_MSR_X2APIC_ID
    rdmsr
    test edx, edx
    jnz .probe_invalid
    mov r9d, eax
    mov r10d, APIC_MODE_X2APIC

.probe_validate_topology:
    ; The BSP APIC ID must appear exactly once among enabled/online-capable
    ; MADT processor records. Duplicate IDs or reserved flags fail closed.
    xor r11d, r11d                 ; included processor count
    xor ebp, ebp                   ; AP candidate count
    xor r15d, r15d                 ; processor index
    xor r8d, r8d                   ; BSP match count
.probe_processor_loop:
    cmp r15d, [r13 + MADT_INFO.processor_count]
    jae .probe_processor_done
    mov rax, r15
    shl rax, 4
    lea rdx, [r13 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov ecx, [rdx + 8]             ; enabled / online-capable flags
    test ecx, ~3
    jnz .probe_invalid
    mov eax, [rdx + 12]            ; source record type
    cmp eax, 0
    je .probe_processor_type_ok
    cmp eax, 9
    jne .probe_invalid
.probe_processor_type_ok:
    test ecx, 3
    jz .probe_processor_next
    mov edi, [rdx + 4]             ; candidate APIC ID
    cmp r10d, APIC_MODE_XAPIC
    jne .probe_id_width_ok
    cmp edi, 0xFF
    ja .probe_unsupported         ; xAPIC destinations are only 8-bit
.probe_id_width_ok:
    ; Check uniqueness among all prior eligible processor records.
    xor ecx, ecx
.probe_duplicate_loop:
    cmp ecx, r15d
    jae .probe_unique
    mov rax, rcx
    shl rax, 4
    lea rsi, [r13 + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rsi + 8]
    test eax, 3
    jz .probe_duplicate_next
    cmp [rsi + 4], edi
    je .probe_duplicate
.probe_duplicate_next:
    inc ecx
    jmp .probe_duplicate_loop
.probe_unique:
    inc r11d
    cmp edi, r9d
    jne .probe_not_bsp
    test dword [rdx + 8], 1        ; BSP must be MADT enabled, not only online-capable
    jz .probe_id_mismatch
    inc r8d
    jmp .probe_processor_next
.probe_not_bsp:
    inc ebp
.probe_processor_next:
    inc r15d
    jmp .probe_processor_loop
.probe_processor_done:
    cmp r8d, 1
    jne .probe_id_mismatch
    cmp r11d, 0
    je .probe_state

    ; Publish the complete, read-only snapshot only after every cross-check.
    mov dword [r14 + APIC_INFO.flags], (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp r10d, APIC_MODE_X2APIC
    jne .probe_publish_mode
    or dword [r14 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
.probe_publish_mode:
    mov [r14 + APIC_INFO.mode], r10d
    mov rax, [rsp]
    mov [r14 + APIC_INFO.local_apic_base], rax
    mov [r14 + APIC_INFO.bsp_apic_id], r9d
    mov eax, [r13 + MADT_INFO.processor_count]
    mov [r14 + APIC_INFO.processor_count], eax
    mov [r14 + APIC_INFO.ap_candidate_count], ebp
    mov [r14 + APIC_INFO.eligible_processor_count], r11d
    mov [r14 + APIC_INFO.madt_info], r13
    xor eax, eax
    jmp .probe_done

.probe_duplicate:
    mov eax, APIC_STATUS_DUPLICATE
    jmp .probe_done
.probe_base_mismatch:
    mov eax, APIC_STATUS_BASE_MISMATCH
    jmp .probe_done
.probe_id_mismatch:
    mov eax, APIC_STATUS_ID_MISMATCH
    jmp .probe_done
.probe_capacity:
    mov eax, APIC_STATUS_CAPACITY
    jmp .probe_done
.probe_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
    jmp .probe_done
.probe_state:
    mov eax, APIC_STATUS_STATE
    jmp .probe_done
.probe_invalid:
    mov eax, APIC_STATUS_INVALID
.probe_done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.probe_invalid_nostack:
    mov eax, APIC_STATUS_INVALID
    ret

; RDI=APIC_INFO*, RSI=destination APIC ID, RDX=APIC_IPI_SEQUENCE*.
; Returns APIC_STATUS_*. The SIPI vector is deliberately left zero; a future
; trampoline allocator must provide a validated below-1-MiB 4-KiB page first.
apic_prepare_startup_sequence:
    test rdi, rdi
    jz .sequence_invalid_nostack
    test rdx, rdx
    jz .sequence_invalid_nostack
    test rdi, 7
    jnz .sequence_invalid_nostack
    test rdx, 7
    jnz .sequence_invalid_nostack
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13d, esi
    mov r14, rdx

    ; Validate output and APIC_INFO storage before writing any output bytes.
    mov rax, r12
    add rax, APIC_INFO_size
    jc .sequence_invalid
    mov rbx, rax                    ; APIC_INFO end
    mov rax, r14
    add rax, APIC_IPI_SEQUENCE_size
    jc .sequence_invalid
    mov r15, rax                    ; output end
    cmp r12, r15
    jae .sequence_apic_output_disjoint
    cmp r14, rbx
    jb .sequence_invalid
.sequence_apic_output_disjoint:

    cmp qword [r12 + APIC_INFO.reserved1], 0
    jne .sequence_invalid
    mov rax, [r12 + APIC_INFO.local_apic_base]
    test rax, rax
    jz .sequence_state
    test rax, 0xFFF
    jnz .sequence_state
    mov eax, [r12 + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .sequence_state
    and eax, APIC_INFO_FLAG_MASK
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    je .sequence_mode_check
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE | APIC_INFO_FLAG_X2APIC)
    jne .sequence_state
.sequence_mode_check:
    mov eax, [r12 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .sequence_xapic
    cmp eax, APIC_MODE_X2APIC
    jne .sequence_invalid
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jz .sequence_state
    mov r15d, r13d                 ; x2APIC ICR high dword is the full destination ID
    jmp .sequence_target
.sequence_xapic:
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jnz .sequence_state
    cmp r13d, 0xFF
    jae .sequence_unsupported
    mov r15d, r13d
    shl r15d, 24                  ; xAPIC ICR-high destination field
.sequence_target:
    cmp r13d, [r12 + APIC_INFO.bsp_apic_id]
    je .sequence_invalid          ; never target the BSP with AP startup commands
    mov rbx, [r12 + APIC_INFO.madt_info]
    test rbx, rbx
    jz .sequence_state
    test rbx, 7
    jnz .sequence_state
    mov rax, rbx
    add rax, MADT_INFO_size
    jc .sequence_state
    cmp rbx, r14
    jae .sequence_madt_output_disjoint
    cmp r14, rax
    jb .sequence_state
.sequence_madt_output_disjoint:
    cmp rbx, r12
    jae .sequence_records_disjoint
    cmp r12, rax
    jb .sequence_state
.sequence_records_disjoint:
    mov eax, [rbx + MADT_INFO.flags]
    test eax, (1 << MADT_FLAG_VALID)
    jz .sequence_state
    test eax, (1 << MADT_FLAG_TRUNCATED)
    jnz .sequence_state
    cmp dword [rbx + MADT_INFO.reserved], 0
    jne .sequence_state
    mov ecx, [rbx + MADT_INFO.processor_count]
    test ecx, ecx
    jz .sequence_state
    cmp ecx, MADT_MAX_PROCESSORS
    ja .sequence_state
    cmp ecx, [r12 + APIC_INFO.processor_count]
    jne .sequence_state
    xor r10d, r10d                  ; eligible topology count revalidation
    mov rax, [rbx + MADT_INFO.local_apic_address]
    cmp rax, [r12 + APIC_INFO.local_apic_base]
    jne .sequence_state
    xor r8d, r8d                   ; target matches
    xor r11d, r11d                 ; BSP matches
    xor r9d, r9d                   ; processor index
.sequence_find_loop:
    cmp r9d, ecx
    jae .sequence_find_done
    mov rax, r9
    shl rax, 4
    lea rdx, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rdx + 8]
    test eax, ~3
    jnz .sequence_state
    mov eax, [rdx + 12]
    cmp eax, 0
    je .sequence_record_type_ok
    cmp eax, 9
    jne .sequence_state
.sequence_record_type_ok:
    mov eax, [rdx + 8]
    test eax, 3
    jz .sequence_find_next
    inc r10d
    mov edi, [rdx + 4]
    ; Revalidate uniqueness across all eligible records, not just the target.
    xor esi, esi
.sequence_duplicate_loop:
    cmp esi, r9d
    jae .sequence_unique
    mov rax, rsi
    shl rax, 4
    lea rax, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rax + 8]
    test eax, 3
    jz .sequence_duplicate_next
    mov rax, rsi
    shl rax, 4
    lea rax, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    cmp [rax + 4], edi
    je .sequence_duplicate
.sequence_duplicate_next:
    inc esi
    jmp .sequence_duplicate_loop
.sequence_unique:
    cmp dword [r12 + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .sequence_id_width_ok
    cmp edi, 0xFF
    ja .sequence_unsupported
.sequence_id_width_ok:
    cmp edi, [r12 + APIC_INFO.bsp_apic_id]
    jne .sequence_not_bsp
    test dword [rdx + 8], 1
    jz .sequence_id_mismatch
    inc r11d
.sequence_not_bsp:
    cmp edi, r13d
    jne .sequence_find_next
    test dword [rdx + 8], 1        ; only MADT-enabled CPUs receive INIT/SIPI plans
    jz .sequence_invalid
    inc r8d
.sequence_find_next:
    inc r9d
    jmp .sequence_find_loop
.sequence_find_done:
    cmp r8d, 1
    jne .sequence_invalid
    cmp r11d, 1
    jne .sequence_id_mismatch
    cmp r10d, [r12 + APIC_INFO.eligible_processor_count]
    jne .sequence_state
    cmp r10d, 1
    jb .sequence_state
    dec r10d
    cmp r10d, [r12 + APIC_INFO.ap_candidate_count]
    jne .sequence_state

    ; Publish one validated command template. SIPI vector bits remain zero until
    ; a future allocator proves a trampoline is resident below physical 1 MiB.
    mov eax, [r12 + APIC_INFO.mode]
    mov [r14 + APIC_IPI_SEQUENCE.mode], eax
    mov [r14 + APIC_IPI_SEQUENCE.destination_id], r13d
    mov [r14 + APIC_IPI_SEQUENCE.destination_high], r15d
    mov dword [r14 + APIC_IPI_SEQUENCE.init_assert_low], APIC_ICR_INIT_ASSERT
    mov dword [r14 + APIC_IPI_SEQUENCE.init_deassert_low], APIC_ICR_INIT_DEASSERT
    mov dword [r14 + APIC_IPI_SEQUENCE.startup_low_base], APIC_ICR_STARTUP_BASE
    xor eax, eax
    jmp .sequence_done
.sequence_duplicate:
    mov eax, APIC_STATUS_DUPLICATE
    jmp .sequence_done
.sequence_id_mismatch:
    mov eax, APIC_STATUS_ID_MISMATCH
    jmp .sequence_done
.sequence_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
    jmp .sequence_done
.sequence_state:
    mov eax, APIC_STATUS_STATE
    jmp .sequence_done
.sequence_invalid:
    mov eax, APIC_STATUS_INVALID
.sequence_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.sequence_invalid_nostack:
    mov eax, APIC_STATUS_INVALID
    ret


; apic_send_fixed_ipi(RDI=APIC_INFO*, RSI=destination APIC ID, EDX=vector).
; Requires IF=0 and the caller-owned global paging mutation lock. This bounded
; transport sends only the reserved TLB vector; it never sends INIT or SIPI.
; Returns APIC_STATUS_* and waits for ICR delivery completion.
apic_send_fixed_ipi:
    test rdi, rdi
    jz .fixed_ipi_invalid_nostack
    test rdi, 7
    jnz .fixed_ipi_invalid_nostack
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13d, esi
    mov r14d, edx
    lea rax, [rel apic_info_record]
    cmp r12, rax
    jne .fixed_ipi_invalid

    pushfq
    pop rax
    test rax, 0x200
    jnz .fixed_ipi_lock
    cmp r14d, PAGING_SMP_VECTOR_TLB
    jne .fixed_ipi_invalid
    cmp qword [r12 + APIC_INFO.reserved1], 0
    jne .fixed_ipi_invalid
    mov eax, [r12 + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .fixed_ipi_state
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    jne .fixed_ipi_state

    call paging_global_lock_is_owned
    test eax, eax
    jz .fixed_ipi_lock

    mov eax, [r12 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .fixed_ipi_xapic
    cmp eax, APIC_MODE_X2APIC
    jne .fixed_ipi_invalid
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jz .fixed_ipi_state

    ; x2APIC ICR is a single 64-bit MSR write; the destination ID occupies
    ; the high dword, preserving the complete architectural APIC ID.
    mov r15d, APIC_ICR_POLL_BUDGET
.fixed_ipi_x2_wait:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .fixed_ipi_x2_send
    pause
    dec r15d
    jnz .fixed_ipi_x2_wait
    jmp .fixed_ipi_timeout
.fixed_ipi_x2_send:
    mov ecx, APIC_MSR_X2APIC_ICR
    mov eax, r14d
    or eax, APIC_ICR_FIXED_ASSERT_EDGE
    mov edx, r13d
    wrmsr
    mov r15d, APIC_ICR_POLL_BUDGET
.fixed_ipi_x2_poll:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .fixed_ipi_ok
    pause
    dec r15d
    jnz .fixed_ipi_x2_poll
    jmp .fixed_ipi_timeout

.fixed_ipi_xapic:
    cmp dword [rel lapic_mapping_status], 1
    jne .fixed_ipi_state
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jnz .fixed_ipi_state
    cmp r13d, 0xFF
    ja .fixed_ipi_unsupported
    mov rbx, [r12 + APIC_INFO.local_apic_base]
    test rbx, rbx
    jz .fixed_ipi_state
    test rbx, 0xFFF
    jnz .fixed_ipi_state
    mov r15d, APIC_ICR_POLL_BUDGET
.fixed_ipi_xapic_wait:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .fixed_ipi_xapic_send
    pause
    dec r15d
    jnz .fixed_ipi_xapic_wait
    jmp .fixed_ipi_timeout
.fixed_ipi_xapic_send:
    mov eax, r13d
    shl eax, 24
    mov [rbx + APIC_XAPIC_ICR_HIGH_OFFSET], eax
    mfence
    mov eax, r14d
    or eax, APIC_ICR_FIXED_ASSERT_EDGE
    mov [rbx + APIC_XAPIC_ICR_LOW_OFFSET], eax
    mov r15d, APIC_ICR_POLL_BUDGET
.fixed_ipi_xapic_poll:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .fixed_ipi_ok
    pause
    dec r15d
    jnz .fixed_ipi_xapic_poll
    jmp .fixed_ipi_timeout

.fixed_ipi_ok:
    xor eax, eax
    jmp .fixed_ipi_done
.fixed_ipi_invalid:
    mov eax, APIC_STATUS_INVALID
    jmp .fixed_ipi_done
.fixed_ipi_state:
    mov eax, APIC_STATUS_STATE
    jmp .fixed_ipi_done
.fixed_ipi_lock:
    mov eax, APIC_STATUS_LOCK
    jmp .fixed_ipi_done
.fixed_ipi_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
    jmp .fixed_ipi_done
.fixed_ipi_timeout:
    mov eax, APIC_STATUS_TIMEOUT
.fixed_ipi_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.fixed_ipi_invalid_nostack:
    mov eax, APIC_STATUS_INVALID
    ret

; Send the validated INIT assert/deassert pair to one enabled AP.
; RDI=APIC_INFO*, RSI=prepared APIC_IPI_SEQUENCE*.
; Requires IF=0 and the owner-verified global mutation lock. The AP is left in
; wait-for-SIPI state; this routine deliberately does not send a startup IPI.
; Both 10-ms INIT delays use PIT channel 2 and have a finite polling budget.
apic_send_init_sequence:
    test rdi, rdi
    jz .init_invalid_nostack
    test rsi, rsi
    jz .init_invalid_nostack
    test rdi, 7
    jnz .init_invalid_nostack
    test rsi, 7
    jnz .init_invalid_nostack
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32                    ; aligned scratch APIC_IPI_SEQUENCE
    mov r12, rdi
    mov r13, rsi
    lea rax, [rel apic_info_record]
    cmp r12, rax
    jne .init_invalid
    mov rax, r12
    add rax, APIC_INFO_size
    jc .init_invalid
    mov rbx, rax
    mov rax, r13
    add rax, APIC_IPI_SEQUENCE_size
    jc .init_invalid
    cmp r12, rax
    jae .init_records_disjoint
    cmp r13, rbx
    jb .init_invalid
.init_records_disjoint:
    ; Reject an input template that aliases this routine's saved registers
    ; or 32-byte scratch record before rebuilding the trusted template.
    lea rdx, [rsp + 72]
    cmp r13, rdx
    jae .init_stack_disjoint
    cmp rax, rsp
    jbe .init_stack_disjoint
    jmp .init_invalid
.init_stack_disjoint:
    pushfq
    pop rax
    test rax, 0x200
    jnz .init_lock
    cmp qword [r12 + APIC_INFO.reserved1], 0
    jne .init_invalid
    mov eax, [r12 + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .init_state
    mov r14d, [r13 + APIC_IPI_SEQUENCE.destination_id]
    cmp r14d, [r12 + APIC_INFO.bsp_apic_id]
    je .init_invalid

    ; Do not trust a caller-constructed sequence: independently rebuild it
    ; from the sealed MADT inventory and compare every command field.
    mov rdi, r12
    mov esi, r14d
    mov rdx, rsp
    call apic_prepare_startup_sequence
    test eax, eax
    jnz .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.mode]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.mode]
    jne .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.destination_id]
    jne .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.destination_high]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.destination_high]
    jne .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.init_assert_low]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.init_assert_low]
    jne .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.init_deassert_low]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.init_deassert_low]
    jne .init_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.startup_low_base]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.startup_low_base]
    jne .init_invalid

    mov eax, [r12 + APIC_INFO.mode]
    cmp [r13 + APIC_IPI_SEQUENCE.mode], eax
    jne .init_state
    cmp dword [r13 + APIC_IPI_SEQUENCE.init_assert_low], APIC_ICR_INIT_ASSERT
    jne .init_invalid
    cmp dword [r13 + APIC_IPI_SEQUENCE.init_deassert_low], APIC_ICR_INIT_DEASSERT
    jne .init_invalid
    cmp dword [r13 + APIC_IPI_SEQUENCE.startup_low_base], APIC_ICR_STARTUP_BASE
    jne .init_invalid
    mov eax, [r12 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .init_xapic_validate
    cmp eax, APIC_MODE_X2APIC
    jne .init_invalid
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jz .init_state
    cmp [r13 + APIC_IPI_SEQUENCE.destination_high], r14d
    jne .init_invalid
    jmp .init_lock_owner
.init_xapic_validate:
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jnz .init_state
    cmp r14d, 0xFF
    ja .init_unsupported
    mov eax, r14d
    shl eax, 24
    cmp [r13 + APIC_IPI_SEQUENCE.destination_high], eax
    jne .init_invalid
.init_lock_owner:
    mov eax, [r12 + APIC_INFO.flags]
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    jne .init_state
    call paging_global_lock_is_owned
    test eax, eax
    jz .init_lock
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    jne .init_state

    cmp dword [r12 + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .init_send_assert
    cmp dword [rel lapic_mapping_status], 1
    jne .init_state
    mov rbx, [r12 + APIC_INFO.local_apic_base]
    test rbx, rbx
    jz .init_state
    test rbx, 0xFFF
    jnz .init_state
    mov r15d, [r13 + APIC_IPI_SEQUENCE.destination_high]
    jmp .init_send_assert
.init_send_assert:
    mov eax, [r13 + APIC_IPI_SEQUENCE.init_assert_low]
    call .send_command
    test eax, eax
    jnz .init_done
    call .delay_10ms
    test eax, eax
    jnz .init_done
    mov eax, [r13 + APIC_IPI_SEQUENCE.init_deassert_low]
    call .send_command
    test eax, eax
    jnz .init_done
    call .delay_10ms
    jmp .init_done

; EAX=INIT low command. R14D=destination, R15D=xAPIC high dword.
.send_command:
    mov r8d, eax
    cmp dword [r12 + APIC_INFO.mode], APIC_MODE_X2APIC
    jne .send_command_xapic
    mov r9d, APIC_ICR_POLL_BUDGET
.send_command_x2_wait:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .send_command_x2_write
    pause
    dec r9d
    jnz .send_command_x2_wait
    jmp .send_command_timeout
.send_command_x2_write:
    mov ecx, APIC_MSR_X2APIC_ICR
    mov eax, r8d
    mov edx, r14d
    wrmsr
    mov r9d, APIC_ICR_POLL_BUDGET
.send_command_x2_poll:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jnz .send_command_x2_busy
    ; ICR delivery-status clear is the architectural completion signal. Do
    ; not depend on a readback echo of command bits that hardware may mask.
    xor eax, eax
    ret
.send_command_x2_busy:
    pause
    dec r9d
    jnz .send_command_x2_poll
    jmp .send_command_timeout

.send_command_xapic:
    mov r9d, APIC_ICR_POLL_BUDGET
.send_command_xapic_wait:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .send_command_xapic_write
    pause
    dec r9d
    jnz .send_command_xapic_wait
    jmp .send_command_timeout
.send_command_xapic_write:
    mov [rbx + APIC_XAPIC_ICR_HIGH_OFFSET], r15d
    mfence
    mov [rbx + APIC_XAPIC_ICR_LOW_OFFSET], r8d
    mov r9d, APIC_ICR_POLL_BUDGET
.send_command_xapic_poll:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jnz .send_command_xapic_busy
    xor eax, eax
    ret
.send_command_xapic_busy:
    pause
    dec r9d
    jnz .send_command_xapic_poll
.send_command_timeout:
    mov eax, APIC_STATUS_TIMEOUT
    ret
.send_command_state:
    mov eax, APIC_STATUS_STATE
    ret

; Program PIT channel 2 for 11,932 input clocks (~10 ms), then poll OUT2.
; This avoids assuming a TSC frequency and fails closed on a stopped PIT.
.delay_10ms:
    mov dx, 0x61
    in al, dx
    mov r10b, al                  ; preserve speaker/gate state for the PIT user
    and al, 0xFC
    out dx, al
    mov dx, 0x43
    mov al, 0xB0
    out dx, al
    mov dx, 0x42
    mov ax, APIC_INIT_DELAY_PIT_TICKS
    out dx, al
    mov al, ah
    out dx, al
    mov dx, 0x61
    in al, dx
    or al, 0x01
    out dx, al
    mov ecx, APIC_INIT_DELAY_POLL_BUDGET
.delay_10ms_poll:
    in al, dx
    test al, 0x20
    jnz .delay_10ms_done
    dec ecx
    jnz .delay_10ms_poll
    mov eax, APIC_STATUS_TIMEOUT
    jmp .delay_10ms_restore
.delay_10ms_done:
    xor eax, eax
.delay_10ms_restore:
    mov r11d, eax                ; port-61 restoration uses AL; preserve status
    mov dx, 0x61
    in al, dx
    and al, 0xFC
    and r10b, 0x03
    or al, r10b
    out dx, al
    mov eax, r11d
    ret

.init_invalid:
    mov eax, APIC_STATUS_INVALID
    jmp .init_done
.init_state:
    mov eax, APIC_STATUS_STATE
    jmp .init_done
.init_lock:
    mov eax, APIC_STATUS_LOCK
    jmp .init_done
.init_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
.init_done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.init_invalid_nostack:
    mov eax, APIC_STATUS_INVALID
    ret

; Send two bounded SIPIs for one already-prepared trampoline mailbox.
; RDI=APIC_INFO*, RSI=APIC_IPI_SEQUENCE*, RDX=AP_TRAMPOLINE_REQUEST*.
; Returns APIC_STATUS_*. The request must be the same one accepted by
; ap_trampoline_prepare: mailbox READY, SIPI vector derived from its reserved
; physical page, and target AP identity/generations unchanged. Requires IF=0,
; the owner-verified global paging mutation lock, and exactly one online CPU.
; This routine never prepares or mutates the mailbox.
apic_send_startup_sequence:
    test rdi, rdi
    jz .sipi_invalid_nostack
    test rsi, rsi
    jz .sipi_invalid_nostack
    test rdx, rdx
    jz .sipi_invalid_nostack
    test rdi, 7
    jnz .sipi_invalid_nostack
    test rsi, 7
    jnz .sipi_invalid_nostack
    test rdx, 15
    jnz .sipi_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                    ; aligned scratch sequence + local state
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    lea rax, [rel apic_info_record]
    cmp r12, rax
    jne .sipi_invalid
    mov rax, r12
    add rax, APIC_INFO_size
    jc .sipi_invalid
    mov rbp, rax
    mov rax, r13
    add rax, APIC_IPI_SEQUENCE_size
    jc .sipi_invalid
    cmp r12, rax
    jae .sipi_info_sequence_disjoint
    cmp r13, rbp
    jb .sipi_invalid
.sipi_info_sequence_disjoint:
    mov rax, r14
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .sipi_invalid
    cmp r12, rax
    jae .sipi_request_info_disjoint
    cmp r14, rbp
    jb .sipi_invalid
.sipi_request_info_disjoint:
    mov rdx, r13
    add rdx, APIC_IPI_SEQUENCE_size
    jc .sipi_invalid
    cmp r13, rax
    jae .sipi_request_sequence_disjoint
    cmp rdx, r14
    ja .sipi_invalid
.sipi_request_sequence_disjoint:
    ; The saved-register/scratch interval is [RSP, entry-RSP). Permit
    ; caller-owned records on either side, but never overlapping this frame.
    lea r10, [rsp + 88]
    cmp r13, r10
    jae .sipi_sequence_stack_disjoint
    cmp rdx, rsp
    jbe .sipi_sequence_stack_disjoint
    jmp .sipi_invalid
.sipi_sequence_stack_disjoint:
    cmp r14, r10
    jae .sipi_request_stack_disjoint
    cmp rax, rsp
    jbe .sipi_request_stack_disjoint
    jmp .sipi_invalid
.sipi_request_stack_disjoint:
    pushfq
    pop rax
    test rax, 0x200
    jnz .sipi_lock
    cmp qword [r12 + APIC_INFO.reserved1], 0
    jne .sipi_invalid
    mov eax, [r12 + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .sipi_state
    mov eax, [r12 + APIC_INFO.flags]
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    jne .sipi_state
    mov eax, [r12 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .sipi_mode_valid
    cmp eax, APIC_MODE_X2APIC
    jne .sipi_unsupported
    test dword [r12 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jz .sipi_state
.sipi_mode_valid:
    cmp [r14 + AP_TRAMPOLINE_REQUEST.apic_info], r12
    jne .sipi_invalid
    cmp [r14 + AP_TRAMPOLINE_REQUEST.sequence], r13
    jne .sipi_invalid
    cmp dword [r14 + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .sipi_invalid
    cmp qword [r14 + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .sipi_invalid
    cmp qword [r14 + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.launch_generation]
    test rax, rax
    jz .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.root_generation]
    test rax, rax
    jz .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.root_physical]
    test rax, 0xFFF
    jnz .sipi_invalid
    test rax, rax
    jz .sipi_invalid
    mov rdx, 0xFFFFF000
    cmp rax, rdx
    ja .sipi_unsupported
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.image_physical]
    cmp rax, 0x1000
    jb .sipi_range
    cmp rax, 0xFF000
    ja .sipi_range
    test rax, (AP_TRAMPOLINE_IMAGE_SIZE - 1)
    jnz .sipi_invalid
    mov r15d, eax
    shr r15d, 12
    test r15d, r15d
    jz .sipi_range
    or r15d, APIC_ICR_STARTUP_BASE
    cmp [r13 + APIC_IPI_SEQUENCE.startup_low_base], r15d
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.image_virtual]
    cmp rax, [r14 + AP_TRAMPOLINE_REQUEST.image_physical]
    jne .sipi_invalid
    test rax, (AP_TRAMPOLINE_IMAGE_SIZE - 1)
    jnz .sipi_invalid
    add rax, AP_TRAMPOLINE_MAILBOX_OFFSET
    jc .sipi_invalid
    mov rbp, rax
    cmp dword [rbp + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_READY
    jne .sipi_state
    cmp dword [rbp + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_NONE
    jne .sipi_state
    mov eax, [r13 + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [rbp + AP_TRAMPOLINE_MAILBOX.apic_id]
    jne .sipi_invalid
    mov r15d, eax
    mov eax, [r12 + APIC_INFO.mode]
    cmp eax, [rbp + AP_TRAMPOLINE_MAILBOX.mode]
    jne .sipi_invalid
    mov eax, [r14 + AP_TRAMPOLINE_REQUEST.root_physical]
    cmp eax, [rbp + AP_TRAMPOLINE_MAILBOX.cr3_low]
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.launch_generation]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.launch_generation]
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.root_generation]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.root_generation]
    jne .sipi_invalid
    mov rax, [r12 + APIC_INFO.local_apic_base]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.local_apic_base]
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.stack_top]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.stack_top]
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.entry]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.entry]
    jne .sipi_invalid
    mov rax, [r14 + AP_TRAMPOLINE_REQUEST.cpu_local]
    cmp rax, [rbp + AP_TRAMPOLINE_MAILBOX.cpu_local]
    jne .sipi_invalid
    cmp dword [rbp + AP_TRAMPOLINE_MAILBOX.flags], AP_TRAMPOLINE_FLAG_NXE
    jne .sipi_invalid
    cmp dword [rbp + AP_TRAMPOLINE_MAILBOX.reserved], 0
    jne .sipi_invalid

    ; Rebuild INIT fields from the validated MADT and compare them to the
    ; caller's prepared sequence. The mailbox and SIPI vector are checked
    ; separately above because the pure planner intentionally leaves vector 0.
    mov rdi, r12
    mov esi, r15d
    mov rdx, rsp
    call apic_prepare_startup_sequence
    test eax, eax
    jnz .sipi_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.mode]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.mode]
    jne .sipi_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.destination_id]
    jne .sipi_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.destination_high]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.destination_high]
    jne .sipi_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.init_assert_low]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.init_assert_low]
    jne .sipi_invalid
    mov eax, [rsp + APIC_IPI_SEQUENCE.init_deassert_low]
    cmp eax, [r13 + APIC_IPI_SEQUENCE.init_deassert_low]
    jne .sipi_invalid

    call paging_global_lock_is_owned
    test eax, eax
    jz .sipi_lock
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    jne .sipi_state
    cmp dword [r12 + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .sipi_send_first
    cmp dword [rel lapic_mapping_status], 1
    jne .sipi_state
    mov rbx, [r12 + APIC_INFO.local_apic_base]
    test rbx, rbx
    jz .sipi_state
    test rbx, 0xFFF
    jnz .sipi_state
    mov r15d, [r13 + APIC_IPI_SEQUENCE.destination_high]
.sipi_send_first:
    mov eax, [r13 + APIC_IPI_SEQUENCE.startup_low_base]
    call .sipi_send_command
    test eax, eax
    jnz .sipi_done
    call .sipi_delay_200us
    test eax, eax
    jnz .sipi_done
    mov eax, [r13 + APIC_IPI_SEQUENCE.startup_low_base]
    call .sipi_send_command
.sipi_done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; EAX=SIPI low command; R15D=destination; RBX=xAPIC mapping.
.sipi_send_command:
    mov r8d, eax
    cmp dword [r12 + APIC_INFO.mode], APIC_MODE_X2APIC
    jne .sipi_send_xapic
    mov r9d, APIC_ICR_POLL_BUDGET
.sipi_x2_wait:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .sipi_x2_write
    pause
    dec r9d
    jnz .sipi_x2_wait
    jmp .sipi_timeout
.sipi_x2_write:
    mov ecx, APIC_MSR_X2APIC_ICR
    mov eax, r8d
    mov edx, r15d
    wrmsr
    mov r9d, APIC_ICR_POLL_BUDGET
.sipi_x2_poll:
    mov ecx, APIC_MSR_X2APIC_ICR
    rdmsr
    test eax, APIC_ICR_DELIVERY_STATUS
    jnz .sipi_x2_busy
    xor eax, eax
    ret
.sipi_x2_busy:
    pause
    dec r9d
    jnz .sipi_x2_poll
    jmp .sipi_timeout
.sipi_send_xapic:
    mov r9d, APIC_ICR_POLL_BUDGET
.sipi_xapic_wait:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jz .sipi_xapic_write
    pause
    dec r9d
    jnz .sipi_xapic_wait
    jmp .sipi_timeout
.sipi_xapic_write:
    mov [rbx + APIC_XAPIC_ICR_HIGH_OFFSET], r15d
    mfence
    mov [rbx + APIC_XAPIC_ICR_LOW_OFFSET], r8d
    mov r9d, APIC_ICR_POLL_BUDGET
.sipi_xapic_poll:
    mov eax, [rbx + APIC_XAPIC_ICR_LOW_OFFSET]
    test eax, APIC_ICR_DELIVERY_STATUS
    jnz .sipi_xapic_busy
    xor eax, eax
    ret
.sipi_xapic_busy:
    pause
    dec r9d
    jnz .sipi_xapic_poll
.sipi_timeout:
    mov eax, APIC_STATUS_TIMEOUT
    ret

; One bounded PIT channel-2 interval (~200 us); preserve speaker/gate bits.
.sipi_delay_200us:
    mov dx, 0x61
    in al, dx
    mov r10b, al
    and al, 0xFC
    out dx, al
    mov dx, 0x43
    mov al, 0xB0
    out dx, al
    mov dx, 0x42
    mov ax, APIC_SIPI_DELAY_PIT_TICKS
    out dx, al
    mov al, ah
    out dx, al
    mov dx, 0x61
    in al, dx
    or al, 0x01
    out dx, al
    mov ecx, APIC_SIPI_DELAY_POLL_BUDGET
.sipi_delay_poll:
    in al, dx
    test al, 0x20
    jnz .sipi_delay_done
    dec ecx
    jnz .sipi_delay_poll
    mov eax, APIC_STATUS_TIMEOUT
    jmp .sipi_delay_restore
.sipi_delay_done:
    xor eax, eax
.sipi_delay_restore:
    mov r11d, eax
    mov dx, 0x61
    in al, dx
    and al, 0xFC
    and r10b, 0x03
    or al, r10b
    out dx, al
    mov eax, r11d
    ret

.sipi_invalid:
    mov eax, APIC_STATUS_INVALID
    jmp .sipi_done
.sipi_state:
    mov eax, APIC_STATUS_STATE
    jmp .sipi_done
.sipi_lock:
    mov eax, APIC_STATUS_LOCK
    jmp .sipi_done
.sipi_unsupported:
    mov eax, APIC_STATUS_UNSUPPORTED
    jmp .sipi_done
.sipi_range:
    mov eax, APIC_STATUS_INVALID
    jmp .sipi_done
.sipi_invalid_nostack:
    mov eax, APIC_STATUS_INVALID
    ret

; Complete a received TLB fixed IPI with the mode-specific local APIC EOI.
; RDI=the published APIC_INFO record. This is kept in the APIC module so the
; generic exception dispatcher contains no APIC MSR or MMIO instructions.
apic_tlb_ipi_eoi:
    test rdi, rdi
    jz .tlb_ipi_eoi_done
    lea rax, [rel apic_info_record]
    cmp rdi, rax
    jne .tlb_ipi_eoi_done
    cmp dword [rdi + APIC_INFO.mode], APIC_MODE_X2APIC
    jne .tlb_ipi_eoi_xapic
    mov ecx, APIC_MSR_X2APIC_EOI
    xor eax, eax
    xor edx, edx
    wrmsr
    ret
.tlb_ipi_eoi_xapic:
    cmp dword [rdi + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .tlb_ipi_eoi_done
    mov rax, [rdi + APIC_INFO.local_apic_base]
    test rax, rax
    jz .tlb_ipi_eoi_done
    mov dword [rax + APIC_XAPIC_EOI_OFFSET], 0
.tlb_ipi_eoi_done:
    ret

; paging_smp send_ipi callback:
; RDI=destination APIC ID, RSI=vector, RDX=generation,
; RCX=destination PAGING_SMP_CPU *, R8=APIC_INFO* cookie.
; Returns EAX=1 only after the bounded hardware IPI write completes.
; The caller already owns the global mutation lock; this routine never takes it.
apic_send_tlb_ipi:
    test rcx, rcx
    jz .tlb_ipi_callback_invalid_nostack
    test rcx, (PAGING_SMP_CPU_size - 1)
    jnz .tlb_ipi_callback_invalid_nostack
    test r8, r8
    jz .tlb_ipi_callback_invalid_nostack
    test r8, 7
    jnz .tlb_ipi_callback_invalid_nostack
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12d, edi
    mov r13d, esi
    mov r14, rdx
    mov r15, rcx
    mov rbx, r8
    lea rax, [rel apic_info_record]
    cmp rbx, rax
    jne .tlb_ipi_callback_invalid

    test r14, r14
    jz .tlb_ipi_callback_invalid
    cmp r13d, PAGING_SMP_VECTOR_TLB
    jne .tlb_ipi_callback_invalid
    cmp [r15 + PAGING_SMP_CPU.apic_id], r12d
    jne .tlb_ipi_callback_invalid
    cmp [r15 + PAGING_SMP_CPU.request_generation], r14
    jne .tlb_ipi_callback_invalid
    mov eax, [r15 + PAGING_SMP_CPU.flags]
    test eax, ~PAGING_SMP_CPU_FLAG_MASK
    jnz .tlb_ipi_callback_invalid
    and eax, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    cmp eax, (PAGING_SMP_CPU_FLAG_VALID | PAGING_SMP_CPU_FLAG_PRESENT | PAGING_SMP_CPU_FLAG_ONLINE)
    jne .tlb_ipi_callback_invalid

    mov rdi, rbx
    mov esi, r12d
    mov edx, r13d
    call apic_send_fixed_ipi
    test eax, eax
    jnz .tlb_ipi_callback_failed
    mov eax, 1
    jmp .tlb_ipi_callback_done
.tlb_ipi_callback_invalid:
    xor eax, eax
    jmp .tlb_ipi_callback_done
.tlb_ipi_callback_failed:
    xor eax, eax
.tlb_ipi_callback_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.tlb_ipi_callback_invalid_nostack:
    xor eax, eax
    ret
