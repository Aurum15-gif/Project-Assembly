bits 64
default rel
%include "include/irq_dispatch.inc"
%include "include/x86_64_descriptor.inc"
%include "include/ap_trampoline.inc"
global kernel_scheduler_init
global kernel_scheduler_tick
global kernel_scheduler_switch_frame
global kernel_scheduler_enabled
global kernel_scheduler_ap_init
global kernel_scheduler_ap_idle
global kernel_scheduler_ap_timer_tick
extern arch_serial_write
extern kernel_scheduler_report_ready
extern paging_smp_info_record
extern paging_smp_cpu_online
extern apic_enable_local
extern apic_start_local_timer
extern apic_tlb_ipi_eoi
extern apic_info_record
extern paging_smp_current_apic_id
extern ap_startup_resource_request
section .text progbits alloc exec nowrite align=16

; Initialize the AP's scheduler-local context without admitting it online.
; RDI points to the AP_TRAMPOLINE_CPU_LOCAL record. IF must remain clear.
; The BSP will verify this READY/OFFLINE context before releasing startup lock.
kernel_scheduler_ap_init:
    test rdi, rdi
    jz .ap_scheduler_invalid
    test rdi, 15
    jnz .ap_scheduler_invalid
    push rbx
    mov rbx, rdi
    pushfq
    pop rax
    test rax, 0x200
    jnz .ap_scheduler_if_enabled
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY
    jne .ap_scheduler_cache_not_ready
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.descriptor_state], AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY
    jne .ap_scheduler_descriptors_not_ready
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_EMPTY
    jne .ap_scheduler_bad_state
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    cmp rax, AP_TRAMPOLINE_SCHEDULER_STACK_BYTES
    jb .ap_scheduler_bad_stack
    test rax, 15
    jnz .ap_scheduler_bad_stack

    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_BUSY
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE

    ; Build the first per-CPU thread's normalized IRET frame at the bottom
    ; of the ordinary RSP0 stack slice. This avoids overwriting the AP startup
    ; call frames, which are still active near stack_top.
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    mov rsi, rax
    sub rsi, AP_TRAMPOLINE_STACK_SLICE_SIZE
    mov rdi, rsi
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    cld
    rep stosq
    mov rdi, rsi
    mov [rdi + IRQ_FRAME_RDI_OFFSET], rbx
    lea rax, [rel kernel_scheduler_ap_idle]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, 8
    mov [rdi + IRQ_FRAME_RSP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], rdi
    lea rax, [rel kernel_scheduler_ap_idle]
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_idle_entry], rax
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_idle_stack_top], rax
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count], 0
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_runs], 0
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_runs], 0
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_switch_count], 0
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_index], 0xFFFFFFFF
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_started], 0
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_enabled], 0
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame], 0
    mov qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_frame], 0

    ; Two AP-only worker stacks occupy the two pages below the existing
    ; RSP0/IST stack pages. Their normalized frames are private to this CPU.
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, AP_TRAMPOLINE_AP_THREAD_A_STACK_OFFSET
    sub rax, AP_TRAMPOLINE_STACK_SLICE_SIZE
    mov rsi, rax
    mov rdi, rax
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    cld
    rep stosq
    mov rdi, rsi
    mov [rdi + IRQ_FRAME_RDI_OFFSET], rbx
    lea rax, [rel kernel_scheduler_ap_thread_a]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, AP_TRAMPOLINE_AP_THREAD_A_STACK_OFFSET
    sub rax, 8
    mov [rdi + IRQ_FRAME_RSP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame], rdi

    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, AP_TRAMPOLINE_AP_THREAD_B_STACK_OFFSET
    sub rax, AP_TRAMPOLINE_STACK_SLICE_SIZE
    mov rsi, rax
    mov rdi, rax
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    rep stosq
    mov rdi, rsi
    mov [rdi + IRQ_FRAME_RDI_OFFSET], rbx
    lea rax, [rel kernel_scheduler_ap_thread_b]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, AP_TRAMPOLINE_AP_THREAD_B_STACK_OFFSET
    sub rax, 8
    mov [rdi + IRQ_FRAME_RSP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_frame], rdi
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 0
    mfence
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY
    xor eax, eax
    pop rbx
    ret

.ap_scheduler_if_enabled:
    mov eax, 2
    jmp .ap_scheduler_fail
.ap_scheduler_cache_not_ready:
    mov eax, 3
    jmp .ap_scheduler_fail
.ap_scheduler_descriptors_not_ready:
    mov eax, 4
    jmp .ap_scheduler_fail
.ap_scheduler_bad_state:
    mov eax, 5
    jmp .ap_scheduler_fail
.ap_scheduler_bad_stack:
    mov eax, 6
.ap_scheduler_fail:
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], eax
    mfence
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED
    pop rbx
    ret
.ap_scheduler_invalid:
    mov eax, 1
    ret

; First per-CPU kernel thread. AP entry reaches it through the synthetic
; IRQ_FRAME with IF clear; it publishes RUNNING and parks until a later
; milestone installs per-CPU dispatch and admits the CPU online.
kernel_scheduler_ap_idle:
    ; Entered through the synthetic IRQ_FRAME with IF clear. Publish that the
    ; per-CPU idle thread is executing before the BSP accepts AP startup.
    mov r12, rdi
    cmp dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY
    jne .ap_scheduler_idle_fault
    sub rsp, 8
    call apic_enable_local
    add rsp, 8
    test eax, eax
    jnz .ap_scheduler_admission_failed
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING
    mfence
.ap_scheduler_admission_wait:
    cmp dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], (AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE | AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST)
    je .ap_scheduler_admission_requested
    pause
    jmp .ap_scheduler_admission_wait
.ap_scheduler_admission_requested:
    ; The BSP installs the immutable TLB-IPI sender before requesting admission.
    ; This CPU publishes its own active root while IF is clear, then enables
    ; interrupts only after the SMP inventory marks it ONLINE.
    lea rdi, [rel paging_smp_info_record]
    mov esi, [r12 + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    mov rdx, cr3
    and rdx, -4096
    mov rcx, [r12 + AP_TRAMPOLINE_CPU_LOCAL.root_generation]
    sub rsp, 8
    call paging_smp_cpu_online
    add rsp, 8
    test eax, eax
    jnz .ap_scheduler_admission_failed
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE
    mfence
    ; Start this processor's periodic vector-33 timer while IF is still clear.
    ; Its dedicated ISR never touches the BSP's scheduler switch-frame slot.
    sub rsp, 8
    call apic_start_local_timer
    add rsp, 8
    test eax, eax
    jnz .ap_scheduler_admission_failed
    ; The BSP has already validated the initial idle IRET frame. Reuse this
    ; field as the per-CPU pending dispatch-frame publication from now on.
    mov qword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], 0
    mfence
.ap_scheduler_idle_loop:
    sti
    or dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED
    mfence
    hlt
    jmp .ap_scheduler_idle_loop
.ap_scheduler_admission_failed:
    mov [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], eax
    mfence
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED
    jmp .ap_scheduler_idle_fault
.ap_scheduler_idle_fault:
    cli
    hlt
    jmp .ap_scheduler_idle_fault

; Dedicated AP timer callback for vector 33. Validate that the interrupt came
; from the AP associated with the retained CPU-local record, count its tick,
; and EOI locally. The BSP vector-32 scheduler state is never touched.
kernel_scheduler_ap_timer_tick:
    push rbx
    push r12
    sub rsp, 8
    mov r12, rdi                    ; normalized AP interrupt frame
    call paging_smp_current_apic_id
    mov rbx, [r12 + IRQ_FRAME_R12_OFFSET]
    test rbx, rbx
    jnz .ap_timer_tick_validate
    mov rbx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rbx, rbx
    jz .ap_timer_tick_eoi
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 9
    mfence
    jmp .ap_timer_tick_eoi
.ap_timer_tick_validate:
    cmp eax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    jne .ap_timer_tick_bad_cpu
    inc qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count]
    ; The AP timer may tick while BSP completes the remote TLB barrier, but
    ; worker dispatch remains parked until BSP explicitly opens this gate.
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_enabled], 0
    je .ap_timer_tick_eoi
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_started], 0
    jne .ap_timer_tick_running
    ; First AP timer interrupt dispatches from the parked idle context to A.
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_started], 1
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_index], 0
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame]
    test rax, rax
    jz .ap_timer_tick_bad_state
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], rax
    inc qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_switch_count]
    jmp .ap_timer_tick_eoi
.ap_timer_tick_running:
    mov eax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_index]
    cmp eax, 0
    je .ap_timer_tick_save_a
    cmp eax, 1
    jne .ap_timer_tick_bad_state
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_frame], r12
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_index], 0
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame]
    jmp .ap_timer_tick_publish
.ap_timer_tick_save_a:
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame], r12
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_index], 1
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_frame]
.ap_timer_tick_publish:
    test rax, rax
    jz .ap_timer_tick_bad_state
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], rax
    inc qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_switch_count]
    jmp .ap_timer_tick_eoi
.ap_timer_tick_bad_cpu:
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 8
    mfence
    jmp .ap_timer_tick_eoi
.ap_timer_tick_bad_state:
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 10
    mfence
.ap_timer_tick_eoi:
    lea rdi, [rel apic_info_record]
    call apic_tlb_ipi_eoi
    add rsp, 8
    pop r12
    pop rbx
    ret

; These two AP-only threads run on stack pages retained by this CPU's AP
; resource extent. Vector 33 saves their complete frames and alternates them.
kernel_scheduler_ap_thread_a:
    mov r12, rdi
.ap_thread_a_loop:
    cli
    inc qword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_runs]
    sti
    hlt
    jmp .ap_thread_a_loop

kernel_scheduler_ap_thread_b:
    mov r12, rdi
.ap_thread_b_loop:
    cli
    inc qword [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_runs]
    sti
    hlt
    jmp .ap_thread_b_loop

; Synthetic IRQ frames enter each thread with SysV RSP mod 16 = 8.
kernel_scheduler_init:
    mov byte [rel kernel_scheduler_started], 0
    mov byte [rel kernel_scheduler_current], 0xFF
    mov byte [rel kernel_scheduler_last_output], 0xFF
    mov byte [rel kernel_scheduler_alternations], 0
    mov byte [rel kernel_scheduler_ready], 0
    mov qword [rel kernel_scheduler_switch_frame], 0
    lea rdi, [rel kernel_thread_a_stack_top]
    sub rdi, IRQ_FRAME_size
    mov rsi, rdi
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    rep stosq
    mov rdi, rsi
    lea rax, [rel kernel_scheduler_thread_a]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    ; IRETQ in 64-bit mode always restores RSP and SS as well as RIP/CS/RFLAGS.
    ; Start with IF clear; the thread enables interrupts only at its first wait.
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    lea rax, [rel kernel_thread_a_stack_top]
    sub rax, 8
    mov [rdi + IRQ_FRAME_RSP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    mov [rel kernel_scheduler_thread_frames], rdi
    lea rdi, [rel kernel_thread_b_stack_top]
    sub rdi, IRQ_FRAME_size
    mov rsi, rdi
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    rep stosq
    mov rdi, rsi
    lea rax, [rel kernel_scheduler_thread_b]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    lea rax, [rel kernel_thread_b_stack_top]
    sub rax, 8
    mov [rdi + IRQ_FRAME_RSP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    mov [rel kernel_scheduler_thread_frames + 8], rdi

    mov byte [rel kernel_scheduler_enabled], 1
    xor eax, eax
    ret

; RDI is the interrupted normalized frame. First tick starts A; later ticks
; save the outgoing frame and select the other thread's saved frame.
kernel_scheduler_tick:
    cmp byte [rel kernel_scheduler_started], 0
    jne .scheduler_tick_running
    mov byte [rel kernel_scheduler_started], 1
    mov byte [rel kernel_scheduler_current], 0
    mov rax, [rel kernel_scheduler_thread_frames]
    mov [rel kernel_scheduler_switch_frame], rax
    ret
.scheduler_tick_running:
    movzx eax, byte [rel kernel_scheduler_current]
    lea rdx, [rel kernel_scheduler_thread_frames]
    mov [rdx + rax * 8], rdi
    xor eax, 1
    mov [rel kernel_scheduler_current], al
    mov rax, [rdx + rax * 8]
    mov [rel kernel_scheduler_switch_frame], rax
    ret

; RDI = thread ID (0=A, 1=B). Return the length of the current run of
; output changes. M261: a repeated line (one thread woken twice by a
; non-timer interrupt) restarts the run, so a count of 4 means the last five
; lines strictly alternated and the serial log really holds A-B-A-B.
kernel_scheduler_note_output:
    cmp edi, 1
    ja .scheduler_output_return
    movzx eax, byte [rel kernel_scheduler_last_output]
    cmp eax, edi
    jne .scheduler_output_changed
    mov byte [rel kernel_scheduler_alternations], 0
    jmp .scheduler_output_return
.scheduler_output_changed:
    mov [rel kernel_scheduler_last_output], dil
    inc byte [rel kernel_scheduler_alternations]
.scheduler_output_return:
    movzx eax, byte [rel kernel_scheduler_alternations]
    ret

kernel_scheduler_thread_a:
    lea rsp, [rel kernel_thread_a_stack_top]
    sub rsp, 16
.scheduler_thread_a_loop:
    cli
    lea rdi, [rel scheduler_thread_a_output]
    call arch_serial_write
    xor edi, edi
    call kernel_scheduler_note_output
    cmp eax, 4
    jb .scheduler_thread_a_wait
    cmp byte [rel kernel_scheduler_ready], 0
    jne .scheduler_thread_a_wait
    mov byte [rel kernel_scheduler_ready], 1
    call kernel_scheduler_report_ready
.scheduler_thread_a_wait:
    sti
    hlt
    jmp .scheduler_thread_a_loop

kernel_scheduler_thread_b:
    lea rsp, [rel kernel_thread_b_stack_top]
    sub rsp, 16
.scheduler_thread_b_loop:
    cli
    lea rdi, [rel scheduler_thread_b_output]
    call arch_serial_write
    mov edi, 1
    call kernel_scheduler_note_output
    cmp eax, 4
    jb .scheduler_thread_b_wait
    cmp byte [rel kernel_scheduler_ready], 0
    jne .scheduler_thread_b_wait
    mov byte [rel kernel_scheduler_ready], 1
    call kernel_scheduler_report_ready
.scheduler_thread_b_wait:
    sti
    hlt
    jmp .scheduler_thread_b_loop

section .rdata progbits alloc noexec nowrite align=8
scheduler_thread_a_output: db 'A', 13, 10, 0
scheduler_thread_b_output: db 'B', 13, 10, 0

section .bss nobits alloc noexec write align=16
alignb 8
kernel_scheduler_switch_frame:
    resq 1
kernel_scheduler_thread_frames: resq 2
kernel_scheduler_enabled:
    resb 1
kernel_scheduler_started: resb 1
kernel_scheduler_current: resb 1
kernel_scheduler_last_output: resb 1
kernel_scheduler_alternations: resb 1
kernel_scheduler_ready: resb 1
alignb 4096
kernel_thread_a_stack_bottom: resb 16384
kernel_thread_a_stack_top:
alignb 4096
kernel_thread_b_stack_bottom: resb 16384
kernel_thread_b_stack_top:
