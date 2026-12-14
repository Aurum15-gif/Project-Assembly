bits 64
default rel
%include "include/irq_dispatch.inc"
%include "include/x86_64_descriptor.inc"
global kernel_scheduler_init
global kernel_scheduler_tick
global kernel_scheduler_switch_frame
global kernel_scheduler_enabled
global kernel_scheduler_debug_frame
global kernel_scheduler_debug_rip
global kernel_scheduler_debug_cs
global kernel_scheduler_debug_rflags
extern arch_serial_write
extern arch_serial_write_hex64
extern kernel_scheduler_report_ready
section .text progbits alloc exec nowrite align=16

; Synthetic IRQ frames enter each thread with SysV RSP mod 16 = 8.
kernel_scheduler_init:
    mov byte [rel kernel_scheduler_started], 0
    mov byte [rel kernel_scheduler_current], 0xFF
    mov byte [rel kernel_scheduler_last_output], 0xFF
    mov byte [rel kernel_scheduler_alternations], 0
    mov byte [rel kernel_scheduler_ready], 0
    mov qword [rel kernel_scheduler_switch_frame], 0
    lea rdi, [rel kernel_thread_a_stack_top]
    sub rdi, IRQ_FRAME_size + 8
    mov rsi, rdi
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    rep stosq
    mov rdi, rsi
    lea rax, [rel kernel_scheduler_thread_a]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    ; New threads start with IF clear, enabling it only at their first wait.
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    lea rax, [rel kernel_scheduler_thread_exit]
    mov [rdi + IRQ_FRAME_size], rax
    mov [rel kernel_scheduler_thread_frames], rdi
    lea rdi, [rel kernel_thread_b_stack_top]
    sub rdi, IRQ_FRAME_size + 8
    mov rsi, rdi
    xor eax, eax
    mov ecx, IRQ_FRAME_size / 8
    rep stosq
    mov rdi, rsi
    lea rax, [rel kernel_scheduler_thread_b]
    mov [rdi + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rdi + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    lea rax, [rel kernel_scheduler_thread_exit]
    mov [rdi + IRQ_FRAME_size], rax
    mov [rel kernel_scheduler_thread_frames + 8], rdi

    ; Temporary native-boot diagnostics: confirm both synthetic frames and
    ; their CS selectors before the first timer-driven context switch.
    sub rsp, 8
    lea rdi, [rel scheduler_frame_debug]
    call arch_serial_write
    mov rdi, [rel kernel_scheduler_thread_frames]
    call arch_serial_write_hex64
    mov rdi, [rel kernel_scheduler_thread_frames + 8]
    call arch_serial_write_hex64
    mov rax, [rel kernel_scheduler_thread_frames]
    mov rdi, [rax + IRQ_FRAME_CS_OFFSET]
    call arch_serial_write_hex64
    mov rax, [rel kernel_scheduler_thread_frames + 8]
    mov rdi, [rax + IRQ_FRAME_CS_OFFSET]
    call arch_serial_write_hex64
    add rsp, 8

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
    mov [rel kernel_scheduler_debug_frame], rax
    mov rcx, [rax + IRQ_FRAME_RIP_OFFSET]
    mov [rel kernel_scheduler_debug_rip], rcx
    mov rcx, [rax + IRQ_FRAME_CS_OFFSET]
    mov [rel kernel_scheduler_debug_cs], rcx
    mov rcx, [rax + IRQ_FRAME_RFLAGS_OFFSET]
    mov [rel kernel_scheduler_debug_rflags], rcx
    mov [rel kernel_scheduler_switch_frame], rax
    ret

; RDI = thread ID (0=A, 1=B). Return the number of observed output changes.
kernel_scheduler_note_output:
    cmp edi, 1
    ja .scheduler_output_return
    movzx eax, byte [rel kernel_scheduler_last_output]
    cmp eax, edi
    je .scheduler_output_return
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

kernel_scheduler_thread_exit:
    cli
.scheduler_thread_exit_halt:
    hlt
    jmp .scheduler_thread_exit_halt

section .rdata progbits alloc noexec nowrite align=8
scheduler_frame_debug: db 'Project Assembly: scheduler frame pointers and CS selectors (hex): ', 0
scheduler_thread_a_output: db 'A', 13, 10, 0
scheduler_thread_b_output: db 'B', 13, 10, 0

section .bss nobits alloc noexec write align=16
alignb 8
kernel_scheduler_switch_frame:
    resq 1
kernel_scheduler_debug_frame:
    resq 1
kernel_scheduler_debug_rip:
    resq 1
kernel_scheduler_debug_cs:
    resq 1
kernel_scheduler_debug_rflags:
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
