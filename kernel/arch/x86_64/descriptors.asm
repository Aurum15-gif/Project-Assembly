; Project Assembly - x86-64 descriptor tables and exception entry points.
; This module installs a private flat GDT and a complete 256-entry IDT.
; Vector 32 dispatches the BSP APIC timer after explicit startup registration.

bits 64
default rel

%include "include/x86_64_descriptor.inc"
%include "include/irq_dispatch.inc"
%include "include/apic_info.inc"
%include "include/paging_smp.inc"
%include "include/ap_trampoline.inc"

%include "include/transition_state.inc"
%include "include/ap_trampoline.inc"

global isr_0
global isr_1
global isr_2
global isr_3
global isr_4
global isr_5
global isr_6
global isr_7
global isr_8
global isr_9
global isr_10
global isr_11
global isr_12
global isr_13
global isr_14
global isr_15
global isr_16
global isr_17
global isr_18
global isr_19
global isr_20
global isr_21
global isr_22
global isr_23
global isr_24
global isr_25
global isr_26
global isr_27
global isr_28
global isr_29
global isr_30
global isr_31
global gdtr
global idtr
global gdt_tss_descriptor
global double_fault_stack_top
global nmi_stack_top
global machine_check_stack_top
global isr_default
global isr_timer_irq32
global isr_tlb_ipi
global gdt64
global idt_table
global tss64
global privilege_stack_top
extern kernel_timer_irq_dispatch
extern idt_set_gate
global isr_ap_timer_irq33
global isr_user_syscall
global kernel_breakpoint_count
global kernel_breakpoint_test_rsp
global kernel_breakpoint_test_rflags
global kernel_exception_dispatch
global kernel_exception_dispatch_end
global isr_common
global isr_syscall_entry
global isr_common_end
global fault_diagnostics_start
global fault_diagnostics_end
global exception_halt_message
global exception_halt_message_end
global exception_cs_diagnostic
global exception_cs_diagnostic_end
global nmi_exception_message
global nmi_exception_message_end
global mce_exception_message
global mce_exception_message_end
global double_fault_exception_message
global double_fault_exception_message_end
global double_fault_test_trigger
global double_fault_test_trigger_end
global double_fault_test_armed
extern arch_serial_write
extern arch_serial_write_hex64
extern kernel_scheduler_switch_frame
extern kernel_user_exit_handler
extern address_space_build_stage
extern apic_info_record
extern paging_smp_info_record
extern paging_smp_ipi_smoke_armed
extern paging_smp_ipi_smoke_count
extern paging_smp_ipi_last_error
extern paging_smp_current_apic_id
extern paging_smp_find_cpu
extern paging_smp_handle_tlb_ipi
extern apic_tlb_ipi_eoi


%define TSS_SIZE                    BSP_TSS_SIZE
%define TSS_LIMIT                   BSP_TSS_LIMIT
%define TSS_RSP0                    BSP_TSS_RSP0
%define TSS_IST1                    BSP_TSS_IST1
%define TSS_IST2                    BSP_TSS_IST2
%define TSS_IST3                    BSP_TSS_IST3
%define TSS_IO_MAP_BASE             BSP_TSS_IO_MAP_BASE
%define EARLY_STACK_BYTES           BSP_TSS_STACK_BYTES

section .text progbits alloc exec nowrite align=16

; The processor pushes an error code for these exception vectors.
%macro ISR_ERROR_CODE 1
isr_%1:
    push qword %1
    jmp isr_common
%endmacro

; The processor does not push an error code for these vectors.
%macro ISR_NO_ERROR_CODE 1
isr_%1:
    push qword 0
    push qword %1
    jmp isr_common
%endmacro

ISR_NO_ERROR_CODE 0
ISR_NO_ERROR_CODE 1
ISR_NO_ERROR_CODE 2
ISR_NO_ERROR_CODE 3
ISR_NO_ERROR_CODE 4
ISR_NO_ERROR_CODE 5
ISR_NO_ERROR_CODE 6
ISR_NO_ERROR_CODE 7
ISR_ERROR_CODE    8
ISR_NO_ERROR_CODE 9
ISR_ERROR_CODE    10
ISR_ERROR_CODE    11
ISR_ERROR_CODE    12
ISR_ERROR_CODE    13
ISR_ERROR_CODE    14
ISR_NO_ERROR_CODE 15
ISR_NO_ERROR_CODE 16
ISR_ERROR_CODE    17
ISR_NO_ERROR_CODE 18
ISR_NO_ERROR_CODE 19
ISR_NO_ERROR_CODE 20
ISR_ERROR_CODE    21
ISR_NO_ERROR_CODE 22
ISR_NO_ERROR_CODE 23
ISR_NO_ERROR_CODE 24
ISR_NO_ERROR_CODE 25
ISR_NO_ERROR_CODE 26
ISR_NO_ERROR_CODE 27
ISR_NO_ERROR_CODE 28
ISR_ERROR_CODE    29
ISR_ERROR_CODE    30
ISR_NO_ERROR_CODE 31

isr_tlb_ipi:
    push qword 0
    push qword PAGING_SMP_VECTOR_TLB
    jmp isr_common

; CPL3 exit requests enter the same normalized 176-byte long-mode frame. The
; CPU supplies saved user RSP/SS because this gate crosses to CPL0 via TSS.RSP0.
isr_user_syscall:
    push qword 0
    push qword BSP_USER_SYSCALL_VECTOR
    jmp isr_common

isr_default:
    push qword 0
    push qword 255
    jmp isr_common

; M227: Linux x86-64 SYSCALL entry. The CPU saved the user RIP in RCX and
; RFLAGS in R11, loaded CS/SS from STAR, and cleared IF/DF/TF/AC through
; SFMASK; RSP is still the user stack. Switch to TSS.RSP0 and build the same
; normalized frame as the INT 0x80 gate (user SS/RSP/RFLAGS/CS/RIP, error 0,
; syscall vector), so one validated dispatcher serves both entry paths. The
; return uses the common IRETQ, which restores the user RFLAGS from R11.
; Only the BSP runs CPL3 code today, so one scratch slot holds the user RSP.
isr_syscall_entry:
    mov [rel syscall_user_rsp_scratch], rsp
    mov rsp, [rel tss64 + TSS_RSP0]
    push qword BSP_USER_DS_SELECTOR
    push qword [rel syscall_user_rsp_scratch]
    push r11
    push qword BSP_USER_CS_SELECTOR
    push rcx
    push qword 0
    push qword BSP_USER_SYSCALL_VECTOR
    jmp isr_common

; Vector 32 uses the same normalized frame shape as CPU exceptions. The
; interrupt gate clears IF on entry; the callback returns through IRETQ.
isr_timer_irq32:
    push qword 0
    push qword 32
    jmp isr_timer_irq_common

isr_timer_irq_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    mov r12, rsp
    and rsp, -16
    call kernel_timer_irq_dispatch
    mov rsp, r12
    mov rax, [rel kernel_scheduler_switch_frame]
    test rax, rax
    jz .timer_irq_restore_current
    mov rsp, rax
    mov qword [rel kernel_scheduler_switch_frame], 0
.timer_irq_restore_current:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

; AP-local vector 33 has an isolated restore path: unlike vector 32 it
; must never read or clear the BSP's shared scheduler_switch_frame.
isr_ap_timer_irq33:
    push qword 0
    push qword 33
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    mov r12, rsp
    and rsp, -16
    call kernel_timer_irq_dispatch
    mov rsp, r12
    ; Vector 33 switches only through the interrupted AP's CPU-local pending
    ; frame. The BSP's shared scheduler_switch_frame is never consulted here.
    mov rax, [r12 + IRQ_FRAME_R12_OFFSET]
    test rax, rax
    jz .ap_timer_irq_restore_current
    mov rbx, [rax + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread]
    test rbx, rbx
    jz .ap_timer_irq_restore_current
    mov qword [rax + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], 0
    mov rsp, rbx
.ap_timer_irq_restore_current:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

; Common stack at entry to kernel_exception_dispatch (RDI points here):
; +0..+112: R15,R14,R13,R12,R11,R10,R9,R8,RDI,RSI,RBP,RDX,RCX,RBX,RAX
; +120: vector, +128: error code, +136: RIP, +144: CS, +152: RFLAGS,
; +160: saved RSP, +168: saved SS. Long mode always pushes RSP/SS; IST only
; changes the stack receiving this same 176-byte hardware/software frame.
isr_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    mov r12, rsp
    and rsp, -16
    call kernel_exception_dispatch
    mov rsp, r12

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq
isr_common_end:

; Fatal path: preserve enough state in symbols for a debugger or future
; serial/diagnostic output, then halt. No recovery is attempted yet.
kernel_exception_dispatch:
    cli
    ; The TLB shootdown IPI is handled on the receiving CPU with IF clear.
    ; The armed self-IPI smoke uses the same hardware vector but bypasses the
    ; mailbox handler, proving real delivery/EOI before any AP is admitted.
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], PAGING_SMP_VECTOR_TLB
    jne .exception_check_breakpoint
    cmp byte [rel paging_smp_ipi_smoke_armed], 1
    jne .exception_tlb_ipi_live
    push r12
    call paging_smp_current_apic_id
    cmp eax, [rel apic_info_record + APIC_INFO.bsp_apic_id]
    jne .exception_tlb_ipi_smoke_wrong_cpu
    mov byte [rel paging_smp_ipi_smoke_armed], 0
    inc qword [rel paging_smp_ipi_smoke_count]
    mov dword [rel paging_smp_ipi_last_error], 0
    pop r12
    jmp .exception_tlb_ipi_eoi
.exception_tlb_ipi_smoke_wrong_cpu:
    mov dword [rel paging_smp_ipi_last_error], PAGING_SMP_STATUS_OWNER
    pop r12
    jmp .exception_tlb_ipi_eoi
.exception_tlb_ipi_live:
    push r12
    call paging_smp_current_apic_id
    mov esi, eax
    lea rdi, [rel paging_smp_info_record]
    call paging_smp_find_cpu
    test rax, rax
    jz .exception_tlb_ipi_no_cpu
    mov rdi, rax
    call paging_smp_handle_tlb_ipi
    mov [rel paging_smp_ipi_last_error], eax
    pop r12
    jmp .exception_tlb_ipi_eoi
.exception_tlb_ipi_no_cpu:
    mov dword [rel paging_smp_ipi_last_error], PAGING_SMP_STATUS_NOT_FOUND
    pop r12
.exception_tlb_ipi_eoi:
    sub rsp, 8
    lea rdi, [rel apic_info_record]
    call apic_tlb_ipi_eoi
    add rsp, 8
    ret
.exception_check_breakpoint:
    ; The bootstrap exit vector is accepted only through the kernel's exact
    ; process-state/CR3 validator. Success rewrites the return frame to CPL0.
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], BSP_USER_SYSCALL_VECTOR
    jne .exception_check_breakpoint_body
    push r12
    mov r12, rdi
    call kernel_user_exit_handler
    test eax, eax
    jnz .exception_user_exit_invalid
    pop r12
    ret
.exception_user_exit_invalid:
    mov rdi, r12
    pop r12
    jmp .exception_record_state
.exception_check_breakpoint_body:
    ; #BP is a resumable kernel exception: the CPU saved the address after
    ; INT3, so count it and return through the common IRETQ frame.
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 3
    jne .exception_check_test_nmi
    inc qword [rel kernel_breakpoint_count]
    ret
.exception_check_test_nmi:
    ; A private QEMU test may arm exactly one NMI to wake a BSP halted in the
    ; idle loop. Return only for vector 2, consume the flag before IRETQ, and
    ; leave every ordinary NMI on the existing fatal path.
    cmp byte [rel double_fault_test_armed], 1
    jne .exception_record_state
    cmp qword [rdi + 120], 2
    jne .exception_record_state
    mov byte [rel double_fault_test_armed], 0
    ret
.exception_record_state:
    mov rax, [rdi + 120]
    mov [rel last_exception_vector], rax
    mov rax, [rdi + 128]
    mov [rel last_exception_error], rax
    mov rax, [rdi + 136]
    mov [rel last_exception_rip], rax
    mov rax, [rdi + 144]
    mov [rel last_exception_cs], rax
    mov rax, [rdi + 152]
    mov [rel last_exception_rflags], rax
    mov rax, [rdi + 80]
    mov [rel last_exception_rbp], rax
    mov rax, [rdi + 160]
    mov [rel last_exception_saved_rsp], rax
    mov rax, [rdi + 72]
    mov [rel last_exception_rsi], rax
    mov rax, [rdi + 112]
    mov [rel last_exception_rax], rax
    ; CR2 is meaningful for a page fault; record it for every exception as a
    ; raw diagnostic register value, without assuming it is otherwise valid.
    mov rax, cr2
    mov [rel last_exception_cr2], rax
    ; The NMI-specific marker is emitted only when vector 2 was delivered.
    ; This lets the QEMU monitor test distinguish an actual NMI dispatch from
    ; an unrelated fatal exception.
    cmp qword [rel last_exception_vector], 2
    jne .exception_check_mce
    sub rsp, 8
    lea rdi, [rel nmi_exception_message]
    call arch_serial_write
    add rsp, 8
.exception_check_mce:
    cmp qword [rel last_exception_vector], 18
    jne .exception_check_double_fault
    sub rsp, 8
    lea rdi, [rel mce_exception_message]
    call arch_serial_write
    add rsp, 8
.exception_check_double_fault:
    ; Vector 8 arrives through IST1. Its marker distinguishes the emergency
    ; double-fault path from other fatal exceptions in serial diagnostics.
    cmp qword [rel last_exception_vector], 8
    jne .exception_generic_message
    sub rsp, 8
    lea rdi, [rel double_fault_exception_message]
    call arch_serial_write
    add rsp, 8
.exception_generic_message:
    ; Diagnostic output is optional and bounded. Stack alignment follows the
    ; System V AMD64 ABI expected by the serial routine.
    sub rsp, 8
    lea rdi, [rel exception_halt_message]
    call arch_serial_write
.exception_halt:
    sub rsp, 8
    lea rdi, [rel exception_vector_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_vector]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_error_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_error]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_rip_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_rip]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_cs_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_cs]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_cr2_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_cr2]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_rbp_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_rbp]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_saved_rsp_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_saved_rsp]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_rsi_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_rsi]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_rax_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov rdi, [rel last_exception_rax]
    call arch_serial_write_hex64
    add rsp, 8
    sub rsp, 8
    lea rdi, [rel exception_build_stage_diagnostic]
    call arch_serial_write
    add rsp, 8
    sub rsp, 8
    mov edi, [rel address_space_build_stage]
    call arch_serial_write_hex64
    add rsp, 8
    hlt
    jmp .exception_halt
kernel_exception_dispatch_end:

; Isolated QEMU test entry: after the armed wake-up NMI returns to this
; address on the original valid stack, move RSP to a non-canonical address.
; PUSH raises #SS; failure to stack that #SS raises #DF through IST1.
double_fault_test_trigger:
    mov rsp, 0x0200000000000008
    push rax
    ud2                         ; reached only if the test precondition failed
double_fault_test_trigger_end:

section .rdata progbits alloc noexec nowrite align=1
exception_halt_message:
    db 'Project Assembly: fatal CPU exception; system halted', 13, 10, 0
exception_halt_message_end:
exception_vector_diagnostic:
    db 'Project Assembly: exception vector (hex): ', 0
exception_error_diagnostic:
    db 'Project Assembly: exception error (hex): ', 0
exception_rip_diagnostic:
    db 'Project Assembly: exception RIP (hex): ', 0
exception_cs_diagnostic:
    db 'Project Assembly: exception CS (hex): ', 0
exception_cs_diagnostic_end:
exception_cr2_diagnostic:
    db 'Project Assembly: exception CR2 (hex): ', 0
exception_build_stage_diagnostic:
    db 'Project Assembly: address-space build stage (hex): ', 0
exception_rbp_diagnostic:
    db 'Project Assembly: fault-frame RBP (hex): ', 0
exception_saved_rsp_diagnostic:
    db 'Project Assembly: fault-frame saved RSP (hex): ', 0
exception_rsi_diagnostic:
    db 'Project Assembly: fault-frame RSI (hex): ', 0
exception_rax_diagnostic:
    db 'Project Assembly: fault-frame RAX (hex): ', 0
nmi_exception_message:
    db 'Project Assembly: NMI vector 2 dispatched', 13, 10, 0
nmi_exception_message_end:
mce_exception_message:
    db 'Project Assembly: machine-check vector 18 dispatched', 13, 10, 0
mce_exception_message_end:
double_fault_exception_message:
    db 'Project Assembly: double-fault vector 8 dispatched', 13, 10, 0
double_fault_exception_message_end:

section .data progbits alloc noexec write align=8

gdt64:
    dq 0x0000000000000000          ; Null descriptor
    dq BSP_GDT_CODE_DESCRIPTOR     ; Ring 0, 64-bit code
    dq BSP_GDT_DATA_DESCRIPTOR     ; Ring 0, data
    dq BSP_GDT_USER_DATA_DESCRIPTOR ; Ring 3, data (selector RPL=3)
    dq BSP_GDT_USER_CODE_DESCRIPTOR ; Ring 3, 64-bit code (selector RPL=3)
gdt_tss_descriptor:
    dq 0                            ; TSS descriptor low qword (filled at runtime)
    dq 0                            ; TSS descriptor high qword

gdt64_end:

gdtr:
    dw gdt64_end - gdt64 - 1
    dq 0

idtr:
    dw BSP_IDT_BYTE_SIZE - 1
    dq 0

section .bss nobits alloc noexec write align=16

alignb 16
idt_table:
    resb BSP_IDT_BYTE_SIZE

alignb 8
syscall_user_rsp_scratch:
    resq 1
kernel_breakpoint_count:
    resq 1
alignb 8
kernel_breakpoint_test_rsp:
    resq 1
alignb 8
kernel_breakpoint_test_rflags:
    resq 1

alignb 8
fault_diagnostics_start:
double_fault_test_armed:
    resb 1
alignb 8
last_exception_vector:
    resq 1
last_exception_error:
    resq 1
last_exception_rip:
    resq 1
last_exception_cs:
    resq 1
last_exception_rflags:
    resq 1
last_exception_cr2:
    resq 1
last_exception_rbp:
    resq 1
last_exception_saved_rsp:
    resq 1
last_exception_rsi:
    resq 1
last_exception_rax:
    resq 1
fault_diagnostics_end:

alignb 16
tss64:
    resb TSS_SIZE

; Separate, page-aligned stacks. These are intentionally modest bootstrap
; stacks; future SMP setup will allocate a per-CPU TSS and stack set.
alignb 4096
privilege_stack_bottom:
    resb EARLY_STACK_BYTES
privilege_stack_top:

alignb 4096
double_fault_stack_bottom:
    resb EARLY_STACK_BYTES
double_fault_stack_top:

alignb 4096
nmi_stack_bottom:
    resb EARLY_STACK_BYTES
nmi_stack_top:

alignb 4096
machine_check_stack_bottom:
    resb EARLY_STACK_BYTES
machine_check_stack_top:
