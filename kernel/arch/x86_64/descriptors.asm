; Project Assembly - x86-64 descriptor tables and exception entry points.
; This module installs a private flat GDT and a complete 256-entry IDT.
; Interrupts remain disabled; all vectors currently enter a fatal exception path.

bits 64
default rel

global arch_init_descriptors
global kernel_exception_dispatch

section .text progbits alloc exec nowrite align=16

arch_init_descriptors:
    ; The kernel calls this through the System V AMD64 ABI. The function
    ; enters with RSP modulo 16 = 8; align before its helper calls.
    sub rsp, 8

    ; Build a runtime-correct GDTR base. The kernel is a flat image loaded at
    ; an arbitrary physical address, so link-time absolute pointers are invalid.
    lea rax, [rel gdt64]
    mov [rel gdtr + 2], rax
    lgdt [rel gdtr]

    ; Reload CS with our own 64-bit code descriptor and install kernel data
    ; segments. This removes dependence on firmware-owned descriptor tables.
    push qword 0x08
    lea rax, [rel .reload_cs]
    push rax
    retfq
.reload_cs:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    ; First make every vector point to a safe fatal handler. Specific CPU
    ; exception stubs below replace vectors 0..31 with correct error handling.
    lea rax, [rel isr_default]
    lea rdi, [rel idt_table]
    mov ecx, 256
.fill_default:
    mov [rdi], ax
    mov word [rdi + 2], 0x08
    mov byte [rdi + 4], 0
    mov byte [rdi + 5], 0x8E
    mov rdx, rax
    shr rdx, 16
    mov [rdi + 6], dx
    shr rdx, 16
    mov [rdi + 8], edx
    mov dword [rdi + 12], 0
    add rdi, 16
    loop .fill_default

    ; Install real exception stubs. Error-code exceptions are distinguished
    ; from exceptions for which the processor does not push an error code.
%macro INSTALL_ISR 2
    lea rdi, [rel idt_table + (%1 * 16)]
    lea rsi, [rel isr_%2]
    call idt_set_gate
%endmacro
    INSTALL_ISR 0, 0
    INSTALL_ISR 1, 1
    INSTALL_ISR 2, 2
    INSTALL_ISR 3, 3
    INSTALL_ISR 4, 4
    INSTALL_ISR 5, 5
    INSTALL_ISR 6, 6
    INSTALL_ISR 7, 7
    INSTALL_ISR 8, 8
    INSTALL_ISR 9, 9
    INSTALL_ISR 10, 10
    INSTALL_ISR 11, 11
    INSTALL_ISR 12, 12
    INSTALL_ISR 13, 13
    INSTALL_ISR 14, 14
    INSTALL_ISR 15, 15
    INSTALL_ISR 16, 16
    INSTALL_ISR 17, 17
    INSTALL_ISR 18, 18
    INSTALL_ISR 19, 19
    INSTALL_ISR 20, 20
    INSTALL_ISR 21, 21
    INSTALL_ISR 22, 22
    INSTALL_ISR 23, 23
    INSTALL_ISR 24, 24
    INSTALL_ISR 25, 25
    INSTALL_ISR 26, 26
    INSTALL_ISR 27, 27
    INSTALL_ISR 28, 28
    INSTALL_ISR 29, 29
    INSTALL_ISR 30, 30
    INSTALL_ISR 31, 31
%undef INSTALL_ISR

    ; Publish the IDT only after all gates are complete.
    lea rax, [rel idt_table]
    mov [rel idtr + 2], rax
    lidt [rel idtr]
    add rsp, 8
    ret

; RDI = IDT entry address, RSI = 64-bit handler address.
; Caller-saved registers only are modified.
idt_set_gate:
    mov rax, rsi
    mov [rdi], ax
    mov word [rdi + 2], 0x08
    mov byte [rdi + 4], 0
    mov byte [rdi + 5], 0x8E
    shr rax, 16
    mov [rdi + 6], ax
    shr rax, 16
    mov [rdi + 8], eax
    mov dword [rdi + 12], 0
    ret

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

isr_default:
    push qword 0
    push qword 255
    jmp isr_common

; Common stack at entry to kernel_exception_dispatch (RDI points here):
; +0..+112: R15,R14,R13,R12,R11,R10,R9,R8,RDI,RSI,RBP,RDX,RCX,RBX,RAX
; +120: vector, +128: error code, +136: RIP, +144: CS, +152: RFLAGS.
; The current implementation handles same-privilege exceptions only. A TSS
; and IST stacks will be added before enabling interrupts or user mode.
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

; Fatal path: preserve enough state in symbols for a debugger or future
; serial/diagnostic output, then halt. No recovery is attempted yet.
kernel_exception_dispatch:
    cli
    mov rax, [rdi + 120]
    mov [rel last_exception_vector], rax
    mov rax, [rdi + 128]
    mov [rel last_exception_error], rax
    mov rax, [rdi + 136]
    mov [rel last_exception_rip], rax
.exception_halt:
    hlt
    jmp .exception_halt

section .rodata progbits alloc noexec nowrite align=8

gdt64:
    dq 0x0000000000000000          ; Null descriptor
    dq 0x00AF9A000000FFFF          ; Ring 0, 64-bit code
    dq 0x00CF92000000FFFF          ; Ring 0, data

gdt64_end:

section .data progbits alloc noexec write align=8

gdtr:
    dw gdt64_end - gdt64 - 1
    dq 0

idtr:
    dw (256 * 16) - 1
    dq 0

section .bss nobits alloc noexec write align=16

align 16
idt_table:
    resb 256 * 16

align 8
last_exception_vector:
    resq 1
last_exception_error:
    resq 1
last_exception_rip:
    resq 1
