; Project Assembly - initial x86-64 kernel entry
; The image header the loader checks, and the first instructions: set up a
; private stack, clear the kernel's memory, and call Rust.

bits 64
default rel

%include "bootinfo.inc"

global kernel_entry
extern kernel_start
extern kernel_halt
extern kernel_stack_top
extern __bss_start
extern __bss_end
extern __kernel_memory_size

section .kernel_header progbits alloc noexec nowrite align=8
    dq KERNEL_IMAGE_MAGIC
    dd KERNEL_IMAGE_VERSION
    dd KERNEL_IMAGE_HEADER_SIZE
    dq kernel_entry
    dq __kernel_memory_size

section .text progbits alloc exec nowrite align=16

; The loader jumps here with RDI = boot information pointer.
kernel_entry:
    cli
    cld
    mov rbp, 0
    mov r12, rdi
    lea rsp, [rel kernel_stack_top]
    and rsp, -16

    ; The flat image omits NOLOAD BSS bytes. Clear the complete BSS range,
    ; including the bootstrap stack, before any code relies on it.
    lea rdi, [rel __bss_start]
    lea rax, [rel __bss_end]
    sub rax, rdi
    mov rcx, rax
    xor eax, eax
    rep stosb

    ; Rust does the rest, and never returns.
    mov rdi, r12
    call kernel_start
    jmp kernel_halt
