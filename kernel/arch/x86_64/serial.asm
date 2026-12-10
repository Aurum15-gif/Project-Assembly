; Project Assembly - minimal polling 16550 UART diagnostics.
; COM1 is optional. Output is bounded so a missing or wedged UART cannot
; prevent the kernel from continuing or make a fatal exception hang forever.

bits 64
default rel

global arch_serial_init
global arch_serial_write

%define COM1_BASE       0x3F8
%define UART_RBR_THR    (COM1_BASE + 0)
%define UART_IER        (COM1_BASE + 1)
%define UART_FCR        (COM1_BASE + 2)
%define UART_LCR        (COM1_BASE + 3)
%define UART_MCR        (COM1_BASE + 4)
%define UART_LSR        (COM1_BASE + 5)
%define UART_LSR_THRE   0x20
%define UART_POLL_LIMIT 0x10000

section .text progbits alloc exec nowrite align=16

; Detect a basic UART response and configure 115200 baud, 8 data bits,
; no parity, one stop bit, FIFO enabled. Interrupts remain disabled.
arch_serial_init:
    mov byte [rel serial_ready], 0
    mov dx, UART_LSR
    in al, dx
    cmp al, 0xFF                    ; Typical value for an unmapped I/O port
    je .done

    mov dx, UART_IER
    xor al, al
    out dx, al                      ; Disable UART interrupts

    mov dx, UART_LCR
    mov al, 0x80                    ; Divisor latch access
    out dx, al
    mov dx, UART_RBR_THR
    mov al, 1                       ; Divisor = 1 at 115200 base clock
    out dx, al
    mov dx, UART_IER
    xor al, al
    out dx, al
    mov dx, UART_LCR
    mov al, 0x03                    ; 8N1, DLAB clear
    out dx, al
    mov dx, UART_FCR
    mov al, 0xC7                    ; Enable/clear FIFO, 14-byte threshold
    out dx, al
    mov dx, UART_MCR
    mov al, 0x0B                    ; DTR, RTS, OUT2
    out dx, al
    mov byte [rel serial_ready], 1
.done:
    ret

; RDI = NUL-terminated ASCII string.
; Characters are dropped after a bounded poll if THR never becomes ready.
; Clobbers RAX, RBX, RCX, RDX, RSI. Preserves nonvolatile registers.
arch_serial_write:
    cmp byte [rel serial_ready], 1
    jne .done
    push rbx
    mov rsi, rdi
.next:
    mov bl, [rsi]
    test bl, bl
    jz .finished
    mov ecx, UART_POLL_LIMIT
.wait:
    mov dx, UART_LSR
    in al, dx
    test al, UART_LSR_THRE
    jnz .send
    loop .wait
    jmp .advance                   ; Timed out: drop this character
.send:
    mov dx, UART_RBR_THR
    mov al, bl
    out dx, al
.advance:
    inc rsi
    jmp .next
.finished:
    pop rbx
.done:
    ret

section .bss nobits alloc noexec write align=1
serial_ready:
    resb 1
