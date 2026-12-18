; Project Assembly - minimal polling 16550 UART diagnostics.
; COM1 is optional. Output is bounded so a missing or wedged UART cannot
; prevent the kernel from continuing or make a fatal exception hang forever.

bits 64
default rel

global arch_serial_init
global arch_serial_write
global arch_serial_write_bytes
global arch_serial_write_hex64
global arch_serial_write_end
global serial_ready
global serial_ready_end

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

; RDI = unsigned 64-bit value. Emit exactly 16 uppercase hexadecimal digits.
; Preserves SysV nonvolatile registers and aligns RSP before the nested call.
arch_serial_write_hex64:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    lea r12, [rel serial_hex_buffer]
    lea r13, [rel serial_hex_digits]
    mov ecx, 16
.hex_next:
    mov rax, rbx
    shr rax, 60
    mov al, [r13 + rax]
    mov [r12], al
    inc r12
    shl rbx, 4
    dec ecx
    jnz .hex_next
    mov byte [r12], 13
    mov byte [r12 + 1], 10
    mov byte [r12 + 2], 0
    lea rdi, [rel serial_hex_buffer]
    call arch_serial_write
    pop r13
    pop r12
    pop rbx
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
arch_serial_write_end:

; M228: arch_serial_write_bytes(RDI=buffer, RSI=byte count) writes exactly
; RSI bytes, including NULs, with the same bounded per-byte THR wait.
arch_serial_write_bytes:
    cmp byte [rel serial_ready], 1
    jne .bytes_done
    push rbx
    mov r8, rdi
    mov r9, rsi
.bytes_next:
    test r9, r9
    jz .bytes_finished
    mov bl, [r8]
    mov ecx, UART_POLL_LIMIT
.bytes_wait:
    mov dx, UART_LSR
    in al, dx
    test al, UART_LSR_THRE
    jnz .bytes_send
    loop .bytes_wait
    jmp .bytes_advance
.bytes_send:
    mov dx, UART_RBR_THR
    mov al, bl
    out dx, al
.bytes_advance:
    inc r8
    dec r9
    jmp .bytes_next
.bytes_finished:
    pop rbx
.bytes_done:
    ret

section .rdata progbits alloc noexec nowrite align=1
serial_hex_digits:
    db "0123456789ABCDEF"

section .bss nobits alloc noexec write align=1
serial_ready:
    resb 1
serial_ready_end:
serial_hex_buffer:
    resb 19
