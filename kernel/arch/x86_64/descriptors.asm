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

global arch_init_descriptors
global arch_init_ap_descriptors
global arch_verify_user_descriptors
global arch_capture_transition_state
global arch_register_timer_irq_handler
global isr_ap_timer_irq33
global isr_user_syscall
global kernel_breakpoint_count
global kernel_breakpoint_test_rsp
global kernel_breakpoint_test_rflags
global kernel_exception_dispatch
global kernel_exception_dispatch_end
global isr_common
global arch_init_syscall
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

arch_init_descriptors:
    ; The kernel calls this through the System V AMD64 ABI. The function
    ; enters with RSP modulo 16 = 8; align before its helper calls.
    sub rsp, 8

    ; Initialize a 64-bit TSS. Separate IST stacks keep catastrophic faults
    ; from depending on the potentially damaged current kernel stack.
    lea rdi, [rel tss64]
    xor eax, eax
    mov ecx, TSS_SIZE / 8
    rep stosq
    lea rax, [rel privilege_stack_top]
    mov [rel tss64 + TSS_RSP0], rax
    lea rax, [rel double_fault_stack_top]
    mov [rel tss64 + TSS_IST1], rax
    lea rax, [rel nmi_stack_top]
    mov [rel tss64 + TSS_IST2], rax
    lea rax, [rel machine_check_stack_top]
    mov [rel tss64 + TSS_IST3], rax
    mov word [rel tss64 + TSS_IO_MAP_BASE], TSS_SIZE

    ; A 64-bit TSS system descriptor occupies two adjacent GDT slots.
    ; Encode its base at runtime because the flat image has no relocations.
    lea rax, [rel tss64]
    mov word [rel gdt_tss_descriptor], TSS_LIMIT
    mov word [rel gdt_tss_descriptor + 2], ax
    shr rax, 16
    mov byte [rel gdt_tss_descriptor + 4], al
    mov byte [rel gdt_tss_descriptor + 5], BSP_GDT_TSS_ACCESS_AVAILABLE ; Present, ring 0, available TSS
    mov byte [rel gdt_tss_descriptor + 6], 0
    mov byte [rel gdt_tss_descriptor + 7], ah
    shr rax, 16
    mov dword [rel gdt_tss_descriptor + 8], eax
    mov dword [rel gdt_tss_descriptor + 12], 0

    ; Build the runtime GDTR and IDTR bases. The kernel is a flat image loaded
    ; at an arbitrary physical address, so link-time absolute pointers are invalid.
    lea rax, [rel gdt64]
    mov [rel gdtr + 2], rax
    lea rax, [rel idt_table]
    mov [rel idtr + 2], rax

    ; Build the complete IDT in memory before changing descriptor tables.
    ; This keeps the interval using the firmware IDT as short as possible.
    ; First make every vector point to a safe fatal handler. Specific CPU
    ; exception stubs below replace vectors 0..31 with correct error handling.
    lea rax, [rel isr_default]
    lea rdi, [rel idt_table]
    mov ecx, BSP_IDT_ENTRY_COUNT
.fill_default:
    mov [rdi], ax
    mov word [rdi + 2], BSP_KERNEL_CS_SELECTOR
    mov byte [rdi + 4], 0
    mov byte [rdi + 5], BSP_IDT_INTERRUPT_GATE_ATTR
    mov rdx, rax
    shr rdx, 16
    mov [rdi + 6], dx
    shr rdx, 16
    mov [rdi + 8], edx
    mov dword [rdi + 12], 0
    add rdi, BSP_IDT_GATE_BYTES
    loop .fill_default

    ; Install real exception stubs. Error-code exceptions are distinguished
    ; from exceptions for which the processor does not push an error code.
%macro INSTALL_ISR 3
    lea rdi, [rel idt_table + (%1 * BSP_IDT_GATE_BYTES)]
    lea rsi, [rel isr_%2]
    mov edx, %3                         ; IST index: 0=current stack, 1..7=TSS IST
    call idt_set_gate
%endmacro
    INSTALL_ISR 0, 0, 0
    INSTALL_ISR 1, 1, 0
    INSTALL_ISR 2, 2, 2                  ; NMI -> IST2
    INSTALL_ISR 3, 3, 0
    INSTALL_ISR 4, 4, 0
    INSTALL_ISR 5, 5, 0
    INSTALL_ISR 6, 6, 0
    INSTALL_ISR 7, 7, 0
    INSTALL_ISR 8, 8, 1                  ; Double fault -> IST1
    INSTALL_ISR 9, 9, 0
    INSTALL_ISR 10, 10, 0
    INSTALL_ISR 11, 11, 0
    INSTALL_ISR 12, 12, 0
    INSTALL_ISR 13, 13, 0
    INSTALL_ISR 14, 14, 0
    INSTALL_ISR 15, 15, 0
    INSTALL_ISR 16, 16, 0
    INSTALL_ISR 17, 17, 0
    INSTALL_ISR 18, 18, 3                 ; Machine check -> IST3
    INSTALL_ISR 19, 19, 0
    INSTALL_ISR 20, 20, 0
    INSTALL_ISR 21, 21, 0
    INSTALL_ISR 22, 22, 0
    INSTALL_ISR 23, 23, 0
    INSTALL_ISR 24, 24, 0
    INSTALL_ISR 25, 25, 0
    INSTALL_ISR 26, 26, 0
    INSTALL_ISR 27, 27, 0
    INSTALL_ISR 28, 28, 0
    INSTALL_ISR 29, 29, 0
    INSTALL_ISR 30, 30, 0
    INSTALL_ISR 31, 31, 0
%undef INSTALL_ISR

    ; Reserve vector 32 for the BSP timer IRQ path. The gate is present while
    ; IF remains clear; hardware routing is deliberately not enabled here.
    lea rdi, [rel idt_table + (32 * BSP_IDT_GATE_BYTES)]
    lea rsi, [rel isr_timer_irq32]
    xor edx, edx
    call idt_set_gate

    ; Vector 33 is reserved for the AP-local periodic timer. Its ISR has a
    ; dedicated restore path and never consumes the BSP scheduler switch frame.
    lea rdi, [rel idt_table + (33 * BSP_IDT_GATE_BYTES)]
    lea rsi, [rel isr_ap_timer_irq33]
    xor edx, edx
    call idt_set_gate

    ; Vector 0x80 is the one DPL3 entry gate. Every other IDT gate remains
    ; ring-0-only; the handler accepts only the bounded bootstrap exit request.
    lea rdi, [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES)]
    lea rsi, [rel isr_user_syscall]
    xor edx, edx
    call idt_set_gate
    mov byte [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES) + 5], BSP_IDT_USER_GATE_ATTR

    ; Install the owner-validated TLB shootdown IPI vector. The handler is
    ; present before the BSP publishes the sender callback or enables IF.
    lea rdi, [rel idt_table + (PAGING_SMP_VECTOR_TLB * BSP_IDT_GATE_BYTES)]
    lea rsi, [rel isr_tlb_ipi]
    xor edx, edx
    call idt_set_gate

    ; Switch to the private GDT, reload CS and data segments, then load the
    ; already prepared TSS and IDT. The old firmware IDT remains active for
    ; only this short descriptor-transition sequence.
    lgdt [rel gdtr]
    push qword BSP_KERNEL_CS_SELECTOR
    lea rax, [rel .reload_cs]
    push rax
    retfq
.reload_cs:
    mov ax, BSP_KERNEL_DS_SELECTOR
    mov ds, ax
    mov es, ax
    mov ss, ax

    ; The firmware may leave FS/GS selectors pointing into its private GDT.
    ; This kernel uses neither segment for addressing, so clear both selectors
    ; after LGDT and before any later transition-state audit. This also avoids
    ; retaining hidden descriptor-cache state from the retired firmware GDT.
    xor eax, eax
    mov fs, ax
    mov gs, ax

    mov ax, BSP_TSS_SELECTOR
    ltr ax
    lidt [rel idtr]

    add rsp, 8
    ret

; Verify the live BSP GDT, loaded task register, and TSS privilege stack before
; any user-mode transition is permitted. This is a read-only runtime check.
arch_verify_user_descriptors:
    push rbx
    sub rsp, 16
    pushfq
    pop rax
    test rax, 0x200
    jnz .user_descriptor_invalid
    sgdt [rsp]
    cmp word [rsp], BSP_GDT_BYTE_SIZE - 1
    jne .user_descriptor_invalid
    lea rbx, [rel gdt64]
    cmp qword [rsp + 2], rbx
    jne .user_descriptor_invalid
    ; The selectors must name their exact GDT slots with RPL=3.
    mov ax, BSP_USER_DS_SELECTOR
    cmp ax, (BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET | 3)
    jne .user_descriptor_invalid
    mov ax, BSP_USER_CS_SELECTOR
    cmp ax, (BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET | 3)
    jne .user_descriptor_invalid
    mov rax, BSP_GDT_USER_DATA_DESCRIPTOR
    cmp [rbx + BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET], rax
    jne .user_descriptor_invalid
    mov rax, BSP_GDT_USER_CODE_DESCRIPTOR
    cmp [rbx + BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET], rax
    jne .user_descriptor_invalid
    str ax
    cmp ax, BSP_TSS_SELECTOR
    jne .user_descriptor_invalid
    cmp byte [rbx + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 5], BSP_GDT_TSS_ACCESS_BUSY
    jne .user_descriptor_invalid
    mov rax, [rel tss64 + BSP_TSS_RSP0]
    lea rdx, [rel privilege_stack_top]
    cmp rax, rdx
    jne .user_descriptor_invalid
    test rax, 15
    jnz .user_descriptor_invalid
    cmp word [rel tss64 + BSP_TSS_IO_MAP_BASE], BSP_TSS_SIZE
    jne .user_descriptor_invalid
    ; The only user-callable IDT entry is the exact DPL3 vector-0x80 gate.
    sidt [rsp]
    cmp word [rsp], BSP_IDT_BYTE_SIZE - 1
    jne .user_descriptor_invalid
    lea rdx, [rel idt_table]
    cmp qword [rsp + 2], rdx
    jne .user_descriptor_invalid
    cmp word [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES) + 2], BSP_KERNEL_CS_SELECTOR
    jne .user_descriptor_invalid
    cmp byte [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES) + 4], 0
    jne .user_descriptor_invalid
    cmp byte [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES) + 5], BSP_IDT_USER_GATE_ATTR
    jne .user_descriptor_invalid
    cmp dword [rel idt_table + (BSP_USER_SYSCALL_VECTOR * BSP_IDT_GATE_BYTES) + 12], 0
    jne .user_descriptor_invalid
    xor eax, eax
    jmp .user_descriptor_return
.user_descriptor_invalid:
    mov eax, 1
.user_descriptor_return:
    add rsp, 16
    pop rbx
    ret

; Install the AP's permanent descriptor state using its private CPU-local
; storage and four disjoint 4-KiB slices of its 16-KiB bootstrap stack.
; RDI = AP_TRAMPOLINE_CPU_LOCAL *, RSI = stack top. IF must remain clear.
; The IDT table is immutable/shared; LIDT is executed locally on every AP.
arch_init_ap_descriptors:
    test rdi, rdi
    jz .ap_descriptor_invalid
    test rsi, rsi
    jz .ap_descriptor_invalid
    cmp rsi, [rdi + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    jne .ap_descriptor_invalid
    pushfq
    pop rax
    test rax, 0x200
    jnz .ap_descriptor_invalid
    push rbx
    mov rbx, rdi

    ; Build a private seven-slot GDT: ring-0 and ring-3 code/data plus this CPU's TSS.
    lea r8, [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdt]
    mov qword [r8], 0
    mov rax, BSP_GDT_CODE_DESCRIPTOR
    mov [r8 + 8], rax
    mov rax, BSP_GDT_DATA_DESCRIPTOR
    mov [r8 + 16], rax
    mov rax, BSP_GDT_USER_DATA_DESCRIPTOR
    mov [r8 + BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET], rax
    mov rax, BSP_GDT_USER_CODE_DESCRIPTOR
    mov [r8 + BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET], rax
    lea r9, [rbx + AP_TRAMPOLINE_CPU_LOCAL.tss]
    mov word [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET], BSP_TSS_LIMIT
    mov rax, r9
    mov word [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 2], ax
    ; Save the upper base dword before using EAX to split the low 32 bits.
    ; AH cannot be encoded with the REX prefix required by the R8-based store.
    mov rdx, rax
    shr rdx, 32
    mov dword [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 8], edx
    shr eax, 16
    mov byte [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 4], al
    mov byte [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 5], BSP_GDT_TSS_ACCESS_AVAILABLE
    mov byte [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 6], 0
    shr eax, 8
    mov byte [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 7], al
    mov dword [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 12], 0

    ; Zero all reserved TSS fields before publishing the stack pointers.
    mov rdi, r9
    xor eax, eax
    mov ecx, BSP_TSS_SIZE / 8
    rep stosq
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    test rax, rax
    jz .ap_descriptor_bad_stack
    mov [r9 + BSP_TSS_RSP0], rax
    lea rdx, [rax - (BSP_TSS_STACK_BYTES / 4)]
    mov [r9 + BSP_TSS_IST1], rdx
    lea rdx, [rax - (2 * (BSP_TSS_STACK_BYTES / 4))]
    mov [r9 + BSP_TSS_IST2], rdx
    lea rdx, [rax - (3 * (BSP_TSS_STACK_BYTES / 4))]
    mov [r9 + BSP_TSS_IST3], rdx
    mov word [r9 + BSP_TSS_IO_MAP_BASE], BSP_TSS_SIZE

    ; The GDTR itself lives beside the private GDT/TSS in CPU-local memory.
    mov word [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr], BSP_GDT_BYTE_SIZE - 1
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr + 2], r8
    lgdt [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr]
    push qword BSP_KERNEL_CS_SELECTOR
    lea rax, [rel .ap_descriptor_reload_cs]
    push rax
    retfq
.ap_descriptor_reload_cs:
    mov ax, BSP_KERNEL_DS_SELECTOR
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    mov ax, BSP_TSS_SELECTOR
    ltr ax
    str ax
    cmp ax, BSP_TSS_SELECTOR
    jne .ap_descriptor_bad_state
    cmp byte [r8 + BSP_GDT_TSS_DESCRIPTOR_OFFSET + 5], BSP_GDT_TSS_ACCESS_BUSY
    jne .ap_descriptor_bad_state
    mov rdx, BSP_GDT_USER_DATA_DESCRIPTOR
    cmp [r8 + BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET], rdx
    jne .ap_descriptor_bad_state
    mov rdx, BSP_GDT_USER_CODE_DESCRIPTOR
    cmp [r8 + BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET], rdx
    jne .ap_descriptor_bad_state
    sgdt [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr]
    cmp word [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr], BSP_GDT_BYTE_SIZE - 1
    jne .ap_descriptor_bad_state
    cmp [rbx + AP_TRAMPOLINE_CPU_LOCAL.gdtr + 2], r8
    jne .ap_descriptor_bad_state
    mov word [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr], BSP_IDT_BYTE_SIZE - 1
    lea rdx, [rel idt_table]
    mov [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr + 2], rdx
    lidt [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr]
    sidt [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr]
    cmp word [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr], BSP_IDT_BYTE_SIZE - 1
    jne .ap_descriptor_bad_state
    cmp [rbx + AP_TRAMPOLINE_CPU_LOCAL.idtr + 2], rdx
    jne .ap_descriptor_bad_state
    xor eax, eax
    pop rbx
    ret

.ap_descriptor_bad_state:
    mov eax, 1
    pop rbx
    ret
.ap_descriptor_bad_stack:
    mov eax, 1
    pop rbx
    ret
.ap_descriptor_invalid:
    mov eax, 1
    ret

; Capture the caller's continuation state without changing paging or
; descriptor state. RDI points to an aligned, writable 88-byte record.
; The RIP/RSP fields describe the point immediately after this CALL returns.
; Returns BSP_TRANSITION_CAPTURE_ERROR_* in EAX.
arch_capture_transition_state:
    ; Save flags before any test/arithmetic instruction changes them.
    pushfq
    pop r8
    mov r9, [rsp]
    lea rdx, [rsp + 8]
    mov r10, rdi
    test r10, r10
    jz .capture_input
    test r10, 7
    jnz .capture_input
    mov rax, r10
    add rax, BSP_TRANSITION_STATE_size
    jc .capture_input

    ; Clear the complete caller-owned record. VALID is published only after
    ; every field and reserved byte has been written.
    mov rdi, r10
    xor eax, eax
    mov ecx, BSP_TRANSITION_STATE_size / 8
    rep stosq

    mov [r10 + BSP_TRANSITION_STATE.rip], r9
    mov [r10 + BSP_TRANSITION_STATE.rsp], rdx
    mov [r10 + BSP_TRANSITION_STATE.rflags], r8
    sgdt [r10 + BSP_TRANSITION_STATE.gdtr_limit]
    sidt [r10 + BSP_TRANSITION_STATE.idtr_limit]
    str ax
    mov [r10 + BSP_TRANSITION_STATE.tr_selector], ax
    mov ax, cs
    mov [r10 + BSP_TRANSITION_STATE.cs_selector], ax
    mov ax, ss
    mov [r10 + BSP_TRANSITION_STATE.ss_selector], ax
    mov ax, ds
    mov [r10 + BSP_TRANSITION_STATE.ds_selector], ax
    mov ax, es
    mov [r10 + BSP_TRANSITION_STATE.es_selector], ax
    mov ax, fs
    mov [r10 + BSP_TRANSITION_STATE.fs_selector], ax
    mov ax, gs
    mov [r10 + BSP_TRANSITION_STATE.gs_selector], ax

    ; Capture the current paging/control-register configuration verbatim.
    ; These are reads only: the active root and CPU paging mode are unchanged.
    mov rax, cr0
    mov [r10 + BSP_TRANSITION_STATE.cr0], rax
    mov rax, cr3
    mov [r10 + BSP_TRANSITION_STATE.cr3], rax
    mov rax, cr4
    mov [r10 + BSP_TRANSITION_STATE.cr4], rax

    ; Capture EFER and the three architectural FS/GS base MSRs.
    mov ecx, 0xC0000080            ; IA32_EFER
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [r10 + BSP_TRANSITION_STATE.efer], rax

    mov ecx, 0xC0000100            ; IA32_FS_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [r10 + BSP_TRANSITION_STATE.fs_base], rax

    mov ecx, 0xC0000101            ; IA32_GS_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [r10 + BSP_TRANSITION_STATE.gs_base], rax

    mov ecx, 0xC0000102            ; IA32_KERNEL_GS_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [r10 + BSP_TRANSITION_STATE.kernel_gs_base], rax

    mov dword [r10 + BSP_TRANSITION_STATE.flags], BSP_TRANSITION_STATE_FLAG_VALID
    xor eax, eax
    ret
.capture_input:
    mov eax, BSP_TRANSITION_CAPTURE_ERROR_INPUT
    ret

; Register the single BSP timer-vector callback before external interrupts
; are enabled. RDI is a trusted kernel text address; the caller must keep IF=0.
; EAX=0 on success, 1 for invalid input/state or an already occupied slot.
arch_register_timer_irq_handler:
    test rdi, rdi
    jz .timer_register_fail
    pushfq
    pop rax
    test rax, 0x200
    jnz .timer_register_fail
    cmp qword [rel timer_irq_handler_slot], 0
    jne .timer_register_fail
    mov [rel timer_irq_handler_slot], rdi
    xor eax, eax
    ret
.timer_register_fail:
    mov eax, 1
    ret

; RDI points at the normalized interrupt frame. Unregistered or unexpected
; vectors are fatal; the registered handler owns device-specific EOI policy.
kernel_timer_irq_dispatch:
    push rbx
    mov rbx, rdi
    cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 32
    je .timer_dispatch_valid
    cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 33
    jne .timer_dispatch_fatal
.timer_dispatch_valid:
    mov rax, [rel timer_irq_handler_slot]
    test rax, rax
    jz .timer_dispatch_fatal
    mov rdi, rbx
    call rax
    pop rbx
    ret
.timer_dispatch_fatal:
    mov rdi, rbx
    pop rbx
    jmp kernel_exception_dispatch

; RDI = IDT entry address, RSI = 64-bit handler address,
; EDX = IST index (0..7). Caller-saved registers only are modified.
idt_set_gate:
    mov rax, rsi
    mov [rdi], ax
    mov word [rdi + 2], BSP_KERNEL_CS_SELECTOR
    mov byte [rdi + 4], dl
    mov byte [rdi + 5], BSP_IDT_INTERRUPT_GATE_ATTR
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

; arch_init_syscall: enable EFER.SCE and program STAR/LSTAR/SFMASK.
; STAR[47:32] = kernel CS (SS = CS + 8); STAR[63:48] = 0x10 so SYSRET would
; load user SS = 0x1B and user CS = 0x23, matching the GDT. Returns EAX=1.
arch_init_syscall:
    mov ecx, MSR_EFER
    rdmsr
    or eax, EFER_SCE
    wrmsr
    mov ecx, MSR_STAR
    xor eax, eax
    mov edx, (SYSCALL_STAR_USER_BASE << 16) | BSP_KERNEL_CS_SELECTOR
    wrmsr
    mov ecx, MSR_LSTAR
    lea rax, [rel isr_syscall_entry]
    mov rdx, rax
    shr rdx, 32
    wrmsr
    mov ecx, MSR_SFMASK
    mov eax, SYSCALL_SFMASK_VALUE
    xor edx, edx
    wrmsr
    mov eax, 1
    ret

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
timer_irq_handler_slot:
    resq 1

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
