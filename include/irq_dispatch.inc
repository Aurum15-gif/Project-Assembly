; Project Assembly normalized x86-64 interrupt-frame ABI.
; Vector 32 uses an interrupt gate with IST=0, so the CPU pushes RIP, CS and
; RFLAGS after the software stub's vector/error pair. The common entry then
; pushes all 15 general-purpose registers in the order below.
;
; arch_register_timer_irq_handler(RDI=trusted kernel-text callback) returns
; EAX=0 on first registration, EAX=1 for invalid input, IF set, or occupied slot.
; Registration is one-shot on the BSP and must occur with IF clear.
; IRQ callbacks receive RDI = pointer to this frame and return normally.
; They execute with IF clear and must obey the kernel's x86-64 callee-saved
; register convention. Until an interrupt FPU-state policy exists, callbacks
; must not use x87, MMX, SSE, AVX, or other extended register state. Device-
; specific callbacks own their EOI operation.
; IST entries may have old RSP/SS at offsets 160/168; vector 32 does not use IST.

struc IRQ_FRAME
    .r15:       resq 1
    .r14:       resq 1
    .r13:       resq 1
    .r12:       resq 1
    .r11:       resq 1
    .r10:       resq 1
    .r9:        resq 1
    .r8:        resq 1
    .rdi:       resq 1
    .rsi:       resq 1
    .rbp:       resq 1
    .rdx:       resq 1
    .rcx:       resq 1
    .rbx:       resq 1
    .rax:       resq 1
    .vector:    resq 1
    .error:     resq 1
    .rip:       resq 1
    .cs:        resq 1
    .rflags:    resq 1
endstruc

%define IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector
%define IRQ_FRAME_ERROR_OFFSET        IRQ_FRAME.error
%define IRQ_FRAME_RIP_OFFSET          IRQ_FRAME.rip
%define IRQ_FRAME_CS_OFFSET           IRQ_FRAME.cs
%define IRQ_FRAME_RFLAGS_OFFSET       IRQ_FRAME.rflags
%define IRQ_FRAME_IST_RSP_OFFSET      IRQ_FRAME_size
%define IRQ_FRAME_IST_SS_OFFSET       (IRQ_FRAME_size + 8)

%if IRQ_FRAME_VECTOR_OFFSET != 120 || IRQ_FRAME_ERROR_OFFSET != 128
    %error "IRQ frame register/vector offsets changed"
%endif
%if IRQ_FRAME_RIP_OFFSET != 136 || IRQ_FRAME_CS_OFFSET != 144
    %error "IRQ frame return-state offsets changed"
%endif
%if IRQ_FRAME_RFLAGS_OFFSET != 152 || IRQ_FRAME_size != 160
    %error "IRQ frame size/flags offset changed"
%endif
