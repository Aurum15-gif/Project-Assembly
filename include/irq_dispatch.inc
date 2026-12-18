; Project Assembly normalized x86-64 interrupt-frame ABI.
; In 64-bit mode, every interrupt pushes RIP, CS, RFLAGS, RSP and SS,
; even without a privilege or IST stack switch. The software stub adds the
; vector/error pair, then the common entry pushes all 15 GPRs below.
;
; arch_register_timer_irq_handler(RDI=trusted kernel-text callback) returns
; EAX=0 on first registration, EAX=1 for invalid input, IF set, or occupied slot.
; Registration is one-shot on the BSP and must occur with IF clear.
; IRQ callbacks receive RDI = pointer to this frame and return normally.
; They execute with IF clear and must obey the kernel's x86-64 callee-saved
; register convention. Until an interrupt FPU-state policy exists, callbacks
; must not use x87, MMX, SSE, AVX, or other extended register state. Device-
; specific callbacks own their EOI operation.
; The saved RSP/SS slots at offsets 160/168 are present on every long-mode
; interrupt frame; IST only changes which stack receives the frame.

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
    .rsp:       resq 1
    .ss:        resq 1
endstruc

%define IRQ_FRAME_R15_OFFSET          IRQ_FRAME.r15
%define IRQ_FRAME_R14_OFFSET          IRQ_FRAME.r14
%define IRQ_FRAME_R13_OFFSET          IRQ_FRAME.r13
%define IRQ_FRAME_R12_OFFSET          IRQ_FRAME.r12
%define IRQ_FRAME_R11_OFFSET          IRQ_FRAME.r11
%define IRQ_FRAME_R10_OFFSET          IRQ_FRAME.r10
%define IRQ_FRAME_R9_OFFSET           IRQ_FRAME.r9
%define IRQ_FRAME_R8_OFFSET           IRQ_FRAME.r8
%define IRQ_FRAME_RDI_OFFSET          IRQ_FRAME.rdi
%define IRQ_FRAME_RSI_OFFSET          IRQ_FRAME.rsi
%define IRQ_FRAME_RBP_OFFSET          IRQ_FRAME.rbp
%define IRQ_FRAME_RDX_OFFSET          IRQ_FRAME.rdx
%define IRQ_FRAME_RCX_OFFSET          IRQ_FRAME.rcx
%define IRQ_FRAME_RBX_OFFSET          IRQ_FRAME.rbx
%define IRQ_FRAME_RAX_OFFSET          IRQ_FRAME.rax
%define IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector
%define IRQ_FRAME_ERROR_OFFSET        IRQ_FRAME.error
%define IRQ_FRAME_RIP_OFFSET          IRQ_FRAME.rip
%define IRQ_FRAME_CS_OFFSET           IRQ_FRAME.cs
%define IRQ_FRAME_RFLAGS_OFFSET       IRQ_FRAME.rflags
%define IRQ_FRAME_RSP_OFFSET          IRQ_FRAME.rsp
%define IRQ_FRAME_SS_OFFSET           IRQ_FRAME.ss
; Compatibility aliases: these slots are present regardless of IST selection.
%define IRQ_FRAME_IST_RSP_OFFSET      IRQ_FRAME_RSP_OFFSET
%define IRQ_FRAME_IST_SS_OFFSET       IRQ_FRAME_SS_OFFSET

%if IRQ_FRAME_R15_OFFSET != 0 || IRQ_FRAME_R14_OFFSET != 8 || IRQ_FRAME_R13_OFFSET != 16
    %error "IRQ frame high-register offsets changed"
%endif
%if IRQ_FRAME_R12_OFFSET != 24 || IRQ_FRAME_R11_OFFSET != 32 || IRQ_FRAME_R10_OFFSET != 40
    %error "IRQ frame extended-register offsets changed"
%endif
%if IRQ_FRAME_R9_OFFSET != 48 || IRQ_FRAME_R8_OFFSET != 56 || IRQ_FRAME_RDI_OFFSET != 64
    %error "IRQ frame argument-register offsets changed"
%endif
%if IRQ_FRAME_RSI_OFFSET != 72 || IRQ_FRAME_RBP_OFFSET != 80 || IRQ_FRAME_RDX_OFFSET != 88
    %error "IRQ frame middle-register offsets changed"
%endif
%if IRQ_FRAME_RCX_OFFSET != 96 || IRQ_FRAME_RBX_OFFSET != 104 || IRQ_FRAME_RAX_OFFSET != 112
    %error "IRQ frame low-register offsets changed"
%endif
%if IRQ_FRAME_VECTOR_OFFSET != 120 || IRQ_FRAME_ERROR_OFFSET != 128
    %error "IRQ frame register/vector offsets changed"
%endif
%if IRQ_FRAME_RIP_OFFSET != 136 || IRQ_FRAME_CS_OFFSET != 144
    %error "IRQ frame return-state offsets changed"
%endif
%if IRQ_FRAME_RFLAGS_OFFSET != 152 || IRQ_FRAME_RSP_OFFSET != 160 || IRQ_FRAME_SS_OFFSET != 168
    %error "IRQ frame return-state offsets changed"
%endif
%if IRQ_FRAME_size != 176
    %error "Long-mode IRQ frame must include saved RSP and SS"
%endif
