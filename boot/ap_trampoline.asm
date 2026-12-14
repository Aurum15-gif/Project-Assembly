; Project Assembly - single-page x86 AP startup trampoline (SIPI entry).
;
; This is a flat, position-independent 4 KiB image. The UEFI loader copies it
; into a reserved page below 1 MiB and validates its canonical empty mailbox.
; Kernel launch preparation remains future work: it must prepare the mailbox
; and prove that the target CR3 identity-maps this page plus AP entry/stack.
; Current startup neither executes the image nor sends INIT/SIPI.

CPU X64
BITS 16
ORG 0

%include "include/ap_trampoline.inc"
%include "include/apic_info.inc"

jmp near ap_trampoline_entry
 times AP_TRAMPOLINE_HEADER_OFFSET - ($ - $$) db 0

ap_trampoline_header:
    dd AP_TRAMPOLINE_MAGIC
    dw AP_TRAMPOLINE_VERSION
    dw AP_TRAMPOLINE_IMAGE_HEADER_size
    dd AP_TRAMPOLINE_IMAGE_SIZE
    dd AP_TRAMPOLINE_MAILBOX_OFFSET
    dd AP_TRAMPOLINE_MAILBOX_size
    dd ap_trampoline_entry - $$
    dd AP_TRAMPOLINE_HEADER_FLAGS
    dd 0

 times AP_TRAMPOLINE_MAILBOX_OFFSET - ($ - $$) db 0
ap_trampoline_mailbox:
    dd AP_TRAMPOLINE_STATE_EMPTY
    dd AP_TRAMPOLINE_ERROR_NONE
    dd 0, 0, 0, 0, AP_TRAMPOLINE_FLAG_NXE, 0
    dq 0, 0, 0, 0, 0, 0

ap_trampoline_entry:
    cli
    cld
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x0FF0
    movzx ebp, ax
    shl ebp, 4                       ; physical page base from SIPI CS

    ; Validate the immutable image descriptor before consuming launch data.
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.magic], AP_TRAMPOLINE_MAGIC
    jne .fail_header
    cmp word [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.version], AP_TRAMPOLINE_VERSION
    jne .fail_header
    cmp word [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.header_size], AP_TRAMPOLINE_IMAGE_HEADER_size
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.image_size], AP_TRAMPOLINE_IMAGE_SIZE
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_offset], AP_TRAMPOLINE_MAILBOX_OFFSET
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_size], AP_TRAMPOLINE_MAILBOX_size
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.entry_offset], ap_trampoline_entry - $$
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.flags], AP_TRAMPOLINE_HEADER_FLAGS
    jne .fail_header
    cmp dword [ap_trampoline_header + AP_TRAMPOLINE_IMAGE_HEADER.reserved], 0
    jne .fail_header

    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_READY
    jne .fail_mailbox
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.reserved], 0
    jne .fail_mailbox
    mov eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.local_apic_base]
    or eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.local_apic_base + 4]
    jz .fail_mailbox
    mov eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.launch_generation]
    or eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.launch_generation + 4]
    jz .fail_mailbox
    mov eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.root_generation]
    or eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.root_generation + 4]
    jz .fail_mailbox
    test dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.flags], ~AP_TRAMPOLINE_FLAG_MASK
    jnz .fail_mailbox
    test dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.flags], AP_TRAMPOLINE_FLAG_NXE
    jz .fail_mailbox

    ; AP startup requires the local APIC, MSR instructions, and (when selected
    ; by the BSP) the architectural x2APIC feature on this processor.
    mov eax, 1
    cpuid
    bt edx, 9                       ; APIC
    jnc .fail_cpu_preclaim
    bt edx, 5                       ; MSR
    jnc .fail_cpu_preclaim
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.mode], APIC_MODE_X2APIC
    jne .apic_feature_mode_checked
    bt ecx, 21                      ; x2APIC
    jnc .fail_cpu_preclaim
.apic_feature_mode_checked:

    ; Resolve this processor's complete APIC ID. x2APIC requires topology leaf
    ; 0x0B so IDs above the legacy 8-bit leaf-1 field are not truncated.
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.mode], APIC_MODE_X2APIC
    je .read_x2apic_id
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.mode], APIC_MODE_XAPIC
    jne .fail_mailbox
    mov eax, 1
    cpuid
    mov edi, ebx
    shr edi, 24
    jmp .check_apic_id
.read_x2apic_id:
    mov eax, 0
    cpuid
    cmp eax, 0x0B
    jb .fail_cpu_preclaim
    mov eax, 0x0B
    xor ecx, ecx
    cpuid
    test ebx, ebx
    jz .fail_cpu_preclaim
    mov edi, edx
.check_apic_id:
    cmp edi, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.apic_id]
    jne .fail_apic_id

    ; Claim this single-flight mailbox atomically. The BSP may not reuse the
    ; page until the AP has completed the later per-CPU admission protocol.
    mov eax, AP_TRAMPOLINE_STATE_READY
    mov edx, AP_TRAMPOLINE_STATE_CLAIMED
    lock cmpxchg dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], edx
    jne .halt16_nostate

    ; The first implementation intentionally accepts only a low CR3 root:
    ; MOV CR3 in the 32-bit transition cannot load a root above 4 GiB.
    mov eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.cr3_low]
    test eax, eax
    jz .fail_cr3
    test eax, 0xFFF
    jnz .fail_cr3
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits], 48
    je .virtual_bits_ok
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits], 57
    jne .fail_invalid_mode
.virtual_bits_ok:

    ; Require MSR, long-mode, and NX capabilities before changing control state.
    mov eax, 1
    cpuid
    bt edx, 5                      ; MSR
    jnc .fail_cpu
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb .fail_cpu
    mov eax, 0x80000001
    cpuid
    bt edx, 29                     ; long mode
    jnc .fail_cpu
    bt edx, 20                     ; NX
    jnc .fail_cpu

    ; Build a temporary GDT whose 32-bit code/data descriptors are based at
    ; this physical trampoline page. Long-mode descriptors are flat.
    mov eax, ebp
    mov [gdt_code32 + 2], ax
    mov [gdt_data32 + 2], ax
    shr eax, 16
    mov [gdt_code32 + 4], al
    mov [gdt_data32 + 4], al
    mov [gdt_code32 + 7], ah
    mov [gdt_data32 + 7], ah
    mov eax, ebp
    add eax, gdt_table
    mov [gdtr + 2], eax
    lgdt [gdtr]

    ; Enter 32-bit protected mode. The 32-bit segment base keeps all trampoline
    ; offsets position-independent at their SIPI physical page.
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp dword AP_TRAMPOLINE_SEL_CODE32:ap_trampoline_pm32

.fail_header:
    mov eax, AP_TRAMPOLINE_ERROR_HEADER
    jmp .halt16_nostate
.fail_mailbox:
    jmp .halt16_nostate
.fail_apic_id:
    jmp .halt16_nostate
.fail_cpu_preclaim:
    jmp .halt16_nostate
.fail_cpu:
    mov eax, AP_TRAMPOLINE_ERROR_CPU_FEATURE
    jmp .fail16
.fail_cr3:
    mov eax, AP_TRAMPOLINE_ERROR_CR3
    jmp .fail16
.fail_invalid_mode:
    mov eax, AP_TRAMPOLINE_ERROR_MAILBOX
.fail16:
    mov [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], eax
    mov dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_FAILED
.halt16_nostate:
.halt16:
    cli
    hlt
    jmp .halt16

align 8
; Temporary GDT. Code/data base fields are patched from CS at runtime.
gdt_table:
    dq 0
gdt_code32:
    dw 0xFFFF, 0
    db 0, 0x9A, 0xCF, 0
gdt_data32:
    dw 0xFFFF, 0
    db 0, 0x92, 0xCF, 0
gdt_code64:
    dq 0x00AF9B000000FFFF
gdt_data64:
    dq 0x00CF93000000FFFF
gdt_end:
gdtr:
    dw gdt_end - gdt_table - 1
    dd 0

; 32-bit protected-mode transition. DS/SS base is the trampoline physical page.
BITS 32
ap_trampoline_pm32:
    mov ax, AP_TRAMPOLINE_SEL_DATA32
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x0FF0

    ; The AP must already be in the same firmware-selected APIC mode as the
    ; BSP, with its own Local APIC enabled and the same validated physical base.
    mov ecx, APIC_MSR_BASE
    rdmsr
    mov ebx, eax
    and ebx, 0x000002FF
    test ebx, ebx
    jnz .fail_apic_state32
    mov ebx, edx
    and ebx, 0xFFFFFFF0
    test ebx, ebx
    jnz .fail_apic_state32
    bt eax, 11
    jnc .fail_apic_state32
    bt eax, 8                       ; AP must not identify itself as the BSP
    jc .fail_apic_state32
    bt eax, 10
    jc .ap_x2_enabled
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.mode], APIC_MODE_XAPIC
    jne .fail_apic_state32
    jmp .apic_mode_ok
.ap_x2_enabled:
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.mode], APIC_MODE_X2APIC
    jne .fail_apic_state32
.apic_mode_ok:
    mov ebx, eax
    and ebx, 0xFFFFF000
    cmp ebx, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.local_apic_base]
    jne .fail_apic_state32
    mov ebx, edx
    and ebx, 0x0000000F
    cmp ebx, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.local_apic_base + 4]
    jne .fail_apic_state32

    ; LA57 must be selected before loading CR3 and enabling paging.
    cmp dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits], 57
    jne .set_cr4_four_level
    xor eax, eax
    cpuid
    cmp eax, 7
    jb .fail_la57_32
    mov eax, 7
    xor ecx, ecx
    cpuid
    bt ecx, 16                      ; CPUID.07H:ECX.LA57
    jnc .fail_la57_32
    mov eax, cr4
    or eax, (1 << 5) | (1 << 12)    ; PAE | LA57
    mov cr4, eax
    jmp .cr4_ready
.set_cr4_four_level:
    mov eax, cr4
    or eax, (1 << 5)                 ; PAE
    and eax, ~(1 << 12)              ; LA57 clear
    mov cr4, eax
.cr4_ready:
    mov eax, [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.cr3_low]
    mov cr3, eax
    mov ecx, 0xC0000080              ; IA32_EFER
    rdmsr
    or eax, (1 << 8) | (1 << 11)     ; LME | NXE
    wrmsr
    ; INIT leaves the AP with CR0.CD=1 and CR0.NW=1. Flush any stale
    ; cache state, then enter the BSP's normal-cache mode before the AP-local
    ; PAT/MTRR capture. The qualification gate still verifies the actual MSRs.
    wbinvd
    mov eax, cr0
    and eax, ~((1 << 30) | (1 << 29)) ; clear CD | NW
    or eax, (1 << 31) | 1            ; PG | PE
    mov cr0, eax
    lea eax, [ebp + ap_trampoline_long_mode]
    mov [ap_trampoline_lm_far_pointer], eax
    mov word [ap_trampoline_lm_far_pointer + 4], AP_TRAMPOLINE_SEL_CODE64
    jmp far [ap_trampoline_lm_far_pointer]

.fail_apic_state32:
    mov dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_APIC_STATE
    mov dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_FAILED
    jmp .halt32
.fail_la57_32:
    mov dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_LA57
    mov dword [ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_FAILED
.halt32:
    cli
    hlt
    jmp .halt32

; 64-bit entry. The target kernel root must identity-map this page and must map
; the supplied entry, stack and CPU-local record before the BSP sends a SIPI.
BITS 64
ap_trampoline_long_mode:
    mov ax, AP_TRAMPOLINE_SEL_DATA64
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov rbx, rbp                    ; physical base; trampoline is identity mapped

    ; Validate the first stack without using it. No CALL or stack access occurs
    ; until its canonicality and 16-byte alignment have been established.
    mov rax, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.stack_top]
    test rax, rax
    jz .fail_stack64
    test rax, 0xF
    jnz .fail_stack64
    mov ecx, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits]
    cmp ecx, 48
    je .stack_canonical48
    cmp ecx, 57
    jne .fail_stack64
    mov rdx, rax
    shl rdx, 7
    sar rdx, 7
    cmp rdx, rax
    jne .fail_stack64
    jmp .stack_canonical_ok
.stack_canonical48:
    mov rdx, rax
    shl rdx, 16
    sar rdx, 16
    cmp rdx, rax
    jne .fail_stack64
.stack_canonical_ok:
    mov rsp, rax
    and rsp, -16
    sub rsp, 8
    mov qword [rsp], 0

    mov rax, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.entry]
    test rax, rax
    jz .fail_canonical64
    mov ecx, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits]
    cmp ecx, 48
    je .entry_canonical48
    cmp ecx, 57
    jne .fail_canonical64
    mov rdx, rax
    shl rdx, 7
    sar rdx, 7
    cmp rdx, rax
    jne .fail_canonical64
    jmp .entry_canonical_ok
.entry_canonical48:
    mov rdx, rax
    shl rdx, 16
    sar rdx, 16
    cmp rdx, rax
    jne .fail_canonical64
.entry_canonical_ok:

    mov rax, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.cpu_local]
    test rax, rax
    jz .fail_canonical64
    mov ecx, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.virtual_address_bits]
    cmp ecx, 48
    je .cpu_local_canonical48
    cmp ecx, 57
    jne .fail_canonical64
    mov rdx, rax
    shl rdx, 7
    sar rdx, 7
    cmp rdx, rax
    jne .fail_canonical64
    jmp .cpu_local_canonical_ok
.cpu_local_canonical48:
    mov rdx, rax
    shl rdx, 16
    sar rdx, 16
    cmp rdx, rax
    jne .fail_canonical64
.cpu_local_canonical_ok:

    mov dword [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_LONG_MODE
    mov dword [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_NONE
    mov rsp, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.stack_top]
    and rsp, -16
    sub rsp, 8
    mov qword [rsp], 0               ; target entry is non-returning, ABI-aligned
    mov rdi, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.cpu_local]
    mov esi, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.apic_id]
    mov rdx, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.launch_generation]
    mov rcx, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.root_generation]
    mov rax, [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.entry]
    jmp rax

.fail_stack64:
    mov dword [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_STACK
    jmp .fail64
.fail_canonical64:
    mov dword [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_CANONICAL
.fail64:
    mov dword [rbx + ap_trampoline_mailbox + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_FAILED
.halt64:
    cli
    hlt
    jmp .halt64

; Scratch far pointer is addressed through the trampoline-based data segment in
; protected mode. Its target is a physical linear address for the long-mode jump.
ap_trampoline_lm_far_pointer:
    dd 0
    dw AP_TRAMPOLINE_SEL_CODE64

%if ($ - $$) > AP_TRAMPOLINE_IMAGE_SIZE
    %error "AP trampoline exceeds one SIPI page"
%endif

times AP_TRAMPOLINE_IMAGE_SIZE - ($ - $$) db 0
