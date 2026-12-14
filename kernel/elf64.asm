; Project Assembly — bounded ELF64 static-executable load-plan validator.
;
; This milestone does not allocate pages, modify page tables, or enter CPL3.
; It validates an ET_EXEC image and produces a kernel-owned PT_LOAD plan that
; a later loader milestone can map. The routine accepts no dynamic linker,
; interpreter, TLS, writable+executable segment, or overlapping load interval.

BITS 64
DEFAULT REL

%include "include/elf64.inc"

global kernel_elf64_build_plan
global kernel_elf64_test_image
global kernel_elf64_test_image_end

section .text
; System V AMD64 ABI:
;   RDI = immutable image bytes
;   RSI = image byte count
;   RDX = writable, 16-byte-aligned ELF64_LOAD_PLAN
; Returns EAX = ELF64_STATUS_*.
kernel_elf64_build_plan:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx

    ; Validate the whole input and output extents before clearing the plan.
    test rbx, rbx
    jz .preflight_invalid
    test r12, r12
    jz .preflight_invalid
    test r12, 15
    jnz .preflight_invalid
    mov rcx, r12
    add rcx, ELF64_LOAD_PLAN_size
    jc .preflight_invalid
    mov rax, rbx
    add rax, rbp
    jc .preflight_bounds
    cmp rbx, rcx
    jae .ranges_disjoint
    cmp r12, rax
    jb .preflight_invalid
.ranges_disjoint:
    cmp rbp, ELF64_EHDR_SIZE
    jb .preflight_bounds_clear
    mov rdi, r12
    xor eax, eax
    mov ecx, ELF64_LOAD_PLAN_size / 8
    cld
    rep stosq

    ; ELF identification and the executable ABI must be exactly ELF64,
    ; little-endian, current-version x86-64 ET_EXEC.
    cmp dword [rbx], 0x464C457F       ; 0x7F, 'E', 'L', 'F'
    jne .invalid
    cmp byte [rbx + 4], 2            ; ELFCLASS64
    jne .invalid
    cmp byte [rbx + 5], 1            ; ELFDATA2LSB
    jne .invalid
    cmp byte [rbx + 6], 1            ; EI_VERSION
    jne .invalid
    cmp byte [rbx + 7], 0            ; System V ABI
    jne .invalid
    cmp byte [rbx + 8], 0            ; ABI version
    jne .invalid
    cmp word [rbx + ELF64_EHDR_TYPE], ELF64_ET_EXEC
    jne .unsupported
    cmp word [rbx + ELF64_EHDR_MACHINE], ELF64_EM_X86_64
    jne .unsupported
    cmp dword [rbx + ELF64_EHDR_VERSION], ELF64_EV_CURRENT
    jne .invalid
    cmp dword [rbx + ELF64_EHDR_FLAGS], 0
    jne .unsupported
    cmp word [rbx + ELF64_EHDR_EHSIZE], ELF64_EHDR_SIZE
    jne .invalid
    cmp word [rbx + ELF64_EHDR_PHENTSIZE], ELF64_PHDR_SIZE
    jne .invalid

    mov rax, [rbx + ELF64_EHDR_ENTRY]
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .invalid
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rdx
    jae .invalid
    mov [r12 + ELF64_LOAD_PLAN.entry_point], rax

    movzx r15d, word [rbx + ELF64_EHDR_PHNUM]
    test r15d, r15d
    jz .invalid
    cmp r15d, ELF64_MAX_PHDRS
    ja .capacity
    mov rax, [rbx + ELF64_EHDR_PHOFF]
    cmp rax, ELF64_EHDR_SIZE
    jb .invalid
    mov rcx, r15
    imul rcx, ELF64_PHDR_SIZE
    add rax, rcx
    jc .bounds
    cmp rax, rbp
    ja .bounds
    mov r14, rbx
    add r14, [rbx + ELF64_EHDR_PHOFF]
    jc .bounds

    xor r13d, r13d                   ; accepted PT_LOAD count
    xor r10d, r10d                   ; executable segment contains e_entry
.phdr_loop:
    test r15d, r15d
    jz .phdr_complete

    mov eax, [r14 + ELF64_PHDR_TYPE]
    cmp eax, ELF64_PT_LOAD
    je .load_segment
    cmp eax, ELF64_PT_DYNAMIC
    je .unsupported
    cmp eax, ELF64_PT_INTERP
    je .unsupported
    cmp eax, ELF64_PT_TLS
    je .unsupported
    jmp .next_program_header

.load_segment:
    cmp r13d, ELF64_MAX_LOAD_SEGMENTS
    jae .capacity

    mov eax, [r14 + ELF64_PHDR_FLAGS]
    test eax, 0xFFFFFFF8
    jnz .invalid
    test eax, ELF64_PF_R
    jz .invalid
    mov ecx, eax
    and ecx, (ELF64_PF_W | ELF64_PF_X)
    cmp ecx, (ELF64_PF_W | ELF64_PF_X)
    je .invalid

    ; File-backed bytes must fit both the declared memory extent and image.
    mov rax, [r14 + ELF64_PHDR_FILESZ]
    mov rcx, [r14 + ELF64_PHDR_MEMSZ]
    test rcx, rcx
    jz .invalid
    cmp rax, rcx
    ja .invalid
    mov rdx, [r14 + ELF64_PHDR_OFFSET]
    cmp rdx, rbp
    ja .bounds
    mov r8, rdx
    add r8, rax
    jc .bounds
    cmp r8, rbp
    ja .bounds

    ; Restrict every load extent to canonical lower-half user addresses.
    mov r11, [r14 + ELF64_PHDR_VADDR]
    cmp r11, ELF64_USER_MIN_ADDRESS
    jb .invalid
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp r11, rdx
    jae .invalid
    mov r9, r11
    add r9, rcx
    jc .invalid
    cmp r9, rdx
    ja .invalid

    ; ELF p_align is 0/1 or a power of two. Offset and VA must be congruent.
    mov r8, [r14 + ELF64_PHDR_ALIGN]
    cmp r8, 1
    jbe .alignment_valid
    mov rax, r8
    dec rax
    test r8, rax
    jnz .invalid
    mov rax, [r14 + ELF64_PHDR_OFFSET]
    xor rax, r11
    mov rdi, r8
    dec rdi
    and rax, rdi
    jnz .invalid
.alignment_valid:

    ; The first loader rejects overlapping PT_LOAD memory intervals rather
    ; than attempting ambiguous page-permission merging.
    xor ecx, ecx
.prior_segment_loop:
    cmp ecx, r13d
    jae .entry_check
    mov rax, rcx
    imul rax, ELF64_LOAD_SEGMENT_size
    lea rdi, [r12 + ELF64_LOAD_PLAN.segments + rax]
    mov rdx, [rdi + ELF64_LOAD_SEGMENT.virtual_address]
    mov rsi, [rdi + ELF64_LOAD_SEGMENT.memory_size]
    add rsi, rdx
    jc .invalid
    cmp r11, rsi
    jae .prior_segment_next
    cmp rdx, r9
    jae .prior_segment_next
    jmp .invalid
.prior_segment_next:
    inc ecx
    jmp .prior_segment_loop

.entry_check:
    test dword [r14 + ELF64_PHDR_FLAGS], ELF64_PF_X
    jz .store_segment
    mov rax, [r12 + ELF64_LOAD_PLAN.entry_point]
    cmp rax, r11
    jb .store_segment
    cmp rax, r9
    jae .store_segment
    mov r10d, 1

.store_segment:
    mov rax, r13
    imul rax, ELF64_LOAD_SEGMENT_size
    lea rdi, [r12 + ELF64_LOAD_PLAN.segments + rax]
    mov rax, [r14 + ELF64_PHDR_OFFSET]
    mov [rdi + ELF64_LOAD_SEGMENT.file_offset], rax
    mov rax, [r14 + ELF64_PHDR_VADDR]
    mov [rdi + ELF64_LOAD_SEGMENT.virtual_address], rax
    mov rax, [r14 + ELF64_PHDR_FILESZ]
    mov [rdi + ELF64_LOAD_SEGMENT.file_size], rax
    mov rax, [r14 + ELF64_PHDR_MEMSZ]
    mov [rdi + ELF64_LOAD_SEGMENT.memory_size], rax
    mov eax, [r14 + ELF64_PHDR_FLAGS]
    mov [rdi + ELF64_LOAD_SEGMENT.flags], eax
    mov rax, [r14 + ELF64_PHDR_ALIGN]
    mov [rdi + ELF64_LOAD_SEGMENT.alignment], rax
    inc r13d

.next_program_header:
    add r14, ELF64_PHDR_SIZE
    dec r15d
    jmp .phdr_loop

.phdr_complete:
    test r13d, r13d
    jz .invalid
    test r10d, r10d
    jz .invalid
    mov [r12 + ELF64_LOAD_PLAN.image_size], rbp
    mov [r12 + ELF64_LOAD_PLAN.segment_count], r13d
    mov dword [r12 + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    mov eax, ELF64_STATUS_OK
    jmp .return

.invalid:
    mov dword [r12 + ELF64_LOAD_PLAN.segment_count], 0
    mov dword [r12 + ELF64_LOAD_PLAN.flags], 0
    mov eax, ELF64_STATUS_INVALID
    jmp .return
.bounds:
    mov dword [r12 + ELF64_LOAD_PLAN.segment_count], 0
    mov dword [r12 + ELF64_LOAD_PLAN.flags], 0
    mov eax, ELF64_STATUS_BOUNDS
    jmp .return
.unsupported:
    mov dword [r12 + ELF64_LOAD_PLAN.segment_count], 0
    mov dword [r12 + ELF64_LOAD_PLAN.flags], 0
    mov eax, ELF64_STATUS_UNSUPPORTED
    jmp .return
.capacity:
    mov dword [r12 + ELF64_LOAD_PLAN.segment_count], 0
    mov dword [r12 + ELF64_LOAD_PLAN.flags], 0
    mov eax, ELF64_STATUS_CAPACITY
    jmp .return
.preflight_bounds_clear:
    ; The validated output range is disjoint from the input, so invalidate a
    ; previously published plan even when the image is too short to parse.
    mov rdi, r12
    xor eax, eax
    mov ecx, ELF64_LOAD_PLAN_size / 8
    cld
    rep stosq
.preflight_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    jmp .return
.preflight_invalid:
    mov eax, ELF64_STATUS_INVALID
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

section .rodata
align 16
kernel_elf64_test_image:
    db 0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0
    times 7 db 0
    dw ELF64_ET_EXEC
    dw ELF64_EM_X86_64
    dd ELF64_EV_CURRENT
    dq 0x0000000000400000
    dq ELF64_EHDR_SIZE
    dq 0
    dd 0
    dw ELF64_EHDR_SIZE
    dw ELF64_PHDR_SIZE
    dw 2
    dw ELF64_EHDR_SIZE
    dw 0
    dw 0

    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_X)
    dq 0x1000
    dq 0x0000000000400000
    dq 0
    dq 1
    dq 16
    dq 0x1000

    ; Second PT_LOAD is writable BSS-only memory: no file bytes, 16 runtime
    ; bytes, and a disjoint lower-half VA after the executable fixture.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq 0x0000000000401000
    dq 0
    dq 0
    dq 16
    dq 0x1000
    times (0x1000 - ($ - kernel_elf64_test_image)) db 0
    db 0xC3                           ; single-byte RET fixture
kernel_elf64_test_image_end:
