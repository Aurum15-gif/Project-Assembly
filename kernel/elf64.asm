; Project Assembly — bounded ELF64 static-executable load-plan validator.
;
; This module validates static ET_EXEC images, derives disjoint 4-KiB user
; mapping extents, and materializes allocator-owned physical backing through a
; verified supervisor direct map. It does not install user PTEs or enter CPL3.
; Dynamic linking, interpreters, TLS, W+X, and ambiguous shared pages are denied.

BITS 64
DEFAULT REL

%include "include/elf64.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"

extern paging_global_lock_try_acquire
extern paging_global_lock_release
extern page_allocator_allocate
extern page_allocator_release
extern page_access_init
extern page_access_register_verified
extern page_access_zero_owned
extern page_allocator_mapping_resolve_direct_alias

global kernel_elf64_build_plan
global kernel_elf64_build_page_plan
global kernel_elf64_materialize_backing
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


; System V AMD64 ABI:
;   RDI = kernel-owned, previously validated ELF64_LOAD_PLAN
;   RSI = writable, 16-byte-aligned ELF64_PAGE_PLAN
; Returns EAX = ELF64_STATUS_*.
;
; Convert byte extents to independent 4-KiB user mappings. Segments whose
; byte ranges are disjoint but whose rounded page extents overlap are rejected:
; the first mapper never guesses how to merge page-level permissions.
kernel_elf64_build_page_plan:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov rbx, rdi                    ; input load plan
    mov rbp, rsi                    ; output page plan

    ; Validate both complete objects and their non-overlap before clearing
    ; output. A malformed pointer pair must not destroy the input plan.
    test rbx, rbx
    jz .pg_preflight_invalid
    test rbp, rbp
    jz .pg_preflight_invalid
    test rbp, 15
    jnz .pg_preflight_invalid
    mov rax, rbx
    add rax, ELF64_LOAD_PLAN_size
    jc .pg_preflight_invalid
    mov rdx, rbp
    add rdx, ELF64_PAGE_PLAN_size
    jc .pg_preflight_invalid
    cmp rbx, rdx
    jae .pg_ranges_disjoint
    cmp rbp, rax
    jb .pg_preflight_invalid
.pg_ranges_disjoint:
    mov rdi, rbp
    xor eax, eax
    mov ecx, ELF64_PAGE_PLAN_size / 8
    cld
    rep stosq

    ; The source is kernel-owned but still revalidate its bounded ABI before
    ; trusting any segment count, extent, or permission.
    cmp dword [rbx + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.reserved], 0
    jne .pg_invalid
    mov r15d, [rbx + ELF64_LOAD_PLAN.segment_count]
    test r15d, r15d
    jz .pg_invalid
    cmp r15d, ELF64_MAX_LOAD_SEGMENTS
    ja .pg_capacity
    mov rax, [rbx + ELF64_LOAD_PLAN.image_size]
    cmp rax, ELF64_EHDR_SIZE
    jb .pg_bounds
    mov rdx, [rbx + ELF64_LOAD_PLAN.entry_point]
    cmp rdx, ELF64_USER_MIN_ADDRESS
    jb .pg_invalid
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp rdx, rax
    jae .pg_invalid

    mov qword [rsp], 0             ; executable entry containment proof
    mov qword [rsp + 8], 0         ; saved terminal status for full clear
    lea r14, [rbx + ELF64_LOAD_PLAN.segments]
    lea r12, [rbp + ELF64_PAGE_PLAN.segments]
    xor r13d, r13d                 ; accepted segment count
    xor r10d, r10d                 ; total 4-KiB user pages

.pg_segment_loop:
    cmp r13d, r15d
    jae .pg_complete

    mov eax, [r14 + ELF64_LOAD_SEGMENT.flags]
    test eax, 0xFFFFFFF8
    jnz .pg_invalid
    test eax, ELF64_PF_R
    jz .pg_invalid
    mov r11d, eax                  ; preserve source ELF permissions
    mov ecx, eax
    and ecx, (ELF64_PF_W | ELF64_PF_X)
    cmp ecx, (ELF64_PF_W | ELF64_PF_X)
    je .pg_invalid
    cmp dword [r14 + ELF64_LOAD_SEGMENT.reserved], 0
    jne .pg_invalid

    ; Revalidate file and memory byte ranges.
    mov rcx, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    test rcx, rcx
    jz .pg_invalid
    mov rax, [r14 + ELF64_LOAD_SEGMENT.file_size]
    cmp rax, rcx
    ja .pg_invalid
    mov rdx, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    cmp rdx, [rbx + ELF64_LOAD_PLAN.image_size]
    ja .pg_bounds
    mov rdi, rdx
    add rdi, rax
    jc .pg_bounds
    cmp rdi, [rbx + ELF64_LOAD_PLAN.image_size]
    ja .pg_bounds

    mov r8, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    cmp r8, ELF64_USER_MIN_ADDRESS
    jb .pg_invalid
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp r8, rax
    jae .pg_invalid
    mov r9, r8
    add r9, rcx
    jc .pg_invalid
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp r9, rax
    ja .pg_invalid

    ; Recheck p_align and p_offset/p_vaddr congruence from the source plan.
    mov rax, [r14 + ELF64_LOAD_SEGMENT.alignment]
    cmp rax, 1
    jbe .pg_alignment_valid
    mov rdi, rax
    dec rdi                         ; alignment mask
    test rax, rdi
    jnz .pg_invalid
    mov rax, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    xor rax, r8
    and rax, rdi
    jnz .pg_invalid
.pg_alignment_valid:

    ; Compute [align_down(VA), align_up(VA+memsz)) with explicit carry checks.
    mov rdx, r8
    and rdx, -ELF64_PAGE_SIZE    ; page-aligned virtual base
    mov rdi, r8
    and edi, ELF64_PAGE_MASK     ; byte offset in first page
    mov rcx, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    mov rax, rdi
    add rax, rcx
    jc .pg_invalid
    add rax, ELF64_PAGE_MASK
    jc .pg_invalid
    shr rax, 12                  ; page count
    test rax, rax
    jz .pg_invalid
    cmp rax, ELF64_MAX_USER_PAGES
    ja .pg_capacity
    mov [r12 + ELF64_PAGE_SEGMENT.page_count], rax
    mov rsi, rax
    shl rsi, 12                  ; bounded because page count <= 65536
    add rsi, rdx                 ; exclusive page-aligned end
    jc .pg_invalid
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp rsi, rax
    ja .pg_invalid
    mov [r12 + ELF64_PAGE_SEGMENT.virtual_page_base], rdx
    mov [r12 + ELF64_PAGE_SEGMENT.first_page_offset], edi

    ; Reject any page sharing, even when the original byte ranges did not
    ; overlap. Distinct records must produce independently enforceable flags.
    xor ecx, ecx
.pg_overlap_loop:
    cmp ecx, r13d
    jae .pg_overlap_done
    mov rax, rcx
    imul rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [rbp + ELF64_PAGE_PLAN.segments + rax]
    mov rax, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov rdi, [rdi + ELF64_PAGE_SEGMENT.page_count]
    shl rdi, 12
    add rdi, rax
    jc .pg_invalid
    cmp rdx, rdi
    jae .pg_overlap_next
    cmp rax, rsi
    jb .pg_invalid
.pg_overlap_next:
    inc ecx
    jmp .pg_overlap_loop
.pg_overlap_done:

    ; The entry point must still be covered by an executable byte interval.
    test r11d, ELF64_PF_X
    jz .pg_entry_checked
    mov rax, [rbx + ELF64_LOAD_PLAN.entry_point]
    cmp rax, r8
    jb .pg_entry_checked
    cmp rax, r9
    jae .pg_entry_checked
    mov qword [rsp], 1
.pg_entry_checked:

    ; Publish one descriptor in the private output buffer. The plan valid bit
    ; remains clear until every segment and global bound has been checked.
    mov rax, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    mov [r12 + ELF64_PAGE_SEGMENT.file_offset], rax
    mov rax, [r14 + ELF64_LOAD_SEGMENT.file_size]
    mov [r12 + ELF64_PAGE_SEGMENT.file_size], rax
    mov rax, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    mov [r12 + ELF64_PAGE_SEGMENT.virtual_address], rax
    mov rax, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    mov [r12 + ELF64_PAGE_SEGMENT.memory_size], rax
    mov eax, ELF64_PAGE_MAP_USER
    test r11d, ELF64_PF_W
    jz .pg_read_only
    or eax, ELF64_PAGE_MAP_WRITE
.pg_read_only:
    test r11d, ELF64_PF_X
    jnz .pg_store_flags
    or eax, ELF64_PAGE_MAP_NX
.pg_store_flags:
    mov [r12 + ELF64_PAGE_SEGMENT.map_flags], eax

    mov rax, [r12 + ELF64_PAGE_SEGMENT.page_count]
    add r10, rax
    jc .pg_capacity
    cmp r10, ELF64_MAX_USER_PAGES
    ja .pg_capacity
    inc r13d
    add r14, ELF64_LOAD_SEGMENT_size
    add r12, ELF64_PAGE_SEGMENT_size
    jmp .pg_segment_loop

.pg_complete:
    cmp qword [rsp], 1
    jne .pg_invalid
    mov rax, [rbx + ELF64_LOAD_PLAN.image_size]
    mov [rbp + ELF64_PAGE_PLAN.image_size], rax
    mov rax, [rbx + ELF64_LOAD_PLAN.entry_point]
    mov [rbp + ELF64_PAGE_PLAN.entry_point], rax
    mov [rbp + ELF64_PAGE_PLAN.total_page_count], r10
    mov [rbp + ELF64_PAGE_PLAN.segment_count], r13d
    mov dword [rbp + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    xor eax, eax
    jmp .pg_return

.pg_invalid:
    mov eax, ELF64_STATUS_INVALID
    jmp .pg_failed
.pg_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    jmp .pg_failed
.pg_capacity:
    mov eax, ELF64_STATUS_CAPACITY
.pg_failed:
    mov [rsp + 8], rax
    mov rdi, rbp
    xor eax, eax
    mov ecx, ELF64_PAGE_PLAN_size / 8
    cld
    rep stosq
    mov eax, [rsp + 8]
    jmp .pg_return
.pg_preflight_invalid:
    mov eax, ELF64_STATUS_INVALID
.pg_return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; Materialize a validated ELF page plan into private allocator-owned frames.
;
; System V AMD64 ABI:
;   RDI = immutable source image bytes (length is in PAGE_PLAN.image_size)
;   RSI = valid ELF64_PAGE_PLAN
;   RDX = writable, 16-byte-aligned ELF64_BACKING_PLAN output
;   RCX = valid ELF64_BACKING_CONTEXT
; Returns ELF64_BACKING_STATUS_* in EAX.
;
; This is still pre-mapping loader work. Each PT_LOAD receives a distinct,
; contiguous PAGE_OWNER_USER_IMAGE extent. The direct-map resolver proves that
; the complete extent belongs to the installed WB-verified RAM direct map;
; page_access_register_verified then binds that alias to the current allocator
; generation. Only after registration does the routine zero every page and
; copy p_filesz bytes at first_page_offset. The remaining BSS and page padding
; stay zero. It never installs user PTEs or switches CR3.
%define BACK_LOCAL_SEGMENT_COUNT  0
%define BACK_LOCAL_INDEX          8
%define BACK_LOCAL_ALLOCATED     16
%define BACK_LOCAL_TOTAL_PAGES   24
%define BACK_LOCAL_PAGE_SEG      32
%define BACK_LOCAL_BACK_SEG      40
%define BACK_LOCAL_PHYSICAL      48
%define BACK_LOCAL_PAGE_COUNT   56
%define BACK_LOCAL_ALIAS        64
%define BACK_LOCAL_FILE_SIZE    72
%define BACK_LOCAL_MEMORY_SIZE  80
%define BACK_LOCAL_FILE_OFFSET  88
%define BACK_LOCAL_FIRST_OFFSET 96
%define BACK_LOCAL_PAGE_BYTES  104
%define BACK_LOCAL_DEST        112
%define BACK_LOCAL_SOURCE      120
%define BACK_LOCAL_RFLAGS      128
%define BACK_LOCAL_STATUS      136
%define BACK_LOCAL_PLAN_PAGE_SUM 144
%define BACK_LOCAL_ACCESS_LOCKED 152
%define BACK_LOCAL_ACCESS_RFLAGS 160

kernel_elf64_materialize_backing:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    cld
    mov r13, rdi                    ; source image
    mov rbx, rsi                    ; page plan
    mov rbp, rdx                    ; backing plan output
    mov r12, rcx                    ; backing context

    ; Validate input objects and the exact page-plan ABI before clearing output.
    test r13, r13
    jz .back_input
    test rbx, rbx
    jz .back_input
    test rbp, rbp
    jz .back_input
    test rbp, 15
    jnz .back_input
    test r12, r12
    jz .back_input
    test r12, 15
    jnz .back_input
    mov rax, [rbx + ELF64_PAGE_PLAN.image_size]
    cmp rax, ELF64_EHDR_SIZE
    jb .back_plan
    cmp dword [rbx + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .back_plan
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved], 0
    jne .back_plan
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved2], 0
    jne .back_plan
    cmp rax, -1
    je .back_plan
    add rax, r13
    jc .back_plan
    mov ecx, [rbx + ELF64_PAGE_PLAN.segment_count]
    test ecx, ecx
    jz .back_plan
    cmp ecx, ELF64_MAX_LOAD_SEGMENTS
    ja .back_plan
    mov [rsp + BACK_LOCAL_SEGMENT_COUNT], rcx
    mov rax, [rbx + ELF64_PAGE_PLAN.total_page_count]
    test rax, rax
    jz .back_plan
    cmp rax, ELF64_MAX_USER_PAGES
    ja .back_plan
    mov [rsp + BACK_LOCAL_TOTAL_PAGES], rax

    ; Validate context pointers and capacities before mutating the output plan.
    cmp dword [r12 + ELF64_BACKING_CONTEXT.flags], ELF64_BACKING_CONTEXT_VALID
    jne .back_input
    cmp qword [r12 + ELF64_BACKING_CONTEXT.reserved], 0
    jne .back_input
    mov r14, [r12 + ELF64_BACKING_CONTEXT.allocator_info]
    test r14, r14
    jz .back_input
    test r14, 7
    jnz .back_input
    cmp dword [r14 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .back_input
    mov r15, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    test r15, r15
    jz .back_input
    test r15, 7
    jnz .back_input
    mov rax, [r12 + ELF64_BACKING_CONTEXT.page_access_ranges]
    test rax, rax
    jz .back_input
    test rax, 7
    jnz .back_input
    mov eax, [r12 + ELF64_BACKING_CONTEXT.page_access_capacity]
    test eax, eax
    jz .back_input
    cmp eax, PAGE_ACCESS_MAX_MAPPINGS
    ja .back_input
    cmp eax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jb .back_input
    mov rax, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    test rax, rax
    jz .back_input
    test rax, 7
    jnz .back_input

    ; All plan segments must be internally consistent and pairwise page-disjoint.
    mov qword [rsp + BACK_LOCAL_INDEX], 0
    mov qword [rsp + BACK_LOCAL_PLAN_PAGE_SUM], 0
.back_validate_segment:
    mov rax, [rsp + BACK_LOCAL_INDEX]
    cmp rax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jae .back_validate_done
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_PAGE_SEG], rdi
    mov r8, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    test r8, (ELF64_PAGE_SIZE - 1)
    jnz .back_plan
    mov rcx, [rdi + ELF64_PAGE_SEGMENT.page_count]
    test rcx, rcx
    jz .back_plan
    cmp rcx, ELF64_MAX_USER_PAGES
    ja .back_plan
    mov rax, rcx
    shl rax, 12
    jc .back_plan
    mov [rsp + BACK_LOCAL_PAGE_BYTES], rax
    add rax, r8
    jc .back_plan
    mov rcx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rcx
    ja .back_plan
    ; The ABI field is 32-bit; zero-extend instead of consuming map_flags.
    mov edx, [rdi + ELF64_PAGE_SEGMENT.first_page_offset]
    cmp edx, ELF64_PAGE_SIZE
    jae .back_plan
    mov [rsp + BACK_LOCAL_FIRST_OFFSET], rdx
    mov rax, [rdi + ELF64_PAGE_SEGMENT.file_size]
    mov [rsp + BACK_LOCAL_FILE_SIZE], rax
    mov rdx, [rdi + ELF64_PAGE_SEGMENT.memory_size]
    test rdx, rdx
    jz .back_plan
    mov [rsp + BACK_LOCAL_MEMORY_SIZE], rdx
    cmp rax, rdx
    ja .back_plan
    mov rdx, [rsp + BACK_LOCAL_FIRST_OFFSET]
    add rdx, [rsp + BACK_LOCAL_MEMORY_SIZE]
    jc .back_plan
    cmp rdx, [rsp + BACK_LOCAL_PAGE_BYTES]
    ja .back_plan
    mov rdx, [rdi + ELF64_PAGE_SEGMENT.file_offset]
    mov [rsp + BACK_LOCAL_FILE_OFFSET], rdx
    mov rax, rdx
    add rax, [rsp + BACK_LOCAL_FILE_SIZE]
    jc .back_plan
    cmp rax, [rbx + ELF64_PAGE_PLAN.image_size]
    ja .back_plan
    mov eax, [rdi + ELF64_PAGE_SEGMENT.map_flags]
    test eax, ELF64_PAGE_MAP_USER
    jz .back_plan
    test eax, ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jnz .back_plan
    test eax, ELF64_PAGE_MAP_WRITE
    jz .back_permissions_valid
    test eax, ELF64_PAGE_MAP_NX
    jz .back_plan
.back_permissions_valid:
    ; A page-plan entry must preserve the byte offset implied by VA.
    mov rax, [rdi + ELF64_PAGE_SEGMENT.virtual_address]
    mov rdx, rax
    and edx, ELF64_PAGE_MASK
    cmp rdx, [rsp + BACK_LOCAL_FIRST_OFFSET]
    jne .back_plan

    ; Compare this rounded page range with every earlier one.
    mov qword [rsp + BACK_LOCAL_PAGE_COUNT], 0
.back_validate_overlap:
    mov rax, [rsp + BACK_LOCAL_PAGE_COUNT]
    cmp rax, [rsp + BACK_LOCAL_INDEX]
    jae .back_validate_overlap_done
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov rdx, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov rcx, [rdi + ELF64_PAGE_SEGMENT.page_count]
    shl rcx, 12
    add rcx, rdx
    jc .back_plan
    mov rax, [rsp + BACK_LOCAL_PAGE_SEG]
    mov r8, [rax + ELF64_PAGE_SEGMENT.virtual_page_base]
    cmp r8, rcx
    jae .back_validate_overlap_next
    mov r9, [rax + ELF64_PAGE_SEGMENT.page_count]
    shl r9, 12
    add r9, r8
    jc .back_plan
    cmp rdx, r9
    jb .back_plan
.back_validate_overlap_next:
    inc qword [rsp + BACK_LOCAL_PAGE_COUNT]
    jmp .back_validate_overlap
.back_validate_overlap_done:
    mov rax, [rsp + BACK_LOCAL_PAGE_SEG]
    mov rax, [rax + ELF64_PAGE_SEGMENT.page_count]
    add [rsp + BACK_LOCAL_PLAN_PAGE_SUM], rax
    jc .back_plan
    cmp qword [rsp + BACK_LOCAL_PLAN_PAGE_SUM], ELF64_MAX_USER_PAGES
    ja .back_plan
    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_validate_segment

.back_validate_done:
    mov rax, [rsp + BACK_LOCAL_PLAN_PAGE_SUM]
    cmp rax, [rsp + BACK_LOCAL_TOTAL_PAGES]
    jne .back_plan

    ; Do not let the output overlap either immutable source object or context.
    mov rax, rbp
    add rax, ELF64_BACKING_PLAN_size
    jc .back_input
    mov [rsp + BACK_LOCAL_STATUS], rax
    mov rdx, rbx
    add rdx, ELF64_PAGE_PLAN_size
    jc .back_input
    cmp rbp, rdx
    jae .back_page_plan_disjoint
    cmp rbx, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_page_plan_disjoint:
    mov rdx, r13
    add rdx, [rbx + ELF64_PAGE_PLAN.image_size]
    jc .back_input
    cmp rbp, rdx
    jae .back_image_disjoint
    cmp r13, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_image_disjoint:
    ; The writable backing plan may not overwrite its context or any metadata
    ; that governs allocation and zeroing.
    mov rax, r12
    add rax, ELF64_BACKING_CONTEXT_size
    jc .back_input
    cmp rbp, rax
    jae .back_context_disjoint
    cmp r12, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_context_disjoint:
    mov rax, r14
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .back_input
    cmp rbp, rax
    jae .back_allocator_info_disjoint
    cmp r14, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_allocator_info_disjoint:
    mov rax, r15
    add rax, PAGE_ACCESS_INFO_size
    jc .back_input
    cmp rbp, rax
    jae .back_access_info_disjoint
    cmp r15, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_access_info_disjoint:
    mov rdi, rbp
    xor eax, eax
    mov ecx, ELF64_BACKING_PLAN_size / 8
    cld
    rep stosq
    mov rax, [rbx + ELF64_PAGE_PLAN.image_size]
    mov [rbp + ELF64_BACKING_PLAN.image_size], rax
    mov rax, [rbx + ELF64_PAGE_PLAN.entry_point]
    mov [rbp + ELF64_BACKING_PLAN.entry_point], rax
    mov rax, [rbx + ELF64_PAGE_PLAN.total_page_count]
    mov [rbp + ELF64_BACKING_PLAN.total_page_count], rax
    mov eax, [rbx + ELF64_PAGE_PLAN.segment_count]
    mov [rbp + ELF64_BACKING_PLAN.segment_count], eax

    ; The allocator only mutates under IF=0 and the shared mutation lock.
    pushfq
    pop rax
    mov [rsp + BACK_LOCAL_RFLAGS], rax
    cli
    call paging_global_lock_try_acquire
    test eax, eax
    jz .back_lock_failed
    mov dword [rsp + BACK_LOCAL_ALLOCATED], 0
    mov qword [rsp + BACK_LOCAL_INDEX], 0

.back_allocate_loop:
    mov rax, [rsp + BACK_LOCAL_INDEX]
    cmp rax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jae .back_allocate_done
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_PAGE_SEG], rdi
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_BACK_SEG], rdi
    mov rsi, [rsp + BACK_LOCAL_PAGE_SEG]
    mov rsi, [rsi + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + BACK_LOCAL_PAGE_COUNT], rsi
    mov rdi, r14
    mov edx, 1
    mov ecx, PAGE_OWNER_USER_IMAGE
    mov rax, [rsp + BACK_LOCAL_BACK_SEG]
    lea r8, [rax + ELF64_BACKING_SEGMENT.physical_base]
    call page_allocator_allocate
    test eax, eax
    jz .back_allocate_failed
    mov rax, [rsp + BACK_LOCAL_PAGE_COUNT]
    mov rdi, [rsp + BACK_LOCAL_BACK_SEG]
    mov [rdi + ELF64_BACKING_SEGMENT.page_count], rax
    mov rdx, [rsp + BACK_LOCAL_PAGE_SEG]
    mov rax, [rdx + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rdi + ELF64_BACKING_SEGMENT.virtual_page_base], rax
    mov dword [rdi + ELF64_BACKING_SEGMENT.flags], ELF64_BACKING_SEGMENT_FLAG_VALID
    mov dword [rdi + ELF64_BACKING_SEGMENT.reserved], 0
    inc dword [rsp + BACK_LOCAL_ALLOCATED]
    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_allocate_loop

.back_allocate_done:
    call paging_global_lock_release
    push qword [rsp + BACK_LOCAL_RFLAGS]
    popfq
    jmp .back_page_access_init

.back_allocate_failed:
    ; Every previous extent is still unpublished and has no access-registry
    ; row, so it can be returned under the same allocator lock.
    mov qword [rsp + BACK_LOCAL_INDEX], 0
.back_rollback_loop:
    mov eax, [rsp + BACK_LOCAL_INDEX]
    cmp eax, [rsp + BACK_LOCAL_ALLOCATED]
    jae .back_rollback_done
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov rsi, [rdi + ELF64_BACKING_SEGMENT.physical_base]
    mov rdx, [rdi + ELF64_BACKING_SEGMENT.page_count]
    mov rdi, r14
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_allocator_release
    test eax, eax
    jz .back_rollback_failed
    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_rollback_loop
.back_rollback_failed:
    mov dword [rsp + BACK_LOCAL_STATUS], ELF64_BACKING_STATUS_ALLOC
    jmp .back_rollback_done
.back_rollback_done:
    call paging_global_lock_release
    push qword [rsp + BACK_LOCAL_RFLAGS]
    popfq
    mov eax, ELF64_BACKING_STATUS_ALLOC
    jmp .back_return
.back_lock_failed:
    push qword [rsp + BACK_LOCAL_RFLAGS]
    popfq
    mov eax, ELF64_BACKING_STATUS_ALLOC
    jmp .back_return

.back_page_access_init:
    ; Keep allocator generation stable while the new access registry is built,
    ; each exact owner row is registered, and every owned page is zeroed.
    pushfq
    pop rax
    mov [rsp + BACK_LOCAL_ACCESS_RFLAGS], rax
    cli
    call paging_global_lock_try_acquire
    test eax, eax
    jz .back_access_lock_failed
    mov dword [rsp + BACK_LOCAL_ACCESS_LOCKED], 1

    ; Snapshot the allocator generation after all claims, then register only
    ; image-owned frames. The UEFI identity registry was invalidated by CR3
    ; activation; future process mapping uses these new-generation rows.
    mov rdi, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    mov rsi, [r12 + ELF64_BACKING_CONTEXT.page_access_ranges]
    mov edx, [r12 + ELF64_BACKING_CONTEXT.page_access_capacity]
    mov rcx, r14
    mov rax, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    mov rax, [rax + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.active_paging_info]
    test rax, rax
    jz .back_access_failed
    mov r8d, [rax + PAGING_INFO.virtual_address_bits]
    call page_access_init
    cmp eax, 1
    jne .back_access_failed

    mov qword [rsp + BACK_LOCAL_INDEX], 0
.back_register_loop:
    mov rax, [rsp + BACK_LOCAL_INDEX]
    cmp rax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jae .back_zero_begin
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_BACK_SEG], rdi
    mov rdi, [rsp + BACK_LOCAL_BACK_SEG]
    mov rsi, [rdi + ELF64_BACKING_SEGMENT.page_count]
    mov rdi, [rdi + ELF64_BACKING_SEGMENT.physical_base]
    mov rdx, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .back_alias_failed
    mov [rsp + BACK_LOCAL_ALIAS], rax

    mov rdi, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    mov rsi, r14
    mov rdx, rax
    mov rcx, [rsp + BACK_LOCAL_BACK_SEG]
    mov rcx, [rcx + ELF64_BACKING_SEGMENT.physical_base]
    mov r8, [rsp + BACK_LOCAL_BACK_SEG]
    mov r8, [r8 + ELF64_BACKING_SEGMENT.page_count]
    mov r9d, PAGE_OWNER_USER_IMAGE
    call page_access_register_verified
    cmp eax, 1
    jne .back_access_failed
    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_register_loop

.back_zero_begin:
    mov qword [rsp + BACK_LOCAL_INDEX], 0
.back_zero_loop:
    mov rax, [rsp + BACK_LOCAL_INDEX]
    cmp rax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jae .back_access_zeroed
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov rdi, [rdi + ELF64_BACKING_SEGMENT.physical_base]
    mov [rsp + BACK_LOCAL_PHYSICAL], rdi
    mov rax, [rsp + BACK_LOCAL_INDEX]
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov rcx, [rdi + ELF64_BACKING_SEGMENT.page_count]
    mov rdi, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    mov rsi, r14
    mov rdx, [rsp + BACK_LOCAL_PHYSICAL]
    mov r8d, PAGE_OWNER_USER_IMAGE
    call page_access_zero_owned
    cmp eax, 1
    jne .back_zero_failed
    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_zero_loop

    ; All owner rows and zeroed pages are now generation-consistent. Release
    ; the allocator lock before copying the bounded file payload.
    ; (The direct-map aliases remain stable even if unrelated metadata changes.)
.back_access_zeroed:
    call paging_global_lock_release
    mov dword [rsp + BACK_LOCAL_ACCESS_LOCKED], 0
    push qword [rsp + BACK_LOCAL_ACCESS_RFLAGS]
    popfq
    jmp .back_populate_begin

.back_populate_begin:
    mov qword [rsp + BACK_LOCAL_INDEX], 0
.back_populate_loop:
    mov rax, [rsp + BACK_LOCAL_INDEX]
    cmp rax, [rsp + BACK_LOCAL_SEGMENT_COUNT]
    jae .back_success
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_PAGE_SEG], rdi
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdi, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + BACK_LOCAL_BACK_SEG], rdi
    mov rdi, [rsp + BACK_LOCAL_BACK_SEG]
    mov rsi, [rdi + ELF64_BACKING_SEGMENT.page_count]
    mov rdi, [rdi + ELF64_BACKING_SEGMENT.physical_base]
    mov rdx, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .back_alias_failed
    mov [rsp + BACK_LOCAL_ALIAS], rax

    mov rdi, [rsp + BACK_LOCAL_PAGE_SEG]
    ; The ABI field is 32-bit; zero-extend instead of consuming map_flags.
    mov eax, [rdi + ELF64_PAGE_SEGMENT.first_page_offset]
    mov [rsp + BACK_LOCAL_FIRST_OFFSET], rax
    mov rax, [rdi + ELF64_PAGE_SEGMENT.file_size]
    mov [rsp + BACK_LOCAL_FILE_SIZE], rax
    mov rax, [rdi + ELF64_PAGE_SEGMENT.memory_size]
    mov [rsp + BACK_LOCAL_MEMORY_SIZE], rax
    mov rax, [rdi + ELF64_PAGE_SEGMENT.file_offset]
    mov [rsp + BACK_LOCAL_FILE_OFFSET], rax

    ; Copy only p_filesz bytes at the exact first-page offset.
    mov rdi, [rsp + BACK_LOCAL_ALIAS]
    add rdi, [rsp + BACK_LOCAL_FIRST_OFFSET]
    jc .back_populate_failed
    mov [rsp + BACK_LOCAL_DEST], rdi
    mov rsi, r13
    add rsi, [rsp + BACK_LOCAL_FILE_OFFSET]
    jc .back_populate_failed
    mov [rsp + BACK_LOCAL_SOURCE], rsi
    mov rcx, [rsp + BACK_LOCAL_FILE_SIZE]
    cld
    rep movsb

    ; Independently compare the copied bytes and prove the BSS suffix is zero.
    mov rcx, [rsp + BACK_LOCAL_FILE_SIZE]
    test rcx, rcx
    jz .back_file_compare_done
    mov rdi, [rsp + BACK_LOCAL_DEST]
    mov rsi, [rsp + BACK_LOCAL_SOURCE]
    repe cmpsb
    jne .back_populate_failed
.back_file_compare_done:
    mov rdi, [rsp + BACK_LOCAL_DEST]
    add rdi, [rsp + BACK_LOCAL_FILE_SIZE]
    jc .back_populate_failed
    mov rcx, [rsp + BACK_LOCAL_MEMORY_SIZE]
    sub rcx, [rsp + BACK_LOCAL_FILE_SIZE]
    test rcx, rcx
    jz .back_bss_check_done
    xor eax, eax
    repe scasb
    jne .back_populate_failed
.back_bss_check_done:

    ; The entire physical extent was zeroed first. Also sample bytes before
    ; the virtual start and after the PT_LOAD memory end in the page padding.
    mov rcx, [rsp + BACK_LOCAL_FIRST_OFFSET]
    test rcx, rcx
    jz .back_prefix_check_done
    mov rdi, [rsp + BACK_LOCAL_ALIAS]
    xor eax, eax
    repe scasb
    jne .back_populate_failed
.back_prefix_check_done:
    mov rdi, [rsp + BACK_LOCAL_BACK_SEG]
    mov rax, [rdi + ELF64_BACKING_SEGMENT.page_count]
    shl rax, 12
    mov rdx, [rsp + BACK_LOCAL_FIRST_OFFSET]
    add rdx, [rsp + BACK_LOCAL_MEMORY_SIZE]
    jc .back_populate_failed
    cmp rdx, rax
    ja .back_populate_failed
    sub rax, rdx
    mov rcx, rax
    test rcx, rcx
    jz .back_padding_check_done
    mov rdi, [rsp + BACK_LOCAL_ALIAS]
    add rdi, rdx
    jc .back_populate_failed
    xor eax, eax
    repe scasb
    jne .back_populate_failed
.back_padding_check_done:

    inc qword [rsp + BACK_LOCAL_INDEX]
    jmp .back_populate_loop

.back_success:
    mov dword [rbp + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    mov eax, ELF64_BACKING_STATUS_OK
    jmp .back_return
.back_input:
    mov eax, ELF64_BACKING_STATUS_INPUT
    jmp .back_return
.back_plan:
    mov eax, ELF64_BACKING_STATUS_PLAN
    jmp .back_return
.back_access_lock_failed:
    push qword [rsp + BACK_LOCAL_ACCESS_RFLAGS]
    popfq
    mov eax, ELF64_BACKING_STATUS_ACCESS
    jmp .back_failure_clear
.back_access_failed:
    mov eax, ELF64_BACKING_STATUS_ACCESS
    jmp .back_release_access_lock
.back_alias_failed:
    mov eax, ELF64_BACKING_STATUS_ALIAS
    jmp .back_release_access_lock
.back_zero_failed:
    mov eax, ELF64_BACKING_STATUS_ZERO
.back_release_access_lock:
    cmp dword [rsp + BACK_LOCAL_ACCESS_LOCKED], 0
    je .back_failure_clear
    mov [rsp + BACK_LOCAL_STATUS], rax
    call paging_global_lock_release
    mov dword [rsp + BACK_LOCAL_ACCESS_LOCKED], 0
    push qword [rsp + BACK_LOCAL_ACCESS_RFLAGS]
    popfq
    mov rax, [rsp + BACK_LOCAL_STATUS]
    jmp .back_failure_clear
.back_populate_failed:
    mov eax, ELF64_BACKING_STATUS_POPULATE
.back_failure_clear:
    mov dword [rbp + ELF64_BACKING_PLAN.flags], 0
    ; Allocator ownership deliberately remains recorded on a post-allocation
    ; failure. The caller must halt rather than expose or retry this backing set.
    jmp .back_return
.back_return:
    add rsp, 168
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
