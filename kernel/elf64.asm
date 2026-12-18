; Project Assembly — bounded ELF64 ET_EXEC and PIE ET_DYN load planner.
;
; This module validates static ET_EXEC and interpreter-based ET_DYN metadata,
; derives disjoint 4-KiB user extents, materializes allocator-owned backing,
; applies the bounded symbol-free RELATIVE relocation subset through verified
; page-access aliases, and qualifies private inactive-root mappings. Symbol
; lookup, REL/RELR, PLT binding, TLS, W+X, and shared pages remain unavailable.

BITS 64
DEFAULT REL

%include "include/elf64.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"

%define ELF64_DYNAMIC_TEST_IMAGE_SIZE 0x2000

extern paging_global_lock_try_acquire
extern paging_global_lock_release
extern arch_serial_write_hex64
extern paging_global_mutation_lock
extern direct_map_resolve_table
extern page_allocator_allocate
extern page_allocator_release
extern page_access_init
extern page_access_register_verified
extern page_access_zero_owned
extern page_access_owner_contains
extern page_allocator_mapping_resolve_direct_alias
extern page_allocator_mapping_resolve_direct_alias_one
extern page_allocator_mapping_table_allocate
extern kernel_elf64_build_process_kernel_mappings
extern page_allocator_mapping_table_release
extern page_allocator_validate_table_owner_claim
extern page_allocator_validate_mapping_owner_claim
extern page_allocator_process_root_release
extern paging_plan_map_4k
extern paging_commit_map_full
extern paging_walk_virtual
extern paging_space_init
extern paging_space_register_verified
extern paging_space_unmap_page
extern paging_root_set_register_inactive
extern paging_root_set_retire_inactive
extern paging_root_set_finalize_retired

global kernel_elf64_build_plan
global kernel_elf64_test_dynamic_plan
global kernel_elf64_copy_interpreter_path
global kernel_elf64_interpreter_plan_is_acceptable
global kernel_elf64_place_interpreter_plan
global kernel_elf64_build_page_plan
global kernel_elf64_combine_page_plans
global kernel_elf64_materialize_backing
global kernel_elf64_map_backing_smoke
global kernel_elf64_prepare_initial_stack
global kernel_elf64_append_process_reserves
global kernel_elf64_phdr_address
global kernel_elf64_prepare_linux_stack
global kernel_elf64_apply_relative_relocations
global kernel_elf64_initial_stack_rsp
global kernel_elf64_initial_stack_argv0
global kernel_elf64_initial_stack_diag_stage
global kernel_elf64_process_map_context
global kernel_elf64_process_state
global kernel_elf64_process_map_diag_stage
global kernel_elf64_process_map_diag_segment
global kernel_elf64_process_map_diag_page
global kernel_elf64_process_map_diag_error
global kernel_elf64_process_map_diag_space_error
global kernel_elf64_process_map_diag_reclaimed
global kernel_elf64_process_map_diag_leaked
global kernel_elf64_process_map_diag_tables
global kernel_elf64_process_map_diag_va
global kernel_elf64_process_map_diag_pa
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

    ; ELF identification and executable ABI must be exactly ELF64,
    ; little-endian, current-version x86-64 ET_EXEC or ET_DYN.
    cmp dword [rbx], 0x464C457F       ; 0x7F, 'E', 'L', 'F'
    jne .invalid
    cmp byte [rbx + 4], 2            ; ELFCLASS64
    jne .invalid
    cmp byte [rbx + 5], 1            ; ELFDATA2LSB
    jne .invalid
    cmp byte [rbx + 6], 1            ; EI_VERSION
    jne .invalid
    ; M471: EI_OSABI is System V or GNU. Static glibc marks executables that
    ; use IFUNC symbols as GNU; Linux ignores the byte for both.
    cmp byte [rbx + 7], ELF64_OSABI_SYSV
    je .osabi_accepted
    cmp byte [rbx + 7], ELF64_OSABI_GNU
    jne .invalid
.osabi_accepted:
    cmp byte [rbx + 8], 0            ; ABI version
    jne .invalid
    movzx eax, word [rbx + ELF64_EHDR_TYPE]
    cmp eax, ELF64_ET_EXEC
    je .image_type_accepted
    cmp eax, ELF64_ET_DYN
    jne .unsupported
.image_type_accepted:
    mov [r12 + ELF64_LOAD_PLAN.image_type], eax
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

    ; ET_DYN images are placed at a deterministic, bounded base. The bias is
    ; page- and p_align-aligned, and the lowest PT_LOAD page remains at or
    ; above ELF64_DYN_LOAD_BASE. This pass derives the minimum page and the
    ; maximum segment alignment before any relocated address is accepted.
    cmp dword [r12 + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .load_bias_ready
    mov r8, -1                        ; minimum PT_LOAD page
    mov r9, ELF64_PAGE_SIZE           ; maximum effective alignment
    mov r10d, r15d
.dyn_scan:
    test r10d, r10d
    jz .dyn_scan_complete
    cmp dword [r14 + ELF64_PHDR_TYPE], ELF64_PT_LOAD
    jne .dyn_scan_next
    mov rax, [r14 + ELF64_PHDR_VADDR]
    and rax, ~ELF64_PAGE_MASK
    cmp rax, r8
    jae .dyn_min_ready
    mov r8, rax
.dyn_min_ready:
    mov rax, [r14 + ELF64_PHDR_ALIGN]
    cmp rax, 1
    jbe .dyn_scan_next
    mov rcx, rax
    dec rcx
    test rax, rcx
    jnz .invalid
    cmp rax, ELF64_DYN_MAX_ALIGNMENT
    ja .capacity
    cmp rax, r9
    jbe .dyn_scan_next
    mov r9, rax
.dyn_scan_next:
    add r14, ELF64_PHDR_SIZE
    dec r10d
    jmp .dyn_scan
.dyn_scan_complete:
    cmp r8, -1
    je .invalid
    mov rax, r9
    dec rax
    test r8, rax
    jnz .invalid                       ; lowest page must satisfy max p_align
    mov rax, ELF64_DYN_LOAD_BASE
    add rax, r9
    jc .capacity
    dec rax
    mov rcx, r9
    dec rcx
    not rcx
    and rax, rcx                       ; aligned placement for lowest page
    sub rax, r8
    jc .invalid
    mov rcx, r9
    dec rcx
    test rax, rcx
    jnz .invalid
    mov [r12 + ELF64_LOAD_PLAN.load_bias], rax
    mov r14, rbx
    add r14, [rbx + ELF64_EHDR_PHOFF]
    jc .bounds
.load_bias_ready:
    mov rax, [rbx + ELF64_EHDR_ENTRY]
    add rax, [r12 + ELF64_LOAD_PLAN.load_bias]
    jc .invalid
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .invalid
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rdx
    jae .invalid
    mov [r12 + ELF64_LOAD_PLAN.entry_point], rax

    xor r13d, r13d                   ; accepted PT_LOAD count
    xor r10d, r10d                   ; executable segment contains e_entry
.phdr_loop:
    test r15d, r15d
    jz .phdr_complete

    mov eax, [r14 + ELF64_PHDR_TYPE]
    cmp eax, ELF64_PT_LOAD
    je .load_segment
    cmp eax, ELF64_PT_DYNAMIC
    je .dynamic_segment
    cmp eax, ELF64_PT_INTERP
    je .interpreter_segment
    ; M469: PT_TLS only describes the thread-local template inside a load
    ; segment. Static libc reads it from the program headers and installs
    ; the thread pointer itself, so the loader maps nothing extra for it.
    jmp .next_program_header

.interpreter_segment:
    cmp dword [r12 + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .unsupported
    cmp qword [r12 + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .invalid
    mov rax, [r14 + ELF64_PHDR_FILESZ]
    cmp rax, 2
    jb .invalid
    cmp rax, ELF64_MAX_INTERPRETER_BYTES
    ja .invalid
    cmp rax, [r14 + ELF64_PHDR_MEMSZ]
    jne .invalid
    mov rdx, [r14 + ELF64_PHDR_OFFSET]
    cmp rdx, rbp
    ja .bounds
    mov r8, rdx
    add r8, rax
    jc .bounds
    cmp r8, rbp
    ja .bounds
    lea rcx, [rbx + rdx]
    cmp byte [rcx], '/'
    jne .invalid
    cmp byte [rcx + rax - 1], 0
    jne .invalid
    mov [r12 + ELF64_LOAD_PLAN.interpreter_offset], rdx
    mov [r12 + ELF64_LOAD_PLAN.interpreter_size], rax
    mov r9, rax
    dec r9                           ; byte count excluding the final NUL
    mov rdi, 1                       ; first component starts after leading '/'
.interpreter_component_scan:
    mov r8, rdi
.interpreter_path_scan:
    cmp r8, r9
    jae .interpreter_component_end
    cmp byte [rcx + r8], 0
    je .invalid
    cmp byte [rcx + r8], '/'
    je .interpreter_component_end
    inc r8
    jmp .interpreter_path_scan
.interpreter_component_end:
    mov rax, r8
    sub rax, rdi
    cmp rax, 1
    jne .interpreter_check_dotdot
    cmp byte [rcx + rdi], '.'
    je .invalid
    jmp .interpreter_component_next
.interpreter_check_dotdot:
    cmp rax, 2
    jne .interpreter_component_next
    cmp byte [rcx + rdi], '.'
    jne .interpreter_component_next
    cmp byte [rcx + rdi + 1], '.'
    je .invalid
.interpreter_component_next:
    cmp r8, r9
    jae .interpreter_path_valid
    lea rdi, [r8 + 1]
    jmp .interpreter_component_scan
.interpreter_path_valid:
    jmp .next_program_header

.dynamic_segment:
    cmp dword [r12 + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .unsupported
    cmp qword [r12 + ELF64_LOAD_PLAN.dynamic_size], 0
    jne .invalid
    mov rax, [r14 + ELF64_PHDR_FILESZ]
    test rax, rax
    jz .invalid
    cmp rax, [r14 + ELF64_PHDR_MEMSZ]
    jne .invalid
    test rax, 15
    jnz .invalid
    mov rdx, [r14 + ELF64_PHDR_OFFSET]
    cmp rdx, rbp
    ja .bounds
    mov r8, rdx
    add r8, rax
    jc .bounds
    cmp r8, rbp
    ja .bounds
    mov r11, [r14 + ELF64_PHDR_VADDR]
    add r11, [r12 + ELF64_LOAD_PLAN.load_bias]
    jc .invalid
    cmp r11, ELF64_USER_MIN_ADDRESS
    jb .invalid
    mov rcx, [r14 + ELF64_PHDR_MEMSZ]
    add r11, rcx
    jc .invalid
    mov rsi, ELF64_USER_ADDRESS_LIMIT
    cmp r11, rsi
    ja .invalid
    mov r11, [r14 + ELF64_PHDR_VADDR]
    add r11, [r12 + ELF64_LOAD_PLAN.load_bias]
    jc .invalid
    mov [r12 + ELF64_LOAD_PLAN.dynamic_offset], rdx
    mov [r12 + ELF64_LOAD_PLAN.dynamic_size], rax
    mov [r12 + ELF64_LOAD_PLAN.dynamic_virtual_address], r11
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

    ; ELF p_align is 0/1 or a power of two. Offset and the original VA
    ; must be congruent before the ET_DYN load bias is applied.
    mov r11, [r14 + ELF64_PHDR_VADDR]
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
    cmp dword [r12 + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .page_congruence_done
    mov rax, [r14 + ELF64_PHDR_OFFSET]
    xor rax, r11
    test rax, ELF64_PAGE_MASK
    jnz .invalid
.page_congruence_done:
    add r11, [r12 + ELF64_LOAD_PLAN.load_bias]
    jc .invalid
    ; Restrict every relocated load extent to canonical lower-half user space.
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
    mov [rdi + ELF64_LOAD_SEGMENT.virtual_address], r11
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
    cmp dword [r12 + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .metadata_validated
    cmp qword [r12 + ELF64_LOAD_PLAN.dynamic_size], 0
    je .unsupported
    ; PT_DYNAMIC must describe bytes that are both file-backed and mapped at
    ; the corresponding rebased virtual offset by one PT_LOAD.
    xor r8d, r8d                     ; dynamic segment covered
    xor r9d, r9d                     ; interpreter segment covered
    lea r14, [r12 + ELF64_LOAD_PLAN.segments]
    mov r15d, r13d
.dyn_cover_loop:
    test r15d, r15d
    jz .dyn_cover_complete
    mov rax, [r12 + ELF64_LOAD_PLAN.dynamic_offset]
    mov rcx, [r12 + ELF64_LOAD_PLAN.dynamic_size]
    mov rdx, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    cmp rax, rdx
    jb .dyn_cover_interp
    add rax, rcx
    jc .invalid
    mov rsi, rdx
    add rsi, [r14 + ELF64_LOAD_SEGMENT.file_size]
    jc .invalid
    cmp rax, rsi
    ja .dyn_cover_interp
    mov rax, [r12 + ELF64_LOAD_PLAN.dynamic_virtual_address]
    mov rcx, [r12 + ELF64_LOAD_PLAN.dynamic_size]
    mov rdx, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    cmp rax, rdx
    jb .dyn_cover_interp
    mov rsi, rax
    add rsi, rcx
    jc .invalid
    mov rdi, rdx
    add rdi, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    jc .invalid
    cmp rsi, rdi
    ja .dyn_cover_interp
    sub rax, rdx
    mov rcx, [r12 + ELF64_LOAD_PLAN.dynamic_offset]
    sub rcx, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    cmp rax, rcx
    jne .dyn_cover_interp
    mov r8d, 1
.dyn_cover_interp:
    cmp qword [r12 + ELF64_LOAD_PLAN.interpreter_size], 0
    je .dyn_cover_next
    mov rax, [r12 + ELF64_LOAD_PLAN.interpreter_offset]
    mov rcx, [r12 + ELF64_LOAD_PLAN.interpreter_size]
    mov rdx, [r14 + ELF64_LOAD_SEGMENT.file_offset]
    cmp rax, rdx
    jb .dyn_cover_next
    add rax, rcx
    jc .invalid
    mov rsi, rdx
    add rsi, [r14 + ELF64_LOAD_SEGMENT.file_size]
    jc .invalid
    cmp rax, rsi
    ja .dyn_cover_next
    mov r9d, 1
.dyn_cover_next:
    add r14, ELF64_LOAD_SEGMENT_size
    dec r15d
    jmp .dyn_cover_loop
.dyn_cover_complete:
    test r8d, r8d
    jz .invalid
    cmp qword [r12 + ELF64_LOAD_PLAN.interpreter_size], 0
    je .metadata_validated
    test r9d, r9d
    jz .invalid
.metadata_validated:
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

; M597: exercise the linked ET_DYN/PT_INTERP/PT_DYNAMIC planner on a bounded
; synthetic PIE image. This validates the production NASM parser, not only the
; Python reference model. Returns zero only when every published field agrees.
kernel_elf64_test_dynamic_plan:
    push rbx
    lea rdi, [rel kernel_elf64_dynamic_test_image]
    mov esi, ELF64_DYNAMIC_TEST_IMAGE_SIZE
    lea rdx, [rel kernel_elf64_dynamic_test_plan]
    call kernel_elf64_build_plan
    test eax, eax
    jnz .dynamic_test_fail
    cmp dword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.load_bias], ELF64_DYN_LOAD_BASE
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.entry_point], (ELF64_DYN_LOAD_BASE + 0x200)
    jne .dynamic_test_fail
    cmp dword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.segment_count], 1
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.interpreter_offset], 0x300
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.interpreter_size], (kernel_elf64_dynamic_test_interp_end - kernel_elf64_dynamic_test_interp)
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.dynamic_offset], 0x400
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.dynamic_size], 16
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.dynamic_virtual_address], (ELF64_DYN_LOAD_BASE + 0x400)
    jne .dynamic_test_fail
    ; Copy the validated PT_INTERP string into a disjoint kernel-owned buffer.
    lea rdi, [rel kernel_elf64_dynamic_test_image]
    lea rsi, [rel kernel_elf64_dynamic_test_plan]
    lea rdx, [rel kernel_elf64_dynamic_test_path_buffer]
    mov ecx, ELF64_MAX_INTERPRETER_BYTES
    call kernel_elf64_copy_interpreter_path
    test eax, eax
    jnz .dynamic_test_fail
    lea rsi, [rel kernel_elf64_dynamic_test_interp]
    lea rdi, [rel kernel_elf64_dynamic_test_path_buffer]
    mov rcx, (kernel_elf64_dynamic_test_interp_end - kernel_elf64_dynamic_test_interp)
    cld
    repe cmpsb
    jne .dynamic_test_fail
    ; The validated rebased byte plan must also produce the matching page plan.
    lea rdi, [rel kernel_elf64_dynamic_test_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_page_plan]
    call kernel_elf64_build_page_plan
    test eax, eax
    jnz .dynamic_test_fail
    cmp dword [rel kernel_elf64_dynamic_test_page_plan + ELF64_PAGE_PLAN.segment_count], 1
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_page_plan + ELF64_PAGE_PLAN.entry_point], (ELF64_DYN_LOAD_BASE + 0x200)
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_DYN_LOAD_BASE
    jne .dynamic_test_fail
    cmp qword [rel kernel_elf64_dynamic_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.page_count], 2
    jne .dynamic_test_fail

    ; Clone the parser-validated PIE as a non-nested interpreter candidate.
    lea rsi, [rel kernel_elf64_dynamic_test_plan]
    lea rdi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    mov ecx, ELF64_LOAD_PLAN_size / 8
    cld
    rep movsq
    mov qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.interpreter_offset], 0
    mov qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.interpreter_size], 0
    lea rdi, [rel kernel_elf64_dynamic_test_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    call kernel_elf64_interpreter_plan_is_acceptable
    test eax, eax
    jz .dynamic_test_fail_pair
    lea rdi, [rel kernel_elf64_dynamic_test_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    call kernel_elf64_place_interpreter_plan
    test eax, eax
    jnz .dynamic_test_fail_place
    mov rax, ELF64_INTERP_LOAD_BASE
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.load_bias], rax
    jne .dynamic_test_fail_fields
    mov rax, (ELF64_INTERP_LOAD_BASE + 0x200)
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.entry_point], rax
    jne .dynamic_test_fail_fields
    mov rax, (ELF64_INTERP_LOAD_BASE + 0x400)
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.dynamic_virtual_address], rax
    jne .dynamic_test_fail_fields
    mov rax, ELF64_INTERP_LOAD_BASE
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.virtual_address], rax
    jne .dynamic_test_fail_fields
    lea rdi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_page_plan]
    call kernel_elf64_build_page_plan
    test eax, eax
    jnz .dynamic_test_fail_page
    cmp dword [rel kernel_elf64_dynamic_test_interpreter_page_plan + ELF64_PAGE_PLAN.segment_count], 1
    jne .dynamic_test_fail_page
    mov rax, (ELF64_INTERP_LOAD_BASE + 0x200)
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_page_plan + ELF64_PAGE_PLAN.entry_point], rax
    jne .dynamic_test_fail_page
    mov rax, ELF64_INTERP_LOAD_BASE
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.virtual_page_base], rax
    jne .dynamic_test_fail_page

    ; Combine both disjoint page sets while retaining the main entry point.
    lea rdi, [rel kernel_elf64_dynamic_test_page_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_page_plan]
    lea rdx, [rel kernel_elf64_dynamic_test_combined_page_plan]
    call kernel_elf64_combine_page_plans
    test eax, eax
    jnz .dynamic_test_fail_combine
    cmp dword [rel kernel_elf64_dynamic_test_combined_page_plan + ELF64_PAGE_PLAN.segment_count], 2
    jne .dynamic_test_fail_combine_fields
    cmp qword [rel kernel_elf64_dynamic_test_combined_page_plan + ELF64_PAGE_PLAN.total_page_count], 4
    jne .dynamic_test_fail_combine_fields
    mov rax, (ELF64_DYN_LOAD_BASE + 0x200)
    cmp qword [rel kernel_elf64_dynamic_test_combined_page_plan + ELF64_PAGE_PLAN.entry_point], rax
    jne .dynamic_test_fail_combine_fields
    ; A cross-image page collision is rejected and clears the output.
    mov qword [rel kernel_elf64_dynamic_test_interpreter_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_DYN_LOAD_BASE
    lea rdi, [rel kernel_elf64_dynamic_test_page_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_page_plan]
    lea rdx, [rel kernel_elf64_dynamic_test_combined_page_plan]
    call kernel_elf64_combine_page_plans
    test eax, eax
    jz .dynamic_test_fail_combine_overlap
    cmp dword [rel kernel_elf64_dynamic_test_combined_page_plan + ELF64_PAGE_PLAN.flags], 0
    jne .dynamic_test_fail_combine_overlap
    mov qword [rel kernel_elf64_dynamic_test_interpreter_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_INTERP_LOAD_BASE

    ; The main image's fixed brk heap must fit before the interpreter arena.
    ; Rejection is atomic: the candidate interpreter plan remains unchanged.
    lea rsi, [rel kernel_elf64_dynamic_test_plan]
    lea rdi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    mov ecx, ELF64_LOAD_PLAN_size / 8
    cld
    rep movsq
    mov qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.interpreter_offset], 0
    mov qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.interpreter_size], 0
    mov rax, (ELF64_INTERP_LOAD_BASE - ELF64_PAGE_SIZE)
    mov [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.virtual_address], rax
    lea rdi, [rel kernel_elf64_dynamic_test_plan]
    lea rsi, [rel kernel_elf64_dynamic_test_interpreter_plan]
    call kernel_elf64_place_interpreter_plan
    test eax, eax
    jz .dynamic_test_fail_collision
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.load_bias], ELF64_DYN_LOAD_BASE
    jne .dynamic_test_fail_atomic
    cmp qword [rel kernel_elf64_dynamic_test_interpreter_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.virtual_address], ELF64_DYN_LOAD_BASE
    jne .dynamic_test_fail_atomic
    mov qword [rel kernel_elf64_dynamic_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.virtual_address], ELF64_DYN_LOAD_BASE
    xor eax, eax
    jmp .dynamic_test_return
.dynamic_test_fail_combine:
    mov eax, 8
    jmp .dynamic_test_return
.dynamic_test_fail_combine_fields:
    mov eax, 9
    jmp .dynamic_test_return
.dynamic_test_fail_combine_overlap:
    mov eax, 10
    jmp .dynamic_test_return
.dynamic_test_fail_pair:
    mov eax, 2
    jmp .dynamic_test_return
.dynamic_test_fail_place:
    mov eax, 3
    jmp .dynamic_test_return
.dynamic_test_fail_fields:
    mov eax, 4
    jmp .dynamic_test_return
.dynamic_test_fail_page:
    mov eax, 5
    jmp .dynamic_test_return
.dynamic_test_fail_collision:
    mov eax, 6
    jmp .dynamic_test_return
.dynamic_test_fail_atomic:
    mov eax, 7
    jmp .dynamic_test_return
.dynamic_test_fail:
    mov eax, 1
.dynamic_test_return:
    pop rbx
    ret


; Copy the validated PT_INTERP byte range into a bounded kernel-owned path
; buffer. The caller must pass a load plan returned by kernel_elf64_build_plan.
; RDI = image bytes, RSI = ELF64_LOAD_PLAN, RDX = destination, RCX = capacity.
; EAX = ELF64_STATUS_*.
kernel_elf64_copy_interpreter_path:
    test rdi, rdi
    jz .copy_interp_invalid
    test rsi, rsi
    jz .copy_interp_invalid
    test rdx, rdx
    jz .copy_interp_invalid
    cmp dword [rsi + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .copy_interp_invalid
    mov r8, [rsi + ELF64_LOAD_PLAN.interpreter_size]
    test r8, r8
    jz .copy_interp_unsupported
    cmp r8, rcx
    ja .copy_interp_capacity
    mov r9, [rsi + ELF64_LOAD_PLAN.interpreter_offset]
    mov r10, [rsi + ELF64_LOAD_PLAN.image_size]
    cmp r9, r10
    ja .copy_interp_bounds
    mov rax, r9
    add rax, r8
    jc .copy_interp_bounds
    cmp rax, r10
    ja .copy_interp_bounds
    add rdi, r9
    jc .copy_interp_bounds
    cmp byte [rdi + r8 - 1], 0
    jne .copy_interp_invalid
    mov rsi, rdi
    mov rdi, rdx
    mov rcx, r8
    .interpreter_path_copy_instruction:
    cld
    rep movsb
    xor eax, eax
    ret
.copy_interp_unsupported:
    mov eax, ELF64_STATUS_UNSUPPORTED
    ret
.copy_interp_capacity:
    mov eax, ELF64_STATUS_CAPACITY
    ret
.copy_interp_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    ret
.copy_interp_invalid:
    mov eax, ELF64_STATUS_INVALID
    ret


; System V AMD64 ABI:
;   RDI = kernel-owned, previously validated ELF64_LOAD_PLAN
;   RSI = writable, 16-byte-aligned ELF64_PAGE_PLAN
; Returns EAX = ELF64_STATUS_*.
;
; Convert byte extents to independent 4-KiB user mappings. Segments whose
; byte ranges are disjoint but whose rounded page extents overlap are rejected:
; the first mapper never guesses how to merge page-level permissions.
; System V AMD64 ABI:
;   RDI = validated main ET_DYN load plan
;   RSI = validated candidate interpreter load plan
; Returns EAX=1 only for a non-nested ET_DYN interpreter whose combined
; PT_LOAD count leaves three slots for stack, heap and mmap. Each plan's
; segment count is bounded by ELF64_MAX_LOAD_SEGMENTS by the parser.
kernel_elf64_interpreter_plan_is_acceptable:
    cmp dword [rsi + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .interpreter_pair_reject
    cmp qword [rsi + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .interpreter_pair_reject
    mov eax, [rdi + ELF64_LOAD_PLAN.segment_count]
    add eax, [rsi + ELF64_LOAD_PLAN.segment_count]
    jc .interpreter_pair_reject
    cmp eax, ELF64_MAX_LOAD_SEGMENTS - 3
    ja .interpreter_pair_reject
    mov eax, 1
    ret
.interpreter_pair_reject:
    xor eax, eax
    ret



; M602: place a validated non-nested ET_DYN interpreter in a disjoint arena.
; RDI = main ET_DYN plan (with PT_INTERP), RSI = interpreter ET_DYN plan.
; The main image plus its fixed brk heap must end at/below INTERP_LOAD_BASE;
; the interpreter must end below the process mmap arena. The resulting ranges
; are therefore disjoint from main, heap, mmap and stack reservations.
; Returns EAX=0 on success, EAX=1 on rejection. Failure leaves RSI unchanged.
kernel_elf64_place_interpreter_plan:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov rbx, rdi                    ; main plan
    mov rbp, rsi                    ; interpreter plan

    test rbx, rbx
    jz .place_invalid
    test rbp, rbp
    jz .place_invalid
    test rbx, 15
    jnz .place_invalid
    test rbp, 15
    jnz .place_invalid
    cmp rbx, rbp
    je .place_invalid
    cmp dword [rbx + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .place_invalid
    cmp dword [rbp + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .place_invalid
    cmp dword [rbx + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .place_invalid
    cmp dword [rbp + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .place_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.interpreter_size], 0
    je .place_invalid
    cmp qword [rbp + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .place_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.dynamic_size], 0
    je .place_invalid
    cmp qword [rbp + ELF64_LOAD_PLAN.dynamic_size], 0
    je .place_invalid

    mov r13d, [rbx + ELF64_LOAD_PLAN.segment_count]
    test r13d, r13d
    jz .place_invalid
    cmp r13d, ELF64_MAX_LOAD_SEGMENTS - ELF64_PROCESS_RESERVE_COUNT
    ja .place_invalid
    mov eax, [rbp + ELF64_LOAD_PLAN.segment_count]
    test eax, eax
    jz .place_invalid
    cmp eax, ELF64_MAX_LOAD_SEGMENTS - ELF64_PROCESS_RESERVE_COUNT
    ja .place_invalid
    add eax, r13d
    jc .place_invalid
    cmp eax, ELF64_MAX_LOAD_SEGMENTS - ELF64_PROCESS_RESERVE_COUNT
    ja .place_invalid

    ; Find the highest page-rounded main-image end. Its brk heap follows it.
    mov qword [rsp], 0
    lea r14, [rbx + ELF64_LOAD_PLAN.segments]
.place_main_scan:
    test r13d, r13d
    jz .place_main_complete
    mov rax, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    mov rcx, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    test rcx, rcx
    jz .place_invalid
    add rax, rcx
    jc .place_invalid
    add rax, ELF64_PAGE_MASK
    jc .place_invalid
    and rax, ~ELF64_PAGE_MASK
    cmp rax, [rsp]
    jbe .place_main_next
    mov [rsp], rax
.place_main_next:
    add r14, ELF64_LOAD_SEGMENT_size
    dec r13d
    jmp .place_main_scan
.place_main_complete:
    mov rax, [rsp]
    add rax, (ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE)
    jc .place_invalid
    mov r11, ELF64_INTERP_LOAD_BASE
    cmp rax, r11
    ja .place_invalid             ; main image + brk heap would overlap linker

    ; Determine the interpreter's lowest linked page and maximum p_align.
    mov r13d, [rbp + ELF64_LOAD_PLAN.segment_count]
    lea r14, [rbp + ELF64_LOAD_PLAN.segments]
    mov r15, -1                   ; minimum linked page
    mov rax, ELF64_PAGE_SIZE
    mov [rsp + 8], rax            ; maximum effective alignment
.place_interp_scan:
    test r13d, r13d
    jz .place_interp_scan_done
    mov rax, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    and rax, ~ELF64_PAGE_MASK
    cmp rax, r15
    jae .place_min_ready
    mov r15, rax
.place_min_ready:
    mov rax, [r14 + ELF64_LOAD_SEGMENT.alignment]
    cmp rax, 1
    jbe .place_interp_next
    mov rcx, rax
    dec rcx
    test rax, rcx
    jnz .place_invalid
    cmp rax, ELF64_DYN_MAX_ALIGNMENT
    ja .place_invalid
    cmp rax, [rsp + 8]
    jbe .place_interp_next
    mov [rsp + 8], rax
.place_interp_next:
    add r14, ELF64_LOAD_SEGMENT_size
    dec r13d
    jmp .place_interp_scan
.place_interp_scan_done:
    cmp r15, -1
    je .place_invalid
    mov rcx, [rsp + 8]
    dec rcx
    test r15, rcx
    jnz .place_invalid           ; lowest page satisfies every p_align
    mov rax, ELF64_INTERP_LOAD_BASE
    test rax, rcx
    jnz .place_invalid           ; fixed arena satisfies every p_align
    mov r11, ELF64_INTERP_LOAD_BASE
    cmp r15, r11
    jae .place_invalid
    sub rax, r15
    jc .place_invalid
    mov r12, rax                 ; delta from the already-rebased low page
    mov rax, [rbp + ELF64_LOAD_PLAN.load_bias]
    add rax, r12
    jc .place_invalid            ; new ELF load bias

    ; Validate the rebased entry and PT_DYNAMIC before changing any field.
    mov rax, [rbp + ELF64_LOAD_PLAN.entry_point]
    .interpreter_rebase_entry_add_instruction:
    add rax, r12
    jc .place_invalid
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .place_invalid
    mov r11, ELF64_USER_ADDRESS_LIMIT
    cmp rax, r11
    jae .place_invalid
    mov rax, [rbp + ELF64_LOAD_PLAN.dynamic_virtual_address]
    add rax, r12
    jc .place_invalid
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .place_invalid
    mov rcx, [rbp + ELF64_LOAD_PLAN.dynamic_size]
    test rcx, rcx
    jz .place_invalid
    add rax, rcx
    jc .place_invalid
    mov r11, ELF64_USER_ADDRESS_LIMIT
    cmp rax, r11
    ja .place_invalid

    ; Validate every rebased PT_LOAD and its rounded end against mmap.
    mov qword [rsp + 8], 0
    mov r13d, [rbp + ELF64_LOAD_PLAN.segment_count]
    lea r14, [rbp + ELF64_LOAD_PLAN.segments]
.place_interp_extent_scan:
    test r13d, r13d
    jz .place_interp_extent_done
    mov rax, [r14 + ELF64_LOAD_SEGMENT.virtual_address]
    add rax, r12
    jc .place_invalid
    mov r11, ELF64_INTERP_LOAD_BASE
    cmp rax, r11
    jb .place_invalid
    mov rcx, [r14 + ELF64_LOAD_SEGMENT.memory_size]
    test rcx, rcx
    jz .place_invalid
    mov rdx, rax
    add rdx, rcx
    jc .place_invalid
    mov r11, ELF64_USER_ADDRESS_LIMIT
    cmp rdx, r11
    ja .place_invalid
    add rdx, ELF64_PAGE_MASK
    jc .place_invalid
    and rdx, ~ELF64_PAGE_MASK
    mov r11, ELF64_PROCESS_MMAP_BASE
    cmp rdx, r11
    ja .place_invalid
    cmp rdx, [rsp + 8]
    jbe .place_interp_extent_next
    mov [rsp + 8], rdx
.place_interp_extent_next:
    add r14, ELF64_LOAD_SEGMENT_size
    dec r13d
    jmp .place_interp_extent_scan
.place_interp_extent_done:

    ; All checks passed. Commit the same delta to every absolute ELF address.
    mov rax, [rbp + ELF64_LOAD_PLAN.load_bias]
    add rax, r12
    mov [rbp + ELF64_LOAD_PLAN.load_bias], rax
    mov rax, [rbp + ELF64_LOAD_PLAN.entry_point]
    add rax, r12
    mov [rbp + ELF64_LOAD_PLAN.entry_point], rax
    mov rax, [rbp + ELF64_LOAD_PLAN.dynamic_virtual_address]
    add rax, r12
    mov [rbp + ELF64_LOAD_PLAN.dynamic_virtual_address], rax
    mov r13d, [rbp + ELF64_LOAD_PLAN.segment_count]
    lea r14, [rbp + ELF64_LOAD_PLAN.segments]
.place_commit_segments:
    test r13d, r13d
    jz .place_success
    add qword [r14 + ELF64_LOAD_SEGMENT.virtual_address], r12
    add r14, ELF64_LOAD_SEGMENT_size
    dec r13d
    jmp .place_commit_segments
.place_success:
    xor eax, eax
    jmp .place_return
.place_invalid:
    mov eax, 1
.place_return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret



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
    cmp dword [rbx + ELF64_LOAD_PLAN.reserved], 0
    jne .pg_invalid
    cmp dword [rbx + ELF64_LOAD_PLAN.image_type], ELF64_ET_EXEC
    je .pg_static_metadata
    cmp dword [rbx + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.load_bias], 0
    je .pg_invalid
    test qword [rbx + ELF64_LOAD_PLAN.load_bias], ELF64_PAGE_MASK
    jnz .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.dynamic_size], 0
    je .pg_invalid
    mov rax, [rbx + ELF64_LOAD_PLAN.dynamic_offset]
    add rax, [rbx + ELF64_LOAD_PLAN.dynamic_size]
    jc .pg_invalid
    cmp rax, [rbx + ELF64_LOAD_PLAN.image_size]
    ja .pg_invalid
    mov rax, [rbx + ELF64_LOAD_PLAN.dynamic_virtual_address]
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .pg_invalid
    mov rcx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rcx
    jae .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .pg_interp_present
    cmp qword [rbx + ELF64_LOAD_PLAN.interpreter_offset], 0
    jne .pg_invalid
    jmp .pg_type_valid
.pg_interp_present:
    mov rax, [rbx + ELF64_LOAD_PLAN.interpreter_offset]
    add rax, [rbx + ELF64_LOAD_PLAN.interpreter_size]
    jc .pg_invalid
    cmp rax, [rbx + ELF64_LOAD_PLAN.image_size]
    ja .pg_invalid
    jmp .pg_type_valid
.pg_static_metadata:
    cmp qword [rbx + ELF64_LOAD_PLAN.load_bias], 0
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.interpreter_offset], 0
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.dynamic_offset], 0
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.dynamic_size], 0
    jne .pg_invalid
    cmp qword [rbx + ELF64_LOAD_PLAN.dynamic_virtual_address], 0
    jne .pg_invalid
.pg_type_valid:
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
%define BACK_LOCAL_SOURCE_TABLE  168
%define BACK_LOCAL_SOURCE_BASE   176
%define BACK_LOCAL_SOURCE_SIZE  184

; M603: combine two already-validated, disjoint image page plans. The
; output preserves the main image entry and concatenates main then interpreter
; descriptors. File offsets remain relative to their original source images;
; M604 supplies the per-segment source table to the backing allocator.
; RDI=main page plan, RSI=interpreter page plan, RDX=distinct output page plan.
; Returns ELF64_STATUS_*; output is zeroed on every rejected input.
kernel_elf64_combine_page_plans:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    mov qword [rsp + 72], 0
    cld
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    test r12, r12
    jz .combine_invalid
    test r13, r13
    jz .combine_invalid
    test r14, r14
    jz .combine_invalid
    test r12, 15
    jnz .combine_invalid
    test r13, 15
    jnz .combine_invalid
    test r14, 15
    jnz .combine_invalid
    cmp dword [r12 + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .combine_invalid
    cmp dword [r13 + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .combine_invalid
    cmp qword [r12 + ELF64_PAGE_PLAN.reserved], 0
    jne .combine_invalid
    cmp qword [r12 + ELF64_PAGE_PLAN.reserved2], 0
    jne .combine_invalid
    cmp qword [r13 + ELF64_PAGE_PLAN.reserved], 0
    jne .combine_invalid
    cmp qword [r13 + ELF64_PAGE_PLAN.reserved2], 0
    jne .combine_invalid
    mov r15d, [r12 + ELF64_PAGE_PLAN.segment_count]
    mov ebx, [r13 + ELF64_PAGE_PLAN.segment_count]
    test r15d, r15d
    jz .combine_invalid
    test ebx, ebx
    jz .combine_invalid
    cmp r15d, ELF64_MAX_LOAD_SEGMENTS
    ja .combine_capacity
    cmp ebx, ELF64_MAX_LOAD_SEGMENTS
    ja .combine_capacity
    mov eax, r15d
    add eax, ebx
    jc .combine_capacity
    cmp eax, ELF64_MAX_LOAD_SEGMENTS
    ja .combine_capacity
    mov [rsp + 32], eax
    mov rax, [r12 + ELF64_PAGE_PLAN.total_page_count]
    test rax, rax
    jz .combine_invalid
    mov rdx, [r13 + ELF64_PAGE_PLAN.total_page_count]
    test rdx, rdx
    jz .combine_invalid
    add rax, rdx
    jc .combine_capacity
    cmp rax, ELF64_MAX_USER_PAGES
    ja .combine_capacity
    mov [rsp + 40], rax
    mov rax, [r12 + ELF64_PAGE_PLAN.image_size]
    cmp rax, ELF64_EHDR_SIZE
    jb .combine_invalid
    mov [rsp + 48], rax
    mov rax, [r13 + ELF64_PAGE_PLAN.image_size]
    cmp rax, ELF64_EHDR_SIZE
    jb .combine_invalid
    mov [rsp + 56], rax
    mov rax, [r12 + ELF64_PAGE_PLAN.entry_point]
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rdx
    jae .combine_invalid
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .combine_invalid
    mov rax, [r13 + ELF64_PAGE_PLAN.entry_point]
    cmp rax, rdx
    jae .combine_invalid
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .combine_invalid

    ; All three metadata objects must be pairwise disjoint.
    mov rax, r12
    add rax, ELF64_PAGE_PLAN_size
    jc .combine_invalid
    mov [rsp + 72], rax          ; main plan end
    mov rdx, r13
    add rdx, ELF64_PAGE_PLAN_size
    jc .combine_invalid
    cmp r13, [rsp + 72]
    jae .combine_inputs_disjoint
    cmp r12, rdx
    jb .combine_invalid
.combine_inputs_disjoint:
    mov r8, r14
    add r8, ELF64_PAGE_PLAN_size
    jc .combine_invalid
    mov [rsp + 64], r8           ; output plan end
    cmp r14, [rsp + 72]
    jae .combine_output_main_disjoint
    cmp r12, r8
    jb .combine_invalid
.combine_output_main_disjoint:
    cmp r14, rdx
    jae .combine_ranges
    cmp r13, r8
    jb .combine_invalid

    ; Validate every cross-image page range. Each input's own page planner
    ; already established internal non-overlap.
.combine_ranges:
    mov qword [rsp + 72], 1       ; output is safe to clear on later rejection
    mov qword [rsp], 0
    mov qword [rsp + 80], 0
    xor ebp, ebp                 ; main entry found in an executable page
    xor r11d, r11d               ; interpreter entry found in an executable page
.combine_main_loop:
    mov rax, [rsp]
    cmp rax, r15
    jae .combine_copy
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [r12 + ELF64_PAGE_PLAN.segments + rdx]
    mov r8, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    test r8, ELF64_PAGE_MASK
    jnz .combine_invalid
    cmp r8, ELF64_USER_MIN_ADDRESS
    jb .combine_bounds
    mov eax, [rdi + ELF64_PAGE_SEGMENT.map_flags]
    test eax, ELF64_PAGE_MAP_USER
    jz .combine_invalid
    test eax, ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jnz .combine_invalid
    test eax, ELF64_PAGE_MAP_WRITE
    jz .combine_main_permissions_valid
    test eax, ELF64_PAGE_MAP_NX
    jz .combine_invalid
.combine_main_permissions_valid:
    mov r9, [rdi + ELF64_PAGE_SEGMENT.page_count]
    test r9, r9
    jz .combine_invalid
    cmp r9, ELF64_MAX_USER_PAGES
    ja .combine_capacity
    add [rsp + 80], r9
    jc .combine_capacity
    cmp qword [rsp + 80], ELF64_MAX_USER_PAGES
    ja .combine_capacity
    mov r10, r9
    shl r10, 12
    jc .combine_bounds
    add r10, r8
    jc .combine_bounds
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp r10, rdx
    ja .combine_bounds
    mov rdx, [r12 + ELF64_PAGE_PLAN.entry_point]
    cmp rdx, r8
    jb .combine_main_entry_next
    cmp rdx, r10
    jae .combine_main_entry_next
    test dword [rdi + ELF64_PAGE_SEGMENT.map_flags], ELF64_PAGE_MAP_NX
    jnz .combine_main_entry_next
    mov ebp, 1
.combine_main_entry_next:
    mov [rsp + 16], r8
    mov [rsp + 24], r10
    mov qword [rsp + 8], 0
.combine_interpreter_loop:
    mov rax, [rsp + 8]
    cmp rax, rbx
    jae .combine_main_next
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdi, [r13 + ELF64_PAGE_PLAN.segments + rdx]
    mov r8, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    test r8, ELF64_PAGE_MASK
    jnz .combine_invalid
    cmp r8, ELF64_USER_MIN_ADDRESS
    jb .combine_bounds
    mov eax, [rdi + ELF64_PAGE_SEGMENT.map_flags]
    test eax, ELF64_PAGE_MAP_USER
    jz .combine_invalid
    test eax, ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jnz .combine_invalid
    test eax, ELF64_PAGE_MAP_WRITE
    jz .combine_interp_permissions_valid
    test eax, ELF64_PAGE_MAP_NX
    jz .combine_invalid
.combine_interp_permissions_valid:
    mov r9, [rdi + ELF64_PAGE_SEGMENT.page_count]
    test r9, r9
    jz .combine_invalid
    cmp r9, ELF64_MAX_USER_PAGES
    ja .combine_capacity
    cmp qword [rsp], 0
    jne .combine_interpreter_page_counted
    add [rsp + 80], r9
    jc .combine_capacity
    cmp qword [rsp + 80], ELF64_MAX_USER_PAGES
    ja .combine_capacity
.combine_interpreter_page_counted:
    mov r10, r9
    shl r10, 12
    jc .combine_bounds
    add r10, r8
    jc .combine_bounds
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp r10, rdx
    ja .combine_bounds
    mov rdx, [r13 + ELF64_PAGE_PLAN.entry_point]
    cmp rdx, r8
    jb .combine_interp_entry_next
    cmp rdx, r10
    jae .combine_interp_entry_next
    test dword [rdi + ELF64_PAGE_SEGMENT.map_flags], ELF64_PAGE_MAP_NX
    jnz .combine_interp_entry_next
    mov r11d, 1
.combine_interp_entry_next:
    cmp r8, [rsp + 24]
    jae .combine_interpreter_next
    cmp [rsp + 16], r10
    jb .combine_invalid
.combine_interpreter_next:
    inc qword [rsp + 8]
    jmp .combine_interpreter_loop
.combine_main_next:
    inc qword [rsp]
    jmp .combine_main_loop

.combine_copy:
    test ebp, ebp
    jz .combine_invalid
    test r11d, r11d
    jz .combine_invalid
    mov rax, [rsp + 80]
    cmp rax, [rsp + 40]
    jne .combine_invalid
    mov rdi, r14
    xor eax, eax
    mov ecx, ELF64_PAGE_PLAN_size / 8
    rep stosq
    mov rax, [rsp + 48]
    cmp rax, [rsp + 56]
    jae .combine_image_size
    mov rax, [rsp + 56]
.combine_image_size:
    mov [r14 + ELF64_PAGE_PLAN.image_size], rax
    mov rax, [r12 + ELF64_PAGE_PLAN.entry_point]
    mov [r14 + ELF64_PAGE_PLAN.entry_point], rax
    mov rax, [rsp + 40]
    mov [r14 + ELF64_PAGE_PLAN.total_page_count], rax
    mov eax, [rsp + 32]
    mov [r14 + ELF64_PAGE_PLAN.segment_count], eax
    lea rdi, [r14 + ELF64_PAGE_PLAN.segments]
    lea rsi, [r12 + ELF64_PAGE_PLAN.segments]
    mov ecx, r15d
    imul ecx, ELF64_PAGE_SEGMENT_size / 8
    rep movsq
    ; Normalize all main descriptors to source 0 and clear the new reserved
    ; word, independent of the input buffer's prior contents.
    mov ecx, r15d
    lea rdi, [r14 + ELF64_PAGE_PLAN.segments]
.combine_tag_main:
    test ecx, ecx
    jz .combine_main_tagged
    mov dword [rdi + ELF64_PAGE_SEGMENT.source_index], 0
    mov dword [rdi + ELF64_PAGE_SEGMENT.reserved], 0
    add rdi, ELF64_PAGE_SEGMENT_size
    dec ecx
    jmp .combine_tag_main
.combine_main_tagged:
    lea rsi, [r13 + ELF64_PAGE_PLAN.segments]
    mov ecx, ebx
    imul ecx, ELF64_PAGE_SEGMENT_size / 8
    rep movsq
    ; Tag every interpreter descriptor with source image 1. Main descriptors
    ; remain source 0 from the zero-initialized output plan.
    mov ecx, ebx
    mov rdi, r14
    mov eax, r15d
    imul rax, ELF64_PAGE_SEGMENT_size
    add rdi, ELF64_PAGE_PLAN.segments
    add rdi, rax
.combine_tag_interpreter:
    test ecx, ecx
    jz .combine_sources_tagged
    mov dword [rdi + ELF64_PAGE_SEGMENT.source_index], 1
    mov dword [rdi + ELF64_PAGE_SEGMENT.reserved], 0
    add rdi, ELF64_PAGE_SEGMENT_size
    dec ecx
    jmp .combine_tag_interpreter
.combine_sources_tagged:
    mov dword [r14 + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    xor eax, eax
    jmp .combine_return
.combine_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    jmp .combine_clear
.combine_capacity:
    mov eax, ELF64_STATUS_CAPACITY
    jmp .combine_clear
.combine_invalid:
    mov eax, ELF64_STATUS_INVALID
.combine_clear:
    cmp qword [rsp + 72], 1
    jne .combine_return
    test r14, r14
    jz .combine_return
    test r14, 15
    jnz .combine_return
    mov [rsp + 40], rax
    mov rdi, r14
    xor eax, eax
    mov ecx, ELF64_PAGE_PLAN_size / 8
    rep stosq
    mov eax, [rsp + 40]
.combine_return:
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

kernel_elf64_materialize_backing:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 200
    cld
    mov r13, rdi                    ; source image (legacy single-source form)
    mov rbx, rsi                    ; page plan
    mov rbp, rdx                    ; backing plan output
    mov r12, rcx                    ; backing context
    mov [rsp + BACK_LOCAL_SOURCE_TABLE], r8

    ; Validate input objects and the exact page-plan ABI before clearing output.
    test r13, r13
    jnz .back_source_pointer_valid
    cmp qword [rsp + BACK_LOCAL_SOURCE_TABLE], 0
    je .back_input
.back_source_pointer_valid:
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
    cmp qword [rsp + BACK_LOCAL_SOURCE_TABLE], 0
    jne .back_source_table_validate
    add rax, r13
    jc .back_plan
    jmp .back_source_table_valid
.back_source_table_validate:
    mov rdi, [rsp + BACK_LOCAL_SOURCE_TABLE]
    test rdi, 7
    jnz .back_input
    cmp dword [rdi + ELF64_BACKING_SOURCE_TABLE.source_count], ELF64_BACKING_SOURCE_COUNT
    jne .back_input
    cmp dword [rdi + ELF64_BACKING_SOURCE_TABLE.flags], ELF64_BACKING_SOURCE_TABLE_VALID
    jne .back_input
    cmp qword [rdi + ELF64_BACKING_SOURCE_TABLE.reserved], 0
    jne .back_input
    mov rsi, [rdi + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_base]
    test rsi, rsi
    jz .back_input
    mov rdx, [rdi + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_size]
    cmp rdx, ELF64_EHDR_SIZE
    jb .back_input
    add rdx, rsi
    jc .back_input
    mov [rsp + BACK_LOCAL_SOURCE_BASE], rsi
    mov rdx, [rdi + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_size]
    mov [rsp + BACK_LOCAL_SOURCE_SIZE], rdx
    mov rsi, [rdi + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_base]
    test rsi, rsi
    jz .back_input
    mov rdx, [rdi + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_size]
    cmp rdx, ELF64_EHDR_SIZE
    jb .back_input
    add rdx, rsi
    jc .back_input
    ; The two source images must be disjoint; partial or exact aliasing
    ; would make per-image provenance ambiguous.
    mov rax, [rsp + BACK_LOCAL_SOURCE_BASE]
    add rax, [rsp + BACK_LOCAL_SOURCE_SIZE]
    jc .back_input
    cmp [rsp + BACK_LOCAL_SOURCE_BASE], rdx
    jae .back_source_buffers_disjoint
    cmp rsi, rax
    jb .back_input
.back_source_buffers_disjoint:
.back_source_table_valid:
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
    ; Resolve the exact source image before checking the file extent. A
    ; combined plan's image_size is only the maximum bound, not either source's
    ; individual length.
    mov eax, [rdi + ELF64_PAGE_SEGMENT.source_index]
    cmp dword [rdi + ELF64_PAGE_SEGMENT.reserved], 0
    jne .back_plan
    mov rdx, [rsp + BACK_LOCAL_SOURCE_TABLE]
    test rdx, rdx
    jz .back_single_source_validate
    cmp eax, ELF64_BACKING_SOURCE_COUNT
    jae .back_plan
    imul rax, ELF64_BACKING_SOURCE_size
    add rdx, ELF64_BACKING_SOURCE_TABLE.sources
    add rdx, rax
    mov rsi, [rdx + ELF64_BACKING_SOURCE.image_base]
    mov rdx, [rdx + ELF64_BACKING_SOURCE.image_size]
    jmp .back_source_extent_validate
.back_single_source_validate:
    test eax, eax
    jnz .back_plan
    mov rsi, r13
    mov rdx, [rbx + ELF64_PAGE_PLAN.image_size]
.back_source_extent_validate:
    mov [rsp + BACK_LOCAL_SOURCE_BASE], rsi
    mov [rsp + BACK_LOCAL_SOURCE_SIZE], rdx
    mov rax, [rsp + BACK_LOCAL_FILE_OFFSET]
    add rax, [rsp + BACK_LOCAL_FILE_SIZE]
    jc .back_plan
    cmp rax, [rsp + BACK_LOCAL_SOURCE_SIZE]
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
    ; The optional source table is immutable input and must not alias output.
    mov rdx, [rsp + BACK_LOCAL_SOURCE_TABLE]
    test rdx, rdx
    jz .back_source_table_disjoint
    mov rax, rdx
    add rax, ELF64_BACKING_SOURCE_TABLE_size
    jc .back_input
    cmp rbp, rax
    jae .back_source_table_disjoint
    cmp rdx, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_source_table_disjoint:
    mov rdx, [rsp + BACK_LOCAL_SOURCE_TABLE]
    test rdx, rdx
    jz .back_single_image_disjoint
    ; Both exact source buffers must be disjoint from the writable backing
    ; output. Never use the combined plan's max image_size for either source.
    mov rax, [rdx + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_base]
    mov rcx, [rdx + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_size]
    add rcx, rax
    jc .back_input
    cmp rbp, rcx
    jae .back_multi_main_disjoint
    cmp rax, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
.back_multi_main_disjoint:
    mov rax, [rdx + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_base]
    mov rcx, [rdx + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_size]
    add rcx, rax
    jc .back_input
    cmp rbp, rcx
    jae .back_image_disjoint
    cmp rax, [rsp + BACK_LOCAL_STATUS]
    jb .back_input
    jmp .back_image_disjoint
.back_single_image_disjoint:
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
    mov rdi, [rsp + BACK_LOCAL_PAGE_SEG]
    mov eax, [rdi + ELF64_PAGE_SEGMENT.source_index]
    mov rdx, [rsp + BACK_LOCAL_SOURCE_TABLE]
    test rdx, rdx
    jz .back_populate_single_source
    imul rax, ELF64_BACKING_SOURCE_size
    add rdx, ELF64_BACKING_SOURCE_TABLE.sources
    add rdx, rax
    mov rsi, [rdx + ELF64_BACKING_SOURCE.image_base]
    jmp .back_populate_source_ready
.back_populate_single_source:
    mov rsi, r13
.back_populate_source_ready:
    add rsi, [rsp + BACK_LOCAL_FILE_OFFSET]
    jc .back_populate_failed
    mov [rsp + BACK_LOCAL_SOURCE], rsi
    mov rdi, [rsp + BACK_LOCAL_DEST]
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
    add rsp, 200
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; M210: build the bootstrap process-entry stack in the already materialized
; user stack extent. The full range must still be owned by PAGE_OWNER_USER_IMAGE,
; its page-access registry generation must match the allocator, and the whole
; extent is resolved through the verified writable active-root alias. User
; virtual addresses in the frame are never dereferenced by the kernel.
;
; RDI=valid ELF64_PAGE_PLAN, RSI=valid ELF64_BACKING_PLAN,
; RDX=valid ELF64_BACKING_CONTEXT.
; Returns ELF64_STACK_STATUS_*.
kernel_elf64_prepare_initial_stack:
    test rdi, rdi
    jz .stack_invalid_nostack
    test rsi, rsi
    jz .stack_invalid_nostack
    test rdx, rdx
    jz .stack_invalid_nostack
    test rdi, 15
    jnz .stack_invalid_nostack
    test rsi, 15
    jnz .stack_invalid_nostack
    test rdx, 7
    jnz .stack_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov dword [rsp], 0              ; shared mutation lock held flag
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 0
    cld
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx

    ; Revalidate the exact third PT_LOAD: four zero-fill pages with user
    ; RW+NX policy. The first two records remain the executable and BSS image.
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 1
    cmp dword [rbx + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 2
    cmp dword [rbx + ELF64_PAGE_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 3
    cmp qword [rbx + ELF64_PAGE_PLAN.total_page_count], ELF64_BOOTSTRAP_TOTAL_PAGES
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 4
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved], 0
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 5
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved2], 0
    jne .stack_plan
    mov r15, [rbx + ELF64_PAGE_PLAN.entry_point]
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 6
    cmp r15, ELF64_USER_MIN_ADDRESS
    jb .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 7
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp r15, rax
    jae .stack_plan

    lea r13, [rbx + ELF64_PAGE_PLAN.segments + (ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX * ELF64_PAGE_SEGMENT_size)]
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 8
    cmp qword [r13 + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_BOOTSTRAP_STACK_BASE
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 9
    cmp qword [r13 + ELF64_PAGE_SEGMENT.page_count], ELF64_BOOTSTRAP_STACK_PAGE_COUNT
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 10
    cmp qword [r13 + ELF64_PAGE_SEGMENT.file_size], 0
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 11
    cmp qword [r13 + ELF64_PAGE_SEGMENT.memory_size], (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 12
    cmp dword [r13 + ELF64_PAGE_SEGMENT.first_page_offset], 0
    jne .stack_plan
    mov dword [rel kernel_elf64_initial_stack_diag_stage], 13
    cmp dword [r13 + ELF64_PAGE_SEGMENT.map_flags], (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .stack_plan

    ; The backing record must refer to the same exact contiguous stack pages.
    cmp dword [rbp + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .stack_backing
    cmp dword [rbp + ELF64_BACKING_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .stack_backing
    cmp qword [rbp + ELF64_BACKING_PLAN.total_page_count], ELF64_BOOTSTRAP_TOTAL_PAGES
    jne .stack_backing
    cmp [rbp + ELF64_BACKING_PLAN.entry_point], r15
    jne .stack_backing
    mov rax, [rbx + ELF64_PAGE_PLAN.image_size]
    cmp rax, [rbp + ELF64_BACKING_PLAN.image_size]
    jne .stack_backing
    cmp qword [rbp + ELF64_BACKING_PLAN.reserved], 0
    jne .stack_backing
    cmp qword [rbp + ELF64_BACKING_PLAN.reserved2], 0
    jne .stack_backing
    lea r14, [rbp + ELF64_BACKING_PLAN.segments + (ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX * ELF64_BACKING_SEGMENT_size)]
    mov rax, [r14 + ELF64_BACKING_SEGMENT.physical_base]
    test rax, rax
    jz .stack_backing
    test rax, (ELF64_PAGE_SIZE - 1)
    jnz .stack_backing
    cmp qword [r14 + ELF64_BACKING_SEGMENT.virtual_page_base], ELF64_BOOTSTRAP_STACK_BASE
    jne .stack_backing
    cmp qword [r14 + ELF64_BACKING_SEGMENT.page_count], ELF64_BOOTSTRAP_STACK_PAGE_COUNT
    jne .stack_backing
    cmp dword [r14 + ELF64_BACKING_SEGMENT.flags], ELF64_BACKING_SEGMENT_FLAG_VALID
    jne .stack_backing
    cmp dword [r14 + ELF64_BACKING_SEGMENT.reserved], 0
    jne .stack_backing

    ; Resolve the complete backing extent. The resolver proves range coverage by
    ; the installed direct-map plan, checks its live base translation and
    ; supervisor RW+NX permissions, and verifies effective WB policy. The
    ; separate owner-ledger check above covers the entire physical interval.
    cmp dword [r12 + ELF64_BACKING_CONTEXT.flags], ELF64_BACKING_CONTEXT_VALID
    jne .stack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.reserved], 0
    jne .stack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.allocator_info], 0
    je .stack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.page_access_info], 0
    je .stack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.page_access_ranges], 0
    je .stack_backing

    ; This operation reads allocator ownership and writes the active direct
    ; alias. Require IF=0 and serialize the complete check/write transaction.
    pushfq
    pop rax
    test rax, 0x200
    jnz .stack_state
    call paging_global_lock_try_acquire
    test eax, eax
    jz .stack_lock
    mov dword [rsp], 1

    mov rax, [r12 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov rax, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    cmp rdx, [rax + PAGE_ACCESS_INFO.allocator_generation]
    jne .stack_backing
    mov rsi, [r14 + ELF64_BACKING_SEGMENT.physical_base]
    mov rdx, rsi
    add rdx, (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    jc .stack_backing
    mov rdi, [r12 + ELF64_BACKING_CONTEXT.allocator_info]
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .stack_backing
    mov rdx, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    test rdx, rdx
    jz .stack_backing
    test rdx, 7
    jnz .stack_backing
    mov rdi, [r14 + ELF64_BACKING_SEGMENT.physical_base]
    mov esi, ELF64_BOOTSTRAP_STACK_PAGE_COUNT
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .stack_alias

    ; R13/R14 become kernel aliases of the frame and argv string. The user
    ; addresses written into the frame are calculated from the PT_LOAD VA.
    mov r13, rax
    add r13, ELF64_BOOTSTRAP_STACK_FRAME_OFFSET
    jc .stack_alias
    mov r14, rax
    add r14, ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET
    jc .stack_alias

    ; argc=1; argv[0]="hello"; argv and envp are NULL-terminated; auxv contains
    ; AT_PAGESZ, AT_ENTRY and AT_NULL. Initial RSP is 16-byte aligned.
    mov qword [r13], 1
    mov qword [r13 + 8], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)
    mov qword [r13 + 16], 0
    mov qword [r13 + 24], 0
    mov qword [r13 + 32], ELF64_AT_PAGESZ
    mov qword [r13 + 40], ELF64_PAGE_SIZE
    mov qword [r13 + 48], ELF64_AT_ENTRY
    mov [r13 + 56], r15
    mov qword [r13 + 64], ELF64_AT_NULL
    mov qword [r13 + 72], 0
    mov dword [r14], 0x6C6C6568       ; "hell"
    mov word [r14 + 4], 0x006F        ; "o", NUL

    ; Read back every ABI word and the argv string before publishing the
    ; user-visible initial stack pointer.
    cmp qword [r13], 1
    jne .stack_verify
    cmp qword [r13 + 8], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)
    jne .stack_verify
    cmp qword [r13 + 16], 0
    jne .stack_verify
    cmp qword [r13 + 24], 0
    jne .stack_verify
    cmp qword [r13 + 32], ELF64_AT_PAGESZ
    jne .stack_verify
    cmp qword [r13 + 40], ELF64_PAGE_SIZE
    jne .stack_verify
    cmp qword [r13 + 48], ELF64_AT_ENTRY
    jne .stack_verify
    cmp [r13 + 56], r15
    jne .stack_verify
    cmp qword [r13 + 64], ELF64_AT_NULL
    jne .stack_verify
    cmp qword [r13 + 72], 0
    jne .stack_verify
    cmp dword [r14], 0x6C6C6568
    jne .stack_verify
    cmp word [r14 + 4], 0x006F
    jne .stack_verify
    mov qword [rel kernel_elf64_initial_stack_rsp], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_FRAME_OFFSET)
    mov qword [rel kernel_elf64_initial_stack_argv0], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)
    call paging_global_lock_release
    mov dword [rsp], 0
    xor eax, eax
    jmp .stack_return

.stack_invalid_nostack:
    mov qword [rel kernel_elf64_initial_stack_rsp], 0
    mov qword [rel kernel_elf64_initial_stack_argv0], 0
    mov eax, ELF64_STACK_STATUS_INVALID
    ret
.stack_plan:
    mov eax, ELF64_STACK_STATUS_PLAN
    jmp .stack_clear_publish
.stack_backing:
    mov eax, ELF64_STACK_STATUS_BACKING
    jmp .stack_clear_publish
.stack_alias:
    mov eax, ELF64_STACK_STATUS_ALIAS
    jmp .stack_clear_publish
.stack_verify:
    mov eax, ELF64_STACK_STATUS_VERIFY
    jmp .stack_clear_publish
.stack_state:
    mov eax, ELF64_STACK_STATUS_STATE
    jmp .stack_clear_publish
.stack_lock:
    mov eax, ELF64_STACK_STATUS_LOCK
.stack_clear_publish:
    mov [rsp + 8], eax
    cmp dword [rsp], 1
    jne .stack_publish_failure
    call paging_global_lock_release
    mov dword [rsp], 0
.stack_publish_failure:
    mov qword [rel kernel_elf64_initial_stack_rsp], 0
    mov qword [rel kernel_elf64_initial_stack_argv0], 0
    mov eax, [rsp + 8]
.stack_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; M470: append the stack, brk heap and anonymous-mmap reserves to a validated
; load plan that holds only an executable's PT_LOADs, and describe the layout.
; The stack ends at ELF64_PROCESS_STACK_TOP, the heap starts on the first page
; after the highest image byte, and the mmap arena ends at
; ELF64_PROCESS_MMAP_LIMIT. RDI=valid ELF64_LOAD_PLAN (extended in place),
; RSI=ELF64_PROCESS_LAYOUT output. Returns ELF64_STATUS_*: CAPACITY when the
; plan has no room for the reserves, BOUNDS when the image reaches the mmap
; arena. On failure the plan is unchanged and the layout stays zeroed.
kernel_elf64_append_process_reserves:
    mov r8, rdi
    mov r9, rsi
    test r9, r9
    jz .reserve_invalid
    mov rdi, r9
    xor eax, eax
    mov ecx, ELF64_PROCESS_LAYOUT_size / 8
    cld
    rep stosq
    test r8, r8
    jz .reserve_invalid
    cmp dword [r8 + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .reserve_invalid
    mov ecx, [r8 + ELF64_LOAD_PLAN.segment_count]
    test ecx, ecx
    jz .reserve_invalid
    cmp ecx, ELF64_MAX_LOAD_SEGMENTS - ELF64_PROCESS_RESERVE_COUNT
    ja .reserve_capacity

    ; RDX = exclusive end of the highest image byte, rounded up to a page.
    lea r10, [r8 + ELF64_LOAD_PLAN.segments]
    xor edx, edx
    mov r11d, ecx
.reserve_scan:
    mov rax, [r10 + ELF64_LOAD_SEGMENT.virtual_address]
    add rax, [r10 + ELF64_LOAD_SEGMENT.memory_size]
    jc .reserve_bounds
    cmp rax, rdx
    jbe .reserve_scan_next
    mov rdx, rax
.reserve_scan_next:
    add r10, ELF64_LOAD_SEGMENT_size
    dec r11d
    jnz .reserve_scan
    add rdx, ELF64_PAGE_MASK
    jc .reserve_bounds
    and rdx, ~ELF64_PAGE_MASK
    mov rax, rdx
    add rax, ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE
    jc .reserve_bounds
    mov r11, ELF64_PROCESS_MMAP_BASE
    cmp rax, r11
    ja .reserve_bounds

    mov [r9 + ELF64_PROCESS_LAYOUT.image_segment_count], ecx
    mov [r9 + ELF64_PROCESS_LAYOUT.stack_segment_index], ecx
    mov r11, ELF64_PROCESS_STACK_BASE
    mov [r9 + ELF64_PROCESS_LAYOUT.stack_base], r11
    mov r11, ELF64_PROCESS_STACK_TOP
    mov [r9 + ELF64_PROCESS_LAYOUT.stack_top], r11
    mov [r9 + ELF64_PROCESS_LAYOUT.heap_base], rdx
    mov [r9 + ELF64_PROCESS_LAYOUT.heap_limit], rax
    mov r11, ELF64_PROCESS_MMAP_BASE
    mov [r9 + ELF64_PROCESS_LAYOUT.mmap_base], r11
    mov r11, ELF64_PROCESS_MMAP_LIMIT
    mov [r9 + ELF64_PROCESS_LAYOUT.mmap_limit], r11

    ; R10 addresses segments[count]: append stack, heap, then mmap, all
    ; zero-fill RW. File offset 0 keeps them congruent with their page VAs.
    mov r11, ELF64_PROCESS_STACK_BASE
    mov [r10 + ELF64_LOAD_SEGMENT.virtual_address], r11
    mov qword [r10 + ELF64_LOAD_SEGMENT.memory_size], ELF64_PROCESS_STACK_PAGE_COUNT * ELF64_PAGE_SIZE
    mov [r10 + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.virtual_address], rdx
    mov qword [r10 + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.memory_size], ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE
    mov r11, ELF64_PROCESS_MMAP_BASE
    mov [r10 + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.virtual_address], r11
    mov qword [r10 + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.memory_size], ELF64_PROCESS_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE
    mov ecx, ELF64_PROCESS_RESERVE_COUNT
.reserve_fill:
    mov qword [r10 + ELF64_LOAD_SEGMENT.file_offset], 0
    mov qword [r10 + ELF64_LOAD_SEGMENT.file_size], 0
    mov dword [r10 + ELF64_LOAD_SEGMENT.flags], (ELF64_PF_R | ELF64_PF_W)
    mov dword [r10 + ELF64_LOAD_SEGMENT.reserved], 0
    mov qword [r10 + ELF64_LOAD_SEGMENT.alignment], ELF64_PAGE_SIZE
    add r10, ELF64_LOAD_SEGMENT_size
    dec ecx
    jnz .reserve_fill
    add dword [r8 + ELF64_LOAD_PLAN.segment_count], ELF64_PROCESS_RESERVE_COUNT
    xor eax, eax
    ret
.reserve_capacity:
    mov eax, ELF64_STATUS_CAPACITY
    ret
.reserve_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    ret
.reserve_invalid:
    mov eax, ELF64_STATUS_INVALID
    ret

; M470: AT_PHDR of a validated image. RDI=ELF image accepted by
; kernel_elf64_build_plan, RSI=its plan, EDX=number of leading image
; segments. RAX=user address of the program-header table when one PT_LOAD
; maps all of its file bytes, else 0 (static libc then uses __ehdr_start).
kernel_elf64_phdr_address:
    mov r8, [rdi + ELF64_EHDR_PHOFF]
    movzx eax, word [rdi + ELF64_EHDR_PHNUM]
    imul rax, rax, ELF64_PHDR_SIZE
    add rax, r8
    jc .phdr_none
    mov r9, rax
    lea r10, [rsi + ELF64_LOAD_PLAN.segments]
    mov ecx, edx
.phdr_scan:
    test ecx, ecx
    jz .phdr_none
    mov rax, [r10 + ELF64_LOAD_SEGMENT.file_offset]
    cmp r8, rax
    jb .phdr_next
    add rax, [r10 + ELF64_LOAD_SEGMENT.file_size]
    jc .phdr_next
    cmp r9, rax
    ja .phdr_next
    mov rax, r8
    sub rax, [r10 + ELF64_LOAD_SEGMENT.file_offset]
    add rax, [r10 + ELF64_LOAD_SEGMENT.virtual_address]
    ret
.phdr_next:
    add r10, ELF64_LOAD_SEGMENT_size
    dec ecx
    jmp .phdr_scan
.phdr_none:
    xor eax, eax
    ret

; M470: build a Linux x86-64 process-entry stack in a materialized stack
; reserve, laid out as Linux's create_elf_tables does: a NULL word at the top,
; then AT_EXECFN, envp strings and argv strings below it; under a 16-byte
; boundary the "x86_64" AT_PLATFORM string and 16 AT_RANDOM bytes; finally
; argc, argv[], NULL, envp[], NULL and the auxv pairs ending in AT_NULL at a
; 16-byte-aligned RSP. The extent is written only through its verified
; direct-map alias; user addresses are derived from its virtual base.
; RDI=valid ELF64_PAGE_PLAN, RSI=valid ELF64_BACKING_PLAN,
; RDX=valid ELF64_BACKING_CONTEXT, RCX=ELF64_EXEC_ARGS.
; Returns ELF64_STACK_STATUS_* and publishes kernel_elf64_initial_stack_rsp.
%define LSTACK_LOCKED        0
%define LSTACK_STATUS        8
%define LSTACK_BASE         16
%define LSTACK_TOP          24
%define LSTACK_ALIAS        32
%define LSTACK_STRINGS      40
%define LSTACK_CURSOR       48
%define LSTACK_PLATFORM     56
%define LSTACK_RANDOM       64
%define LSTACK_RSP          72
%define LSTACK_TABLE        80
%define LSTACK_INDEX        88
%define LSTACK_EXECFN       96
%define LSTACK_ARGV0       104
%define LSTACK_PAGES       112
%define LSTACK_LOCALS      120
kernel_elf64_prepare_linux_stack:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, LSTACK_LOCALS
    cld
    mov dword [rsp + LSTACK_LOCKED], 0
    mov qword [rel kernel_elf64_initial_stack_rsp], 0
    mov qword [rel kernel_elf64_initial_stack_argv0], 0
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    test rbx, rbx
    jz .lstack_invalid
    test rbp, rbp
    jz .lstack_invalid
    test r12, r12
    jz .lstack_invalid
    test r13, r13
    jz .lstack_invalid

    ; Both plans must be valid and agree on the named RW+NX stack extent.
    cmp dword [rbx + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .lstack_plan
    cmp dword [rbp + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .lstack_plan
    mov eax, [r13 + ELF64_EXEC_ARGS.stack_segment_index]
    cmp eax, [rbx + ELF64_PAGE_PLAN.segment_count]
    jae .lstack_plan
    cmp eax, [rbp + ELF64_BACKING_PLAN.segment_count]
    jae .lstack_plan
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea r14, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea r15, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    cmp dword [r14 + ELF64_PAGE_SEGMENT.map_flags], (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .lstack_plan
    cmp qword [r14 + ELF64_PAGE_SEGMENT.file_size], 0
    jne .lstack_plan
    mov rcx, [r14 + ELF64_PAGE_SEGMENT.page_count]
    test rcx, rcx
    jz .lstack_plan
    cmp rcx, ELF64_PROCESS_STACK_PAGE_COUNT
    ja .lstack_plan
    cmp rcx, [r15 + ELF64_BACKING_SEGMENT.page_count]
    jne .lstack_backing
    mov [rsp + LSTACK_PAGES], rcx
    mov rax, [r14 + ELF64_PAGE_SEGMENT.virtual_page_base]
    cmp rax, [r15 + ELF64_BACKING_SEGMENT.virtual_page_base]
    jne .lstack_backing
    cmp dword [r15 + ELF64_BACKING_SEGMENT.flags], ELF64_BACKING_SEGMENT_FLAG_VALID
    jne .lstack_backing
    mov rdx, [r15 + ELF64_BACKING_SEGMENT.physical_base]
    test rdx, rdx
    jz .lstack_backing
    test rdx, ELF64_PAGE_MASK
    jnz .lstack_backing
    mov [rsp + LSTACK_BASE], rax
    shl rcx, 12
    add rax, rcx
    jc .lstack_plan
    mov [rsp + LSTACK_TOP], rax

    ; Bound and measure every string before touching memory.
    cmp dword [r13 + ELF64_EXEC_ARGS.reserved], 0
    jne .lstack_invalid
    mov eax, [r13 + ELF64_EXEC_ARGS.argc]
    test eax, eax
    jz .lstack_invalid
    cmp eax, ELF64_EXEC_MAX_STRINGS
    ja .lstack_capacity
    cmp dword [r13 + ELF64_EXEC_ARGS.envc], ELF64_EXEC_MAX_STRINGS
    ja .lstack_capacity
    cmp qword [r13 + ELF64_EXEC_ARGS.argv], 0
    je .lstack_invalid
    cmp qword [r13 + ELF64_EXEC_ARGS.execfn], 0
    je .lstack_invalid
    cmp dword [r13 + ELF64_EXEC_ARGS.envc], 0
    je .lstack_measure
    cmp qword [r13 + ELF64_EXEC_ARGS.envp], 0
    je .lstack_invalid
.lstack_measure:
    xor r8d, r8d                    ; total string bytes, NULs included
    mov r9, [r13 + ELF64_EXEC_ARGS.argv]
    mov r10d, [r13 + ELF64_EXEC_ARGS.argc]
    call .lstack_measure_list
    jc .lstack_capacity_or_invalid
    mov r9, [r13 + ELF64_EXEC_ARGS.envp]
    mov r10d, [r13 + ELF64_EXEC_ARGS.envc]
    call .lstack_measure_list
    jc .lstack_capacity_or_invalid
    lea r9, [r13 + ELF64_EXEC_ARGS.execfn]
    mov r10d, 1
    call .lstack_measure_list
    jc .lstack_capacity_or_invalid
    mov [rsp + LSTACK_STRINGS], r8

    ; Place strings, platform, random bytes and the table; reject frames that
    ; would leave less than one page of the stack for the process itself.
    mov rax, [rsp + LSTACK_TOP]
    sub rax, 8
    sub rax, r8
    mov [rsp + LSTACK_CURSOR], rax
    and rax, -16
    sub rax, 7
    mov [rsp + LSTACK_PLATFORM], rax
    sub rax, 16
    mov [rsp + LSTACK_RANDOM], rax
    mov ecx, [r13 + ELF64_EXEC_ARGS.argc]
    add ecx, [r13 + ELF64_EXEC_ARGS.envc]
    add ecx, 3 + (2 * ELF64_EXEC_AUXV_PAIRS)
    shl rcx, 3
    sub rax, rcx
    and rax, -16
    mov [rsp + LSTACK_RSP], rax
    mov rdx, [rsp + LSTACK_BASE]
    add rdx, ELF64_PAGE_SIZE
    cmp rax, rdx
    jb .lstack_capacity

    ; Serialize the ownership proof and alias writes, as for the smoke stack.
    pushfq
    pop rax
    test rax, 0x200
    jnz .lstack_state
    cmp dword [r12 + ELF64_BACKING_CONTEXT.flags], ELF64_BACKING_CONTEXT_VALID
    jne .lstack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.allocator_info], 0
    je .lstack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.page_access_info], 0
    je .lstack_backing
    cmp qword [r12 + ELF64_BACKING_CONTEXT.direct_alias_context], 0
    je .lstack_backing
    call paging_global_lock_try_acquire
    test eax, eax
    jz .lstack_lock
    mov dword [rsp + LSTACK_LOCKED], 1
    mov rax, [r12 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    mov rax, [r12 + ELF64_BACKING_CONTEXT.page_access_info]
    cmp rdx, [rax + PAGE_ACCESS_INFO.allocator_generation]
    jne .lstack_backing
    mov rsi, [r15 + ELF64_BACKING_SEGMENT.physical_base]
    mov rdx, [rsp + LSTACK_PAGES]
    shl rdx, 12
    add rdx, rsi
    jc .lstack_backing
    mov rdi, [r12 + ELF64_BACKING_CONTEXT.allocator_info]
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .lstack_backing
    mov rdi, [r15 + ELF64_BACKING_SEGMENT.physical_base]
    mov rsi, [rsp + LSTACK_PAGES]
    mov rdx, [r12 + ELF64_BACKING_CONTEXT.direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .lstack_alias
    sub rax, [rsp + LSTACK_BASE]
    mov [rsp + LSTACK_ALIAS], rax   ; kernel address = alias delta + user VA

    ; Table words start at RSP: argc, then argv pointers as strings are copied.
    mov r14, [rsp + LSTACK_RSP]
    add r14, [rsp + LSTACK_ALIAS]
    mov eax, [r13 + ELF64_EXEC_ARGS.argc]
    mov [r14], rax
    add r14, 8
    mov r9, [r13 + ELF64_EXEC_ARGS.argv]
    mov r10d, [r13 + ELF64_EXEC_ARGS.argc]
    call .lstack_copy_list
    mov ecx, [r13 + ELF64_EXEC_ARGS.argc]
    neg rcx
    mov rax, [r14 + rcx * 8]
    mov [rsp + LSTACK_ARGV0], rax
    mov qword [r14], 0
    add r14, 8
    mov r9, [r13 + ELF64_EXEC_ARGS.envp]
    mov r10d, [r13 + ELF64_EXEC_ARGS.envc]
    call .lstack_copy_list
    mov qword [r14], 0
    add r14, 8
    ; AT_EXECFN is the last string, just below the top NULL word; its user
    ; address goes to a local instead of the table.
    mov r15, r14
    lea r14, [rsp + LSTACK_EXECFN]
    lea r9, [r13 + ELF64_EXEC_ARGS.execfn]
    mov r10d, 1
    call .lstack_copy_list
    mov r14, r15

    ; Platform string and AT_RANDOM bytes.
    mov rdi, [rsp + LSTACK_PLATFORM]
    add rdi, [rsp + LSTACK_ALIAS]
    mov dword [rdi], 0x5F363878     ; "x86_"
    mov word [rdi + 4], 0x3436      ; "64"
    mov byte [rdi + 6], 0
    mov rdi, [rsp + LSTACK_RANDOM]
    add rdi, [rsp + LSTACK_ALIAS]
    mov rax, [r13 + ELF64_EXEC_ARGS.random]
    mov [rdi], rax
    mov rax, [r13 + ELF64_EXEC_ARGS.random + 8]
    mov [rdi + 8], rax

    ; Auxiliary vector, in Linux's order.
    mov qword [r14 + 0], ELF64_AT_HWCAP
    mov rax, [r13 + ELF64_EXEC_ARGS.hwcap]
    mov [r14 + 8], rax
    mov qword [r14 + 16], ELF64_AT_PAGESZ
    mov qword [r14 + 24], ELF64_PAGE_SIZE
    mov qword [r14 + 32], ELF64_AT_CLKTCK
    mov qword [r14 + 40], 100
    mov qword [r14 + 48], ELF64_AT_PHDR
    mov rax, [r13 + ELF64_EXEC_ARGS.phdr]
    mov [r14 + 56], rax
    mov qword [r14 + 64], ELF64_AT_PHENT
    mov qword [r14 + 72], ELF64_PHDR_SIZE
    mov qword [r14 + 80], ELF64_AT_PHNUM
    mov rax, [r13 + ELF64_EXEC_ARGS.phnum]
    mov [r14 + 88], rax
    mov qword [r14 + 96], ELF64_AT_BASE
    .at_base_load_store:
    mov rax, [r13 + ELF64_EXEC_ARGS.interp_base]
    mov [r14 + 104], rax
    mov qword [r14 + 112], ELF64_AT_FLAGS
    mov qword [r14 + 120], 0
    mov qword [r14 + 128], ELF64_AT_ENTRY
    mov rax, [r13 + ELF64_EXEC_ARGS.entry]
    mov [r14 + 136], rax
    mov qword [r14 + 144], ELF64_AT_UID
    mov eax, [r13 + ELF64_EXEC_ARGS.uid]
    mov [r14 + 152], rax
    mov qword [r14 + 160], ELF64_AT_EUID
    mov eax, [r13 + ELF64_EXEC_ARGS.euid]
    mov [r14 + 168], rax
    mov qword [r14 + 176], ELF64_AT_GID
    mov eax, [r13 + ELF64_EXEC_ARGS.gid]
    mov [r14 + 184], rax
    mov qword [r14 + 192], ELF64_AT_EGID
    mov eax, [r13 + ELF64_EXEC_ARGS.egid]
    mov [r14 + 200], rax
    mov qword [r14 + 208], ELF64_AT_SECURE
    mov qword [r14 + 216], 0
    mov qword [r14 + 224], ELF64_AT_RANDOM
    mov rax, [rsp + LSTACK_RANDOM]
    mov [r14 + 232], rax
    mov qword [r14 + 240], ELF64_AT_HWCAP2
    mov qword [r14 + 248], 0
    mov qword [r14 + 256], ELF64_AT_EXECFN
    mov rax, [rsp + LSTACK_EXECFN]
    mov [r14 + 264], rax
    mov qword [r14 + 272], ELF64_AT_PLATFORM
    mov rax, [rsp + LSTACK_PLATFORM]
    mov [r14 + 280], rax
    mov qword [r14 + 288], ELF64_AT_NULL
    mov qword [r14 + 296], 0
%if (2 * ELF64_EXEC_AUXV_PAIRS * 8) != 304
    %error "Linux auxv writer and ELF64_EXEC_AUXV_PAIRS disagree"
%endif
    add r14, 2 * ELF64_EXEC_AUXV_PAIRS * 8

    ; Read back the interpreter base and main-image entry from the serialized
    ; auxiliary vector, not merely from the kernel-owned argument record.
    mov rax, [r13 + ELF64_EXEC_ARGS.interp_base]
    cmp [r14 - 200], rax
    jne .lstack_verify
    mov rax, [r13 + ELF64_EXEC_ARGS.entry]
    cmp [r14 - 168], rax
    jne .lstack_verify

    ; The table must end below the random bytes, and argc must read back.
    mov rax, [rsp + LSTACK_RANDOM]
    add rax, [rsp + LSTACK_ALIAS]
    cmp r14, rax
    ja .lstack_verify
    mov rax, [rsp + LSTACK_RSP]
    add rax, [rsp + LSTACK_ALIAS]
    mov edx, [r13 + ELF64_EXEC_ARGS.argc]
    cmp [rax], rdx
    jne .lstack_verify
    cmp qword [r14 - 16], ELF64_AT_NULL
    jne .lstack_verify
    call paging_global_lock_release
    mov dword [rsp + LSTACK_LOCKED], 0
    mov rax, [rsp + LSTACK_RSP]
    mov [rel kernel_elf64_initial_stack_rsp], rax
    mov rax, [rsp + LSTACK_ARGV0]
    mov [rel kernel_elf64_initial_stack_argv0], rax
    xor eax, eax
    jmp .lstack_return

; R9=array of string pointers, R10D=count, R8=running total. CF set (and
; RAX=ELF64_STACK_STATUS_*) when a pointer is NULL or a bound is exceeded.
.lstack_measure_list:
    test r10d, r10d
    jz .lstack_measure_done
    mov rsi, [r9]
    test rsi, rsi
    jz .lstack_measure_null
    xor ecx, ecx
.lstack_measure_byte:
    cmp byte [rsi + rcx], 0
    je .lstack_measure_end
    inc ecx
    cmp ecx, ELF64_EXEC_MAX_STRING_BYTES
    jb .lstack_measure_byte
    jmp .lstack_measure_big
.lstack_measure_end:
    lea r8, [r8 + rcx + 1]
    cmp r8, ELF64_EXEC_MAX_STRING_BYTES
    ja .lstack_measure_big
    add r9, 8
    dec r10d
    jmp .lstack_measure_list
.lstack_measure_done:
    clc
    ret
.lstack_measure_null:
    mov eax, ELF64_STACK_STATUS_INVALID
    stc
    ret
.lstack_measure_big:
    mov eax, ELF64_STACK_STATUS_CAPACITY
    stc
    ret

; R9=array of string pointers, R10D=count. Copies each string to the user
; cursor through the alias, storing its user address at R14 (advanced).
.lstack_copy_list:
    test r10d, r10d
    jz .lstack_copy_done
    mov rax, [rsp + 8 + LSTACK_CURSOR]
    mov [r14], rax
    add r14, 8
    mov rdi, rax
    add rdi, [rsp + 8 + LSTACK_ALIAS]
    mov rsi, [r9]
.lstack_copy_byte:
    lodsb
    stosb
    inc qword [rsp + 8 + LSTACK_CURSOR]
    test al, al
    jnz .lstack_copy_byte
    add r9, 8
    dec r10d
    jmp .lstack_copy_list
.lstack_copy_done:
    ret

.lstack_capacity_or_invalid:
    jmp .lstack_fail
.lstack_invalid:
    mov eax, ELF64_STACK_STATUS_INVALID
    jmp .lstack_fail
.lstack_plan:
    mov eax, ELF64_STACK_STATUS_PLAN
    jmp .lstack_fail
.lstack_backing:
    mov eax, ELF64_STACK_STATUS_BACKING
    jmp .lstack_fail
.lstack_alias:
    mov eax, ELF64_STACK_STATUS_ALIAS
    jmp .lstack_fail
.lstack_verify:
    mov eax, ELF64_STACK_STATUS_VERIFY
    jmp .lstack_fail
.lstack_state:
    mov eax, ELF64_STACK_STATUS_STATE
    jmp .lstack_fail
.lstack_lock:
    mov eax, ELF64_STACK_STATUS_LOCK
    jmp .lstack_fail
.lstack_capacity:
    mov eax, ELF64_STACK_STATUS_CAPACITY
.lstack_fail:
    mov [rsp + LSTACK_STATUS], eax
    cmp dword [rsp + LSTACK_LOCKED], 0
    je .lstack_fail_unlocked
    call paging_global_lock_release
    mov dword [rsp + LSTACK_LOCKED], 0
.lstack_fail_unlocked:
    mov qword [rel kernel_elf64_initial_stack_rsp], 0
    mov qword [rel kernel_elf64_initial_stack_argv0], 0
    mov eax, [rsp + LSTACK_STATUS]
.lstack_return:
    add rsp, LSTACK_LOCALS
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; M209/M210: map image/stack extents in a registered inactive root, verify
; exact page permissions and ledger rows, then either retain the bootstrap
; process root or retire/unmap/finalize it according to the context flags.
; RDI=ELF64_PAGE_PLAN, RSI=ELF64_BACKING_PLAN, RDX=ELF64_PROCESS_MAP_CONTEXT.
; Returns ELF64_PROCESS_MAP_STATUS_*; never switches CR3 or publishes a user VA
; in the active kernel root.
; M606: apply the supported dynamic RELA subset to materialized backing.
; RDI=source image, RSI=rebased LOAD_PLAN, RDX=combined PAGE_PLAN,
; RCX=matching BACKING_PLAN, R8=BACKING_CONTEXT, R9D=source index.
; Only symbol-free R_X86_64_RELATIVE entries are accepted. Every entry and
; target is preflighted under the allocator mutation lock before any write.
kernel_elf64_apply_relative_relocations:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    mov r15, rsp
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14, r8
    mov [r15 + 104], r9d
    mov qword [r15 + 8], 0
    mov qword [r15 + 152], 0

    test rbx, rbx
    jz .reloc_invalid
    test rbp, rbp
    jz .reloc_invalid
    test rbp, 15
    jnz .reloc_invalid
    test r12, r12
    jz .reloc_invalid
    test r12, 15
    jnz .reloc_invalid
    test r13, r13
    jz .reloc_invalid
    test r13, 15
    jnz .reloc_invalid
    test r14, r14
    jz .reloc_invalid
    test r14, 7
    jnz .reloc_invalid
    cmp dword [r15 + 104], 1
    ja .reloc_invalid
    cmp dword [rbp + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .reloc_invalid
    cmp dword [rbp + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .reloc_unsupported
    cmp dword [r12 + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .reloc_invalid
    cmp dword [r13 + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .reloc_invalid
    mov eax, [r12 + ELF64_PAGE_PLAN.segment_count]
    test eax, eax
    jz .reloc_invalid
    cmp eax, ELF64_MAX_LOAD_SEGMENTS
    ja .reloc_invalid
    cmp eax, [r13 + ELF64_BACKING_PLAN.segment_count]
    jne .reloc_invalid
    mov rax, [r12 + ELF64_PAGE_PLAN.total_page_count]
    cmp rax, [r13 + ELF64_BACKING_PLAN.total_page_count]
    jne .reloc_invalid
    cmp dword [r14 + ELF64_BACKING_CONTEXT.flags], ELF64_BACKING_CONTEXT_VALID
    jne .reloc_invalid
    cmp qword [r14 + ELF64_BACKING_CONTEXT.reserved], 0
    jne .reloc_invalid
    mov rax, [r14 + ELF64_BACKING_CONTEXT.allocator_info]
    test rax, rax
    jz .reloc_invalid
    test rax, 7
    jnz .reloc_invalid
    mov rax, [r14 + ELF64_BACKING_CONTEXT.page_access_info]
    test rax, rax
    jz .reloc_invalid
    test rax, 7
    jnz .reloc_invalid
    mov rax, [r14 + ELF64_BACKING_CONTEXT.page_access_ranges]
    test rax, rax
    jz .reloc_invalid
    test rax, 7
    jnz .reloc_invalid

    ; The main LOAD_PLAN includes three appended process reserves. Exclude
    ; them when validating relocation targets; interpreter plans do not.
    mov eax, [rbp + ELF64_LOAD_PLAN.segment_count]
    cmp dword [r15 + 104], 0
    jne .reloc_image_count_ready
    cmp eax, ELF64_PROCESS_RESERVE_COUNT
    jbe .reloc_invalid
    sub eax, ELF64_PROCESS_RESERVE_COUNT
.reloc_image_count_ready:
    test eax, eax
    jz .reloc_invalid
    cmp eax, ELF64_MAX_LOAD_SEGMENTS
    ja .reloc_invalid
    mov [r15 + 112], eax

    ; Validate and scan the bounded PT_DYNAMIC array. DT_NULL is mandatory.
    mov rax, [rbp + ELF64_LOAD_PLAN.dynamic_size]
    test rax, rax
    jz .reloc_invalid
    test rax, 15
    jnz .reloc_invalid
    mov rdx, [rbp + ELF64_LOAD_PLAN.dynamic_offset]
    add rdx, rax
    jc .reloc_bounds
    cmp rdx, [rbp + ELF64_LOAD_PLAN.image_size]
    ja .reloc_bounds
    mov rdx, [rbp + ELF64_LOAD_PLAN.dynamic_offset]
    add rdx, rbx
    jc .reloc_bounds
    mov [r15 + 16], rdx
    shr rax, 4
    cmp rax, ELF64_MAX_DYNAMIC_ENTRIES
    ja .reloc_capacity
    mov [r15 + 24], rax
    mov qword [r15 + 32], 0
    mov qword [r15 + 40], 0
    mov qword [r15 + 48], 0
    mov qword [r15 + 56], 0
    mov qword [r15 + 120], 0
    mov qword [r15 + 128], 0
.reloc_dynamic_loop:
    cmp qword [r15 + 24], 0
    je .reloc_invalid
    mov rdi, [r15 + 16]
    mov rax, [rdi]
    mov rdx, [rdi + 8]
    add qword [r15 + 16], 16
    dec qword [r15 + 24]
    test rax, rax
    jz .reloc_dynamic_done
    cmp rax, ELF64_DT_RELA
    je .reloc_tag_rela
    cmp rax, ELF64_DT_RELASZ
    je .reloc_tag_relasz
    cmp rax, ELF64_DT_RELAENT
    je .reloc_tag_relaent
    cmp rax, ELF64_DT_RELACOUNT
    je .reloc_tag_relacount
    cmp rax, ELF64_DT_PLTRELSZ
    je .reloc_unsupported
    cmp rax, ELF64_DT_REL
    je .reloc_unsupported
    cmp rax, ELF64_DT_RELSZ
    je .reloc_unsupported
    cmp rax, ELF64_DT_RELENT
    je .reloc_unsupported
    cmp rax, ELF64_DT_PLTREL
    je .reloc_unsupported
    cmp rax, ELF64_DT_TEXTREL
    je .reloc_unsupported
    cmp rax, ELF64_DT_JMPREL
    je .reloc_unsupported
    cmp rax, ELF64_DT_RELRSZ
    je .reloc_unsupported
    cmp rax, ELF64_DT_RELR
    je .reloc_unsupported
    cmp rax, ELF64_DT_RELRENT
    je .reloc_unsupported
    jmp .reloc_dynamic_loop
.reloc_tag_rela:
    test qword [r15 + 128], 1
    jnz .reloc_invalid
    or qword [r15 + 128], 1
    mov [r15 + 32], rdx
    jmp .reloc_dynamic_loop
.reloc_tag_relasz:
    test qword [r15 + 128], 2
    jnz .reloc_invalid
    or qword [r15 + 128], 2
    mov [r15 + 40], rdx
    jmp .reloc_dynamic_loop
.reloc_tag_relaent:
    test qword [r15 + 128], 4
    jnz .reloc_invalid
    or qword [r15 + 128], 4
    mov [r15 + 48], rdx
    jmp .reloc_dynamic_loop
.reloc_tag_relacount:
    test qword [r15 + 128], 8
    jnz .reloc_invalid
    or qword [r15 + 128], 8
    mov [r15 + 120], rdx
    jmp .reloc_dynamic_loop

.reloc_dynamic_done:
    mov rax, [r15 + 128]
    test rax, 7
    jz .reloc_no_table
    cmp rax, 7
    je .reloc_descriptor_ready
    cmp rax, 15
    jne .reloc_invalid
.reloc_descriptor_ready:
    cmp qword [r15 + 48], ELF64_RELA_ENTRY_SIZE
    jne .reloc_invalid
    mov rax, [r15 + 40]
    test rax, rax
    jz .reloc_empty_table
    xor edx, edx
    mov ecx, ELF64_RELA_ENTRY_SIZE
    div rcx
    test rdx, rdx
    jnz .reloc_invalid
    cmp rax, ELF64_MAX_RELATIVE_RELOCATIONS
    ja .reloc_capacity
    mov [r15 + 56], rax
    cmp [r15 + 120], rax
    ja .reloc_invalid
    mov rax, [r15 + 32]
    add rax, [rbp + ELF64_LOAD_PLAN.load_bias]
    jc .reloc_bounds
    mov [r15 + 32], rax
    mov rdx, rax
    add rdx, [r15 + 40]
    jc .reloc_bounds
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .reloc_bounds
    mov rcx, ELF64_USER_ADDRESS_LIMIT
    cmp rdx, rcx
    ja .reloc_bounds

    ; DT_RELA must be contained by exactly one file-backed PT_LOAD range.
    mov dword [r15 + 128], 0
    xor r10d, r10d
.reloc_find_table:
    cmp r10d, [r15 + 112]
    jae .reloc_table_found
    imul rax, r10, ELF64_LOAD_SEGMENT_size
    lea rdi, [rbp + ELF64_LOAD_PLAN.segments + rax]
    mov r8, [rdi + ELF64_LOAD_SEGMENT.virtual_address]
    cmp [r15 + 32], r8
    jb .reloc_find_table_next
    mov r9, r8
    add r9, [rdi + ELF64_LOAD_SEGMENT.file_size]
    jc .reloc_bounds
    mov rdx, [r15 + 32]
    add rdx, [r15 + 40]
    jc .reloc_bounds
    cmp rdx, r9
    ja .reloc_find_table_next
    mov rax, [rdi + ELF64_LOAD_SEGMENT.file_offset]
    sub r8, [r15 + 32]
    neg r8
    add rax, r8
    jc .reloc_bounds
    add rax, rbx
    jc .reloc_bounds
    mov rdx, rax
    sub rdx, rbx
    add rdx, [r15 + 40]
    jc .reloc_bounds
    cmp rdx, [rbp + ELF64_LOAD_PLAN.image_size]
    ja .reloc_bounds
    inc dword [r15 + 128]
    cmp dword [r15 + 128], 1
    jne .reloc_invalid
    mov [r15 + 64], rax
.reloc_find_table_next:
    inc r10d
    jmp .reloc_find_table
.reloc_table_found:
    cmp dword [r15 + 128], 1
    jne .reloc_invalid

    ; Serialize allocator ownership and page-access registry reads/writes.
    pushfq
    pop rax
    mov [r15 + 0], rax
    cli
    call paging_global_lock_try_acquire
    test eax, eax
    jz .reloc_lock_failed
    mov dword [r15 + 8], 1
    mov rdi, [r14 + ELF64_BACKING_CONTEXT.page_access_info]
    cmp dword [rdi + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .reloc_invalid
    mov rax, [r14 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    cmp rdx, [rdi + PAGE_ACCESS_INFO.allocator_generation]
    jne .reloc_invalid

    ; First pass validates every entry and writable owner-backed target.
    mov qword [r15 + 24], 0
.reloc_preflight_loop:
    mov rax, [r15 + 24]
    cmp rax, [r15 + 56]
    jae .reloc_apply_begin
    imul rax, ELF64_RELA_ENTRY_SIZE
    add rax, [r15 + 64]
    jc .reloc_bounds
    mov [r15 + 72], rax
    ; Reject duplicate destinations before the apply pass can mutate backing.
    mov r10, [r15 + 24]
    xor r11d, r11d
.reloc_duplicate_scan:
    cmp r11, r10
    jae .reloc_duplicate_done
    imul rax, r11, ELF64_RELA_ENTRY_SIZE
    add rax, [r15 + 64]
    jc .reloc_bounds
    mov rdx, [rax]
    mov rax, [r15 + 72]
    cmp rdx, [rax]
    je .reloc_invalid
    inc r11
    jmp .reloc_duplicate_scan
.reloc_duplicate_done:
    mov rax, [r15 + 72]
    cmp qword [rax + 8], ELF64_R_X86_64_RELATIVE
    jne .reloc_unsupported
    mov rax, [r15 + 72]
    mov rdx, [rax]
    add rdx, [rbp + ELF64_LOAD_PLAN.load_bias]
    jc .reloc_bounds
    test rdx, 7
    jnz .reloc_invalid
    cmp rdx, ELF64_USER_MIN_ADDRESS
    jb .reloc_bounds
    mov rax, rdx
    add rax, 8
    jc .reloc_bounds
    mov rcx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rcx
    ja .reloc_bounds
    mov [r15 + 88], rdx
    mov rax, [rbp + ELF64_LOAD_PLAN.load_bias]
    mov rdx, [r15 + 72]
    add rax, [rdx + 16]
    jo .reloc_bounds
    cmp rax, ELF64_USER_MIN_ADDRESS
    jb .reloc_bounds
    mov rcx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rcx
    jae .reloc_bounds
    mov [r15 + 136], rax
    call .reloc_resolve_target
    test rax, rax
    jz .reloc_resolve_diagnostic
    inc qword [r15 + 24]
    jmp .reloc_preflight_loop

.reloc_apply_begin:
    mov qword [r15 + 24], 0
.reloc_apply_loop:
    mov rax, [r15 + 24]
    cmp rax, [r15 + 56]
    jae .reloc_success
    imul rax, ELF64_RELA_ENTRY_SIZE
    add rax, [r15 + 64]
    jc .reloc_bounds
    mov [r15 + 72], rax
    mov rax, [r15 + 72]
    mov rdx, [rax]
    add rdx, [rbp + ELF64_LOAD_PLAN.load_bias]
    jc .reloc_bounds
    mov [r15 + 88], rdx
    mov rax, [rbp + ELF64_LOAD_PLAN.load_bias]
    mov rdx, [r15 + 72]
    add rax, [rdx + 16]
    jo .reloc_bounds
    mov [r15 + 136], rax
    call .reloc_resolve_target
    test rax, rax
    jz .reloc_resolve_diagnostic
    mov rdi, rax
    mov rax, [r15 + 136]
.relative_relocation_store_instruction:
    mov [rdi], rax
    cmp [rdi], rax
    jne .reloc_invalid
    inc qword [r15 + 24]
    jmp .reloc_apply_loop

.reloc_resolve_diagnostic:
    ; Temporary serial diagnostics: marker, page-plan pointer, descriptor count.
    mov rdi, [r15 + 152]
    call arch_serial_write_hex64
    mov rdi, r12
    call arch_serial_write_hex64
    mov edi, [r12 + ELF64_PAGE_PLAN.segment_count]
    call arch_serial_write_hex64
    mov rdi, [r15 + 112]
    call arch_serial_write_hex64
    mov rdi, r13
    call arch_serial_write_hex64
    mov rdi, [r15 + 160]
    call arch_serial_write_hex64
    mov rdi, [r15 + 144]
    call arch_serial_write_hex64
    mov rdi, [r15 + 128]
    call arch_serial_write_hex64
    mov qword [r15 + 40], 0
.resolve_diagnostic_backing_dump:
    mov rax, [r15 + 40]
    cmp eax, [r13 + ELF64_BACKING_PLAN.segment_count]
    jae .resolve_diagnostic_backing_done
    imul rax, ELF64_BACKING_SEGMENT_size
    lea rsi, [r13 + ELF64_BACKING_PLAN.segments + rax]
    mov rdi, [rsi + ELF64_BACKING_SEGMENT.virtual_page_base]
    call arch_serial_write_hex64
    mov rax, [r15 + 40]
    imul rax, ELF64_BACKING_SEGMENT_size
    lea rsi, [r13 + ELF64_BACKING_PLAN.segments + rax]
    mov rdi, [rsi + ELF64_BACKING_SEGMENT.page_count]
    call arch_serial_write_hex64
    mov rax, [r15 + 40]
    imul rax, ELF64_BACKING_SEGMENT_size
    lea rsi, [r13 + ELF64_BACKING_PLAN.segments + rax]
    mov edi, [rsi + ELF64_BACKING_SEGMENT.flags]
    call arch_serial_write_hex64
    mov rax, [r15 + 40]
    imul rax, ELF64_BACKING_SEGMENT_size
    lea rsi, [r13 + ELF64_BACKING_PLAN.segments + rax]
    mov edi, [rsi + ELF64_BACKING_SEGMENT.reserved]
    call arch_serial_write_hex64
    inc qword [r15 + 40]
    jmp .resolve_diagnostic_backing_dump
.resolve_diagnostic_backing_done:
    mov eax, [r15 + 152]
    add eax, 0x100
    jmp .reloc_return
.reloc_no_table:
    test qword [r15 + 128], 8
    jnz .reloc_invalid
.reloc_empty_table:
    cmp qword [r15 + 120], 0
    jne .reloc_invalid
    xor eax, eax
    jmp .reloc_return
.reloc_success:
    xor eax, eax
    jmp .reloc_return

; Resolve the current target to one registered writable page-access alias.
; R15 remains the stable local-frame base; returns RAX=target alias or zero.
.reloc_resolve_target:
    sub rsp, 8
    mov qword [r15 + 152], 1
    ; Recompute the image-only count on every target because local 112 is
    ; reused by the page and access-range scans.
    mov eax, [rbp + ELF64_LOAD_PLAN.segment_count]
    cmp dword [r15 + 104], 0
    jne .resolve_load_count_ready
    cmp eax, ELF64_PROCESS_RESERVE_COUNT
    jbe .resolve_fail
    sub eax, ELF64_PROCESS_RESERVE_COUNT
.resolve_load_count_ready:
    mov [r15 + 112], eax
    mov rax, [r15 + 88]
    test rax, 7
    jnz .resolve_fail
    mov rdx, rax
    add rdx, 8
    jc .resolve_fail
    mov r10d, 0
.resolve_load_scan:
    cmp r10d, [r15 + 112]
    jae .resolve_fail
    imul rax, r10, ELF64_LOAD_SEGMENT_size
    lea rdi, [rbp + ELF64_LOAD_PLAN.segments + rax]
    mov r8, [rdi + ELF64_LOAD_SEGMENT.virtual_address]
    cmp [r15 + 88], r8
    jb .resolve_load_next
    mov r9, r8
    add r9, [rdi + ELF64_LOAD_SEGMENT.memory_size]
    jc .resolve_fail
    cmp rdx, r9
    ja .resolve_load_next
    test dword [rdi + ELF64_LOAD_SEGMENT.flags], ELF64_PF_W
    jz .resolve_fail
    mov [r15 + 120], r8
    mov rax, [rdi + ELF64_LOAD_SEGMENT.memory_size]
    mov [r15 + 144], rax
    jmp .resolve_load_found
.resolve_load_next:
    inc r10d
    jmp .resolve_load_scan
.resolve_load_found:
    mov qword [r15 + 152], 0x20
    mov r10d, [r12 + ELF64_PAGE_PLAN.segment_count]
    xor r11d, r11d
.resolve_page_scan:
    cmp r11d, r10d
    jae .resolve_fail
    imul rax, r11, ELF64_PAGE_SEGMENT_size
    lea rdi, [r12 + ELF64_PAGE_PLAN.segments + rax]
    ; Select the descriptor from this image, not merely an equal VA/size
    ; descriptor from the other image in the combined plan.
    mov eax, [rdi + ELF64_PAGE_SEGMENT.source_index]
    cmp eax, [r15 + 104]
    jne .resolve_page_next
    mov rax, [rdi + ELF64_PAGE_SEGMENT.virtual_address]
    cmp rax, [r15 + 120]
    jne .resolve_page_next
    mov qword [r15 + 152], 0x12
    mov rax, [rdi + ELF64_PAGE_SEGMENT.memory_size]
    cmp rax, [r15 + 144]
    jne .resolve_page_next
    mov qword [r15 + 152], 0x13
    mov rax, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [r15 + 160], rax
    test dword [rdi + ELF64_PAGE_SEGMENT.map_flags], ELF64_PAGE_MAP_WRITE
    jz .resolve_fail
    mov rax, [rdi + ELF64_PAGE_SEGMENT.page_count]
    mov [r15 + 144], rax
    mov [r15 + 112], r11d
    mov rax, [r15 + 88]
    sub rax, [rdi + ELF64_PAGE_SEGMENT.virtual_page_base]
    jc .resolve_fail
    mov rdx, rax
    and edx, ELF64_PAGE_MASK
    cmp edx, ELF64_PAGE_SIZE - 8
    ja .resolve_fail
    mov [r15 + 80], rdx
    shr rax, 12
    cmp rax, [rdi + ELF64_PAGE_SEGMENT.page_count]
    jae .resolve_fail
    mov [r15 + 128], rax
    jmp .resolve_page_found
.resolve_page_next:
    inc r11d
    jmp .resolve_page_scan
.resolve_page_found:
    ; Bind the page descriptor to exactly one backing row by virtual extent.
    ; Do not assume independently produced plan arrays have interchangeable
    ; positional identities.
    mov qword [r15 + 152], 3
    mov dword [r15 + 112], 0
    xor r11d, r11d
.resolve_backing_scan:
    cmp r11d, [r13 + ELF64_BACKING_PLAN.segment_count]
    jae .resolve_backing_done
    imul rax, r11, ELF64_BACKING_SEGMENT_size
    lea rdi, [r13 + ELF64_BACKING_PLAN.segments + rax]
    mov rax, [rdi + ELF64_BACKING_SEGMENT.virtual_page_base]
    cmp rax, [r15 + 160]
    jne .resolve_backing_next
    cmp dword [rdi + ELF64_BACKING_SEGMENT.flags], ELF64_BACKING_SEGMENT_FLAG_VALID
    jne .resolve_fail
    cmp dword [rdi + ELF64_BACKING_SEGMENT.reserved], 0
    jne .resolve_fail
    mov rax, [rdi + ELF64_BACKING_SEGMENT.page_count]
    cmp rax, [r15 + 144]
    jne .resolve_fail
    inc dword [r15 + 112]
    cmp dword [r15 + 112], 1
    jne .resolve_fail
    mov qword [r15 + 152], 0x31
    mov [r15 + 48], rdi
.resolve_backing_next:
    inc r11d
    jmp .resolve_backing_scan
.resolve_backing_done:
    cmp dword [r15 + 112], 1
    jne .resolve_fail
    mov qword [r15 + 152], 0x32
    mov rdi, [r15 + 48]
    mov rax, [r15 + 128]
    cmp [rdi + ELF64_BACKING_SEGMENT.page_count], rax
    jbe .resolve_fail
    shl rax, 12
    add rax, [rdi + ELF64_BACKING_SEGMENT.physical_base]
    jc .resolve_fail
    mov [r15 + 96], rax
    mov qword [r15 + 152], 0x33
    mov rdi, [r14 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rsi, rax
    mov rdx, rax
    add rdx, ELF64_PAGE_SIZE
    jc .resolve_fail
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .resolve_fail
    mov qword [r15 + 152], 0x34
    mov qword [r15 + 152], 4

    ; Find exactly one current PAGE_ACCESS_RANGE for this allocator-owned page.
    mov rdi, [r14 + ELF64_BACKING_CONTEXT.page_access_info]
    cmp dword [rdi + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .resolve_fail
    mov rax, [r14 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    cmp rdx, [rdi + PAGE_ACCESS_INFO.allocator_generation]
    jne .resolve_fail
    mov ecx, [rdi + PAGE_ACCESS_INFO.mapping_count]
    cmp ecx, [rdi + PAGE_ACCESS_INFO.mapping_capacity]
    ja .resolve_fail
    cmp ecx, PAGE_ACCESS_MAX_MAPPINGS
    ja .resolve_fail
    cmp dword [rdi + PAGE_ACCESS_INFO.mapping_capacity], PAGE_ACCESS_MAX_MAPPINGS
    ja .resolve_fail
    cmp dword [rdi + PAGE_ACCESS_INFO.reserved], 0
    jne .resolve_fail
    mov r11, [rdi + PAGE_ACCESS_INFO.mappings_pointer]
    test r11, r11
    jz .resolve_fail
    test r11, 7
    jnz .resolve_fail
    mov rax, [r14 + ELF64_BACKING_CONTEXT.page_access_ranges]
    cmp rax, r11
    jne .resolve_fail
    mov eax, [rdi + PAGE_ACCESS_INFO.mapping_capacity]
    imul rax, PAGE_ACCESS_RANGE_size
    add rax, r11
    jc .resolve_fail
    mov dword [r15 + 112], 0
    mov qword [r15 + 152], 5
    xor r10d, r10d
.resolve_access_scan:
    cmp r10d, ecx
    jae .resolve_access_done
    imul rax, r10, PAGE_ACCESS_RANGE_size
    lea rdi, [r11 + rax]
    cmp dword [rdi + PAGE_ACCESS_RANGE.owner_id], PAGE_OWNER_USER_IMAGE
    jne .resolve_access_next
    mov eax, [rdi + PAGE_ACCESS_RANGE.flags]
    and eax, PAGE_ACCESS_RANGE_REQUIRED
    cmp eax, PAGE_ACCESS_RANGE_REQUIRED
    jne .resolve_access_next
    mov r8, [rdi + PAGE_ACCESS_RANGE.physical_base]
    test r8, (PAGE_ACCESS_PAGE_SIZE - 1)
    jnz .resolve_fail
    mov r9, [rdi + PAGE_ACCESS_RANGE.page_count]
    test r9, r9
    jz .resolve_fail
    shl r9, PAGE_ACCESS_PAGE_SHIFT
    jc .resolve_fail
    add r9, r8
    jc .resolve_fail
    mov rax, [r15 + 96]
    cmp rax, r8
    jb .resolve_access_next
    add rax, PAGE_ACCESS_PAGE_SIZE
    jc .resolve_fail
    cmp rax, r9
    ja .resolve_access_next
    inc dword [r15 + 112]
    cmp dword [r15 + 112], 1
    jne .resolve_fail
    mov rax, [rdi + PAGE_ACCESS_RANGE.virtual_base]
    mov rdx, [r15 + 96]
    sub rdx, [rdi + PAGE_ACCESS_RANGE.physical_base]
    add rax, rdx
    jc .resolve_fail
    add rax, [r15 + 80]
    jc .resolve_fail
    mov [r15 + 72], rax
    mov qword [r15 + 152], 6
.resolve_access_next:
    inc r10d
    jmp .resolve_access_scan
.resolve_access_done:
    cmp dword [r15 + 112], 1
    jne .resolve_fail
    mov rdi, [r14 + ELF64_BACKING_CONTEXT.page_access_info]
    mov rax, [r14 + ELF64_BACKING_CONTEXT.allocator_info]
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    cmp rdx, [rdi + PAGE_ACCESS_INFO.allocator_generation]
    jne .resolve_fail
    mov rax, [r15 + 72]
    mov qword [r15 + 152], 7
    add rsp, 8
    ret
.resolve_fail:
    xor eax, eax
    add rsp, 8
    ret

.reloc_lock_failed:
    push qword [r15 + 0]
    popfq
    mov eax, ELF64_STATUS_INVALID
    jmp .reloc_epilogue
.reloc_return:
    cmp dword [r15 + 8], 0
    je .reloc_epilogue
    mov [r15 + 144], eax
    call paging_global_lock_release
    mov eax, [r15 + 144]
    push qword [r15 + 0]
    popfq
    jmp .reloc_epilogue
.reloc_unsupported:
    mov eax, ELF64_STATUS_UNSUPPORTED
    jmp .reloc_return
.reloc_bounds:
    mov eax, ELF64_STATUS_BOUNDS
    jmp .reloc_return
.reloc_capacity:
    mov eax, ELF64_STATUS_CAPACITY
    jmp .reloc_return
.reloc_invalid:
    mov eax, ELF64_STATUS_INVALID
    jmp .reloc_return
.reloc_epilogue:
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

kernel_elf64_map_backing_smoke:
    test rdi, rdi
    jz .pmap_input_nostack
    test rsi, rsi
    jz .pmap_input_nostack
    test rdx, rdx
    jz .pmap_input_nostack
    test rdi, 15
    jnz .pmap_input_nostack
    test rsi, 15
    jnz .pmap_input_nostack
    test rdx, 7
    jnz .pmap_input_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136
    cld
    mov rbx, rdi                    ; immutable page plan
    mov rbp, rsi                    ; immutable backing plan
    mov r12, rdx                    ; caller context
    mov dword [rel kernel_elf64_process_map_diag_stage], 1
    mov dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], 0
    mov dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.reserved], 0
    mov qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical], 0
    mov qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_build_context], 0
    mov qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical], 0
    mov qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_build_context], 0
    mov dword [rel kernel_elf64_process_map_diag_segment], 0
    mov dword [rel kernel_elf64_process_map_diag_page], 0
    mov dword [rel kernel_elf64_process_map_diag_error], 0
    mov qword [rel kernel_elf64_process_map_diag_va], 0
    mov qword [rel kernel_elf64_process_map_diag_pa], 0

    ; Validate both published plans and their exact one-to-one segment ABI.
    cmp dword [rbx + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .pmap_plan
    cmp dword [rbp + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .pmap_plan
    mov eax, [rbx + ELF64_PAGE_PLAN.segment_count]
    test eax, eax
    jz .pmap_plan
    cmp eax, ELF64_MAX_LOAD_SEGMENTS
    ja .pmap_plan
    cmp eax, [rbp + ELF64_BACKING_PLAN.segment_count]
    jne .pmap_plan
    ; M470: the caller names the stack segment; it must exist in this plan.
    cmp [r12 + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index], eax
    jae .pmap_plan
    mov [rsp + 96], eax             ; segment count
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved], 0
    jne .pmap_plan
    cmp qword [rbx + ELF64_PAGE_PLAN.reserved2], 0
    jne .pmap_plan
    mov rax, [rbx + ELF64_PAGE_PLAN.image_size]
    cmp rax, [rbp + ELF64_BACKING_PLAN.image_size]
    jne .pmap_plan
    cmp qword [rbp + ELF64_BACKING_PLAN.reserved], 0
    jne .pmap_plan
    cmp qword [rbp + ELF64_BACKING_PLAN.reserved2], 0
    jne .pmap_plan
    mov rax, [rbx + ELF64_PAGE_PLAN.total_page_count]
    test rax, rax
    jz .pmap_plan
    cmp rax, ELF64_MAX_USER_PAGES
    ja .pmap_plan
    cmp rax, [rbp + ELF64_BACKING_PLAN.total_page_count]
    jne .pmap_plan
    mov [rsp + 104], rax            ; total page count
    mov rax, [rbx + ELF64_PAGE_PLAN.entry_point]
    cmp rax, [rbp + ELF64_BACKING_PLAN.entry_point]
    jne .pmap_plan

    mov eax, [r12 + ELF64_PROCESS_MAP_CONTEXT.flags]
    test eax, ELF64_PROCESS_MAP_CONTEXT_VALID
    jz .pmap_input
    test eax, ~(ELF64_PROCESS_MAP_CONTEXT_VALID | ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT)
    jnz .pmap_input
    cmp dword [r12 + ELF64_PROCESS_MAP_CONTEXT.reserved], 0
    jne .pmap_input
    cmp dword [r12 + ELF64_PROCESS_MAP_CONTEXT.reserved2], 0
    jne .pmap_input
    mov r13, [r12 + ELF64_PROCESS_MAP_CONTEXT.allocator_info]
    test r13, r13
    jz .pmap_input
    test r13, 7
    jnz .pmap_input
    mov r14, [r12 + ELF64_PROCESS_MAP_CONTEXT.root_set]
    test r14, r14
    jz .pmap_input
    test r14, 7
    jnz .pmap_input
    mov r15, [r12 + ELF64_PROCESS_MAP_CONTEXT.active_paging_info]
    test r15, r15
    jz .pmap_input
    test r15, 7
    jnz .pmap_input
    cmp dword [r13 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .pmap_input
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context], 0
    je .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context], 0
    je .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.mmio_registry], 0
    je .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.cache_policy], 0
    je .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_info], 0
    je .pmap_input
    test qword [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_info], 7
    jnz .pmap_input
    cmp qword [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_ranges], 0
    je .pmap_input
    test qword [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_ranges], 7
    jnz .pmap_input

    ; The input ranges must be disjoint from every static object the smoke
    ; mutates. The page/backing plans and context are caller-owned immutable
    ; records; all process-root metadata below is in this module's separate BSS.
    lea rax, [rel elf64_process_map_paging_info]
    cmp rax, rbx
    je .pmap_input
    cmp rax, rbp
    je .pmap_input

    ; Allocate a fresh root page under the global allocator lock with IF=0.
    pushfq
    pop rax
    mov [rsp + 0], rax
    cli
    call paging_global_lock_try_acquire
    test eax, eax
    jz .pmap_alloc_lock
    mov rdi, r13
    mov esi, 1
    mov edx, 1
    mov ecx, PAGE_OWNER_PAGE_TABLE
    lea r8, [rsp + 8]
    call page_allocator_allocate
    cmp eax, 1
    jne .pmap_alloc_release_lock
    call paging_global_lock_release
    push qword [rsp + 0]
    popfq
    mov rax, [rsp + 8]
    test rax, rax
    jz .pmap_alloc

    ; Resolve and zero the empty root through the active kernel direct map.
    mov rdi, rax
    mov rsi, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias_one
    test rax, rax
    jz .pmap_alias
    mov [rsp + 16], rax
    xor eax, eax
    mov ecx, 512
    mov rdi, [rsp + 16]
    rep stosq

    ; Clone the live architectural mode record, replacing only CR3's root.
    lea rdi, [rel elf64_process_map_paging_info]
    mov rsi, r15
    mov ecx, PAGING_INFO_size / 8
    rep movsq
    mov rax, [rsp + 8]
    mov [rel elf64_process_map_paging_info + PAGING_INFO.root_physical], rax
    mov rdx, [rel elf64_process_map_paging_info + PAGING_INFO.cr3_raw]
    and rdx, 0xFFF
    or rdx, rax
    mov [rel elf64_process_map_paging_info + PAGING_INFO.cr3_raw], rdx
    and dword [rel elf64_process_map_paging_info + PAGING_INFO.flags], ~PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    mov dword [rel elf64_process_map_paging_info + PAGING_INFO.last_error], 0
    mov dword [rel elf64_process_map_paging_info + PAGING_INFO.reserved], 0

    ; Register the empty root with the sealed all-root inventory before any
    ; page-table edit can be committed into it.
    lea rax, [rel elf64_process_map_paging_info]
    mov [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.paging_info], rax
    lea rax, [rel direct_map_resolve_table]
    mov [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    mov [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rax
    mov [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.owner_cookie], r13
    mov dword [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov dword [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.reserved], 0
    mov rdi, r14
    lea rsi, [rel elf64_process_map_root_descriptor]
    call paging_root_set_register_inactive
    test eax, eax
    jnz .pmap_root

    ; Initialize the mapping ledger and direct-map/owner callbacks.
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.active_paging_info]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.active_paging_info], rax
    lea rax, [rel elf64_process_map_paging_info]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.target_paging_info], rax
    lea rax, [rel direct_map_resolve_table]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.table_resolver], rax
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.resolver_cookie], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.table_owner_validator], rax
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.table_owner_cookie], r13
    lea rax, [rel page_allocator_validate_mapping_owner_claim]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.target_validator], rax
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.target_cookie], r13
    lea rax, [rel paging_global_mutation_lock]
    mov [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.serialization_lock], rax
    mov dword [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    mov dword [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.reserved], 0
    lea rdi, [rel elf64_process_map_space_info]
    lea rsi, [rel elf64_process_map_mappings]
    mov edx, PAGING_SPACE_MAX_MAPPINGS
    lea rcx, [rel elf64_process_map_space_context]
    call paging_space_init
    test eax, eax
    jnz .pmap_space
    mov dword [rel kernel_elf64_process_map_diag_stage], 3

    ; Initialize the map planner, transaction/allocator backends, and LIFO
    ; child-table journal. Mapping-owner validation reads the allocator ledger
    ; directly, so table allocations may advance its generation safely.
    lea rax, [rel elf64_process_map_paging_info]
    mov [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.paging_info], rax
    lea rax, [rel direct_map_resolve_table]
    mov [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    mov [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel page_allocator_validate_mapping_owner_claim]
    mov [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    mov [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.target_cookie], r13
    mov dword [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], PAGE_OWNER_USER_IMAGE
    mov dword [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rel elf64_process_map_edit_context + PAGING_EDIT_CONTEXT.reserved], 0

    lea rax, [rel elf64_process_map_edit_context]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], r15
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_cookie], r13
    lea rax, [rel page_allocator_mapping_resolve_direct_alias_one]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.reserved], 0
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.mmio_registry]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    mov qword [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.cache_policy]
    mov [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rel elf64_process_map_commit_context + PAGING_COMMIT_CONTEXT.reserved2], 0

    lea rax, [rel page_allocator_mapping_table_allocate]
    mov [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], rax
    lea rax, [rel elf64_process_map_table_cookie]
    mov [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.release_page], rax
    lea rax, [rel elf64_process_map_table_cookie]
    mov [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.release_cookie], rax
    mov dword [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    mov dword [rel elf64_process_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0

    lea rdi, [rel elf64_process_map_table_cookie]
    xor eax, eax
    mov ecx, PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    lea rdi, [rel elf64_process_map_table_pages]
    rep stosq
    lea rdi, [rel elf64_process_map_table_cookie]
    mov rax, r13
    mov [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info], rax
    lea rax, [rel elf64_process_map_table_pages]
    mov [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer], rax
    mov dword [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity], PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    mov dword [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    mov dword [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    mov dword [rdi + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0

    ; Map every page of each segment with policy translated from the ELF page
    ; plan into PAGING_MAP_FLAG_* (WRITE is bit 0 here, USER is bit 1).
    mov dword [rel kernel_elf64_process_map_diag_stage], 4
    mov dword [rsp + 24], 0
.pmap_segment_commit:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 96]
    jae .pmap_segments_committed
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rdx, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + 40], rdx
    mov [rel kernel_elf64_process_map_diag_segment], eax
    mov dword [rel kernel_elf64_process_map_diag_stage], 5
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rdx, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + 48], rdx
    mov rax, [rdx + ELF64_BACKING_SEGMENT.page_count]
    test rax, rax
    jz .pmap_plan
    mov rcx, [rsp + 40]
    cmp rax, [rcx + ELF64_PAGE_SEGMENT.page_count]
    jne .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x51
    mov rax, [rdx + ELF64_BACKING_SEGMENT.virtual_page_base]
    mov rcx, [rsp + 40]
    cmp rax, [rcx + ELF64_PAGE_SEGMENT.virtual_page_base]
    jne .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x52
    mov rax, [rdx + ELF64_BACKING_SEGMENT.physical_base]
    test rax, rax
    jz .pmap_plan
    test rax, (ELF64_PAGE_SIZE - 1)
    jnz .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x53
    cmp dword [rdx + ELF64_BACKING_SEGMENT.flags], ELF64_BACKING_SEGMENT_FLAG_VALID
    jne .pmap_plan
    cmp dword [rdx + ELF64_BACKING_SEGMENT.reserved], 0
    jne .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x54
    mov rax, [rsp + 40]
    mov eax, [rax + ELF64_PAGE_SEGMENT.map_flags]
    test eax, ELF64_PAGE_MAP_USER
    jz .pmap_plan
    test eax, ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jnz .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x55
    test eax, ELF64_PAGE_MAP_WRITE
    jz .pmap_permissions_valid
    test eax, ELF64_PAGE_MAP_NX
    jz .pmap_plan
.pmap_permissions_valid:
    xor r8d, r8d
    test eax, ELF64_PAGE_MAP_USER
    jz .pmap_no_user
    or r8d, PAGING_MAP_FLAG_USER
.pmap_no_user:
    test eax, ELF64_PAGE_MAP_WRITE
    jz .pmap_no_write
    or r8d, PAGING_MAP_FLAG_WRITE
.pmap_no_write:
    test eax, ELF64_PAGE_MAP_NX
    jz .pmap_no_nx
    or r8d, PAGING_MAP_FLAG_NX
.pmap_no_nx:
    mov [rsp + 80], r8d
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x56
    mov rax, [rsp + 40]
    mov rax, [rax + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + 56], rax
    mov rdx, [rsp + 40]
    mov rax, [rdx + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rsp + 64], rax
    mov rdx, [rsp + 48]
    mov rax, [rdx + ELF64_BACKING_SEGMENT.physical_base]
    mov [rsp + 72], rax
    mov qword [rsp + 32], 0
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x57
.pmap_page_commit:
    mov rax, [rsp + 32]
    cmp rax, [rsp + 56]
    jae .pmap_segment_pages_done
    mov rdx, [rsp + 64]
    mov r8, [rsp + 72]
    mov r10, rax
    mov r9, rax
    shl r9, 12
    add rdx, r9
    jc .pmap_plan
    add r8, r9
    jc .pmap_plan
    mov [rel kernel_elf64_process_map_diag_va], rdx
    mov [rel kernel_elf64_process_map_diag_pa], r8
    mov [rel kernel_elf64_process_map_diag_page], r10d
    mov dword [rel kernel_elf64_process_map_diag_stage], 6
    lea rdi, [rel elf64_process_map_edit_context]
    mov rsi, rdx
    mov rdx, r8
    mov ecx, [rsp + 80]
    lea r8, [rel elf64_process_map_plan]
    call paging_plan_map_4k
    mov [rel kernel_elf64_process_map_diag_error], eax
    test eax, eax
    jnz .pmap_plan
    mov dword [rel kernel_elf64_process_map_diag_stage], 7
    lea rdi, [rel elf64_process_map_commit_context]
    lea rsi, [rel elf64_process_map_plan]
    lea rdx, [rel elf64_process_map_table_alloc_context]
    call paging_commit_map_full
    test eax, eax
    jnz .pmap_commit
    inc qword [rsp + 32]
    jmp .pmap_page_commit

.pmap_segment_pages_done:
    ; Publish exactly one verified ledger row for the segment extent.
    mov rax, [rsp + 64]
    mov [rel elf64_process_map_request + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov rax, [rsp + 72]
    mov [rel elf64_process_map_request + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov rax, [rsp + 56]
    mov [rel elf64_process_map_request + PAGING_SPACE_MAP_REQUEST.page_count], rax
    mov dword [rel elf64_process_map_request + PAGING_SPACE_MAP_REQUEST.owner_id], PAGE_OWNER_USER_IMAGE
    mov eax, [rsp + 80]
    mov [rel elf64_process_map_request + PAGING_SPACE_MAP_REQUEST.map_flags], eax
    lea rdi, [rel elf64_process_map_space_info]
    lea rsi, [rel elf64_process_map_space_context]
    lea rdx, [rel elf64_process_map_request]
    call paging_space_register_verified
    test eax, eax
    jnz .pmap_ledger
    inc dword [rsp + 24]
    jmp .pmap_segment_commit

.pmap_segments_committed:
    mov eax, [rsp + 96]
    cmp eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.mapping_count]
    jne .pmap_ledger
    inc eax
    cmp rax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.generation]
    jne .pmap_ledger

    ; Independently inspect each leaf through the new root and verify the
    ; exact PTE + effective permissions propagated through all ancestors.
    mov dword [rsp + 24], 0
.pmap_verify_segment:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 96]
    jae .pmap_verified
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rax, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + 40], rax
    ; Segment indices are 32-bit locals. Reload through EAX before the
    ; 64-bit multiply so stale upper stack bits cannot corrupt the record VA.
    mov eax, [rsp + 24]
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rax, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + 48], rax
    mov rax, [rsp + 40]
    mov rdx, [rax + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rsp + 64], rdx
    mov rax, [rsp + 48]
    mov rdx, [rax + ELF64_BACKING_SEGMENT.physical_base]
    mov [rsp + 72], rdx
    mov rax, [rsp + 40]
    mov rcx, [rax + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + 56], rcx
    mov eax, [rax + ELF64_PAGE_SEGMENT.map_flags]
    xor r8d, r8d
    test eax, ELF64_PAGE_MAP_USER
    jz .pmap_verify_no_user
    or r8d, PAGING_MAP_FLAG_USER
.pmap_verify_no_user:
    test eax, ELF64_PAGE_MAP_WRITE
    jz .pmap_verify_no_write
    or r8d, PAGING_MAP_FLAG_WRITE
.pmap_verify_no_write:
    test eax, ELF64_PAGE_MAP_NX
    jz .pmap_verify_no_nx
    or r8d, PAGING_MAP_FLAG_NX
.pmap_verify_no_nx:
    mov [rsp + 80], r8d

    ; Find this exact VA base in the sorted lifecycle ledger.
    mov dword [rsp + 28], 0
.pmap_ledger_find:
    mov eax, [rsp + 28]
    cmp eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.mapping_count]
    jae .pmap_ledger
    imul rdx, rax, PAGING_SPACE_MAPPING_size
    lea rax, [rel elf64_process_map_mappings]
    add rax, rdx
    mov rdx, [rsp + 64]
    cmp [rax + PAGING_SPACE_MAPPING.virtual_base], rdx
    je .pmap_ledger_found
    inc dword [rsp + 28]
    jmp .pmap_ledger_find
.pmap_ledger_found:
    mov eax, [rsp + 28]           ; zero-extend the 32-bit ledger index
    imul rax, PAGING_SPACE_MAPPING_size
    lea rdx, [rel elf64_process_map_mappings]
    add rax, rdx
    mov rdx, [rsp + 72]
    cmp [rax + PAGING_SPACE_MAPPING.physical_base], rdx
    jne .pmap_ledger
    mov rdx, [rsp + 56]
    cmp [rax + PAGING_SPACE_MAPPING.page_count], rdx
    jne .pmap_ledger
    cmp dword [rax + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_USER_IMAGE
    jne .pmap_ledger
    mov edx, [rsp + 80]
    cmp [rax + PAGING_SPACE_MAPPING.map_flags], edx
    jne .pmap_ledger
    cmp dword [rax + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .pmap_ledger

    mov qword [rsp + 32], 0
.pmap_verify_page:
    mov rax, [rsp + 32]
    cmp rax, [rsp + 56]
    jae .pmap_verify_segment_next
    mov rdx, [rsp + 64]
    mov r8, [rsp + 72]
    mov r9, rax
    shl r9, 12
    add rdx, r9
    jc .pmap_walk
    add r8, r9
    jc .pmap_walk
    lea rdi, [rel elf64_process_map_paging_info]
    mov rsi, rdx
    lea rdx, [rel direct_map_resolve_table]
    mov rcx, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    lea r8, [rel elf64_process_map_walk_result]
    ; Preserve expected PA/VA across the resolver call.
    mov [rsp + 112], rsi
    mov [rsp + 120], r8
    mov r8, [rsp + 120]
    call paging_walk_virtual
    test eax, eax
    jnz .pmap_walk
    mov rax, [rsp + 120]
    mov rcx, [rsp + 112]
    mov rdx, [rax + PAGING_RESULT.physical_address]
    mov rdi, [rsp + 72]
    mov rsi, [rsp + 32]
    shl rsi, 12
    add rdi, rsi
    cmp rdx, rdi
    jne .pmap_walk
    cmp qword [rax + PAGING_RESULT.page_size], ELF64_PAGE_SIZE
    jne .pmap_walk
    mov rdx, [rax + PAGING_RESULT.leaf_entry]
    test rdx, 1
    jz .pmap_walk
    test rdx, (1 << 2)
    jz .pmap_walk
    mov rsi, [rsp + 80]
    test rsi, PAGING_MAP_FLAG_WRITE
    jz .pmap_leaf_read_only
    test rdx, 2
    jz .pmap_walk
    jmp .pmap_leaf_write_done
.pmap_leaf_read_only:
    test rdx, 2
    jnz .pmap_walk
.pmap_leaf_write_done:
    test rsi, PAGING_MAP_FLAG_NX
    jz .pmap_leaf_exec
    bt rdx, 63
    jnc .pmap_walk
    jmp .pmap_leaf_nx_done
.pmap_leaf_exec:
    bt rdx, 63
    jc .pmap_walk
.pmap_leaf_nx_done:
    mov eax, [rax + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .pmap_walk
    test eax, PAGING_RESULT_USER
    jz .pmap_walk
    test eax, PAGING_RESULT_WRITABLE
    jz .pmap_effective_not_writable
    test rsi, PAGING_MAP_FLAG_WRITE
    jz .pmap_walk
    jmp .pmap_effective_write_done
.pmap_effective_not_writable:
    test rsi, PAGING_MAP_FLAG_WRITE
    jnz .pmap_walk
.pmap_effective_write_done:
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .pmap_effective_exec_done
    test rsi, PAGING_MAP_FLAG_NX
    jz .pmap_walk
    jmp .pmap_effective_nx_done
.pmap_effective_exec_done:
    test rsi, PAGING_MAP_FLAG_NX
    jnz .pmap_walk
.pmap_effective_nx_done:
    inc qword [rsp + 32]
    jmp .pmap_verify_page

.pmap_verify_segment_next:
    inc dword [rsp + 24]
    jmp .pmap_verify_segment

.pmap_verified:
    ; M210/M470: the context names the user stack segment. Its exclusive top
    ; is above the initial RSP and must satisfy the 16-byte entry alignment.
    mov eax, [r12 + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index]
    imul rax, rax, ELF64_PAGE_SEGMENT_size
    lea rdx, [rbx + ELF64_PAGE_PLAN.segments + rax]
    mov rax, [rdx + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov rcx, [rdx + ELF64_PAGE_SEGMENT.page_count]
    mov edx, [rdx + ELF64_PAGE_SEGMENT.map_flags]
    cmp edx, (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .pmap_plan
    test rcx, rcx
    jz .pmap_plan
    cmp rax, ELF64_USER_MIN_ADDRESS + ELF64_PAGE_SIZE
    jb .pmap_plan
    mov rsi, rax
    sub rsi, ELF64_PAGE_SIZE        ; guard page below the stack
    shl rcx, 12
    add rax, rcx
    jc .pmap_plan
    mov rdx, ELF64_USER_ADDRESS_LIMIT
    cmp rax, rdx
    ja .pmap_plan
    test rax, 15
    jnz .pmap_plan

    ; The page immediately below the stack must remain non-present in the
    ; private root; a successful walk to any translation is a guard failure.
    lea rdi, [rel elf64_process_map_paging_info]
    lea rdx, [rel direct_map_resolve_table]
    mov rcx, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    lea r8, [rel elf64_process_map_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .pmap_walk

    ; Confirm that mapping the user image did not alter the live CR3 root.
    mov eax, [r15 + PAGING_INFO.physical_address_bits]
    cmp eax, 32
    jb .pmap_walk
    cmp eax, 52
    ja .pmap_walk
    mov rdx, 1
    mov ecx, eax
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov rax, cr3
    and rax, rdx
    cmp rax, [r15 + PAGING_INFO.root_physical]
    jne .pmap_walk

    ; Retain this verified root on the bootstrap-process path. The root is
    ; deliberately NOT activation-ready: it currently contains the user image
    ; and stack leaves only, without the supervisor kernel mappings needed to
    ; execute an interrupt/exception return path after a CPL3 transition.
    test dword [r12 + ELF64_PROCESS_MAP_CONTEXT.flags], ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT
    jnz .pmap_keep_root

    ; Retire before unmapping: no new mappings or activation can race teardown.
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x81
    mov rdi, r14
    mov rsi, [rsp + 8]
    lea rdx, [rel elf64_process_map_space_info]
    lea rcx, [rel elf64_process_map_space_context]
    call paging_root_set_retire_inactive
    mov [rel kernel_elf64_process_map_diag_error], eax
    test eax, eax
    jnz .pmap_finalize

    mov dword [rel kernel_elf64_process_map_diag_stage], 0x82
    ; Unmap in reverse commit order so the allocator table journal is reclaimed
    ; LIFO. The image frames remain PAGE_OWNER_USER_IMAGE-owned.
    lea rax, [rel elf64_process_map_space_context]
    mov [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.space_context], rax
    lea rax, [rel page_allocator_mapping_resolve_direct_alias_one]
    mov [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], rax
    mov rax, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    mov [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], rax
    lea rax, [rel elf64_process_map_table_cookie]
    mov [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.release_cookie], rax
    mov dword [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    mov dword [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    mov dword [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    mov dword [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x83

    mov eax, [rsp + 96]
    mov [rsp + 24], eax
.pmap_unmap_segment:
    cmp dword [rsp + 24], 0
    je .pmap_unmapped
    dec dword [rsp + 24]
    mov eax, [rsp + 24]
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rax, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + 40], rax
    mov rcx, [rax + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + 56], rcx
    mov rdx, [rax + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rsp + 64], rdx
    mov qword [rsp + 32], 0
.pmap_unmap_page:
    mov rax, [rsp + 32]
    cmp rax, [rsp + 56]
    jae .pmap_unmap_segment
    mov rdx, [rsp + 56]
    dec rdx
    sub rdx, rax
    shl rdx, 12
    mov rsi, [rsp + 64]
    add rsi, rdx
    jc .pmap_unmap_error
    mov rdx, rsi                  ; requested virtual page
    lea rsi, [rel elf64_process_map_unmap_context]
    lea rdi, [rel elf64_process_map_space_info]
    mov ecx, PAGE_OWNER_USER_IMAGE
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x84
    call paging_space_unmap_page
    mov [rel kernel_elf64_process_map_diag_error], eax
    mov eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.last_error]
    mov [rel kernel_elf64_process_map_diag_space_error], eax
    mov eax, [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count]
    mov [rel kernel_elf64_process_map_diag_reclaimed], eax
    mov eax, [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.leaked_count]
    mov [rel kernel_elf64_process_map_diag_leaked], eax
    mov eax, [rel elf64_process_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov [rel kernel_elf64_process_map_diag_tables], eax
    cmp dword [rel kernel_elf64_process_map_diag_error], 0
    jne .pmap_unmap_error
    test dword [rel kernel_elf64_process_map_diag_error], 0
    jnz .pmap_unmap_error
    inc qword [rsp + 32]
    jmp .pmap_unmap_page

.pmap_unmapped:
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x87
    cmp dword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.mapping_count], 0
    jne .pmap_unmap_error
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x88
    cmp dword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .pmap_unmap_error
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x89
    cmp dword [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    jne .pmap_unmap_error
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x8A
    cmp dword [rel elf64_process_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    jne .pmap_unmap_error

    ; Prove every user VA is absent after teardown and every image frame remains
    ; owned. The process root remains registered until the empty-root finalizer.
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x8B
    mov dword [rsp + 24], 0
.pmap_absent_segment:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 96]
    jae .pmap_finalize_root
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rax, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + 40], rax
    mov rax, [rax + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rsp + 64], rax
    mov rdx, [rsp + 40]
    mov rdx, [rdx + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + 56], rdx
    ; Use the same segment index for the corresponding backing record.
    mov eax, [rsp + 24]
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rax, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + 48], rax
    mov rdx, [rax + ELF64_BACKING_SEGMENT.physical_base]
    mov [rsp + 72], rdx
    mov qword [rsp + 32], 0
.pmap_absent_page:
    mov rax, [rsp + 32]
    cmp rax, [rsp + 56]
    jae .pmap_absent_segment_next
    mov rsi, [rsp + 64]
    mov rdx, rax
    shl rdx, 12
    add rsi, rdx
    jc .pmap_unmap_error
    lea rdi, [rel elf64_process_map_paging_info]
    lea rdx, [rel direct_map_resolve_table]
    mov rcx, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    lea r8, [rel elf64_process_map_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .pmap_unmap_error
    mov rdi, [rsp + 72]
    mov rsi, [rsp + 32]
    shl rsi, 12
    add rdi, rsi
    mov esi, PAGE_OWNER_USER_IMAGE
    mov edx, PAGING_MAP_FLAG_USER
    mov rcx, r13
    call page_allocator_validate_mapping_owner_claim
    cmp eax, 1
    jne .pmap_owner
    inc qword [rsp + 32]
    jmp .pmap_absent_page
.pmap_absent_segment_next:
    inc dword [rsp + 24]
    jmp .pmap_absent_segment

.pmap_finalize_root:
    lea rdi, [rel elf64_process_map_finalize_context]
    mov rax, r14
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set], rax
    mov rax, [rsp + 8]
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical], rax
    lea rax, [rel elf64_process_map_space_info]
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info], rax
    lea rax, [rel elf64_process_map_space_context]
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context], rax
    lea rax, [rel page_allocator_process_root_release]
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page], rax
    mov [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_cookie], r13
    mov dword [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.flags], PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
    mov dword [rdi + PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved], 0
    lea rdi, [rel elf64_process_map_finalize_context]
    call paging_root_set_finalize_retired
    test eax, eax
    jnz .pmap_finalize
    cmp dword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    jne .pmap_finalize
    cmp qword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.root_physical], 0
    jne .pmap_finalize

    ; Finalizer must not have changed the active kernel CR3 root.
    mov eax, [r15 + PAGING_INFO.physical_address_bits]
    mov ecx, eax
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov rax, cr3
    and rax, rdx
    cmp rax, [r15 + PAGING_INFO.root_physical]
    jne .pmap_finalize

    ; The active kernel root must still have no translation for any ELF page.
    ; Only the private inactive process root ever held these user leaves.
    mov dword [rsp + 24], 0
.pmap_active_absent_segment:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 96]
    jae .pmap_refresh_access
    imul rdx, rax, ELF64_PAGE_SEGMENT_size
    lea rax, [rbx + ELF64_PAGE_PLAN.segments + rdx]
    mov [rsp + 40], rax
    mov rdx, [rax + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rsp + 64], rdx
    mov rax, [rsp + 40]
    mov rdx, [rax + ELF64_PAGE_SEGMENT.page_count]
    mov [rsp + 56], rdx
    mov qword [rsp + 32], 0
.pmap_active_absent_page:
    mov rax, [rsp + 32]
    cmp rax, [rsp + 56]
    jae .pmap_active_absent_segment_next
    mov rsi, [rsp + 64]
    mov rdx, rax
    shl rdx, 12
    add rsi, rdx
    jc .pmap_walk
    mov rdi, r15
    lea rdx, [rel direct_map_resolve_table]
    mov rcx, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    lea r8, [rel elf64_process_map_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .pmap_walk
    inc qword [rsp + 32]
    jmp .pmap_active_absent_page
.pmap_active_absent_segment_next:
    inc dword [rsp + 24]
    jmp .pmap_active_absent_segment

.pmap_keep_root:
    ; Add the supervisor direct map and boot-continuity identity ranges after
    ; the user leaves. All page-table allocations share the original LIFO log.
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x90
    lea rdi, [rel elf64_process_map_paging_info]
    lea rsi, [rel elf64_process_map_space_info]
    lea rdx, [rel elf64_process_map_space_context]
    lea rcx, [rel elf64_process_map_root_descriptor]
    lea r8, [rel elf64_process_map_table_alloc_context]
    call kernel_elf64_build_process_kernel_mappings
    test eax, eax
    jnz .pmap_kernel_map
    mov eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.mapping_count]
    test eax, eax
    jz .pmap_retain_error
    mov [rsp + 88], eax
    mov rax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.generation]
    test rax, rax
    jz .pmap_retain_error
    mov [rsp + 128], rax

    ; Validate the retained lifecycle tuple before rebasing the backing-access
    ; registry. The descriptor remains VALID|INACTIVE and the space remains
    ; unsealed, PCID 0, and TLB-flush-required.
    mov dword [rel kernel_elf64_process_map_diag_stage], 0x91
    cmp dword [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .pmap_retain_error
    lea rax, [rel elf64_process_map_paging_info]
    cmp [rel elf64_process_map_root_descriptor + PAGING_ROOT_DESCRIPTOR.paging_info], rax
    jne .pmap_retain_error
    mov rax, [rel elf64_process_map_paging_info + PAGING_INFO.root_physical]
    cmp rax, [rsp + 8]
    jne .pmap_retain_error
    mov rax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.root_physical]
    cmp rax, [rsp + 8]
    jne .pmap_retain_error
    cmp dword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .pmap_retain_error
    cmp dword [rel elf64_process_map_space_info + PAGING_SPACE_INFO.pcid], 0
    jne .pmap_retain_error
    mov eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [rsp + 88]
    jne .pmap_retain_error
    mov rax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.generation]
    cmp rax, [rsp + 128]
    jne .pmap_retain_error
    lea rax, [rel elf64_process_map_paging_info]
    cmp [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.target_paging_info], rax
    jne .pmap_retain_error
    cmp [rel elf64_process_map_space_context + PAGING_SPACE_CONTEXT.active_paging_info], r15
    jne .pmap_retain_error
    cmp qword [r14 + PAGING_ROOT_SET_INFO.generation], 0
    je .pmap_retain_error
    jmp .pmap_refresh_access

.pmap_refresh_access:
    ; Process-root/page-table allocation changes allocator generation. Rebuild
    ; PAGE_ACCESS_INFO and re-register only the retained ELF backing. Page
    ; table pages remain PAGE_OWNER_PAGE_TABLE-owned, not user-image aliases.
    mov rdi, [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_info]
    mov rsi, [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_ranges]
    mov edx, PAGE_ACCESS_MAX_MAPPINGS
    mov rcx, r13
    mov r8d, [r15 + PAGING_INFO.virtual_address_bits]
    call page_access_init
    cmp eax, 1
    jne .pmap_access

    mov dword [rsp + 24], 0
.pmap_refresh_segment:
    mov eax, [rsp + 24]
    cmp eax, [rsp + 96]
    jae .pmap_access_refreshed
    imul rdx, rax, ELF64_BACKING_SEGMENT_size
    lea rax, [rbp + ELF64_BACKING_PLAN.segments + rdx]
    mov [rsp + 48], rax
    mov rdx, [rax + ELF64_BACKING_SEGMENT.physical_base]
    mov [rsp + 72], rdx
    mov rdx, [rax + ELF64_BACKING_SEGMENT.page_count]
    mov [rsp + 56], rdx
    mov rdi, [rsp + 72]
    mov rsi, [rsp + 56]
    mov rdx, [r12 + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .pmap_access
    mov [rsp + 16], rax
    mov rdi, [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_info]
    mov rsi, r13
    mov rdx, [rsp + 16]
    mov rcx, [rsp + 72]
    mov r8, [rsp + 56]
    mov r9d, PAGE_OWNER_USER_IMAGE
    call page_access_register_verified
    cmp eax, 1
    jne .pmap_access
    inc dword [rsp + 24]
    jmp .pmap_refresh_segment

.pmap_access_refreshed:
    mov rax, [r13 + PAGE_ALLOCATOR_INFO.generation]
    mov rdx, [r12 + ELF64_PROCESS_MAP_CONTEXT.page_access_info]
    cmp rax, [rdx + PAGE_ACCESS_INFO.allocator_generation]
    jne .pmap_access
    mov eax, [rdx + PAGE_ACCESS_INFO.mapping_count]
    cmp eax, [rsp + 96]
    jne .pmap_access

    ; Publish retained process metadata only after image/stack mappings,
    ; guard-page state, allocator generation, and writable kernel aliases pass.
    test dword [r12 + ELF64_PROCESS_MAP_CONTEXT.flags], ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT
    jz .pmap_success
    mov rax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.root_physical]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical], rax
    mov rax, [r14 + PAGING_ROOT_SET_INFO.generation]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set_generation], rax
    mov rax, [rbx + ELF64_PAGE_PLAN.entry_point]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.entry_point], rax
    mov rax, [rel kernel_elf64_initial_stack_rsp]
    test rax, rax
    jz .pmap_access
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.initial_rsp], rax
    mov eax, [r12 + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index]
    imul rax, rax, ELF64_PAGE_SEGMENT_size
    lea rdx, [rbx + ELF64_PAGE_PLAN.segments + rax]
    mov rax, [rdx + ELF64_PAGE_SEGMENT.virtual_page_base]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.stack_base], rax
    mov rcx, [rdx + ELF64_PAGE_SEGMENT.page_count]
    shl rcx, 12
    add rax, rcx
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.stack_top], rax
    ; The published entry RSP must lie inside the verified stack extent.
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.initial_rsp]
    cmp rcx, rax
    jae .pmap_access
    cmp rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.stack_base]
    jb .pmap_access
    lea rax, [rel elf64_process_map_paging_info]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.paging_info], rax
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set], r14
    lea rax, [rel elf64_process_map_space_info]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info], rax
    lea rax, [rel elf64_process_map_space_context]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_context], rax
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical], 0
    je .pmap_retain_error
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_build_context], 0
    je .pmap_retain_error
    mfence
    mov dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_RETAINED_FLAGS
.pmap_success:
    xor eax, eax
    jmp .pmap_return
.pmap_input:
    mov eax, ELF64_PROCESS_MAP_STATUS_INPUT
    jmp .pmap_return
.pmap_plan:
    mov eax, [rel elf64_process_map_paging_info + PAGING_INFO.last_error]
    mov [rel kernel_elf64_process_map_diag_error], eax
    mov eax, ELF64_PROCESS_MAP_STATUS_PLAN
    jmp .pmap_return
.pmap_alloc_lock:
    mov eax, ELF64_PROCESS_MAP_STATUS_ALLOC
    jmp .pmap_restore_flags
.pmap_alloc_release_lock:
    call paging_global_lock_release
    mov eax, ELF64_PROCESS_MAP_STATUS_ALLOC
    jmp .pmap_restore_flags
.pmap_restore_flags:
    push qword [rsp + 0]
    popfq
    jmp .pmap_return
.pmap_alloc:
    mov eax, ELF64_PROCESS_MAP_STATUS_ALLOC
    jmp .pmap_return
.pmap_alias:
    mov eax, ELF64_PROCESS_MAP_STATUS_ALIAS
    jmp .pmap_return
.pmap_root:
    mov eax, ELF64_PROCESS_MAP_STATUS_ROOT
    jmp .pmap_return
.pmap_space:
    mov eax, ELF64_PROCESS_MAP_STATUS_SPACE
    jmp .pmap_return
.pmap_commit:
    mov eax, ELF64_PROCESS_MAP_STATUS_COMMIT
    jmp .pmap_return
.pmap_ledger:
    mov eax, ELF64_PROCESS_MAP_STATUS_LEDGER
    jmp .pmap_return
.pmap_walk:
    mov eax, ELF64_PROCESS_MAP_STATUS_WALK
    jmp .pmap_return
.pmap_unmap_error:
    mov eax, [rel elf64_process_map_space_info + PAGING_SPACE_INFO.last_error]
    mov [rel kernel_elf64_process_map_diag_space_error], eax
    mov eax, [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count]
    mov [rel kernel_elf64_process_map_diag_reclaimed], eax
    mov eax, [rel elf64_process_map_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.leaked_count]
    mov [rel kernel_elf64_process_map_diag_leaked], eax
    mov eax, [rel elf64_process_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    mov [rel kernel_elf64_process_map_diag_tables], eax
    mov eax, ELF64_PROCESS_MAP_STATUS_UNMAP
    jmp .pmap_return
.pmap_retain_error:
    mov eax, ELF64_PROCESS_MAP_STATUS_FINALIZE
    jmp .pmap_return
.pmap_finalize:
    mov eax, ELF64_PROCESS_MAP_STATUS_FINALIZE
    jmp .pmap_return
.pmap_owner:
    mov eax, ELF64_PROCESS_MAP_STATUS_OWNER
    jmp .pmap_return
.pmap_kernel_map:
    mov [rel kernel_elf64_process_map_diag_error], eax
    mov eax, ELF64_PROCESS_MAP_STATUS_KERNEL_MAP
    jmp .pmap_return
.pmap_access:
    mov eax, ELF64_PROCESS_MAP_STATUS_ACCESS
.pmap_return:
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.pmap_input_nostack:
    mov eax, ELF64_PROCESS_MAP_STATUS_INPUT
    ret

section .rodata
align 4096
kernel_elf64_dynamic_test_image:
    db 0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0
    times 7 db 0
    dw ELF64_ET_DYN
    dw ELF64_EM_X86_64
    dd ELF64_EV_CURRENT
    dq 0x200
    dq ELF64_EHDR_SIZE
    dq 0
    dd 0
    dw ELF64_EHDR_SIZE
    dw ELF64_PHDR_SIZE
    dw 3
    dw ELF64_EHDR_SIZE
    dw 0
    dw 0

    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_X)
    dq 0
    dq 0
    dq 0
    dq ELF64_DYNAMIC_TEST_IMAGE_SIZE
    dq ELF64_DYNAMIC_TEST_IMAGE_SIZE
    dq ELF64_PAGE_SIZE

    dd ELF64_PT_INTERP
    dd ELF64_PF_R
    dq 0x300
    dq 0x300
    dq 0
    dq (kernel_elf64_dynamic_test_interp_end - kernel_elf64_dynamic_test_interp)
    dq (kernel_elf64_dynamic_test_interp_end - kernel_elf64_dynamic_test_interp)
    dq 1

    dd ELF64_PT_DYNAMIC
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x400
    dq 0x400
    dq 0
    dq 16
    dq 16
    dq 8

    times (0x300 - ($ - kernel_elf64_dynamic_test_image)) db 0
kernel_elf64_dynamic_test_interp:
    db '/lib64/ld-linux-x86-64.so.2', 0
kernel_elf64_dynamic_test_interp_end:
    times (0x400 - ($ - kernel_elf64_dynamic_test_image)) db 0
    times 16 db 0
    times (ELF64_DYNAMIC_TEST_IMAGE_SIZE - ($ - kernel_elf64_dynamic_test_image)) db 0
kernel_elf64_dynamic_test_image_end:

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
    dw ELF64_BOOTSTRAP_SEGMENT_COUNT + 1     ; five PT_LOADs and one PT_TLS
    dw ELF64_EHDR_SIZE
    dw 0
    dw 0

    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_X)
    dq 0x1000
    dq 0x0000000000400000
    dq 0
    dq ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    dq ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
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

    ; M210: reserve a distinct four-page user stack extent. It is deliberately
    ; zero-fill, writable and non-executable; the preceding page is the guard.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_STACK_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M238: zero-fill heap reserve that brk grows into.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_HEAP_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M239: zero-fill reserve for anonymous mmap.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_MMAP_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M469: a zero-initialized TLS template inside the RW BSS segment, as
    ; static libc executables carry. The load plan must ignore it.
    dd ELF64_PT_TLS
    dd ELF64_PF_R
    dq 0x1000
    dq 0x0000000000401000
    dq 0
    dq 0
    dq 8
    dq 8

    times (0x1000 - ($ - kernel_elf64_test_image)) db 0
    ; M228 Linux x86-64 ABI: write(1, hello, 7) then exit(42), both via SYSCALL.
    ; mov eax,1; mov edi,1; mov esi,hello; mov edx,7; syscall
    ; cmp eax,7; jne ud2
    ; mov eax,39; syscall; cmp eax,1; jne ud2
    ; mov eax,60; mov edi,42; syscall; ud2
    ; The fixture traps if the write syscall returns the wrong byte count.
    db 0xB8
    dd ELF64_BOOTSTRAP_TEST_WRITE_SYSCALL
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_HELLO_VA
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_HELLO_LENGTH
    db 0x0F, 0x05
    ; cmp eax,7; je short +2; ud2
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    ; M231: mov eax,getpid; syscall; cmp eax,1; je short +2; ud2
    db 0xB8
    dd LINUX_SYS_GETPID
    db 0x0F, 0x05
    db 0x83, 0xF8, LINUX_INIT_PID, 0x74, 0x02, 0x0F, 0x0B
    ; M232: sub rsp,400; mov rdi,rsp; mov eax,uname; syscall;
    ; test eax,eax; je short +2; ud2; add rsp,400
    db 0x48, 0x81, 0xEC
    dd 400
    db 0x48, 0x89, 0xE7
    db 0xB8
    dd LINUX_SYS_UNAME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0xC4
    dd 400
    ; M233: mov rsi,rsp; mov edi,ARCH_SET_FS; mov eax,arch_prctl; syscall;
    ; test eax,eax; je +2; ud2; mov rax,fs:[0]; cmp rax,[rsp]; je +2; ud2
    db 0x48, 0x89, 0xE6
    db 0xBF
    dd LINUX_ARCH_SET_FS
    db 0xB8
    dd LINUX_SYS_ARCH_PRCTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x64, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00
    db 0x48, 0x3B, 0x04, 0x24, 0x74, 0x02, 0x0F, 0x0B
    ; M234: sub rsp,16; mov edi,CLOCK_MONOTONIC; mov rsi,rsp; mov eax,
    ; clock_gettime; syscall; test eax,eax; je +2; ud2;
    ; cmp qword [rsp+8],1e9; jb +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0xBF
    dd LINUX_CLOCK_MONOTONIC
    db 0x48, 0x89, 0xE6
    db 0xB8
    dd LINUX_SYS_CLOCK_GETTIME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0x7C, 0x24, 0x08
    dd LINUX_NSEC_PER_SEC
    db 0x72, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M235: sub rsp,16; xor edi,edi (CLOCK_REALTIME); mov rsi,rsp;
    ; mov eax,clock_gettime; syscall; test eax,eax; je +2; ud2;
    ; cmp qword [rsp],FIXTURE_MIN_EPOCH_SECONDS; ja +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x31, 0xFF
    db 0x48, 0x89, 0xE6
    db 0xB8
    dd LINUX_SYS_CLOCK_GETTIME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0x3C, 0x24
    dd FIXTURE_MIN_EPOCH_SECONDS
    db 0x77, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M236: mov rdi,rsp; mov eax,set_tid_address; syscall; cmp eax,1; je +2; ud2
    db 0x48, 0x89, 0xE7
    db 0xB8
    dd LINUX_SYS_SET_TID_ADDRESS
    db 0x0F, 0x05
    db 0x83, 0xF8, LINUX_INIT_PID, 0x74, 0x02, 0x0F, 0x0B
    ; M237: sub rsp,16; mov rdi,rsp; mov esi,16; xor edx,edx; mov eax,
    ; getrandom; syscall; cmp eax,16; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0x89, 0xE7
    db 0xBE
    dd FIXTURE_RANDOM_BYTES
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_GETRANDOM
    db 0x0F, 0x05
    db 0x83, 0xF8, FIXTURE_RANDOM_BYTES, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M238: xor edi,edi; mov eax,brk; syscall; lea rdi,[rax+4096];
    ; mov rbx,rdi; mov eax,brk; syscall; cmp rax,rbx; je +2; ud2;
    ; mov byte [rbx-1],0x5A
    db 0x31, 0xFF
    db 0xB8
    dd LINUX_SYS_BRK
    db 0x0F, 0x05
    db 0x48, 0x8D, 0xB8
    dd ELF64_PAGE_SIZE
    db 0x48, 0x89, 0xFB
    db 0xB8
    dd LINUX_SYS_BRK
    db 0x0F, 0x05
    db 0x48, 0x39, 0xD8, 0x74, 0x02, 0x0F, 0x0B
    db 0xC6, 0x43, 0xFF, 0x5A
    ; M239: mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS,
    ; -1, 0), then store into the returned page (a bad result faults).
    db 0x31, 0xFF
    db 0xBE
    dd ELF64_PAGE_SIZE
    db 0xBA
    dd LINUX_PROT_RW_MASK
    db 0x41, 0xBA
    dd (LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS)
    db 0x49, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF
    db 0x45, 0x31, 0xC9
    db 0xB8
    dd LINUX_SYS_MMAP
    db 0x0F, 0x05
    db 0xC6, 0x00, 0x5A
    ; M240: writev(1, {hello, 0}, 1) must return 0: sub rsp,16;
    ; mov qword [rsp],hello; mov qword [rsp+8],0; mov edi,1; mov rsi,rsp;
    ; mov edx,1; mov eax,writev; syscall; test eax,eax; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0xC7, 0x04, 0x24
    dd ELF64_BOOTSTRAP_TEST_HELLO_VA
    db 0x48, 0xC7, 0x44, 0x24, 0x08
    dd 0
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0x48, 0x89, 0xE6
    db 0xBA
    dd 1
    db 0xB8
    dd LINUX_SYS_WRITEV
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M241: rt_sigprocmask(SIG_BLOCK, NULL, &old, 8) must return 0:
    ; sub rsp,16; xor edi,edi; xor esi,esi; mov rdx,rsp; mov r10d,8;
    ; mov eax,rt_sigprocmask; syscall; test eax,eax; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x31, 0xFF
    db 0x31, 0xF6
    db 0x48, 0x89, 0xE2
    db 0x41, 0xBA
    dd LINUX_SIGSET_SIZE
    db 0xB8
    dd LINUX_SYS_RT_SIGPROCMASK
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M242: nanosleep({0, 1 ms}, NULL) must return 0: sub rsp,16;
    ; mov qword [rsp],0; mov qword [rsp+8],1000000; mov rdi,rsp;
    ; xor esi,esi; mov eax,nanosleep; syscall; test eax,eax; je +2; ud2;
    ; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0xC7, 0x04, 0x24
    dd 0
    db 0x48, 0xC7, 0x44, 0x24, 0x08
    dd FIXTURE_SLEEP_NSEC
    db 0x48, 0x89, 0xE7
    db 0x31, 0xF6
    db 0xB8
    dd LINUX_SYS_NANOSLEEP
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M388: open the ext4 root directory, then resolve hello.txt relative
    ; to that directory fd. Closing the base fd must not invalidate the file.
    db 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 ; sub rsp,256 for stat/statx
    db 0xC6, 0x44, 0x24, 0x40, 0x2F       ; "/" on the stack
    db 0xC6, 0x44, 0x24, 0x41, 0x00
    db 0x48, 0x8D, 0x7C, 0x24, 0x40
    db 0xBE
    dd (LINUX_O_DIRECTORY | LINUX_O_NONBLOCK)
    db 0xB8
    dd LINUX_SYS_OPEN
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x03, 0x74, 0x02, 0x0F, 0x0B ; root fd must be 3
    db 0x41, 0x89, 0xC5                   ; save root fd in r13d
    ; F_GETFL must retain O_LARGEFILE, O_DIRECTORY, and O_NONBLOCK.
    db 0x44, 0x89, 0xEF
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_DIRECTORY | LINUX_O_NONBLOCK)
    db 0x74, 0x02, 0x0F, 0x0B
    ; Duplicate the directory descriptor: status flags belong to the shared
    ; open description, so changing the duplicate must affect the original.
    db 0x44, 0x89, 0xEF
    db 0xB8
    dd LINUX_SYS_DUP
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B ; duplicate fd must be 4
    db 0x41, 0x89, 0xC6                   ; save duplicate fd in r14d
    ; F_SETFL through the duplicate clears O_NONBLOCK without clearing
    ; O_DIRECTORY/O_LARGEFILE on the shared open description.
    db 0x44, 0x89, 0xF7
    db 0xBE
    dd LINUX_F_SETFL
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; The update is visible to a subsequent F_GETFL.
    db 0x44, 0x89, 0xEF
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_DIRECTORY)
    db 0x74, 0x02, 0x0F, 0x0B
    ; Close the duplicate before openat("./") reuses fd 4.
    db 0x44, 0x89, 0xF7
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; The root directory descriptor reports inode 2 and S_IFDIR through fstat.
    db 0x44, 0x89, 0xEF                   ; fd = r13d
    db 0x48, 0x89, 0xE6                   ; stat buffer = rsp
    db 0xB8
    dd LINUX_SYS_FSTAT
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x08, 0x02 ; st_ino == 2
    db 0x74, 0x02, 0x0F, 0x0B
    ; Preserve st_nlink across statx. The pinned Debian fixture has 18
    ; links; small QEMU fixtures have 3 or 5. Accept the valid range.
    mov r14, [rsp + 0x10]
    cmp r14, 3
    jb .root_links_bad
    cmp r14, 18
    jbe .root_links_ok
.root_links_bad:
    ud2
.root_links_ok:
    db 0x8B, 0x44, 0x24, 0x18             ; st_mode
    db 0x25, 0x00, 0xF0, 0x00, 0x00     ; S_IFMT
    db 0x3D, 0x00, 0x40, 0x00, 0x00     ; S_IFDIR
    db 0x74, 0x02, 0x0F, 0x0B
    ; statx(AT_EMPTY_PATH) must report the root directory inode and type.
    db 0xC7, 0x44, 0x24, 0x40
    dd 0
    db 0x44, 0x89, 0xEF                   ; dirfd = r13d
    db 0x48, 0x8D, 0x74, 0x24, 0x40     ; empty pathname
    db 0xBA
    dd LINUX_AT_EMPTY_PATH
    db 0x41, 0xBA
    dd LINUX_STATX_BASIC_STATS
    db 0x49, 0x89, 0xE0                   ; statx buffer = rsp
    db 0xB8
    dd LINUX_SYS_STATX
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x20, 0x02 ; stx_ino == 2
    db 0x74, 0x02, 0x0F, 0x0B
    cmp [rsp + 0x10], r14d                ; stx_nlink == st_nlink
    je .statx_links_ok
    ud2
.statx_links_ok:
    db 0x0F, 0xB7, 0x44, 0x24, 0x1C     ; stx_mode
    db 0x25, 0x00, 0xF0, 0x00, 0x00
    db 0x3D, 0x00, 0x40, 0x00, 0x00     ; S_IFDIR
    db 0x74, 0x02, 0x0F, 0x0B
    ; M397: path syscalls resolve below the root. Every image has lost+found.
    ; Keep stx_size for the directory walk below.
    mov rax, [rsp + 0x28]
    mov [rsp + 0xF8], rax
    mov rax, 'lost+fou'
    mov [rsp + 0xA0], rax
    mov dword [rsp + 0xA8], 'nd'          ; "nd" and NUL padding
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .nested_bad
    mov eax, [rsp + 0x18]                 ; st_mode
    and eax, 0xF000
    cmp eax, 0x4000                       ; S_IFDIR
    jne .nested_bad
    cmp qword [rsp + 0x08], 2             ; a real child, not the root
    jbe .nested_bad
    mov dword [rsp + 0xAA], '/..'         ; "lost+found/.." NUL
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_LSTAT
    syscall
    test eax, eax
    jnz .nested_bad
    cmp qword [rsp + 0x08], 2
    jne .nested_bad
    mov rax, 'hello.tx'
    mov [rsp + 0xA0], rax
    mov dword [rsp + 0xA8], 't/'          ; "hello.txt/" NUL
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    cmp eax, -LINUX_ENOTDIR
    je .nested_ok
.nested_bad:
    ud2
.nested_ok:
    mov rax, [rsp + 0xF8]
    mov [rsp + 0x28], rax
    ; M388: exercise getdents64 from CPL3 on the cached root directory.
    db 0x4C, 0x89, 0xEF                   ; mov rdi,r13
    db 0x48, 0x8D, 0x74, 0x24, 0x60     ; lea rsi,[rsp+0x60] (disp8 0x80 would be -128)
    db 0xBA
    dd 24
    db 0xB8
    dd LINUX_SYS_GETDENTS64
    db 0x0F, 0x05
    db 0x83, 0xF8, 24, 0x74, 0x02, 0x0F, 0x0B ; exactly one 24-byte record
    cmp qword [rsp + 0x60], 2             ; d_ino
    jne .bad_root_entry
    cmp qword [rsp + 0x68], 12            ; d_off
    jne .bad_root_entry
    cmp byte [rsp + 0x72], 4              ; DT_DIR
    jne .bad_root_entry
    cmp dword [rsp + 0x73], '.'           ; NUL-terminated and padded
    je .root_entry_ok
.bad_root_entry:
    ud2
.root_entry_ok:
    jmp near .verify_directory
.verified_directory:
    ; openat(rootfd, "./", O_DIRECTORY) normalizes to the root directory.
    db 0xC7, 0x44, 0x24, 0x40
    dd 0x002F2E
    db 0x44, 0x89, 0xEF
    db 0x48, 0x8D, 0x74, 0x24, 0x40
    db 0xBA
    dd LINUX_O_DIRECTORY
    db 0xB8
    dd LINUX_SYS_OPENAT
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B
    db 0x89, 0xC7
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0xC7, 0x44, 0x24, 0x40
    dd 0x65682F2E                         ; "./he"
    db 0xC7, 0x44, 0x24, 0x44
    dd 0x2E6F6C6C                         ; "llo."
    db 0xC7, 0x44, 0x24, 0x48
    dd 0x00747874                         ; "txt" plus NUL
    db 0x44, 0x89, 0xEF                   ; dirfd = r13d
    db 0x48, 0x8D, 0x74, 0x24, 0x40     ; pathname = rsp+64
    db 0xBA
    dd LINUX_O_NONBLOCK
    db 0xB8
    dd LINUX_SYS_OPENAT
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B ; file fd must be 4
    db 0x41, 0x89, 0xC4                   ; save file fd in r12d
    ; Regular-file F_GETFL reports O_LARGEFILE and the requested O_NONBLOCK.
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_NONBLOCK)
    db 0x74, 0x02, 0x0F, 0x0B
    ; F_SETFL clears O_NONBLOCK on the regular-file open description.
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_SETFL
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd LINUX_O_LARGEFILE
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xEF                   ; close root directory fd
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05, 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; M387: verify the cached ext4 inode metadata from CPL3.
    db 0x44, 0x89, 0xE7                   ; fd = r12d
    db 0x48, 0x89, 0xE6                   ; stat buffer = rsp
    db 0xB8
    dd LINUX_SYS_FSTAT
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; st_ino != 0; st_nlink == 1.
    db 0x48, 0x83, 0x7C, 0x24, 0x08, 0x00
    db 0x75, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x10, 0x01
    db 0x74, 0x02, 0x0F, 0x0B
    ; st_mode == S_IFREG | 0644.
    db 0x81, 0x7C, 0x24, 0x18
    dd 0x81A4
    db 0x74, 0x02, 0x0F, 0x0B
    ; Root-owned regular file.
    db 0x83, 0x7C, 0x24, 0x1C, 0x00
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x83, 0x7C, 0x24, 0x20, 0x00
    db 0x74, 0x02, 0x0F, 0x0B
    ; st_size == 49; st_blksize == 4096; st_blocks == 8 sectors.
    db 0x48, 0x83, 0x7C, 0x24, 0x30, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x81, 0x7C, 0x24, 0x38
    dd 4096
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x40, 0x08
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7                   ; fd
    db 0x48, 0x89, 0xE6                   ; buffer = rsp
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0x31, 0xC0, 0x0F, 0x05
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x89, 0xE7                   ; compare source = stack buffer
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_VA
    db 0xB9
    dd ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0xFC                               ; cld
    db 0xF3, 0xA6, 0x74, 0x02, 0x0F, 0x0B ; reject any byte mismatch
    ; M386: lseek(fd, 0, SEEK_SET) resets the shared open-file offset.
    db 0x44, 0x89, 0xE7
    db 0x31, 0xF6
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_LSEEK
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B ; returned offset must be zero
    ; Read five bytes again and compare the start of the ext4 file.
    db 0x44, 0x89, 0xE7
    db 0x48, 0x89, 0xE6
    db 0xBA
    dd 5
    db 0x31, 0xC0, 0x0F, 0x05
    db 0x83, 0xF8, 5, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x89, 0xE7
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_VA
    db 0xB9
    dd 5
    db 0xFC
    db 0xF3, 0xA6, 0x74, 0x02, 0x0F, 0x0B
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_MARKER_VA
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH
    db 0xB8
    dd LINUX_SYS_WRITE
    db 0x0F, 0x05
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7                   ; close(fd)
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05, 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0xC4, 0x00, 0x01, 0x00, 0x00 ; add rsp,256
    db 0xB8
    dd ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_EXIT_CODE
    db 0x0F, 0x05
%if ($ - kernel_elf64_test_image - 0x1000) != (ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP - ELF64_BOOTSTRAP_TEST_ENTRY_VA)
    %error "CPL3 exit return RIP differs from the bootstrap ABI"
%endif
    db 0x0F, 0x0B
    ; Walk all remaining entries via a duplicate. Check its initial cookie,
    ; each returned d_off, and the original descriptor at EOF against statx.
.verify_directory:
    mov rax, [rsp + 0x28]                  ; saved stx_size
    push rbx
    push r12
    push r14
    push r15
    sub rsp, 512
    mov r12, rax
    mov edi, r13d
    mov eax, LINUX_SYS_DUP
    syscall
    cmp eax, 4
    jne .bad_directory
    mov r14d, eax
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, 12
    jne .bad_directory
    mov r15, rax
    xor ebx, ebx
.directory_batch:
    mov edi, r14d
    mov rsi, rsp
    mov edx, 512
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp rax, 512
    ja .bad_directory
    test eax, eax
    jz .directory_eof
    mov r8, rsp
    lea r9, [rsp + rax]
.directory_record:
    lea rax, [r8 + 24]
    cmp rax, r9
    ja .bad_directory
    movzx edx, word [r8 + 16]
    cmp edx, 24
    jb .bad_directory
    test edx, 7
    jnz .bad_directory
    lea rax, [r8 + rdx]
    cmp rax, r9
    ja .bad_directory
    cmp [r8 + 8], r15
    jbe .bad_directory
    mov r15, [r8 + 8]
    cmp r15, r12
    ja .bad_directory
    cmp edx, 32
    jne .directory_next
    mov rcx, 'hello.tx'
    cmp [r8 + 19], rcx
    jne .directory_next
    cmp word [r8 + 27], 't'
    jne .directory_next
    inc ebx
.directory_next:
    mov r8, rax
    cmp r8, r9
    jb .directory_record
    jmp .directory_batch
.directory_eof:
    cmp ebx, 1
    jne .bad_directory
    cmp r15, r12
    jne .bad_directory
    mov edi, r13d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, r12
    jne .bad_directory
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_directory
    add rsp, 512
    pop r15
    pop r14
    pop r12
    pop rbx
    jmp .verify_nested_dirfd
.bad_directory:
    ud2

    ; M398: the QEMU ext4 test adds a subdirectory to lost+found. Use its
    ; link count (not the result of looking up the tested path) to decide
    ; whether the nested payload must exist. Normal images have two links.
    ; This helper lies after the exit instruction so its fixed RIP is intact.
.verify_nested:
    lea rdi, [rel .nested_dir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    cmp qword [rsp + 0x10], 2
    je .verified_directory
    mov edi, r13d
    lea rsi, [rel .nested_link_path]
    xor edx, edx
    mov eax, LINUX_SYS_OPENAT
    syscall
    test eax, eax
    js .bad_nested_file
    mov r14d, eax
    mov edi, r14d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    mov r12, [rsp + 0x30]
    ; NULL pathname + AT_EMPTY_PATH must write the descriptor's actual stat.
    mov edi, r14d
    xor esi, esi
    mov rdx, rsp
    mov qword [rsp + 0x30], -1
    mov r10d, LINUX_AT_EMPTY_PATH
    mov eax, LINUX_SYS_NEWFSTATAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    cmp [rsp + 0x30], r12
    jne .bad_nested_file
    ; Both fixtures: EOF seek must match size and read returns zero.
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_END
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, r12
    jne .bad_nested_file
    mov edi, r14d
    mov rsi, rsp
    mov edx, 8
    xor eax, eax
    syscall
    test rax, rax
    jne .bad_nested_file
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_nested_file
    jmp .verified_directory
.bad_nested_file:
    ud2
.nested_dir_path:
    db 'lost+found', 0
.nested_link_path:
    db 'lost+found/nested/link', 0
    ; M430: append beyond a hole, sync and truncate to zero.
.verify_mapped_writeback:
    lea rdi, [rel .nested_link_path]
    mov esi, LINUX_O_RDWR
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, -LINUX_ENOENT
    je .sync_snapshot_write
    test eax, eax
    js .bad_snapshot_write
    mov r12d, eax
    mov edi, eax
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .mapped_append
    times (ELF64_BOOTSTRAP_TEST_HELLO_VA - ELF64_BOOTSTRAP_TEST_ENTRY_VA - ($ - kernel_elf64_test_image - 0x1000)) db 0
    db 'hello', 13, 10, 0
    db '/hello.txt', 0
    db 'Overwritten in place by the Project Assembly OS.', 10
    db 'Project Assembly: CPL3 ext4 open/read verified /hello.txt', 13, 10
    ; M399: exercise a real non-root dirfd on every boot fixture.
.verify_nested_dirfd:
    lea rdi, [rel .nested_dir_path]
    mov esi, LINUX_O_DIRECTORY
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 4
    jne .bad_dirfd
    mov r14d, eax
    mov edi, eax
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov r12, [rsp + 8]
    cmp r12, 2
    jbe .bad_dirfd
    mov edi, r14d
    mov rsi, rsp
    mov edx, 24
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp eax, 24
    jne .bad_dirfd
    cmp [rsp], r12
    jne .bad_dirfd
    cmp byte [rsp + 18], 4
    jne .bad_dirfd
    cmp word [rsp + 19], '.'
    jne .bad_dirfd
    mov edi, r14d
    lea rsi, [rel .parent_path]
    mov edx, LINUX_O_DIRECTORY
    mov eax, LINUX_SYS_OPENAT
    syscall
    cmp eax, 5
    jne .bad_dirfd
    mov r12d, eax
    mov edi, eax
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_dirfd
    cmp qword [rsp + 8], 2
    jne .bad_dirfd
    mov edi, r12d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov edi, r14d
    mov eax, LINUX_SYS_FCHDIR
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_dirfd
    jmp .verify_cwd
.bad_dirfd:
    ud2
.parent_path:
    db '..', 0
    ; M400: fchdir persists after close, getcwd is canonical, and
    ; a relative chdir returns to root before the existing nested probe.
.verify_cwd:
    mov rdi, rsp
    mov esi, 11
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp rax, -LINUX_ERANGE
    jne .bad_cwd
    mov rdi, rsp
    mov esi, 12
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 12
    jne .bad_cwd
    mov rdi, rsp
    lea rsi, [rel .cwd_expected]
    mov ecx, 12
    cld
    repe cmpsb
    jne .bad_cwd
    mov edi, LINUX_AT_FDCWD
    xor esi, esi
    mov rdx, rsp
    mov r10d, LINUX_AT_EMPTY_PATH
    mov eax, LINUX_SYS_NEWFSTATAT
    syscall
    test eax, eax
    jnz .bad_cwd
    cmp qword [rsp + 8], 2
    jbe .bad_cwd
    lea rdi, [rel .parent_path]
    mov eax, LINUX_SYS_CHDIR
    syscall
    test eax, eax
    jnz .bad_cwd
    mov rdi, rsp
    mov esi, 2
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 2
    jne .bad_cwd
    cmp word [rsp], '/'
    jne .bad_cwd
    jmp .verify_snapshot_write
.bad_cwd:
    ud2
.cwd_expected:
    db '/lost+found', 0
    ; M401: modify one byte of hello.txt, observe it through an
    ; independent open, synchronize it, then restore and synchronize it.
.verify_snapshot_write:
    lea rdi, [rel .write_path]
    mov esi, LINUX_O_RDWR
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    mov r14d, eax
    lea rdi, [rel .write_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 5
    jne .bad_snapshot_write
    mov r15d, eax
    mov edi, r14d
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov eax, LINUX_SYS_WRITE
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 1
    xor eax, eax
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'X'
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_FDATASYNC
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    mov edi, r14d
    lea rsi, [rel .write_original]
    mov edx, 1
    xor r10d, r10d
    mov eax, LINUX_SYS_PWRITE64
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 1
    xor r10d, r10d
    mov eax, LINUX_SYS_PREAD64
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'O'
    jne .bad_snapshot_write
    jmp .verify_mapped_writeback
.sync_snapshot_write:
    mov edi, r14d
    mov eax, LINUX_SYS_FSYNC
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    jmp .verify_resize
.close_snapshot_write:
    mov edi, r15d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_create
.bad_snapshot_write:
    ud2
.write_path:
    db '/hello.txt', 0
.write_byte:
    db 'X'
.write_original:
    db 'O'
.mapped_append:
    mov r10d, 20478
    cmp dword [rsp + 48], 339 * 4096
    jb .mapped_append_data
    mov r10d, [rsp + 48]
    add r10d, 4094
.mapped_append_data:
    mov edi, r12d
    lea rsi, [rel .allocated_bytes]
    push byte 4
    pop rdx
    push byte LINUX_SYS_PWRITE64
    pop rax
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    ; Global sync persists the two-block append before the tail release.
    mov edi, r12d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    ; Three-child fixture removes all leaves in one sync; retain the
    ; earlier two-child fixture's sequential shrink coverage.
    mov edi, r12d
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp dword [rsp + 48], 339 * 4096
    jae .close_mapped_writeback
    xor esi, esi
    cmp byte [rsp + 0x40], 40
    je .truncate_mapped
    cmp byte [rsp + 0x40], 64
    je .truncate_mapped
    mov si, 4097
    cmp byte [rsp + 0x40], 48
    je .truncate_mapped
    inc esi
.truncate_mapped:
    mov edi, r12d
    push byte LINUX_SYS_FTRUNCATE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r12d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp esi, 4097
    jb .close_mapped_writeback
    mov si, 4096
    ja .truncate_mapped
    xor esi, esi
    jmp .truncate_mapped
.close_mapped_writeback:
    mov edi, r12d
    push byte LINUX_SYS_CLOSE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_resize
.allocated_bytes:
    db 'XY12'
    ; M402: write beyond the original block reservation, verify a zero
    ; gap through another descriptor, then restore the original size.
.verify_resize:
    mov edi, r14d
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov r10d, 4097
    push byte LINUX_SYS_PWRITE64
    pop rax
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 4
    mov r10d, 4094
    push byte LINUX_SYS_PREAD64
    pop rax
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    cmp dword [rsp], 0x58000000
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp qword [rsp + 48], 4098
    jne .bad_snapshot_write
    mov edi, r14d
    mov esi, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    push byte LINUX_SYS_FTRUNCATE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r15d
    xor esi, esi
    mov edx, LINUX_SEEK_END
    push byte LINUX_SYS_LSEEK
    pop rax
    syscall
    cmp eax, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    jne .bad_snapshot_write
    ; The final size matches the original disk inode: the transient
    ; unsynchronized growth needs neither allocation nor block release.
    mov edi, r14d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    jmp .close_snapshot_write
    ; M403: create, write, close, reopen, check exclusive creation and read-back.
.verify_create:
    lea rdi, [rel .create_path]
    mov esi, 0o666
    mov eax, LINUX_SYS_CREAT
    syscall
    test eax, eax
    js .bad_snapshot_write
    mov r14d, eax
    mov edi, eax
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov eax, LINUX_SYS_WRITE
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    lea rdi, [rel .create_path]
    mov esi, LINUX_O_CREAT | LINUX_O_EXCL
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp rax, -LINUX_EEXIST
    jne .bad_snapshot_write
    lea rdi, [rel .create_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    test eax, eax
    js .bad_snapshot_write
    mov r14d, eax
    ; M405: unlink the name while this read descriptor pins the inode.
    lea rdi, [rel .create_path]
    mov eax, LINUX_SYS_UNLINK
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    lea rdi, [rel .create_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp rax, -LINUX_ENOENT
    jne .bad_snapshot_write
    mov edi, r14d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp qword [rsp + 16], 0
    jne .bad_snapshot_write
    mov edi, r14d
    mov rsi, rsp
    mov edx, 1
    mov eax, LINUX_SYS_READ
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'X'
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_directory_growth
.create_path:
    db '/lost+found/m403', 0
    ; M404: on the standard one-block root, create enough long names to
    ; force relocation. Other fixture layouts keep their original probe.
.verify_directory_growth:
    sub rsp, 288
    mov edi, r13d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 48], 4096
    jne .growth_done
    mov rdi, rsp
    mov al, 'g'
    mov ecx, 255
    cld
    rep stosb
    mov byte [rsp + 255], 0
    xor r12d, r12d
.growth_create:
    mov eax, r12d
    add al, 'A'
    mov [rsp], al
    mov edi, r13d
    mov rsi, rsp
    mov edx, LINUX_O_CREAT | LINUX_O_EXCL | 1
    mov r10d, 0o600
    mov eax, LINUX_SYS_OPENAT
    syscall
    test eax, eax
    js .bad_growth
    mov edi, eax
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_growth
    inc r12d
    cmp r12d, 16
    jb .growth_create
    mov edi, r13d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 48], 8192
    jne .bad_growth
    ; The original root descriptor was at EOF. Its cookie is unchanged
    ; and now names the appended block, which must be enumerable.
    mov edi, r13d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, 4096
    jne .bad_growth
    mov edi, r13d
    mov rsi, rsp
    mov edx, 288
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp eax, 280
    jne .bad_growth
    cmp word [rsp + 16], 280
    jne .bad_growth
    ; Verify canonical child dirent rebasing through getcwd.
    lea rdi, [rel .cwd_expected]
    mov eax, LINUX_SYS_CHDIR
    syscall
    test eax, eax
    jnz .bad_growth
    mov rdi, rsp
    mov esi, 12
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 12
    jne .bad_growth
    mov rdi, rsp
    lea rsi, [rel .cwd_expected]
    mov ecx, 12
    cld
    repe cmpsb
    jne .bad_growth
    mov edi, r13d
    mov eax, LINUX_SYS_FCHDIR
    syscall
    test eax, eax
    jnz .bad_growth
.growth_done:
    ; M406: create a root child so lost+found's link count still identifies
    ; the separate nested-payload test fixture.
    lea rdi, [rel .mkdir_path]
    mov esi, 0o755
    mov eax, LINUX_SYS_MKDIR
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov esi, 0o755
    mov eax, LINUX_SYS_MKDIR
    syscall
    cmp rax, -LINUX_EEXIST
    jne .bad_growth
    lea rdi, [rel .mkdir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 16], 2
    jne .bad_growth
    mov eax, [rsp + 24]
    and eax, 0o170000
    cmp eax, 0o040000
    jne .bad_growth
    ; M407: detach the empty test directory and verify path disappearance.
    lea rdi, [rel .mkdir_path]
    mov eax, LINUX_SYS_RMDIR
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    cmp rax, -LINUX_ENOENT
    jne .bad_growth
    ; M409: 600 cycles of 8 KiB growth exceed the 4 MiB arena without
    ; reuse of detached backing. Also exceeds M408's node-table limit.
    mov r12d, 600
.reuse_loop:
    lea rdi, [rel .mkdir_path]
    mov esi, 0o600
    mov eax, LINUX_SYS_CREAT
    syscall
    test eax, eax
    js .bad_growth
    mov r14d, eax
    mov edi, eax
    mov esi, 8192
    mov eax, LINUX_SYS_FTRUNCATE
    syscall
    test eax, eax
    jnz .bad_growth
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov eax, LINUX_SYS_UNLINK
    syscall
    test eax, eax
    jnz .bad_growth
    dec r12d
    jnz .reuse_loop
    add rsp, 288
    jmp .verify_nested
.bad_growth:
    ud2
.mkdir_path:
    db '/m406', 0
    times (ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE - ($ - kernel_elf64_test_image - 0x1000)) db 0
kernel_elf64_test_image_end:

section .bss nobits alloc noexec write align=16
alignb 16
kernel_elf64_process_state:
    resb ELF64_PROCESS_STATE_size
alignb 16
kernel_elf64_dynamic_test_plan:
    resb ELF64_LOAD_PLAN_size
alignb 16
kernel_elf64_dynamic_test_page_plan:
    resb ELF64_PAGE_PLAN_size
alignb 16
kernel_elf64_dynamic_test_interpreter_plan:
    resb ELF64_LOAD_PLAN_size
alignb 16
kernel_elf64_dynamic_test_interpreter_page_plan:
    resb ELF64_PAGE_PLAN_size
alignb 16
kernel_elf64_dynamic_test_combined_page_plan:
    resb ELF64_PAGE_PLAN_size
alignb 8
kernel_elf64_initial_stack_rsp:
    resq 1
kernel_elf64_initial_stack_argv0:
    resq 1
kernel_elf64_initial_stack_diag_stage:
    resd 1
alignb 8
alignb 16
elf64_process_map_paging_info:
    resb PAGING_INFO_size
alignb 16
elf64_process_map_root_descriptor:
    resb PAGING_ROOT_DESCRIPTOR_size
alignb 16
elf64_process_map_space_info:
    resb PAGING_SPACE_INFO_size
alignb 16
elf64_process_map_space_context:
    resb PAGING_SPACE_CONTEXT_size
alignb 16
elf64_process_map_mappings:
    resb PAGING_SPACE_MAX_MAPPINGS * PAGING_SPACE_MAPPING_size
alignb 16
elf64_process_map_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
elf64_process_map_plan:
    resb PAGING_EDIT_PLAN_size
alignb 16
elf64_process_map_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
elf64_process_map_table_alloc_context:
    resb PAGING_TABLE_ALLOC_CONTEXT_size
alignb 16
elf64_process_map_table_cookie:
    resb PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE_size
alignb 16
elf64_process_map_table_pages:
    resq PAGE_ALLOCATOR_MAPPING_MAX_TABLES
alignb 16
elf64_process_map_request:
    resb PAGING_SPACE_MAP_REQUEST_size
alignb 16
elf64_process_map_unmap_context:
    resb PAGING_SPACE_UNMAP_CONTEXT_size
alignb 16
elf64_process_map_finalize_context:
    resb PAGING_ROOT_SET_FINALIZE_CONTEXT_size
alignb 16
kernel_elf64_process_map_context:
    resb ELF64_PROCESS_MAP_CONTEXT_size
alignb 16
kernel_elf64_process_map_diag_stage:
    resd 1
kernel_elf64_process_map_diag_segment:
    resd 1
kernel_elf64_process_map_diag_page:
    resd 1
kernel_elf64_process_map_diag_error:
    resd 1
kernel_elf64_process_map_diag_space_error:
    resd 1
kernel_elf64_process_map_diag_reclaimed:
    resd 1
kernel_elf64_process_map_diag_leaked:
    resd 1
kernel_elf64_process_map_diag_tables:
    resd 1
alignb 8
kernel_elf64_process_map_diag_va:
    resq 1
kernel_elf64_process_map_diag_pa:
    resq 1
alignb 16
elf64_process_map_walk_result:
    resb PAGING_RESULT_size

section .bss
alignb 16
kernel_elf64_dynamic_test_path_buffer:
    resb ELF64_MAX_INTERPRETER_BYTES
