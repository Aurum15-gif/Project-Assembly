; Project Assembly - validate and publish one AP trampoline mailbox.
; This helper never allocates low memory, copies the image, sends INIT/SIPI,
; installs an IPI handler, or admits an AP. Its caller owns those later stages.

BITS 64
DEFAULT REL

%include "include/apic_info.inc"
%include "include/madt_info.inc"
%include "include/ap_trampoline.inc"
%include "include/paging_smp.inc"

EXTERN paging_global_lock_is_owned
EXTERN ap_startup_mailbox_state_first
EXTERN ap_startup_mailbox_state_second

SECTION .text
GLOBAL ap_trampoline_prepare

; RDI = AP_TRAMPOLINE_REQUEST *, returns AP_TRAMPOLINE_STATUS_* in EAX.
; validate_root(request*) -> EAX=1 only if request.root_physical has a valid
; 32-bit CR3 representation and identity maps the trampoline page, while the
; target entry, stack and CPU-local record are mapped with the required policy.
; The caller must hold the owner-verified global paging mutation lock with IF=0;
; this serializes the single mailbox and the SIPI command template.
ap_trampoline_prepare:
    test rdi, rdi
    jz .invalid_nostack
    test rdi, 15
    jnz .invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                       ; SysV call-site alignment
    mov r12, rdi                     ; request

    ; A single shared mailbox is prepared only under the owner-verified global
    ; mutation lock. This also requires IF=0 and prevents competing BSP callers.
    call paging_global_lock_is_owned
    test eax, eax
    jz .state

    mov rax, r12
    add rax, AP_TRAMPOLINE_REQUEST_size
    jc .invalid
    mov r9, rax                      ; request end, retained across local checks
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    cmp esi, 48
    je .request_width_valid
    cmp esi, 57
    jne .unsupported
.request_width_valid:
    mov rdi, r12
    call .check_canonical
    test eax, eax
    jz .invalid
    mov rdi, r12
    add rdi, AP_TRAMPOLINE_REQUEST_size - 1
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid

    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.reserved], 0
    jne .invalid
    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.reserved2], 0
    jne .invalid
    cmp dword [r12 + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .invalid

    mov rbx, [r12 + AP_TRAMPOLINE_REQUEST.image_virtual]
    test rbx, rbx
    jz .invalid
    test rbx, (AP_TRAMPOLINE_IMAGE_SIZE - 1)
    jnz .invalid
    mov rax, rbx
    add rax, AP_TRAMPOLINE_IMAGE_SIZE
    jc .invalid
    mov rbp, rax                     ; image virtual end
    mov rdi, rbx
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    lea rdi, [rbp - 1]
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid

    mov r13, [r12 + AP_TRAMPOLINE_REQUEST.image_physical]
    test r13, r13
    jz .range
    test r13, (AP_TRAMPOLINE_IMAGE_SIZE - 1)
    jnz .invalid
    cmp r13, 0x1000
    jb .range
    cmp r13, 0xFF000
    ja .range                        ; one page must fit below 1 MiB

    ; The image and mutable request must never overlap.
    cmp r12, rbp
    jae .request_image_disjoint
    mov rax, r12
    add rax, AP_TRAMPOLINE_REQUEST_size
    cmp rbx, rax
    jb .invalid
.request_image_disjoint:

    mov r14, [r12 + AP_TRAMPOLINE_REQUEST.apic_info]
    test r14, r14
    jz .invalid
    test r14, 7
    jnz .invalid
    mov rax, r14
    add rax, APIC_INFO_size
    jc .invalid
    mov r15, rax                     ; APIC_INFO end
    mov rdi, r14
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    lea rdi, [r15 - 1]
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    cmp r12, r15
    jae .request_apic_disjoint
    mov rax, r12
    add rax, AP_TRAMPOLINE_REQUEST_size
    cmp r14, rax
    jb .invalid
.request_apic_disjoint:
    cmp rbx, r15
    jae .image_apic_disjoint
    cmp r14, rbp
    jb .invalid
.image_apic_disjoint:

    mov r10, [r12 + AP_TRAMPOLINE_REQUEST.sequence]
    test r10, r10
    jz .invalid
    test r10, 3
    jnz .invalid
    mov r11, r10
    add r11, APIC_IPI_SEQUENCE_size
    jc .invalid
    mov rdi, r10
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    lea rdi, [r11 - 1]
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    ; Sequence must be disjoint from request, image, and APIC_INFO.
    cmp r12, r11
    jae .sequence_request_disjoint
    cmp r10, r9
    jb .invalid
.sequence_request_disjoint:
    cmp rbx, r11
    jae .sequence_image_disjoint
    cmp r10, rbp
    jb .invalid
.sequence_image_disjoint:
    cmp r14, r11
    jae .sequence_apic_disjoint
    cmp r10, r15
    jb .invalid
.sequence_apic_disjoint:
    mov r15, r10                     ; sequence pointer

    ; Validate the static image descriptor before touching its mailbox.
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.magic], AP_TRAMPOLINE_MAGIC
    jne .state
    cmp word [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.version], AP_TRAMPOLINE_VERSION
    jne .state
    cmp word [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.header_size], AP_TRAMPOLINE_IMAGE_HEADER_size
    jne .state
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.image_size], AP_TRAMPOLINE_IMAGE_SIZE
    jne .state
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_offset], AP_TRAMPOLINE_MAILBOX_OFFSET
    jne .state
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_size], AP_TRAMPOLINE_MAILBOX_size
    jne .state
    mov eax, [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.entry_offset]
    cmp eax, AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX_size
    jne .state                       ; fixed image ABI starts code at offset 144
    cmp eax, AP_TRAMPOLINE_IMAGE_SIZE
    jae .state
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.flags], AP_TRAMPOLINE_HEADER_FLAGS
    jne .state
    cmp dword [rbx + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.reserved], 0
    jne .state

    mov eax, [rbx + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state]
    mov [rel ap_startup_mailbox_state_first], eax
    cmp eax, AP_TRAMPOLINE_STATE_EMPTY
    jne .busy

    ; Validate the already-built APIC command template and destination identity.
    cmp qword [r14 + APIC_INFO.reserved1], 0
    jne .state
    mov rax, [r14 + APIC_INFO.local_apic_base]
    test rax, rax
    jz .state
    test rax, 0xFFF
    jnz .state
    mov rdx, rax
    shr rdx, 36
    test rdx, rdx
    jnz .unsupported              ; this 32-bit bridge validates APIC base below 2^36
    mov eax, [r14 + APIC_INFO.flags]
    test eax, ~APIC_INFO_FLAG_MASK
    jnz .state
    and eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    cmp eax, (APIC_INFO_FLAG_VALID | APIC_INFO_FLAG_ENABLED | APIC_INFO_FLAG_BSP | APIC_INFO_FLAG_TOPOLOGY_COMPLETE)
    jne .state
    mov eax, [r14 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    je .validate_xapic
    cmp eax, APIC_MODE_X2APIC
    jne .state
    test dword [r14 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jz .state
    jmp .mode_valid
.validate_xapic:
    test dword [r14 + APIC_INFO.flags], APIC_INFO_FLAG_X2APIC
    jnz .state
.mode_valid:
    mov eax, [r15 + APIC_IPI_SEQUENCE.mode]
    cmp eax, [r14 + APIC_INFO.mode]
    jne .state
    mov eax, [r15 + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [r14 + APIC_INFO.bsp_apic_id]
    je .invalid
    cmp dword [r15 + APIC_IPI_SEQUENCE.init_assert_low], APIC_ICR_INIT_ASSERT
    jne .state
    cmp dword [r15 + APIC_IPI_SEQUENCE.init_deassert_low], APIC_ICR_INIT_DEASSERT
    jne .state
    cmp dword [r15 + APIC_IPI_SEQUENCE.startup_low_base], APIC_ICR_STARTUP_BASE
    jne .state                       ; vector must not be pre-populated
    mov eax, [r14 + APIC_INFO.mode]
    cmp eax, APIC_MODE_XAPIC
    jne .x2_destination
    mov eax, [r15 + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, 0xFF
    ja .unsupported
    shl eax, 24
    cmp eax, [r15 + APIC_IPI_SEQUENCE.destination_high]
    jne .state
    jmp .destination_valid
.x2_destination:
    mov eax, [r15 + APIC_IPI_SEQUENCE.destination_id]
    cmp eax, [r15 + APIC_IPI_SEQUENCE.destination_high]
    jne .state
.destination_valid:

    ; Revalidate the MADT target independently of the command template. The
    ; target must be one unique, enabled type-0/type-9 record and the BSP must
    ; still appear exactly once as enabled.
    mov r8, rbp                      ; preserve image end for the MADT disjointness check
    mov rbp, rbx                     ; preserve image virtual base for publication
    mov rbx, [r14 + APIC_INFO.madt_info]
    test rbx, rbx
    jz .state
    test rbx, 7
    jnz .state
    mov r11, rbx
    add r11, MADT_INFO_size
    jc .state
    mov rdi, rbx
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    lea rdi, [r11 - 1]
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    ; The complete fixed MADT snapshot must be disjoint from every mutable
    ; input/output record and the low-memory trampoline image.
    mov rdx, r12
    add rdx, AP_TRAMPOLINE_REQUEST_size
    cmp rbx, rdx
    jae .madt_request_disjoint
    cmp r12, r11
    jb .state
.madt_request_disjoint:
    cmp rbx, r8
    jae .madt_image_disjoint
    cmp rbp, r11
    jae .madt_image_disjoint
    jmp .state
.madt_image_disjoint:
    mov rdx, r14
    add rdx, APIC_INFO_size
    cmp rbx, rdx
    jae .madt_apic_disjoint
    cmp r14, r11
    jb .state
.madt_apic_disjoint:
    mov rdx, r15
    add rdx, APIC_IPI_SEQUENCE_size
    cmp rbx, rdx
    jae .madt_sequence_disjoint
    cmp r15, r11
    jb .state
.madt_sequence_disjoint:
    mov eax, [rbx + MADT_INFO.flags]
    test eax, ~0x0F
    jnz .state
    test eax, (1 << MADT_FLAG_VALID)
    jz .state
    test eax, (1 << MADT_FLAG_TRUNCATED)
    jnz .state
    cmp dword [rbx + MADT_INFO.reserved], 0
    jne .state
    mov ecx, [rbx + MADT_INFO.processor_count]
    test ecx, ecx
    jz .state
    cmp ecx, MADT_MAX_PROCESSORS
    ja .state
    cmp ecx, [r14 + APIC_INFO.processor_count]
    jne .state
    mov rax, [rbx + MADT_INFO.local_apic_address]
    cmp rax, [r14 + APIC_INFO.local_apic_base]
    jne .state
    xor r8d, r8d                    ; eligible record count
    xor r9d, r9d                    ; target matches
    xor r10d, r10d                  ; BSP matches
    xor r11d, r11d                  ; record index
.prepare_madt_loop:
    cmp r11d, ecx
    jae .prepare_madt_done
    mov rax, r11
    shl rax, 4
    lea rdx, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rdx + 8]
    test eax, ~3
    jnz .state
    mov eax, [rdx + 12]
    cmp eax, 0
    je .prepare_madt_type_ok
    cmp eax, 9
    jne .state
.prepare_madt_type_ok:
    mov eax, [rdx + 8]
    test eax, 3
    jz .prepare_madt_next
    inc r8d
    mov edi, [rdx + 4]
    ; Duplicate eligible APIC IDs are rejected, independent of parser output.
    xor esi, esi
.prepare_duplicate_loop:
    cmp esi, r11d
    jae .prepare_madt_unique
    mov rax, rsi
    shl rax, 4
    lea rax, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    mov eax, [rax + 8]
    test eax, 3
    jz .prepare_duplicate_next
    mov rax, rsi
    shl rax, 4
    lea rax, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    cmp [rax + 4], edi
    je .state
.prepare_duplicate_next:
    inc esi
    jmp .prepare_duplicate_loop
.prepare_madt_unique:
    cmp edi, [r14 + APIC_INFO.bsp_apic_id]
    jne .prepare_not_bsp
    test dword [rdx + 8], 1
    jz .state
    inc r10d
.prepare_not_bsp:
    cmp edi, [r15 + APIC_IPI_SEQUENCE.destination_id]
    jne .prepare_madt_next
    test dword [rdx + 8], 1
    jz .state
    inc r9d
.prepare_madt_next:
    inc r11d
    jmp .prepare_madt_loop
.prepare_madt_done:
    cmp r8d, [r14 + APIC_INFO.eligible_processor_count]
    jne .state
    cmp r10d, 1
    jne .state
    cmp r9d, 1
    jne .state
    mov eax, r8d
    dec eax
    cmp eax, [r14 + APIC_INFO.ap_candidate_count]
    jne .state

    ; CR3 is deliberately limited to a nonzero page below 4 GiB for the
    ; 32-bit protected-mode transition. A future 64-bit bridge can lift this.
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.root_physical]
    test rax, rax
    jz .range
    test rax, 0xFFF
    jnz .invalid
    ; cmp r64, imm32 sign-extends; materialize the unsigned 32-bit ceiling.
    mov r11d, 0xFFFFF000
    cmp rax, r11
    ja .unsupported
    cmp rax, r13
    je .range                         ; root page cannot also be the trampoline image

    mov eax, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    cmp eax, 48
    je .virtual_width_valid
    cmp eax, 57
    jne .unsupported
.virtual_width_valid:
    mov rdi, [r12 + AP_TRAMPOLINE_REQUEST.stack_top]
    test rdi, rdi
    jz .invalid
    test rdi, 0xF
    jnz .invalid
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    mov rdi, [r12 + AP_TRAMPOLINE_REQUEST.entry]
    test rdi, rdi
    jz .invalid
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid
    mov rdi, [r12 + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rdi, rdi
    jz .invalid
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .invalid

    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.launch_generation], 0
    je .invalid
    cmp qword [r12 + AP_TRAMPOLINE_REQUEST.root_generation], 0
    je .invalid
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.validate_page]
    test rax, rax
    jz .callback
    mov rdi, rax
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .callback
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.validate_page]
    mov rdi, r12
    call rax
    cmp eax, 1
    jne .callback
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.validate_root]
    test rax, rax
    jz .callback
    mov rdi, rax
    mov esi, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call .check_canonical
    test eax, eax
    jz .callback
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.validate_root]

    ; Both callbacks are read-only. The root callback validates identity mapping
    ; plus target entry/stack/CPU-local translations; the page callback proves
    ; exclusive below-1-MiB reservation and image provenance.
    mov rdi, r12
    call rax
    cmp eax, 1
    jne .callback

    ; Recheck the single-flight state after the callbacks, then populate all
    ; fields and publish READY last. No AP startup command is sent here.
    mov eax, [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state]
    mov [rel ap_startup_mailbox_state_second], eax
    cmp eax, AP_TRAMPOLINE_STATE_EMPTY
    jne .busy
    mov dword [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_NONE
    mov eax, [r15 + APIC_IPI_SEQUENCE.destination_id]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.apic_id], eax
    mov eax, [r14 + APIC_INFO.mode]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.mode], eax
    mov eax, [r12 + AP_TRAMPOLINE_REQUEST.root_physical]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.cr3_low], eax
    mov eax, [r12 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.virtual_address_bits], eax
    mov dword [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.flags], AP_TRAMPOLINE_FLAG_NXE
    mov dword [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.reserved], 0
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.stack_top]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.stack_top], rax
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.entry]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.entry], rax
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.cpu_local], rax
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.launch_generation]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.launch_generation], rax
    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.root_generation]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.root_generation], rax
    mov rax, [r14 + APIC_INFO.local_apic_base]
    mov [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.local_apic_base], rax
    mfence
    mov dword [rbp + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_READY

    mov rax, [r12 + AP_TRAMPOLINE_REQUEST.image_physical]
    shr rax, 12
    or eax, APIC_ICR_STARTUP_BASE
    mov [r15 + APIC_IPI_SEQUENCE.startup_low_base], eax
    xor eax, eax
    jmp .done

.check_canonical:
    cmp esi, 48
    je .canonical48
    cmp esi, 57
    jne .canonical_bad
    mov rdx, rdi
    shl rdx, 7
    sar rdx, 7
    cmp rdx, rdi
    jne .canonical_bad
    mov eax, 1
    ret
.canonical48:
    mov rdx, rdi
    shl rdx, 16
    sar rdx, 16
    cmp rdx, rdi
    jne .canonical_bad
    mov eax, 1
    ret
.canonical_bad:
    xor eax, eax
    ret
.invalid:
    mov eax, AP_TRAMPOLINE_STATUS_INVALID
    jmp .done
.state:
    mov eax, AP_TRAMPOLINE_STATUS_STATE
    jmp .done
.unsupported:
    mov eax, AP_TRAMPOLINE_STATUS_UNSUPPORTED
    jmp .done
.range:
    mov eax, AP_TRAMPOLINE_STATUS_RANGE
    jmp .done
.callback:
    mov eax, AP_TRAMPOLINE_STATUS_CALLBACK
    jmp .done
.busy:
    mov eax, AP_TRAMPOLINE_STATUS_BUSY
.done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.invalid_nostack:
    mov eax, AP_TRAMPOLINE_STATUS_INVALID
    ret
