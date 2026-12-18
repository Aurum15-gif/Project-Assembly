; Project Assembly - fail-closed BSP Local APIC MMIO ownership preflight.
;
; ABI: lapic_validate_resource_ownership(RDI=MADT_INFO*, RSI=MEMORY_MAP_INFO*)
;      EAX=1 only when the complete MADT LAPIC page is exclusively owned by
;      at most one UC EFI_MEMORY_MAPPED_IO descriptor (or none) and no boot reservation aliases it.
;
; This routine validates metadata only. It does not claim the registry resource,
; map the page, read/write APIC registers, or change APIC mode.

BITS 64
DEFAULT REL

%include "include/madt_info.inc"
%include "include/memory_info.inc"
%include "include/address_space_build.inc"
%include "include/paging.inc"

GLOBAL lapic_validate_resource_ownership
GLOBAL lapic_mapping_target_validate

SECTION .text

lapic_validate_resource_ownership:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; MADT_INFO
    mov rbp, rsi                    ; MEMORY_MAP_INFO
    test r12, r12
    jz .invalid
    test rbp, rbp
    jz .invalid
    test r12, 7
    jnz .invalid
    test rbp, 7
    jnz .invalid

    ; Fixed control records must be non-wrapping and pairwise disjoint.
    mov rdx, r12
    add rdx, MADT_INFO_size
    jc .invalid
    mov rcx, rbp
    add rcx, MEMORY_MAP_INFO_size
    jc .invalid
    cmp r12, rcx
    jae .fixed_records_disjoint
    cmp rbp, rdx
    jae .fixed_records_disjoint
    jmp .invalid
.fixed_records_disjoint:

    ; Require a complete, recognized MADT and a page-aligned LAPIC base.
    mov eax, [r12 + MADT_INFO.flags]
    test eax, (1 << MADT_FLAG_VALID)
    jz .invalid
    test eax, (1 << MADT_FLAG_TRUNCATED)
    jnz .invalid
    test eax, ~0xF
    jnz .invalid
    cmp dword [r12 + MADT_INFO.reserved], 0
    jne .invalid
    mov eax, [r12 + MADT_INFO.entry_count]
    test eax, eax
    jz .invalid
    cmp eax, MADT_MAX_ENTRIES
    ja .invalid
    mov eax, [r12 + MADT_INFO.processor_count]
    test eax, eax
    jz .invalid
    cmp eax, MADT_MAX_PROCESSORS
    ja .invalid
    mov r14, [r12 + MADT_INFO.local_apic_address]
    test r14, r14
    jz .invalid
    test r14, 0xFFF
    jnz .invalid
    mov r15, r14
    add r15, 4096                   ; exactly the BSP LAPIC register page
    jc .invalid

    ; The memory-map snapshot must be complete and internally consistent.
    cmp dword [rbp + MEMORY_MAP_INFO.flags], MEMORY_MAP_FLAG_VALID
    jne .invalid
    mov eax, [rbp + MEMORY_MAP_INFO.descriptor_count]
    test eax, eax
    jz .invalid
    cmp eax, MEMORY_MAP_MAX_RANGES
    ja .invalid
    cmp eax, [rbp + MEMORY_MAP_INFO.valid_count]
    jne .invalid
    cmp eax, [rbp + MEMORY_MAP_INFO.stored_count]
    jne .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.rejected_count], 0
    jne .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.truncated_count], 0
    jne .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.reserved0], 0
    jne .invalid
    cmp eax, [rbp + MEMORY_MAP_INFO.ranges_capacity]
    ja .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.ranges_capacity], MEMORY_MAP_MAX_RANGES
    ja .invalid

    mov r10d, eax                   ; complete range count
    mov r13, [rbp + MEMORY_MAP_INFO.ranges_pointer]
    test r13, r13
    jz .invalid
    test r13, 7
    jnz .invalid
    mov rax, r10
    shl rax, 5
    add rax, r13
    jc .invalid
    mov r8, rax                     ; ranges array end

    ; Require the full five-entry boot-reservation ledger.
    cmp dword [rbp + MEMORY_MAP_INFO.reservations_capacity], MEMORY_MAP_MAX_RESERVATIONS
    jne .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.reservation_count], MEMORY_MAP_MAX_RESERVATIONS
    jne .invalid
    mov r9, [rbp + MEMORY_MAP_INFO.reservations_pointer]
    test r9, r9
    jz .invalid
    test r9, 7
    jnz .invalid
    mov rax, r9
    add rax, MEMORY_MAP_MAX_RESERVATIONS * MEMORY_RESERVATION_size
    jc .invalid

    ; The two inventories and both control records must be four distinct
    ; objects; otherwise one byte range could satisfy contradictory ledgers.
    cmp r13, rax
    jae .range_reservation_disjoint
    cmp r9, r8
    jae .range_reservation_disjoint
    jmp .invalid
.range_reservation_disjoint:
    cmp r13, rdx
    jae .ranges_madt_disjoint
    cmp r12, r8
    jae .ranges_madt_disjoint
    jmp .invalid
.ranges_madt_disjoint:
    cmp r13, rcx
    jae .ranges_map_disjoint
    cmp rbp, r8
    jae .ranges_map_disjoint
    jmp .invalid
.ranges_map_disjoint:
    mov rax, r9
    add rax, MEMORY_MAP_MAX_RESERVATIONS * MEMORY_RESERVATION_size
    jc .invalid
    cmp r9, rdx
    jae .reservations_madt_disjoint
    cmp r12, rax
    jae .reservations_madt_disjoint
    jmp .invalid
.reservations_madt_disjoint:
    cmp r9, rcx
    jae .inventory_storage_disjoint
    cmp rbp, rax
    jae .inventory_storage_disjoint
    jmp .invalid
.inventory_storage_disjoint:

    ; At most one descriptor may intersect the LAPIC page. If present it must
    ; be a containing, UC EFI_MEMORY_MAPPED_IO descriptor, not RAM or an alias.
    ; Firmware commonly omits the LAPIC page from the UEFI memory map (OVMF
    ; does); an unlisted page is architecturally the APIC and is accepted.
    xor ecx, ecx                    ; owner descriptor count
    xor r11d, r11d                  ; range index
.range_loop:
    cmp r11d, r10d
    jae .ranges_done
    mov eax, r11d
    shl rax, 5
    lea rdi, [r13 + rax]

    mov eax, [rdi + MEMORY_RANGE.flags]
    test eax, MEMORY_RANGE_FLAG_VALID
    jz .invalid
    test eax, ~0x3FF
    jnz .invalid
    mov eax, [rdi + MEMORY_RANGE.type]
    cmp eax, EFI_UNACCEPTED_MEMORY
    ja .invalid

    mov rsi, [rdi + MEMORY_RANGE.base]
    mov rdx, [rdi + MEMORY_RANGE.length]
    test rdx, rdx
    jz .invalid
    test rsi, 0xFFF
    jnz .invalid
    test rdx, 0xFFF
    jnz .invalid
    mov rax, rsi
    add rax, rdx
    jc .invalid

    cmp rsi, r15
    jae .range_next
    cmp rax, r14
    jbe .range_next

    cmp dword [rdi + MEMORY_RANGE.type], EFI_MEMORY_MAPPED_IO
    jne .invalid
    mov edx, [rdi + MEMORY_RANGE.flags]
    test edx, MEMORY_RANGE_FLAG_MMIO
    jz .invalid
    test edx, MEMORY_RANGE_FLAG_RESERVED
    jz .invalid
    test edx, MEMORY_RANGE_FLAG_CONVENTIONAL
    jnz .invalid
    test edx, MEMORY_RANGE_FLAG_MAP_INELIGIBLE
    jz .invalid
    test edx, (MEMORY_RANGE_FLAG_UNUSABLE | MEMORY_RANGE_FLAG_ACPI | MEMORY_RANGE_FLAG_PERSISTENT | MEMORY_RANGE_FLAG_UNACCEPTED)
    jnz .invalid
    cmp rsi, r14
    ja .invalid
    cmp rax, r15
    jb .invalid

    mov rdx, [rdi + MEMORY_RANGE.attributes]
    and edx, (EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE | EFI_MEMORY_WP)
    cmp edx, EFI_MEMORY_UC
    jne .invalid
    inc ecx
    cmp ecx, 1
    ja .invalid
.range_next:
    inc r11d
    jmp .range_loop

.ranges_done:
    cmp ecx, 1
    ja .invalid

    ; Validate the fixed reservation sequence and reject every overlap.
    xor r11d, r11d
.reservation_loop:
    cmp r11d, MEMORY_MAP_MAX_RESERVATIONS
    jae .success
    mov eax, r11d
    imul rax, MEMORY_RESERVATION_size
    lea rdi, [r9 + rax]
    mov eax, [rdi + MEMORY_RESERVATION.flags]
    cmp eax, MEMORY_RESERVATION_FLAG_VALID
    jne .invalid
    mov eax, [rdi + MEMORY_RESERVATION.kind]
    mov edx, r11d
    inc edx
    cmp eax, edx
    jne .invalid
    mov rsi, [rdi + MEMORY_RESERVATION.base]
    mov rdx, [rdi + MEMORY_RESERVATION.length]
    test rsi, rsi
    jz .invalid
    test rdx, rdx
    jz .invalid
    mov rax, rsi
    add rax, rdx
    jc .invalid
    cmp rsi, r15
    jae .reservation_next
    cmp rax, r14
    ja .invalid
.reservation_next:
    inc r11d
    jmp .reservation_loop

.success:
    mov eax, 1
    jmp .return
.invalid:
    xor eax, eax
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; Planner target callback:
; RDI=physical page, ESI=owner ID, EDX=complete map flags,
; RCX=ADDRESS_SPACE_MAPPING_OWNER_CONTEXT *.
; The generic commit policy separately validates the live MMIO handle and
; effective UC cache policy immediately before PTE publication.
lapic_mapping_target_validate:
    test rdi, 0xFFF
    jnz .target_no
    cmp esi, 0x4C415049             ; stable "LAPI" lifecycle owner
    jne .target_no
    cmp edx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    jne .target_no
    test rcx, rcx
    jz .target_no
    test rcx, 7
    jnz .target_no
    cmp dword [rcx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags], ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
    jne .target_no
    cmp dword [rcx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved], 0
    jne .target_no
    mov rax, [rcx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base]
    test rax, rax
    jz .target_no
    cmp rdi, rax
    jne .target_no
    mov eax, 1
    ret
.target_no:
    xor eax, eax
    ret
