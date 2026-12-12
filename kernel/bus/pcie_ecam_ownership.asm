; Project Assembly - fail-closed ownership check for an ECAM physical aperture.
;
; ABI (System V AMD64):
;   RDI = validated MCFG_INFO *
;   RSI = complete MEMORY_MAP_INFO * from memory_map_inventory
;   EDX = zero-based MCFG allocation index
;   EAX = 1 only when exactly one EFI_MEMORY_MAPPED_IO descriptor wholly
;         owns the aperture, no other memory descriptor aliases it, and no
;         explicit boot reservation intersects it; otherwise zero.
;
; The check requires complete, non-partial inventories. It never maps or
; dereferences ECAM, reserves pages, edits page tables, or accesses PCI state.

BITS 64
DEFAULT REL

%include "include/mcfg_info.inc"
%include "include/memory_info.inc"

GLOBAL pcie_ecam_validate_resource_ownership

SECTION .text

pcie_ecam_validate_resource_ownership:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi                    ; MCFG_INFO
    mov rbp, rsi                    ; MEMORY_MAP_INFO
    mov r14d, edx                   ; allocation index

    ; Validate fixed-size input records before reading their fields.
    test rbx, rbx
    jz .invalid
    test rbx, 7
    jnz .invalid
    mov rax, rbx
    add rax, MCFG_INFO_size
    jc .invalid
    test rbp, rbp
    jz .invalid
    test rbp, 7
    jnz .invalid
    mov rax, rbp
    add rax, MEMORY_MAP_INFO_size
    jc .invalid

    ; The two fixed control records must be independent objects too.
    mov rdx, rbx
    add rdx, MCFG_INFO_size
    jc .invalid
    mov rcx, rbp
    add rcx, MEMORY_MAP_INFO_size
    jc .invalid
    cmp rbx, rcx
    jae .fixed_records_disjoint
    cmp rbp, rdx
    jae .fixed_records_disjoint
    jmp .invalid
.fixed_records_disjoint:

    ; MCFG must be complete: partial or truncated allocation inventories do
    ; not prove that the selected physical interval is conflict-free.
    mov eax, [rbx + MCFG_INFO.flags]
    cmp eax, ((1 << MCFG_FLAG_TABLE_VALID) | (1 << MCFG_FLAG_HAS_ALLOCATIONS))
    jne .invalid
    mov eax, [rbx + MCFG_INFO.entry_count]
    test eax, eax
    jz .invalid
    cmp eax, MCFG_MAX_ALLOCATIONS
    ja .invalid
    cmp eax, [rbx + MCFG_INFO.source_count]
    jne .invalid
    cmp dword [rbx + MCFG_INFO.rejected_count], 0
    jne .invalid
    cmp r14d, eax
    jae .invalid

    ; Resolve and validate the selected MCFG allocation.
    mov eax, r14d
    shl rax, 4
    lea rdi, [rbx + MCFG_INFO.allocations + rax]
    mov r14, [rdi + MCFG_ALLOCATION.base_address]
    test r14, r14
    jz .invalid
    test r14, 0xFFFFF
    jnz .invalid
    movzx eax, byte [rdi + MCFG_ALLOCATION.start_bus]
    movzx ecx, byte [rdi + MCFG_ALLOCATION.end_bus]
    cmp eax, ecx
    ja .invalid
    cmp dword [rdi + MCFG_ALLOCATION.reserved], 0
    jne .invalid
    sub ecx, eax
    inc ecx
    shl rcx, 20
    mov r15, r14
    add r15, rcx                    ; exclusive aperture end
    jc .invalid

    ; The physical-memory inventory must be complete and internally bounded.
    mov eax, [rbp + MEMORY_MAP_INFO.flags]
    cmp eax, MEMORY_MAP_FLAG_VALID  ; reject partial, truncated, rejected, overflowed, or unknown
    jne .invalid
    mov eax, [rbp + MEMORY_MAP_INFO.descriptor_count]
    test eax, eax
    jz .invalid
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
    cmp eax, MEMORY_MAP_MAX_RANGES
    ja .invalid
    cmp eax, [rbp + MEMORY_MAP_INFO.ranges_capacity]
    ja .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.ranges_capacity], MEMORY_MAP_MAX_RANGES
    ja .invalid

    mov r12, [rbp + MEMORY_MAP_INFO.ranges_pointer]
    test r12, r12
    jz .invalid
    test r12, 7
    jnz .invalid
    mov r10d, eax                   ; stored range count
    mov rax, r10
    shl rax, 5
    add rax, r12
    jc .invalid
    mov r8, rax                     ; exclusive end of range-array storage

    ; All four boot overlays must be present so the ECAM range cannot alias
    ; the kernel, boot info, memory-map buffer, or framebuffer reservation.
    cmp dword [rbp + MEMORY_MAP_INFO.reservations_capacity], MEMORY_MAP_MAX_RESERVATIONS
    jne .invalid
    cmp dword [rbp + MEMORY_MAP_INFO.reservation_count], MEMORY_MAP_MAX_RESERVATIONS
    jne .invalid
    mov r13, [rbp + MEMORY_MAP_INFO.reservations_pointer]
    test r13, r13
    jz .invalid
    test r13, 7
    jnz .invalid
    mov rax, r13
    add rax, MEMORY_MAP_MAX_RESERVATIONS * MEMORY_RESERVATION_size
    jc .invalid

    ; The two caller-owned arrays are independent ledgers. If they overlap,
    ; the same bytes could be interpreted as both physical ranges and boot
    ; reservations, so reject the malformed inventory before either scan.
    cmp r12, rax                    ; ranges start >= reservation end?
    jae .range_reservation_disjoint
    cmp r13, r8                     ; reservations start >= ranges end?
    jae .range_reservation_disjoint
    jmp .invalid
.range_reservation_disjoint:

    ; Neither mutable inventory array may alias either fixed control record.
    ; Such an alias could reinterpret metadata bytes as descriptors or
    ; reservations, undermining the completeness proof.
    mov rdx, rbx
    add rdx, MCFG_INFO_size
    jc .invalid
    mov rcx, rbp
    add rcx, MEMORY_MAP_INFO_size
    jc .invalid

    ; [ranges_pointer, ranges_end) vs MCFG_INFO.
    cmp r12, rdx
    jae .ranges_mcfg_disjoint
    cmp rbx, r8
    jae .ranges_mcfg_disjoint
    jmp .invalid
.ranges_mcfg_disjoint:
    ; [ranges_pointer, ranges_end) vs MEMORY_MAP_INFO.
    cmp r12, rcx
    jae .ranges_map_disjoint
    cmp rbp, r8
    jae .ranges_map_disjoint
    jmp .invalid
.ranges_map_disjoint:
    ; [reservations_pointer, reservations_end) vs MCFG_INFO.
    cmp r13, rdx
    jae .reservations_mcfg_disjoint
    cmp rbx, rax
    jae .reservations_mcfg_disjoint
    jmp .invalid
.reservations_mcfg_disjoint:
    ; [reservations_pointer, reservations_end) vs MEMORY_MAP_INFO.
    cmp r13, rcx
    jae .inventory_storage_disjoint
    cmp rbp, rax
    jae .inventory_storage_disjoint
    jmp .invalid
.inventory_storage_disjoint:

    ; Exactly one descriptor may intersect the aperture, and it must be a
    ; single EFI_MEMORY_MAPPED_IO descriptor containing the entire interval.
    xor ecx, ecx                    ; owner descriptor count
    xor r11d, r11d                  ; range index
.range_loop:
    cmp r11d, r10d
    jae .ranges_done
    mov eax, r11d
    shl rax, 5
    lea rdi, [r12 + rax]

    mov eax, [rdi + MEMORY_RANGE.flags]
    test eax, MEMORY_RANGE_FLAG_VALID
    jz .invalid
    test eax, ~((1 << 10) - 1)
    jnz .invalid
    mov eax, [rdi + MEMORY_RANGE.type]
    cmp eax, EFI_UNACCEPTED_MEMORY
    ja .invalid

    mov rsi, [rdi + MEMORY_RANGE.base]
    mov rdx, [rdi + MEMORY_RANGE.length]
    test rdx, rdx
    jz .invalid
    test rsi, 0xFFF                ; revalidate UEFI descriptor page alignment
    jnz .invalid
    test rdx, 0xFFF
    jnz .invalid
    mov rax, rsi
    add rax, rdx                    ; descriptor exclusive end
    jc .invalid

    ; Skip disjoint descriptors. Any intersection must be the sole owner.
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
    cmp rsi, r14                    ; owner must start at/before ECAM
    ja .invalid
    cmp rax, r15                    ; owner must end at/after ECAM
    jb .invalid

    ; ECAM ownership requires an unambiguous UC cacheability classification.
    ; UEFI's UC, WC, WT, WB, UCE, and WP attributes are mutually exclusive;
    ; accepting UC alongside another cache type would authorize an ambiguous
    ; firmware description as though it were a proven UC resource.
    mov rdx, [rdi + MEMORY_RANGE.attributes]
    and edx, (EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE | EFI_MEMORY_WP)
    cmp edx, EFI_MEMORY_UC
    jne .invalid

    inc ecx
    cmp ecx, 1
    ja .invalid                     ; second overlapping descriptor is ambiguous

.range_next:
    inc r11d
    jmp .range_loop

.ranges_done:
    cmp ecx, 1
    jne .invalid                    ; no single MMIO descriptor owns the aperture

    ; Validate every explicit reservation and reject any intersecting overlay.
    xor r11d, r11d
.reservation_loop:
    cmp r11d, MEMORY_MAP_MAX_RESERVATIONS
    jae .success
    mov eax, r11d
    imul rax, MEMORY_RESERVATION_size
    lea rdi, [r13 + rax]
    cmp dword [rdi + MEMORY_RESERVATION.flags], MEMORY_RESERVATION_FLAG_VALID
    jne .invalid
    mov eax, [rdi + MEMORY_RESERVATION.kind]
    mov edx, r11d
    inc edx
    cmp eax, edx                   ; require kernel, boot-info, map, framebuffer, and AP trampoline exactly once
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
    ja .invalid                     ; reservation overlaps ECAM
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
