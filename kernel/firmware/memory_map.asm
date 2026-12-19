; Project Assembly - UEFI memory inventory and usable-range planning.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"


GLOBAL memory_map_inventory

SECTION .text

; Add a checked explicit reservation to the separate overlay list.
; Parameters: kind, base expression, byte-length expression.
%macro ADD_MEMORY_RESERVATION 3
    mov rax, %2
    mov rcx, %3
    test rax, rax
    jz %%rejected
    test rcx, rcx
    jz %%rejected
    mov rdx, rax
    add rdx, rcx
    jc %%rejected
    mov edx, [rbx + MEMORY_MAP_INFO.reservation_count]
    cmp edx, [rbx + MEMORY_MAP_INFO.reservations_capacity]
    jae %%truncated
    imul r9, rdx, MEMORY_RESERVATION_size
    add r9, r10
    mov dword [r9 + MEMORY_RESERVATION.kind], %1
    mov dword [r9 + MEMORY_RESERVATION.flags], MEMORY_RESERVATION_FLAG_VALID
    mov [r9 + MEMORY_RESERVATION.base], rax
    mov [r9 + MEMORY_RESERVATION.length], rcx
    inc dword [rbx + MEMORY_MAP_INFO.reservation_count]
    jmp %%done
%%truncated:
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_TRUNCATED)
    jmp %%done
%%rejected:
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_RESERVATION_REJECTED)
%%done:
%endmacro

; Read-only UEFI physical-memory inventory.
;
; Internal ABI (System V AMD64):
;   RDI = validated BOOTINFO pointer
;   RSI = writable MEMORY_MAP_INFO record
;   RDX = MEMORY_RANGE array
;   RCX = MEMORY_RANGE capacity (<= MEMORY_MAP_MAX_RANGES)
;   R8  = MEMORY_RESERVATION array
;   R9  = MEMORY_RESERVATION capacity (<= MEMORY_MAP_MAX_RESERVATIONS)
;   EAX = 1 when the map structure is usable; 0 for a fatal map/argument error.
;
; Per-entry damage and capacity exhaustion produce a valid but PARTIAL result.
; Stored descriptor records retain raw types and attributes up to capacity.
; Only EfiConventionalMemory is classified as a future allocation candidate;
; every other type is reserved. No pages are allocated and no mappings change.

memory_map_inventory:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    ; boot information
    mov rbx, rsi                    ; output summary
    mov rbp, rdx                    ; normalized range array
    mov r11d, ecx                   ; range capacity
    mov r10, r8                     ; explicit reservation array

    test r12, r12
    jz .inventory_fatal
    test r12, 7
    jnz .inventory_fatal
    mov rax, r12
    add rax, BOOTINFO_SIZE
    jc .inventory_fatal
    test rbx, rbx
    jz .inventory_fatal
    test rbx, 7
    jnz .inventory_fatal
    mov rax, rbx
    add rax, MEMORY_MAP_INFO_size
    jc .inventory_fatal
    test rbp, rbp
    jz .inventory_fatal
    test rbp, 7
    jnz .inventory_fatal
    test r10, r10
    jz .inventory_fatal
    test r10, 7
    jnz .inventory_fatal
    test r11d, r11d
    jz .inventory_fatal
    cmp r11d, MEMORY_MAP_MAX_RANGES
    ja .inventory_fatal
    test r9d, r9d
    jz .inventory_fatal
    cmp r9d, MEMORY_MAP_MAX_RESERVATIONS
    ja .inventory_fatal

    ; Check output-array arithmetic before writing any entry.
    mov rax, r11
    shl rax, 5                      ; MEMORY_RANGE is 32 bytes
    add rax, rbp
    jc .inventory_fatal
    mov rax, r9
    imul rax, MEMORY_RESERVATION_size
    add rax, r10
    jc .inventory_fatal

    cmp dword [r12 + BI_MEMORY_DESCRIPTOR_VERSION], MEMORY_MAP_DESCRIPTOR_VERSION
    jb .inventory_fatal
    mov r13, [r12 + BI_MEMORY_MAP]
    mov r14, [r12 + BI_MEMORY_MAP_SIZE]
    mov r15, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    test r13, r13
    jz .inventory_fatal
    test r14, r14
    jz .inventory_fatal
    cmp r14, MEMORY_MAP_MAX_BYTES
    ja .inventory_fatal
    test r15, r15
    jz .inventory_fatal
    cmp r15, MEMORY_MAP_DESCRIPTOR_MIN
    jb .inventory_fatal
    cmp r15, MEMORY_MAP_DESCRIPTOR_MAX
    ja .inventory_fatal
    test r15, 7
    jnz .inventory_fatal
    test r13, 7                     ; UEFI descriptors are at least 8-byte aligned
    jnz .inventory_fatal

    ; The captured buffer must contain complete descriptors only.
    mov rax, r14
    xor edx, edx
    div r15
    test rdx, rdx
    jnz .inventory_fatal
    test rax, rax
    jz .inventory_fatal

    ; Convert the byte length to an exclusive end pointer. The quotient above
    ; proves that pointer stepping by the stride will finish exactly here.
    mov r14, r13
    add r14, [r12 + BI_MEMORY_MAP_SIZE]
    jc .inventory_fatal

    ; Clear the fixed-size summary only after all structural input checks pass.
    cld
    mov rdi, rbx
    xor eax, eax
    mov ecx, MEMORY_MAP_INFO_size / 8
    rep stosq
    mov [rbx + MEMORY_MAP_INFO.ranges_pointer], rbp
    mov [rbx + MEMORY_MAP_INFO.reservations_pointer], r10
    mov [rbx + MEMORY_MAP_INFO.ranges_capacity], r11d
    mov [rbx + MEMORY_MAP_INFO.reservations_capacity], r9d

.inventory_descriptor_loop:
    cmp r13, r14
    jae .inventory_descriptors_done
    inc dword [rbx + MEMORY_MAP_INFO.descriptor_count]

    mov r8d, [r13]                  ; EFI_MEMORY_TYPE
    mov rax, [r13 + 8]              ; PhysicalStart
    mov rdx, [r13 + 24]             ; NumberOfPages
    mov rsi, [r13 + 32]             ; Attributes

    test rdx, rdx
    jz .inventory_reject_descriptor
    mov rcx, rdx
    shr rcx, 52                     ; page count must fit before << 12
    test rcx, rcx
    jnz .inventory_reject_descriptor
    test rax, 0xFFF                 ; physical starts are page-aligned
    jnz .inventory_reject_descriptor

    mov rdi, rdx
    shl rdi, MEMORY_MAP_PAGE_SHIFT  ; descriptor byte length
    mov rcx, rax
    add rcx, rdi                    ; exclusive physical end
    jc .inventory_reject_descriptor

    mov r11d, MEMORY_RANGE_FLAG_VALID
    cmp r8d, EFI_CONVENTIONAL_MEMORY
    jne .inventory_nonconventional
    or r11d, MEMORY_RANGE_FLAG_CONVENTIONAL
    jmp .inventory_classified

.inventory_nonconventional:
    or r11d, MEMORY_RANGE_FLAG_RESERVED
    cmp r8d, EFI_UNUSABLE_MEMORY
    jne .inventory_not_unusable
    or r11d, MEMORY_RANGE_FLAG_UNUSABLE
.inventory_not_unusable:
    cmp r8d, EFI_MEMORY_MAPPED_IO
    je .inventory_is_mmio
    cmp r8d, EFI_MEMORY_MAPPED_IO_PORT_SPACE
    jne .inventory_not_mmio
.inventory_is_mmio:
    or r11d, MEMORY_RANGE_FLAG_MMIO
.inventory_not_mmio:
    cmp r8d, EFI_ACPI_RECLAIM_MEMORY
    je .inventory_is_acpi
    cmp r8d, EFI_ACPI_MEMORY_NVS
    jne .inventory_not_acpi
.inventory_is_acpi:
    or r11d, MEMORY_RANGE_FLAG_ACPI
.inventory_not_acpi:
    cmp r8d, EFI_PERSISTENT_MEMORY
    jne .inventory_not_persistent
    or r11d, MEMORY_RANGE_FLAG_PERSISTENT
.inventory_not_persistent:
    cmp r8d, EFI_UNACCEPTED_MEMORY
    jne .inventory_classified
    or r11d, MEMORY_RANGE_FLAG_UNACCEPTED

.inventory_classified:
    bt rsi, 63                      ; EFI_MEMORY_RUNTIME attribute
    jnc .inventory_not_runtime
    or r11d, MEMORY_RANGE_FLAG_RUNTIME
.inventory_not_runtime:

    ; Preserve PhysicalStart before using RAX as scratch for cache attributes.
    ; R9 is free throughout this loop (reservation capacity was already copied
    ; into MEMORY_MAP_INFO before descriptor traversal).
    mov r9, rax

    ; General page allocation and a future direct-map alias require a WB-capable
    ; descriptor with no platform-specific, read-protected, or write-protected
    ; memory semantics. This is only an eligibility filter; it does not prove
    ; the effective PAT/MTRR/PTE cache mode of a future mapping.
    ; Cacheability bits are capability flags and may be ORed together.
    ; A WB-capable range can be considered by later policy; this does not prove
    ; the effective cache type of any mapping.
    test rsi, EFI_MEMORY_WB
    jz .inventory_map_ineligible
    test rsi, (EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_RO | EFI_MEMORY_NV | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE)
    jnz .inventory_map_ineligible
    bt rsi, 62                     ; ISA-specific memory semantics are unsupported.
    jnc .inventory_map_eligible
.inventory_map_ineligible:
    or r11d, MEMORY_RANGE_FLAG_MAP_INELIGIBLE
.inventory_map_eligible:

    ; Store the accepted descriptor when capacity permits. The summary counts
    ; every valid descriptor even when the bounded detail array fills.
    mov edx, [rbx + MEMORY_MAP_INFO.stored_count]
    cmp edx, [rbx + MEMORY_MAP_INFO.ranges_capacity]
    jae .inventory_range_truncated
    shl rdx, 5
    add rdx, rbp
    mov [rdx + MEMORY_RANGE.type], r8d
    mov [rdx + MEMORY_RANGE.flags], r11d
    mov [rdx + MEMORY_RANGE.base], r9
    mov [rdx + MEMORY_RANGE.length], rdi
    mov [rdx + MEMORY_RANGE.attributes], rsi
    inc dword [rbx + MEMORY_MAP_INFO.stored_count]
    jmp .inventory_range_stored

.inventory_range_truncated:
    inc dword [rbx + MEMORY_MAP_INFO.truncated_count]
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_TRUNCATED)

.inventory_range_stored:
    inc dword [rbx + MEMORY_MAP_INFO.valid_count]
    cmp rcx, [rbx + MEMORY_MAP_INFO.highest_physical_end]
    jbe .inventory_highest_done
    mov [rbx + MEMORY_MAP_INFO.highest_physical_end], rcx
.inventory_highest_done:

    cmp r8d, EFI_CONVENTIONAL_MEMORY
    jne .inventory_count_reserved
    inc dword [rbx + MEMORY_MAP_INFO.conventional_count]
    add qword [rbx + MEMORY_MAP_INFO.conventional_bytes], rdi
    jnc .inventory_next_descriptor
    mov qword [rbx + MEMORY_MAP_INFO.conventional_bytes], -1
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_COUNTER_OVERFLOW)
    jmp .inventory_next_descriptor

.inventory_count_reserved:
    inc dword [rbx + MEMORY_MAP_INFO.reserved_count]
    add qword [rbx + MEMORY_MAP_INFO.reserved_bytes], rdi
    jnc .inventory_reserved_subtypes
    mov qword [rbx + MEMORY_MAP_INFO.reserved_bytes], -1
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_COUNTER_OVERFLOW)

.inventory_reserved_subtypes:
    cmp r8d, EFI_UNUSABLE_MEMORY
    jne .inventory_not_unusable_total
    add qword [rbx + MEMORY_MAP_INFO.unusable_bytes], rdi
    jnc .inventory_not_unusable_total
    mov qword [rbx + MEMORY_MAP_INFO.unusable_bytes], -1
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_COUNTER_OVERFLOW)
.inventory_not_unusable_total:
    cmp r8d, EFI_MEMORY_MAPPED_IO
    je .inventory_add_mmio
    cmp r8d, EFI_MEMORY_MAPPED_IO_PORT_SPACE
    jne .inventory_next_descriptor
.inventory_add_mmio:
    add qword [rbx + MEMORY_MAP_INFO.mmio_bytes], rdi
    jnc .inventory_next_descriptor
    mov qword [rbx + MEMORY_MAP_INFO.mmio_bytes], -1
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_COUNTER_OVERFLOW)
    jmp .inventory_next_descriptor

.inventory_reject_descriptor:
    inc dword [rbx + MEMORY_MAP_INFO.rejected_count]
    or dword [rbx + MEMORY_MAP_INFO.flags], (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_ENTRY_REJECTED)

.inventory_next_descriptor:
    add r13, r15
    jmp .inventory_descriptor_loop

.inventory_descriptors_done:
    ; Explicit ranges that must remain unavailable even if a future firmware
    ; map or allocator policy classifies their containing pages differently.
    ; Entries are overlays: consumers must subtract page-rounded reservations
    ; from candidate conventional ranges, not assume these lists are disjoint.
    ADD_MEMORY_RESERVATION MEMORY_RESERVATION_KERNEL, [r12 + BI_KERNEL_BASE], [r12 + BI_KERNEL_SIZE]
    ; BI_SIZE is a u32: zero-extend it. A qword load would pull the next
    ; boot-info field into the high half and inflate the reservation length.
    mov r11d, [r12 + BI_SIZE]
    ADD_MEMORY_RESERVATION MEMORY_RESERVATION_BOOTINFO, r12, r11
    ADD_MEMORY_RESERVATION MEMORY_RESERVATION_MEMORY_MAP, [r12 + BI_MEMORY_MAP], MEMORY_MAP_BUFFER_CAPACITY
    ADD_MEMORY_RESERVATION MEMORY_RESERVATION_FRAMEBUFFER, [r12 + BI_FRAMEBUFFER_BASE], [r12 + BI_FRAMEBUFFER_SIZE]
    ADD_MEMORY_RESERVATION MEMORY_RESERVATION_AP_TRAMPOLINE, [r12 + BI_AP_TRAMPOLINE_BASE], [r12 + BI_AP_TRAMPOLINE_SIZE]

    or dword [rbx + MEMORY_MAP_INFO.flags], MEMORY_MAP_FLAG_VALID
    mov eax, 1
    jmp .inventory_return

.inventory_fatal:
    xor eax, eax

.inventory_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
