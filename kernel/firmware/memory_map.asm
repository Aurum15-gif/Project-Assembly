; Project Assembly - UEFI memory-map range validation for ACPI tables.
;
; The memory map is preserved by the bootloader before ExitBootServices.
; ACPI tables loaded at boot time are accepted only from EFI ACPI Reclaim
; Memory (type 9) or EFI ACPI Memory NVS (type 10) descriptors.
;
; ABI: uefi_acpi_range_valid(
;        RDI=memory-map pointer, RSI=map byte length,
;        RDX=descriptor size, RCX=physical address, R8=byte length)
;      EAX=1 only when the complete nonempty range lies in one allowed
;      descriptor. EAX=0 for malformed maps, arithmetic overflow, or a range
;      not contained by an ACPI descriptor.
;
; EFI_MEMORY_DESCRIPTOR base fields: Type +0, PhysicalStart +8,
; VirtualStart +16, NumberOfPages +24, Attribute +32. Later descriptor
; versions may append fields, so the caller-provided stride is respected.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"


GLOBAL uefi_acpi_range_valid
GLOBAL memory_map_inventory

SECTION .text

uefi_acpi_range_valid:
    ; Reject null/empty inputs and unreasonable map/descriptor metadata before
    ; traversing any entry. GetMemoryMap() returns an integral descriptor array.
    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp rsi, MEMORY_MAP_MAX_BYTES
    ja .invalid
    test rcx, rcx
    jz .invalid
    test r8, r8
    jz .invalid
    cmp rdx, MEMORY_MAP_DESCRIPTOR_MIN
    jb .invalid
    cmp rdx, MEMORY_MAP_DESCRIPTOR_MAX
    ja .invalid
    test rdx, 7                     ; descriptor structures are 8-byte aligned
    jnz .invalid

    ; The map and requested range must both have non-wrapping end addresses.
    mov rax, rdi
    add rax, rsi
    jc .invalid
    mov r9, rcx
    add r9, r8
    jc .invalid

    ; Validate that the map consists of complete descriptors. DIV also gives a
    ; strict upper bound on iteration count from the fixed 1 MiB map capacity.
    mov r10, rdx
    mov rax, rsi
    xor edx, edx
    div r10
    test rdx, rdx
    jnz .invalid
    test rax, rax
    jz .invalid
    mov rsi, rax                    ; remaining descriptor count

.descriptor_loop:
    cmp dword [rdi], EFI_ACPI_RECLAIM_MEMORY
    je .allowed_type
    cmp dword [rdi], EFI_ACPI_MEMORY_NVS
    jne .next_descriptor

.allowed_type:
    mov rax, [rdi + 8]              ; PhysicalStart
    mov rdx, [rdi + 24]             ; NumberOfPages
    test rdx, rdx
    jz .next_descriptor
    mov rax, rdx
    shr rax, 52                    ; reject page counts that overflow << 12
    test rax, rax
    jnz .next_descriptor
    mov rax, [rdi + 8]             ; PhysicalStart
    test rax, 0xFFF                ; EFI descriptors are page-aligned
    jnz .next_descriptor
    mov rdx, [rdi + 24]
    shl rdx, MEMORY_MAP_PAGE_SHIFT
    add rdx, rax                    ; exclusive descriptor end
    jc .next_descriptor

    cmp rcx, rax                    ; requested start >= descriptor start
    jb .next_descriptor
    cmp r9, rdx                    ; requested end <= descriptor end
    jbe .valid

.next_descriptor:
    add rdi, r10
    dec rsi
    jnz .descriptor_loop

.invalid:
    xor eax, eax
    ret

.valid:
    mov eax, 1
    ret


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

; Subtract one already page-rounded blocked interval [R8,R9) from the
; current candidate group [plan.group_start, plan.output_count). The group is
; always at the end of the output array while one source candidate is processed.
%define PLAN_LOCAL_BLOCK_BASE  0
%define PLAN_LOCAL_BLOCK_END   8
%define PLAN_LOCAL_CANDIDATE   16
%define PLAN_LOCAL_BLOCKER    20
%define PLAN_LOCAL_GROUP_START 24
%define PLAN_LOCAL_SEGMENT    28
%define PLAN_LOCAL_OUTER      32
%define PLAN_LOCAL_INNER      36
%define PLAN_LOCAL_TEMP_A     40
%define PLAN_LOCAL_TEMP_B     48
%define PLAN_LOCAL_TEMP_C     56

%macro APPLY_USABLE_BLOCK 0
    mov [rsp + PLAN_LOCAL_BLOCK_BASE], r8
    mov [rsp + PLAN_LOCAL_BLOCK_END], r9
    mov eax, [rsp + PLAN_LOCAL_GROUP_START]
    mov [rsp + PLAN_LOCAL_SEGMENT], eax
%%scan:
    mov ecx, [rsp + PLAN_LOCAL_SEGMENT]
    cmp ecx, [rbx + MEMORY_USABLE_INFO.output_count]
    jae %%done
    mov rdi, rcx
    shl rdi, 4
    lea rsi, [rbp + rdi]
    mov rax, [rsi + MEMORY_USABLE_RANGE.base]
    mov rdx, rax
    add rdx, [rsi + MEMORY_USABLE_RANGE.length]
    mov r8, [rsp + PLAN_LOCAL_BLOCK_BASE]
    mov r9, [rsp + PLAN_LOCAL_BLOCK_END]

    ; Disjoint intervals do not alter the candidate segment.
    cmp r8, rdx
    jae %%next
    cmp r9, rax
    jbe %%next

    ; A block covering the whole segment removes it and compacts this group.
    cmp r8, rax
    ja %%not_left_edge
    cmp r9, rdx
    jae %%remove
    ; The block cuts the segment's left edge.
    mov [rsi + MEMORY_USABLE_RANGE.base], r9
    sub rdx, r9
    mov [rsi + MEMORY_USABLE_RANGE.length], rdx
    jmp %%next

%%not_left_edge:
    ; The block cuts the segment's right edge.
    cmp r9, rdx
    jb %%interior
    sub r8, rax
    mov [rsi + MEMORY_USABLE_RANGE.length], r8
    jmp %%next

%%interior:
    ; An interior block splits one segment into a left and right remainder.
    mov r8d, [rbx + MEMORY_USABLE_INFO.output_count]
    cmp r8d, r15d
    jae .plan_capacity_fail
    ; Left remainder ends at block_start.
    mov r8, [rsp + PLAN_LOCAL_BLOCK_BASE]
    sub r8, rax
    mov [rsi + MEMORY_USABLE_RANGE.length], r8
    mov r8d, [rbx + MEMORY_USABLE_INFO.output_count]
    mov rdi, r8
    shl rdi, 4
    lea rdi, [rbp + rdi]
    mov r8, rdx
    sub r8, [rsp + PLAN_LOCAL_BLOCK_END]
    mov r9, [rsp + PLAN_LOCAL_BLOCK_END]
    mov [rdi + MEMORY_USABLE_RANGE.base], r9
    mov [rdi + MEMORY_USABLE_RANGE.length], r8
    inc dword [rbx + MEMORY_USABLE_INFO.output_count]
    jmp %%next

%%remove:
    ; Shift only the current candidate's tail; earlier candidate groups remain
    ; untouched. No future group has been appended yet.
    mov esi, ecx
    inc esi
    shl rsi, 4
    lea rsi, [rbp + rsi]
    mov edi, ecx
    shl rdi, 4
    lea rdi, [rbp + rdi]
    mov ecx, [rbx + MEMORY_USABLE_INFO.output_count]
    sub ecx, [rsp + PLAN_LOCAL_SEGMENT]
    dec ecx
    shl rcx, 1
    cld
    rep movsq
    dec dword [rbx + MEMORY_USABLE_INFO.output_count]
    jmp %%scan

%%next:
    inc dword [rsp + PLAN_LOCAL_SEGMENT]
    jmp %%scan
%%done:
%endmacro

; Build a canonical, page-aligned list of candidate usable ranges. This routine
; is deliberately fail-closed: partial/truncated inventories, overlapping
; conventional descriptors, malformed reservations, and output exhaustion
; produce no VALID result. It never allocates a page or changes a mapping.
;
; System V AMD64 ABI:
;   RDI = complete MEMORY_MAP_INFO from memory_map_inventory
;   RSI = writable MEMORY_USABLE_INFO
;   RDX = MEMORY_USABLE_RANGE output array
;   ECX = output capacity (1..MEMORY_USABLE_MAX_RANGES)
;   EAX = 1 for a complete plan, 0 otherwise.
GLOBAL memory_map_plan_usable
memory_map_plan_usable:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 64

    mov r12, rdi                    ; input inventory summary
    mov rbx, rsi                    ; output plan summary
    mov rbp, rdx                    ; output range array
    mov r15d, ecx                   ; output capacity

    test r12, r12
    jz .plan_input_fail
    test r12, 7
    jnz .plan_input_fail
    test rbx, rbx
    jz .plan_input_fail
    test rbx, 7
    jnz .plan_input_fail
    test rbp, rbp
    jz .plan_input_fail
    test rbp, 7
    jnz .plan_input_fail
    test r15d, r15d
    jz .plan_input_fail
    cmp r15d, MEMORY_USABLE_MAX_RANGES
    ja .plan_input_fail

    ; A planner must never treat a truncated or partially validated inventory
    ; as complete. Each input descriptor must have a stored detail record.
    mov eax, [r12 + MEMORY_MAP_INFO.flags]
    test eax, MEMORY_MAP_FLAG_VALID
    jz .plan_input_fail
    test eax, (MEMORY_MAP_FLAG_PARTIAL | MEMORY_MAP_FLAG_TRUNCATED | MEMORY_MAP_FLAG_ENTRY_REJECTED | MEMORY_MAP_FLAG_COUNTER_OVERFLOW | MEMORY_MAP_FLAG_RESERVATION_REJECTED)
    jnz .plan_input_fail
    mov eax, [r12 + MEMORY_MAP_INFO.valid_count]
    cmp eax, [r12 + MEMORY_MAP_INFO.stored_count]
    jne .plan_input_fail
    cmp eax, [r12 + MEMORY_MAP_INFO.descriptor_count]
    jne .plan_input_fail
    test eax, eax
    jz .plan_input_fail
    cmp eax, MEMORY_MAP_MAX_RANGES
    ja .plan_input_fail
    cmp eax, [r12 + MEMORY_MAP_INFO.ranges_capacity]
    ja .plan_input_fail
    cmp dword [r12 + MEMORY_MAP_INFO.reservation_count], MEMORY_MAP_MAX_RESERVATIONS
    jne .plan_input_fail
    cmp dword [r12 + MEMORY_MAP_INFO.reservations_capacity], MEMORY_MAP_MAX_RESERVATIONS
    jne .plan_input_fail

    mov r14, [r12 + MEMORY_MAP_INFO.ranges_pointer]
    mov r13, [r12 + MEMORY_MAP_INFO.reservations_pointer]
    test r14, r14
    jz .plan_input_fail
    test r14, 7
    jnz .plan_input_fail
    test r13, r13
    jz .plan_input_fail
    test r13, 7
    jnz .plan_input_fail

    ; Validate all array extents before dereferencing them.
    mov eax, [r12 + MEMORY_MAP_INFO.stored_count]
    shl rax, 5
    add rax, r14
    jc .plan_input_fail
    mov eax, [r12 + MEMORY_MAP_INFO.reservation_count]
    imul rax, MEMORY_RESERVATION_size
    add rax, r13
    jc .plan_input_fail
    mov rax, r15
    shl rax, 4
    add rax, rbp
    jc .plan_input_fail

    ; Clear the output record only after top-level structure is trusted.
    mov rdi, rbx
    xor eax, eax
    mov ecx, MEMORY_USABLE_INFO_size / 8
    cld
    rep stosq
    mov [rbx + MEMORY_USABLE_INFO.ranges_pointer], rbp
    mov [rbx + MEMORY_USABLE_INFO.ranges_capacity], r15d

    mov r13d, [r12 + MEMORY_MAP_INFO.stored_count]
    mov r14, [r12 + MEMORY_MAP_INFO.ranges_pointer]
    mov r10, [r12 + MEMORY_MAP_INFO.reservations_pointer]
    mov r11d, [r12 + MEMORY_MAP_INFO.reservation_count]

    ; Validate typed input ranges and checked physical extents.
    mov dword [rsp + PLAN_LOCAL_CANDIDATE], 0
.plan_validate_ranges:
    mov eax, [rsp + PLAN_LOCAL_CANDIDATE]
    cmp eax, r13d
    jae .plan_validate_reservations_start
    mov rdi, rax
    shl rdi, 5
    add rdi, r14
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_VALID
    jz .plan_input_fail_after_clear
    mov eax, [rdi + MEMORY_RANGE.flags]
    and eax, (MEMORY_RANGE_FLAG_CONVENTIONAL | MEMORY_RANGE_FLAG_RESERVED)
    cmp eax, MEMORY_RANGE_FLAG_CONVENTIONAL
    je .plan_validate_descriptor_extent
    cmp eax, MEMORY_RANGE_FLAG_RESERVED
    jne .plan_input_fail_after_clear
.plan_validate_descriptor_extent:
    mov rax, [rdi + MEMORY_RANGE.base]
    mov rcx, [rdi + MEMORY_RANGE.length]
    test rcx, rcx
    jz .plan_input_fail_after_clear
    test rax, 0xFFF
    jnz .plan_input_fail_after_clear
    test rcx, 0xFFF
    jnz .plan_input_fail_after_clear
    add rax, rcx
    jc .plan_overflow_fail
    inc dword [rsp + PLAN_LOCAL_CANDIDATE]
    jmp .plan_validate_ranges

.plan_validate_reservations_start:
    mov dword [rsp + PLAN_LOCAL_BLOCKER], 0
.plan_validate_reservations:
    mov eax, [rsp + PLAN_LOCAL_BLOCKER]
    cmp eax, r11d
    jae .plan_check_conventional_overlaps_start
    mov rdi, rax
    imul rdi, MEMORY_RESERVATION_size
    add rdi, r10
    cmp dword [rdi + MEMORY_RESERVATION.flags], MEMORY_RESERVATION_FLAG_VALID
    jne .plan_input_fail_after_clear
    mov rax, [rdi + MEMORY_RESERVATION.base]
    mov rcx, [rdi + MEMORY_RESERVATION.length]
    test rax, rax
    jz .plan_input_fail_after_clear
    test rcx, rcx
    jz .plan_input_fail_after_clear
    add rax, rcx
    jc .plan_overflow_fail
    add rax, 0xFFF               ; round the exclusive end up to a page
    jc .plan_overflow_fail
    inc dword [rsp + PLAN_LOCAL_BLOCKER]
    jmp .plan_validate_reservations

    ; Overlapping conventional descriptors are ambiguous firmware input. Do
    ; not emit duplicate physical pages; reject the entire candidate plan.
.plan_check_conventional_overlaps_start:
    mov dword [rsp + PLAN_LOCAL_OUTER], 0
.plan_check_conventional_outer:
    mov eax, [rsp + PLAN_LOCAL_OUTER]
    cmp eax, r13d
    jae .plan_generate_start
    mov rdi, rax
    shl rdi, 5
    add rdi, r14
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_CONVENTIONAL
    jz .plan_overlap_outer_next
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME
    jnz .plan_overlap_outer_next
    mov rax, [rdi + MEMORY_RANGE.base]
    mov rcx, [rdi + MEMORY_RANGE.length]
    add rcx, rax
    mov [rsp + PLAN_LOCAL_TEMP_A], rax
    mov [rsp + PLAN_LOCAL_TEMP_B], rcx
    mov eax, [rsp + PLAN_LOCAL_OUTER]
    inc eax
    mov [rsp + PLAN_LOCAL_INNER], eax
.plan_check_conventional_inner:
    mov eax, [rsp + PLAN_LOCAL_INNER]
    cmp eax, r13d
    jae .plan_overlap_outer_next
    mov rsi, rax
    shl rsi, 5
    add rsi, r14
    test dword [rsi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_CONVENTIONAL
    jz .plan_overlap_inner_next
    test dword [rsi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME
    jnz .plan_overlap_inner_next
    mov r8, [rsi + MEMORY_RANGE.base]
    mov r9, [rsi + MEMORY_RANGE.length]
    add r9, r8
    cmp r8, [rsp + PLAN_LOCAL_TEMP_B]
    jae .plan_overlap_inner_next
    cmp r9, [rsp + PLAN_LOCAL_TEMP_A]
    ja .plan_overlap_fail
.plan_overlap_inner_next:
    inc dword [rsp + PLAN_LOCAL_INNER]
    jmp .plan_check_conventional_inner
.plan_overlap_outer_next:
    inc dword [rsp + PLAN_LOCAL_OUTER]
    jmp .plan_check_conventional_outer

.plan_generate_start:
    mov dword [rsp + PLAN_LOCAL_CANDIDATE], 0
.plan_generate_candidate:
    mov eax, [rsp + PLAN_LOCAL_CANDIDATE]
    cmp eax, r13d
    jae .plan_sort_start
    mov rdi, rax
    shl rdi, 5
    add rdi, r14
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_CONVENTIONAL
    jz .plan_next_candidate
    ; Runtime-attributed ranges are never offered as ordinary RAM, even if
    ; firmware reports the conventional type bit on the same descriptor.
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME
    jnz .plan_next_candidate
    ; Allocator candidates must be ordinary WB-capable RAM. The inventory marks
    ; conflicting cache modes and unsupported platform attributes explicitly.
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_MAP_INELIGIBLE
    jnz .plan_next_candidate

    mov eax, [rbx + MEMORY_USABLE_INFO.output_count]
    cmp eax, r15d
    jae .plan_capacity_fail
    mov [rsp + PLAN_LOCAL_GROUP_START], eax
    mov rax, [rdi + MEMORY_RANGE.base]
    mov rdx, [rdi + MEMORY_RANGE.length]
    mov ecx, [rsp + PLAN_LOCAL_GROUP_START]
    shl rcx, 4
    lea rsi, [rbp + rcx]
    mov [rsi + MEMORY_USABLE_RANGE.base], rax
    mov [rsi + MEMORY_USABLE_RANGE.length], rdx
    inc dword [rbx + MEMORY_USABLE_INFO.output_count]
    inc dword [rbx + MEMORY_USABLE_INFO.candidate_count]

    ; Subtract every non-conventional firmware descriptor from this candidate.
    mov dword [rsp + PLAN_LOCAL_BLOCKER], 0
.plan_subtract_descriptors:
    mov eax, [rsp + PLAN_LOCAL_BLOCKER]
    cmp eax, r13d
    jae .plan_subtract_reservations_start
    mov rdi, rax
    shl rdi, 5
    add rdi, r14
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RESERVED
    jnz .plan_subtract_descriptor_block
    test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME
    jz .plan_subtract_descriptor_next
.plan_subtract_descriptor_block:
    mov r8, [rdi + MEMORY_RANGE.base]
    mov r9, [rdi + MEMORY_RANGE.length]
    add r9, r8                    ; prevalidated descriptor end
    inc dword [rbx + MEMORY_USABLE_INFO.blocked_count]
    APPLY_USABLE_BLOCK
.plan_subtract_descriptor_next:
    inc dword [rsp + PLAN_LOCAL_BLOCKER]
    jmp .plan_subtract_descriptors

.plan_subtract_reservations_start:
    mov dword [rsp + PLAN_LOCAL_BLOCKER], 0
.plan_subtract_reservations:
    mov eax, [rsp + PLAN_LOCAL_BLOCKER]
    cmp eax, r11d
    jae .plan_subtract_page_zero
    mov rdi, rax
    imul rdi, MEMORY_RESERVATION_size
    add rdi, r10
    mov r8, [rdi + MEMORY_RESERVATION.base]
    and r8, -4096
    mov r9, [rdi + MEMORY_RESERVATION.base]
    add r9, [rdi + MEMORY_RESERVATION.length]
    add r9, 0xFFF
    jc .plan_overflow_fail
    and r9, -4096
    APPLY_USABLE_BLOCK
    inc dword [rbx + MEMORY_USABLE_INFO.blocked_count]
    inc dword [rsp + PLAN_LOCAL_BLOCKER]
    jmp .plan_subtract_reservations

.plan_subtract_page_zero:
    ; Physical address 0 means "no allocation" to every consumer, and some
    ; firmware reports page 0 as conventional RAM. Never offer that page.
    xor r8d, r8d
    mov r9d, 0x1000
    APPLY_USABLE_BLOCK
.plan_next_candidate:
    inc dword [rsp + PLAN_LOCAL_CANDIDATE]
    jmp .plan_generate_candidate

    ; Sort by base so later consumers can traverse monotonically.
.plan_sort_start:
    mov dword [rsp + PLAN_LOCAL_OUTER], 1
.plan_sort_outer:
    mov eax, [rsp + PLAN_LOCAL_OUTER]
    cmp eax, [rbx + MEMORY_USABLE_INFO.output_count]
    jae .plan_merge_start
    mov [rsp + PLAN_LOCAL_INNER], eax
.plan_sort_inner:
    mov eax, [rsp + PLAN_LOCAL_INNER]
    test eax, eax
    jz .plan_sort_next_outer
    mov rdi, rax
    shl rdi, 4
    lea rsi, [rbp + rdi]
    sub rdi, 16
    lea rdi, [rbp + rdi]
    mov rax, [rdi + MEMORY_USABLE_RANGE.base]
    cmp rax, [rsi + MEMORY_USABLE_RANGE.base]
    jbe .plan_sort_next_outer
    mov rdx, [rdi + MEMORY_USABLE_RANGE.length]
    mov rcx, [rsi + MEMORY_USABLE_RANGE.base]
    mov r8, [rsi + MEMORY_USABLE_RANGE.length]
    mov [rdi + MEMORY_USABLE_RANGE.base], rcx
    mov [rdi + MEMORY_USABLE_RANGE.length], r8
    mov [rsi + MEMORY_USABLE_RANGE.base], rax
    mov [rsi + MEMORY_USABLE_RANGE.length], rdx
    dec dword [rsp + PLAN_LOCAL_INNER]
    jmp .plan_sort_inner
.plan_sort_next_outer:
    inc dword [rsp + PLAN_LOCAL_OUTER]
    jmp .plan_sort_outer

    ; Merge adjacent output ranges and reject any residual overlap.
.plan_merge_start:
    mov eax, [rbx + MEMORY_USABLE_INFO.output_count]
    test eax, eax
    jz .plan_success
    mov dword [rsp + PLAN_LOCAL_OUTER], 0 ; read index
    mov dword [rsp + PLAN_LOCAL_INNER], 0 ; write index
.plan_merge_loop:
    mov eax, [rsp + PLAN_LOCAL_OUTER]
    cmp eax, [rbx + MEMORY_USABLE_INFO.output_count]
    jae .plan_merge_done
    mov rdi, rax
    shl rdi, 4
    lea rsi, [rbp + rdi]             ; current range
    mov ecx, [rsp + PLAN_LOCAL_INNER]
    mov rdi, rcx
    shl rdi, 4
    lea rdi, [rbp + rdi]             ; last written range
    cmp eax, ecx
    je .plan_merge_first
    mov rax, [rdi + MEMORY_USABLE_RANGE.base]
    mov rdx, rax
    add rdx, [rdi + MEMORY_USABLE_RANGE.length]
    jc .plan_overflow_fail
    mov rcx, [rsi + MEMORY_USABLE_RANGE.base]
    cmp rcx, rdx
    jb .plan_overlap_fail
    ja .plan_merge_append
    ; Adjacent page ranges are combined.
    mov r8, [rsi + MEMORY_USABLE_RANGE.length]
    add r8, rdx
    jc .plan_overflow_fail
    sub r8, [rdi + MEMORY_USABLE_RANGE.base]
    mov [rdi + MEMORY_USABLE_RANGE.length], r8
    jmp .plan_merge_next_read
.plan_merge_first:
    ; First range is already in the compacted output.
    jmp .plan_merge_next_read
.plan_merge_append:
    inc dword [rsp + PLAN_LOCAL_INNER]
    mov ecx, [rsp + PLAN_LOCAL_INNER]
    cmp ecx, [rsp + PLAN_LOCAL_OUTER]
    je .plan_merge_next_read
    mov rdi, rcx
    shl rdi, 4
    lea rdi, [rbp + rdi]
    mov rax, [rsi + MEMORY_USABLE_RANGE.base]
    mov rdx, [rsi + MEMORY_USABLE_RANGE.length]
    mov [rdi + MEMORY_USABLE_RANGE.base], rax
    mov [rdi + MEMORY_USABLE_RANGE.length], rdx
.plan_merge_next_read:
    inc dword [rsp + PLAN_LOCAL_OUTER]
    jmp .plan_merge_loop
.plan_merge_done:
    mov eax, [rsp + PLAN_LOCAL_INNER]
    inc eax
    mov [rbx + MEMORY_USABLE_INFO.output_count], eax

    ; Sum non-overlapping, page-aligned output ranges with checked arithmetic.
    mov dword [rsp + PLAN_LOCAL_OUTER], 0
.plan_total_loop:
    mov eax, [rsp + PLAN_LOCAL_OUTER]
    cmp eax, [rbx + MEMORY_USABLE_INFO.output_count]
    jae .plan_success
    mov rdi, rax
    shl rdi, 4
    lea rdi, [rbp + rdi]
    mov rax, [rdi + MEMORY_USABLE_RANGE.base]
    mov rdx, [rdi + MEMORY_USABLE_RANGE.length]
    test rdx, 0xFFF
    jnz .plan_input_fail_after_clear
    add [rbx + MEMORY_USABLE_INFO.usable_bytes], rdx
    jc .plan_overflow_fail
    shr rdx, MEMORY_MAP_PAGE_SHIFT
    add [rbx + MEMORY_USABLE_INFO.page_count], rdx
    jc .plan_overflow_fail
    inc dword [rsp + PLAN_LOCAL_OUTER]
    jmp .plan_total_loop

.plan_success:
    or dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_VALID
    mov eax, 1
    jmp .plan_return
.plan_overlap_fail:
    or dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_OVERLAP
    xor eax, eax
    jmp .plan_return
.plan_capacity_fail:
    or dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_CAPACITY
    xor eax, eax
    jmp .plan_return
.plan_overflow_fail:
    or dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_OVERFLOW
    xor eax, eax
    jmp .plan_return
.plan_input_fail_after_clear:
    or dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_INPUT_INVALID
    xor eax, eax
    jmp .plan_return
.plan_input_fail:
    ; If the output summary pointer itself is usable, clear any stale VALID bit
    ; and leave an explicit INPUT_INVALID status on every early failure.
    test rbx, rbx
    jz .plan_input_fail_no_output
    test rbx, 7
    jnz .plan_input_fail_no_output
    mov rdi, rbx
    xor eax, eax
    mov ecx, MEMORY_USABLE_INFO_size / 8
    cld
    rep stosq
    mov dword [rbx + MEMORY_USABLE_INFO.flags], MEMORY_USABLE_FLAG_INPUT_INVALID
.plan_input_fail_no_output:
    xor eax, eax
.plan_return:
    add rsp, 64
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
