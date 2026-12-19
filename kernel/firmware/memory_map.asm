; Project Assembly - UEFI memory inventory and usable-range planning.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"


GLOBAL memory_map_inventory
EXTERN memory_map_collect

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

    ; Preserve the reservation pointer and align RSP for the SysV call.
    push r10
    mov rdi, rbx
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    call memory_map_collect
    pop r10
    test eax, eax
    jz .inventory_fatal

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
