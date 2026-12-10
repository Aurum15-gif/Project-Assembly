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

%define EFI_ACPI_RECLAIM_MEMORY       9
%define EFI_ACPI_MEMORY_NVS           10
%define EFI_MEMORY_DESCRIPTOR_MIN    40
%define EFI_MEMORY_DESCRIPTOR_MAX    4096
%define EFI_MEMORY_MAP_MAX_BYTES     0x00100000
%define EFI_PAGE_SHIFT               12

GLOBAL uefi_acpi_range_valid

SECTION .text

uefi_acpi_range_valid:
    ; Reject null/empty inputs and unreasonable map/descriptor metadata before
    ; traversing any entry. GetMemoryMap() returns an integral descriptor array.
    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp rsi, EFI_MEMORY_MAP_MAX_BYTES
    ja .invalid
    test rcx, rcx
    jz .invalid
    test r8, r8
    jz .invalid
    cmp rdx, EFI_MEMORY_DESCRIPTOR_MIN
    jb .invalid
    cmp rdx, EFI_MEMORY_DESCRIPTOR_MAX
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
    shl rdx, EFI_PAGE_SHIFT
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
