; Project Assembly - early PCI inventory using Configuration Mechanism #1.
;
; Scans all 256 buses. It tests function zero first and checks the
; multifunction bit in the header type before examining functions 1..7.
; A fixed 65,536-function inventory avoids dynamic allocation in the bootstrap
; kernel. Enumeration is read-only with respect to PCI configuration space.
;
; ABI: pci_enumerate(RDI=PCI_INFO*), EAX=record count.
; Requires ring 0 and x86 PCI config mechanism #1 (I/O ports CF8/CFC).
; Does not enable bus mastering, alter BARs, route interrupts, or touch MMIO.

BITS 64
DEFAULT REL

%include "include/pci_info.inc"
%include "include/paging.inc"
%include "include/address_space_build.inc"

GLOBAL pci_enumerate
GLOBAL pci_find_nvme
GLOBAL nvme_mapping_target_validate
GLOBAL pci_nvme_enable_dma

SECTION .text

pci_enumerate:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov rbx, rdi                    ; summary pointer
    test rbx, rbx
    jz .no_output
    test rbx, 7                     ; PCI_INFO is an aligned fixed ABI record
    jnz .no_output
    mov rax, rbx
    add rax, PCI_INFO_size          ; reject a wrapping output extent before clearing it
    jc .no_output
    mov rdi, rbx
    xor eax, eax
    mov ecx, PCI_INFO_size / 8
    cld
    rep stosq
    mov dword [rbx + 8], PCI_CONFIG_MECHANISM_1
    mov dword [rbx + 12], PCI_DEVICE_RECORD_SIZE

    xor r12d, r12d                  ; bus 0..255
.bus_loop:
    xor r13d, r13d                  ; device 0..31
.device_loop:
    ; Probe function zero. Vendor ID 0xFFFF means no function is present.
    mov edi, r12d
    mov esi, r13d
    xor edx, edx
    xor ecx, ecx                    ; offset 0x00: vendor/device ID
    call pci_config_read32
    cmp ax, 0xFFFF
    je .next_device

    ; Header type is byte 0x0E (bits 16..23 of dword at offset 0x0C).
    mov edi, r12d
    mov esi, r13d
    xor edx, edx
    mov ecx, 0x0C
    call pci_config_read32
    mov r15d, eax
    shr r15d, 16
    and r15d, 0xFF
    xor r14d, r14d                  ; function zero always exists
    test r15b, 0x80
    jnz .multifunction
    xor r15d, r15d                  ; single-function device: function zero only
    jmp .function_loop
.multifunction:
    mov r15d, 7                     ; multifunction device: function 0..7

.function_loop:
    mov edi, r12d
    mov esi, r13d
    mov edx, r14d
    xor ecx, ecx
    call pci_config_read32
    cmp ax, 0xFFFF
    je .next_function
    mov r9d, eax                    ; vendor/device ID

    mov edi, r12d
    mov esi, r13d
    mov edx, r14d
    mov ecx, 0x08                   ; revision/progIF/subclass/class
    call pci_config_read32
    mov r10d, eax

    mov edi, r12d
    mov esi, r13d
    mov edx, r14d
    mov ecx, 0x0C                   ; header type
    call pci_config_read32
    shr eax, 16
    and eax, 0xFF
    mov r11d, eax

    ; Refuse to write past the bounded inventory. Truncation is explicit.
    mov eax, [rbx + PCI_INFO.device_count]
    cmp eax, PCI_MAX_FUNCTIONS
    jae .inventory_full
    shl eax, 4
    lea r8, [rbx + PCI_INFO_RECORDS_OFFSET + rax]
    mov [r8 + PCI_DEVICE_RECORD.vendor_device], r9d
    mov [r8 + PCI_DEVICE_RECORD.class_revision], r10d
    mov [r8 + PCI_DEVICE_RECORD.bus], r12b
    mov [r8 + PCI_DEVICE_RECORD.device], r13b
    mov [r8 + PCI_DEVICE_RECORD.function], r14b
    mov [r8 + PCI_DEVICE_RECORD.header_type], r11b
    mov word [r8 + PCI_DEVICE_RECORD.segment], 0 ; legacy mechanism-1 is segment zero
    mov word [r8 + PCI_DEVICE_RECORD.flags], PCI_DEVICE_FLAG_PRESENT
    inc dword [rbx + PCI_INFO.device_count]

.next_function:
    inc r14d
    cmp r14d, r15d
    jbe .function_loop
.next_device:
    inc r13d
    cmp r13d, 32
    jb .device_loop
    inc r12d
    cmp r12d, 256
    jb .bus_loop
    jmp .complete

.inventory_full:
    mov dword [rbx + PCI_INFO.truncated], 1
.complete:
    mov eax, [rbx + PCI_INFO.device_count]
    jmp .exit
.no_output:
    xor eax, eax
.exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; pci_config_read32(EDI=bus, ESI=device, EDX=function, ECX=register offset)
; -> EAX=configuration dword. Uses legacy PCI configuration mechanism #1.
; The I/O address is naturally dword-aligned; low register bits are masked.
pci_config_read32:
    ; Reject malformed BDF/register inputs rather than silently masking them
    ; into a different function. Invalid requests perform no port I/O.
    cmp edi, 0xFF
    ja .invalid_request
    cmp esi, 31
    ja .invalid_request
    cmp edx, 7
    ja .invalid_request
    cmp ecx, 0xFC
    ja .invalid_request
    test ecx, 3
    jnz .invalid_request

    mov eax, edi
    shl eax, 16
    or eax, 0x80000000
    mov r8d, esi
    and r8d, 0x1F
    shl r8d, 11
    or eax, r8d
    mov r8d, edx
    and r8d, 0x07
    shl r8d, 8
    or eax, r8d
    and ecx, 0xFC
    or eax, ecx
    mov dx, 0x0CF8
    out dx, eax
    mov dx, 0x0CFC
    in eax, dx
    ret
.invalid_request:
    mov eax, 0xFFFFFFFF           ; vendor ID 0xFFFF denotes no function
    ret

; pci_find_nvme(RDI=PCI_INFO*, RSI=PCI_NVME_INFO*)
; Finds the first inventoried NVMe controller and reads its BAR0. EAX=1 only
; when BAR0 is a nonzero 64-bit memory BAR; otherwise EAX=0 and the output is
; zeroed. Read-only: it does not size BARs, enable decoding, or touch MMIO.
pci_find_nvme:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    test r12, r12
    jz .nvme_none_no_output
    xor eax, eax
    mov [r12], rax
    mov [r12 + 8], rax
    test rbx, rbx
    jz .nvme_none
    mov r13d, [rbx + PCI_INFO.device_count]
    cmp r13d, PCI_MAX_FUNCTIONS
    ja .nvme_none
    lea r8, [rbx + PCI_INFO.records]
    xor r9d, r9d
.nvme_scan:
    cmp r9d, r13d
    jae .nvme_none
    mov eax, [r8 + PCI_DEVICE_RECORD.class_revision]
    shr eax, 8
    cmp eax, PCI_CLASS_NVME
    je .nvme_found
    add r8, PCI_DEVICE_RECORD_SIZE
    inc r9d
    jmp .nvme_scan
.nvme_found:
    mov rbx, r8                     ; matching inventory record
    movzx edi, byte [rbx + PCI_DEVICE_RECORD.bus]
    movzx esi, byte [rbx + PCI_DEVICE_RECORD.device]
    movzx edx, byte [rbx + PCI_DEVICE_RECORD.function]
    mov ecx, 0x10                   ; BAR0
    call pci_config_read32
    mov r13d, eax
    and eax, 0x7
    cmp eax, 0x4                    ; memory space, 64-bit type
    jne .nvme_none
    movzx edi, byte [rbx + PCI_DEVICE_RECORD.bus]
    movzx esi, byte [rbx + PCI_DEVICE_RECORD.device]
    movzx edx, byte [rbx + PCI_DEVICE_RECORD.function]
    mov ecx, 0x14                   ; BAR1 = BAR0 upper half
    call pci_config_read32
    shl rax, 32
    and r13d, 0xFFFFFFF0
    or rax, r13
    test rax, rax
    jz .nvme_none
    mov [r12 + PCI_NVME_INFO.bar0_physical], rax
    mov eax, [rbx + PCI_DEVICE_RECORD.vendor_device]
    mov [r12 + PCI_NVME_INFO.vendor_device], eax
    mov al, [rbx + PCI_DEVICE_RECORD.bus]
    mov [r12 + PCI_NVME_INFO.bus], al
    mov al, [rbx + PCI_DEVICE_RECORD.device]
    mov [r12 + PCI_NVME_INFO.device], al
    mov al, [rbx + PCI_DEVICE_RECORD.function]
    mov [r12 + PCI_NVME_INFO.function], al
    mov eax, 1
    jmp .nvme_return
.nvme_none:
    xor eax, eax
    mov [r12], rax
    mov [r12 + 8], rax
.nvme_none_no_output:
    xor eax, eax
.nvme_return:
    pop r13
    pop r12
    pop rbx
    ret

; M220 planner target callback for the NVMe BAR0 register page:
; RDI=physical page, ESI=owner ID, EDX=complete map flags,
; RCX=ADDRESS_SPACE_MAPPING_OWNER_CONTEXT *. EAX=1 only for the exact claimed
; page with the stable "NVME" owner and supervisor RW/NX PAT-index-3 flags.
nvme_mapping_target_validate:
    test rdi, 0xFFF
    jnz .nvme_target_no
    cmp esi, 0x454D564E
    jne .nvme_target_no
    cmp edx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    jne .nvme_target_no
    test rcx, rcx
    jz .nvme_target_no
    test rcx, 7
    jnz .nvme_target_no
    cmp dword [rcx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags], ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
    jne .nvme_target_no
    mov rax, [rcx + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.nvme_physical_base]
    test rax, rax
    jz .nvme_target_no
    cmp rdi, rax
    jb .nvme_target_no
    add rax, NVME_CLAIM_BYTES
    cmp rdi, rax
    jae .nvme_target_no
    mov eax, 1
    ret
.nvme_target_no:
    xor eax, eax
    ret

; M221: pci_nvme_enable_dma(RDI=PCI_NVME_INFO *) sets Memory Space and Bus
; Master in the controller's PCI command register so it can DMA its admin
; queues. The status half is written as zero so no RW1C status bit is
; cleared. Returns the new command/status dword in EAX.
pci_nvme_enable_dma:
    push rbx
    mov rbx, rdi
    movzx edi, byte [rbx + PCI_NVME_INFO.bus]
    movzx esi, byte [rbx + PCI_NVME_INFO.device]
    movzx edx, byte [rbx + PCI_NVME_INFO.function]
    mov ecx, 0x04
    call pci_config_read32
    and eax, 0x0000FFFF
    or eax, 0x00000006
    mov r9d, eax
    movzx edi, byte [rbx + PCI_NVME_INFO.bus]
    movzx esi, byte [rbx + PCI_NVME_INFO.device]
    movzx edx, byte [rbx + PCI_NVME_INFO.function]
    mov eax, edi
    shl eax, 16
    or eax, 0x80000000
    shl esi, 11
    or eax, esi
    shl edx, 8
    or eax, edx
    or eax, 0x04
    mov dx, 0x0CF8
    out dx, eax
    mov eax, r9d
    mov dx, 0x0CFC
    out dx, eax
    movzx edi, byte [rbx + PCI_NVME_INFO.bus]
    movzx esi, byte [rbx + PCI_NVME_INFO.device]
    movzx edx, byte [rbx + PCI_NVME_INFO.function]
    mov ecx, 0x04
    call pci_config_read32
    pop rbx
    ret
