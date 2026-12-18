; Project Assembly - validate a PCIe ECAM physical address against CPU width.
;
; ABI (System V AMD64):
;   RDI = read-only CPU_INFO pointer populated by cpu_detect
;   RSI = candidate physical address
;   EAX = 1 when the address is representable, otherwise 0
;
; This routine only validates the numeric address range. It does not create a
; mapping, inspect page tables, access ECAM MMIO, or touch PCI configuration.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"

GLOBAL pcie_ecam_validate_physical_address

SECTION .text

pcie_ecam_validate_physical_address:
    xor eax, eax
    test rdi, rdi
    jz .return

    ; A zeroed/older CPU_INFO record cannot establish MAXPHYADDR.
    cmp dword [rdi + CPU_INFO.max_extended_leaf], 0x80000008
    jb .return

    ; CPUID.80000008H:EAX[7:0] reports MAXPHYADDR. Long-mode CPUs use
    ; architectural widths in the inclusive 36..52-bit range supported here.
    movzx ecx, byte [rdi + CPU_INFO.physical_address_bits]
    cmp ecx, 36
    jb .return
    cmp ecx, 52
    ja .return

    ; Physical addresses occupy [0, 2^MAXPHYADDR). Width is bounded above,
    ; so this shift is defined and cannot overflow the 64-bit result.
    mov eax, 1
    shl rax, cl
    cmp rsi, rax
    jae .invalid

    mov eax, 1
    ret

.invalid:
    xor eax, eax
.return:
    ret
