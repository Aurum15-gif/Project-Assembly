; Fixed BSP x86-64 descriptor-table layout used by the bootstrap kernel.
; Shared by descriptor initialization and the read-only continuity auditor.
%define BSP_KERNEL_CS_SELECTOR        0x08
%define BSP_KERNEL_DS_SELECTOR        0x10
%define BSP_USER_DS_SELECTOR          0x1B ; GDT slot 3, RPL 3
%define BSP_USER_CS_SELECTOR          0x23 ; GDT slot 4, RPL 3
%define BSP_TSS_SELECTOR              0x28 ; GDT slots 5..6

%define BSP_GDT_ENTRY_COUNT              7
%define BSP_GDT_BYTE_SIZE                (BSP_GDT_ENTRY_COUNT * 8)
%define BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET 24
%define BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET 32
%define BSP_GDT_TSS_DESCRIPTOR_OFFSET    40
%define BSP_GDT_TSS_DESCRIPTOR_BYTES  16
; Set the accessed bit before loading selectors so the CPU does not mutate
; GDT bytes during later descriptor-continuity verification.
%define BSP_GDT_CODE_DESCRIPTOR       0x00AF9B000000FFFF
%define BSP_GDT_DATA_DESCRIPTOR       0x00CF93000000FFFF
%define BSP_GDT_USER_CODE_DESCRIPTOR  0x00AFFB000000FFFF
%define BSP_GDT_USER_DATA_DESCRIPTOR  0x00CFF3000000FFFF
%define BSP_GDT_TSS_ACCESS_AVAILABLE  0x89 ; value written before LTR
%define BSP_GDT_TSS_ACCESS_BUSY       0x8B ; hardware sets the busy type on LTR

%define BSP_IDT_ENTRY_COUNT           256
%define BSP_IDT_GATE_BYTES            16
%define BSP_IDT_BYTE_SIZE             (BSP_IDT_ENTRY_COUNT * BSP_IDT_GATE_BYTES)
%define BSP_IDT_INTERRUPT_GATE_ATTR   0x8E
%define BSP_IDT_USER_GATE_ATTR         0xEE ; DPL3 64-bit interrupt gate
%define BSP_USER_SYSCALL_VECTOR        0x80

%define BSP_TSS_SIZE                  104
%define BSP_TSS_LIMIT                 (BSP_TSS_SIZE - 1)
%define BSP_TSS_RSP0                  4
%define BSP_TSS_RSP1                  12
%define BSP_TSS_RSP2                  20
%define BSP_TSS_RESERVED1             28
%define BSP_TSS_IST1                  36
%define BSP_TSS_IST2                  44
%define BSP_TSS_IST3                  52
%define BSP_TSS_IST4                  60
%define BSP_TSS_IST5                  68
%define BSP_TSS_IST6                  76
%define BSP_TSS_IST7                  84
%define BSP_TSS_RESERVED2             92
%define BSP_TSS_RESERVED3             100
%define BSP_TSS_IO_MAP_BASE           102
%define BSP_TSS_STACK_BYTES           16384

%if BSP_GDT_BYTE_SIZE != 56 || BSP_GDT_ENTRY_COUNT != 7 || BSP_GDT_TSS_DESCRIPTOR_OFFSET != 40
    %error "BSP GDT must contain kernel/user code+data and a final 64-bit TSS"
%endif
%if BSP_GDT_USER_DATA_DESCRIPTOR_OFFSET != 24 || BSP_GDT_USER_CODE_DESCRIPTOR_OFFSET != 32
    %error "BSP ring-3 descriptor slots changed"
%endif
%if BSP_USER_DS_SELECTOR != 0x1B || BSP_USER_CS_SELECTOR != 0x23 || BSP_TSS_SELECTOR != 0x28
    %error "BSP selector indices/RPL values changed"
%endif
%if BSP_USER_SYSCALL_VECTOR != 128 || BSP_IDT_USER_GATE_ATTR != 0xEE
    %error "BSP user syscall gate ABI changed"
%endif
%if BSP_IDT_BYTE_SIZE != 4096
    %error "BSP IDT must contain 256 16-byte gates"
%endif
%if BSP_TSS_SIZE != 104 || BSP_TSS_LIMIT != 103
    %error "BSP TSS size/limit changed"
%endif
%if BSP_TSS_RSP0 != 4 || BSP_TSS_IST1 != 36 || BSP_TSS_IST2 != 44 || BSP_TSS_IST3 != 52
    %error "BSP TSS stack field offsets changed"
%endif
%if BSP_TSS_IO_MAP_BASE != 102 || BSP_TSS_STACK_BYTES != 16384
    %error "BSP TSS I/O map or stack allocation layout changed"
%endif
