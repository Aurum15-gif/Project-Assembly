; Project Assembly early PCI inventory.
; Internal kernel ABI: pci_enumerate(RDI=PCI_INFO*).
; Uses PCI Configuration Mechanism #1 (CF8/CFC), scans buses 0..255 and
; records at most 65,536 functions. Each record is a raw configuration snapshot.

%define PCI_MAX_FUNCTIONS         65536
%define PCI_CONFIG_MECHANISM_1    1
%define PCI_INFO_RECORDS_OFFSET   16
%define PCI_DEVICE_RECORD_SIZE    16
%define PCI_DEVICE_FLAG_PRESENT   (1 << 0)

struc PCI_DEVICE_RECORD
    .vendor_device:         resd 1
    .class_revision:        resd 1
    .bus:                   resb 1
    .device:                resb 1
    .function:              resb 1
    .header_type:           resb 1
    .segment:               resw 1
    .flags:                 resw 1
endstruc

struc PCI_INFO
    .device_count:          resd 1
    .truncated:             resd 1
    .config_mechanism:      resd 1
    .record_size:           resd 1
    .records:               resb PCI_MAX_FUNCTIONS * PCI_DEVICE_RECORD_SIZE
endstruc

%if PCI_DEVICE_RECORD_size != PCI_DEVICE_RECORD_SIZE
    %error "PCI_DEVICE_RECORD layout changed; update the enumerator"
%endif
%if PCI_DEVICE_RECORD.segment != 12
    %error "PCI_DEVICE_RECORD segment offset changed"
%endif
%if PCI_DEVICE_RECORD.flags != 14
    %error "PCI_DEVICE_RECORD flags offset changed"
%endif
%if PCI_INFO.records != PCI_INFO_RECORDS_OFFSET
    %error "PCI_INFO record offset changed; update the enumeration code"
%endif
%if PCI_INFO_size != (16 + PCI_MAX_FUNCTIONS * PCI_DEVICE_RECORD_SIZE)
    %error "PCI_INFO size changed; update the enumeration code"
%endif

; Stage 5: first NVMe controller (class 01h, subclass 08h, prog-if 02h).
%define PCI_CLASS_NVME            0x010802

struc PCI_NVME_INFO
    .bar0_physical:         resq 1      ; 64-bit memory BAR0, flag bits cleared
    .vendor_device:         resd 1
    .bus:                   resb 1
    .device:                resb 1
    .function:              resb 1
    .reserved:              resb 1
endstruc

%if PCI_NVME_INFO_size != 16
    %error "PCI_NVME_INFO layout changed; update pci_find_nvme"
%endif

; M219: NVMe BAR0 bytes claimed for the controller registers (page 0) and the
; admin submission/completion doorbells (page 1, CAP.DSTRD = 0).
%define NVME_CLAIM_BYTES 0x2000

; M220: NVMe controller register offsets (NVMe base spec, section 3.1).
%define NVME_REG_CAP  0x00
%define NVME_REG_VS   0x08
%define NVME_REG_CC   0x14
%define NVME_REG_CSTS 0x1C
%define NVME_REG_AQA  0x24
%define NVME_REG_ASQ  0x28
%define NVME_REG_ACQ  0x30
%define NVME_CSTS_RDY (1 << 0)
%define NVME_CSTS_CFS (1 << 1)
; M221: CC.EN with IOSQES=6 (64-byte SQE), IOCQES=4 (16-byte CQE), NVM command
; set, 4-KiB memory pages, round-robin arbitration.
%define NVME_CC_ENABLE_VALUE  ((4 << 20) | (6 << 16) | 1)
%define NVME_ADMIN_ENTRIES    16
%define NVME_ADMIN_IDENTIFY   0x06
%define NVME_NS_NSZE            0x00
%define NVME_NS_NCAP            0x08
%define NVME_NS_NUSE            0x10
%define NVME_NS_NSFEAT          0x18
%define NVME_NS_NLBAF           0x19
%define NVME_NS_FLBAS           0x1A
%define NVME_NS_LBAF            0x80
%define NVME_NS_LBAF_SIZE       4
%define NVME_NS_LBAF_METADATA   0x00
%define NVME_NS_LBAF_DATA_SIZE  0x02
%define NVME_NS_LBAF_COUNT_MAX  16
%define NVME_POLL_LIMIT       0x04000000
; M222: I/O queue creation and the NVM Read command.
%define NVME_ADMIN_CREATE_IO_SQ 0x01
%define NVME_ADMIN_CREATE_IO_CQ 0x05
%define NVME_IO_READ            0x02
%define NVME_IO_ENTRIES         16
%define NVME_IO_WRITE           0x01
