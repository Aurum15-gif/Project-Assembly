; Project Assembly early PCI inventory.
; Internal kernel ABI: pci_enumerate(RDI=PCI_INFO*).
; Uses PCI Configuration Mechanism #1 (CF8/CFC), scans buses 0..255 and
; records at most 128 functions. Each record is a raw configuration snapshot.

%define PCI_MAX_FUNCTIONS         128
%define PCI_CONFIG_MECHANISM_1    1
%define PCI_INFO_RECORDS_OFFSET   16
%define PCI_DEVICE_RECORD_SIZE    16

struc PCI_INFO
    .device_count:          resd 1
    .truncated:             resd 1
    .config_mechanism:      resd 1
    .record_size:           resd 1
    .records:               resb PCI_MAX_FUNCTIONS * PCI_DEVICE_RECORD_SIZE
endstruc

%if PCI_INFO_records != PCI_INFO_RECORDS_OFFSET
    %error "PCI_INFO record offset changed; update the enumeration code"
%endif
%if PCI_INFO_size != (16 + PCI_MAX_FUNCTIONS * PCI_DEVICE_RECORD_SIZE)
    %error "PCI_INFO size changed; update the enumeration code"
%endif
