; Project Assembly MADT topology summary.
; Internal ABI: madt_parse(RDI=MADT physical address, RSI=MADT_INFO*).
; The summary copies only bounded scalar fields; firmware pointers remain physical
; addresses and are not mapped or dereferenced by future drivers automatically.

%define MADT_FLAG_VALID             0
%define MADT_FLAG_PCAT_COMPAT       1
%define MADT_FLAG_LAPIC_OVERRIDE    2
%define MADT_FLAG_TRUNCATED         3

%define MADT_MAX_ENTRIES            4096
%define MADT_MAX_PROCESSORS         64
%define MADT_MAX_IOAPICS            16
%define MADT_MAX_ISO                32
%define MADT_MAX_NMI                64

%define MADT_INFO_PROCESSORS_OFFSET 40
%define MADT_INFO_IOAPICS_OFFSET    (MADT_INFO_PROCESSORS_OFFSET + MADT_MAX_PROCESSORS * 16)
%define MADT_INFO_ISO_OFFSET        (MADT_INFO_IOAPICS_OFFSET + MADT_MAX_IOAPICS * 16)
%define MADT_INFO_NMI_OFFSET        (MADT_INFO_ISO_OFFSET + MADT_MAX_ISO * 16)

struc MADT_INFO
    .flags:                 resd 1
    .entry_count:           resd 1
    .processor_count:       resd 1
    .ioapic_count:          resd 1
    .iso_count:             resd 1
    .ignored_count:         resd 1
    .local_apic_address:    resq 1
    .nmi_count:             resd 1
    .reserved:              resd 1
    .processors:            resb MADT_MAX_PROCESSORS * 16
    .ioapics:               resb MADT_MAX_IOAPICS * 16
    .interrupt_overrides:   resb MADT_MAX_ISO * 16
    .nmi_records:           resb MADT_MAX_NMI * 16
endstruc

%if MADT_INFO_PROCESSORS_OFFSET != 40
    %error "MADT_INFO processor record offset changed"
%endif
%if MADT_INFO_IOAPICS_OFFSET != 1064
    %error "MADT_INFO IOAPIC record offset changed"
%endif
%if MADT_INFO_ISO_OFFSET != 1320
    %error "MADT_INFO interrupt override offset changed"
%endif
%if MADT_INFO_NMI_OFFSET != 1832
    %error "MADT_INFO NMI record offset changed; update the internal ABI documentation"
%endif
%if MADT_INFO_size != 2856
    %error "MADT_INFO size changed; update the internal ABI documentation"
%endif
