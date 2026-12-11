; Project Assembly ACPI MCFG / PCIe ECAM inventory.
; Internal ABI: mcfg_parse(RDI=validated MCFG physical address,
;                           RSI=MCFG_INFO*), EAX=0 on success.
; The parser inventories ECAM apertures only. It does not map or access them.

%define MCFG_MAX_ALLOCATIONS       32
%define MCFG_ALLOCATION_SIZE       16
%define MCFG_INFO_ALLOCATIONS_OFFSET 16

%define MCFG_FLAG_TABLE_VALID      0
%define MCFG_FLAG_PARTIAL          1
%define MCFG_FLAG_TRUNCATED        2
%define MCFG_FLAG_HAS_ALLOCATIONS  3
%define MCFG_FLAG_MALFORMED        4

struc MCFG_ALLOCATION
    .base_address:          resq 1
    .segment_group:         resw 1
    .start_bus:             resb 1
    .end_bus:               resb 1
    .reserved:              resd 1
endstruc

struc MCFG_INFO
    .flags:                 resd 1
    .entry_count:           resd 1
    .rejected_count:        resd 1
    .source_count:          resd 1
    .allocations:           resb MCFG_MAX_ALLOCATIONS * MCFG_ALLOCATION_SIZE
endstruc

%if MCFG_ALLOCATION_size != MCFG_ALLOCATION_SIZE
    %error "MCFG allocation ABI must remain 16 bytes"
%endif
%if MCFG_INFO.allocations != MCFG_INFO_ALLOCATIONS_OFFSET
    %error "MCFG allocation array offset changed; update parser"
%endif
%if MCFG_INFO_size != (MCFG_INFO_ALLOCATIONS_OFFSET + MCFG_MAX_ALLOCATIONS * MCFG_ALLOCATION_SIZE)
    %error "MCFG_INFO layout changed; update the ABI documentation"
%endif
