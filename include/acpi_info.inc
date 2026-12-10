; Project Assembly ACPI discovery record.
; Internal kernel ABI: acpi_discover(RDI=RSDP, RSI=ACPI_INFO*,
;   RDX=UEFI memory-map pointer, RCX=map bytes, R8=descriptor size).
; Firmware table ranges are accepted only when wholly contained in one
; EFI_ACPI_RECLAIM_MEMORY or EFI_ACPI_MEMORY_NVS descriptor. This membership
; check does not itself install virtual mappings.

%define ACPI_FLAG_RSDP_VALID       0
%define ACPI_FLAG_ROOT_VALID       1
%define ACPI_FLAG_XSDT             2
%define ACPI_FLAG_MADT_FOUND       3
%define ACPI_FLAG_MCFG_FOUND       4
%define ACPI_FLAG_HPET_FOUND       5
%define ACPI_FLAG_FADT_FOUND       6
%define ACPI_FLAG_SSDT_FOUND       7
%define ACPI_FLAG_SSDT_TRUNCATED   8
%define ACPI_FLAG_TABLE_REJECTED    9
%define ACPI_FLAG_RSDP_RANGE_REJECTED 10
%define ACPI_MAX_ROOT_ENTRIES      256
%define ACPI_MAX_SSDT              32

struc ACPI_INFO
    .flags:                 resd 1
    .revision:              resb 1
    .root_entry_width:      resb 1
    .reserved0:             resw 1
    .rsdp_address:          resq 1
    .root_address:          resq 1
    .root_length:           resd 1
    .root_entry_count:      resd 1
    .valid_table_count:     resd 1
    .reserved1:             resd 1
    .madt_address:          resq 1
    .mcfg_address:          resq 1
    .hpet_address:          resq 1
    .fadt_address:          resq 1
    .ssdt_count:            resd 1
    .ssdt_truncated:        resd 1
    .ssdt_addresses:        resq ACPI_MAX_SSDT
endstruc

%if ACPI_INFO_size != 336
    %error "ACPI_INFO layout changed; update the ABI documentation"
%endif
