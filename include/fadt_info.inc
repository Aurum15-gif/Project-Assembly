; Project Assembly FADT summary record.
; Internal ABI: fadt_parse(RDI=FADT physical address, RSI=FADT_INFO*).
; All addresses remain firmware physical addresses. This is read-only
; metadata extraction; no ACPI register, FACS, or AML operation is performed.

%define FADT_FLAG_VALID             0
%define FADT_FLAG_HW_REDUCED        1
%define FADT_FLAG_DSDT_VALID        2
%define FADT_FLAG_PM_TIMER_GAS      3
%define FADT_FLAG_PM_TIMER_GAS_INVALID 4

struc FADT_INFO
    .flags:                     resd 1
    .fadt_flags:                resd 1
    .revision:                  resb 1
    .minor_version:             resb 1
    .pm_timer_length:            resb 1
    .pm1_event_length:           resb 1
    .pm1_control_length:         resb 1
    .reserved0:                  resb 1
    .sci_interrupt:              resw 1
    .pm1a_event_block:            resd 1
    .pm1b_event_block:            resd 1
    .pm1a_control_block:          resd 1
    .pm1b_control_block:          resd 1
    .pm_timer_block:              resd 1
    .reserved1:                  resd 1
    .dsdt_address:                resq 1
    .facs_address:                resq 1
    .pm_timer_gas_space_id:       resb 1
    .pm_timer_gas_bit_width:      resb 1
    .pm_timer_gas_bit_offset:     resb 1
    .pm_timer_gas_access_size:    resb 1
    .reserved2:                  resd 1
    .pm_timer_gas_address:        resq 1
    .dsdt_length:                 resd 1
    .dsdt_aml_length:             resd 1
    .dsdt_aml_address:            resq 1
endstruc

%if FADT_INFO_size != 88
    %error "FADT_INFO layout changed; update the ABI documentation"
%endif
