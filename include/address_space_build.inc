; Ordered inactive address-space construction: RAM direct map, then boot identity map.
%define ADDRESS_SPACE_BUILD_CONTEXT_VALID (1 << 0)
%define ADDRESS_SPACE_BUILD_FLAG_VALID       (1 << 0)
%define ADDRESS_SPACE_BUILD_FLAG_STARTED     (1 << 1)
%define ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK   (1 << 2)
%define ADDRESS_SPACE_BUILD_FLAG_BOOT_OK     (1 << 3)
%define ADDRESS_SPACE_BUILD_FLAG_FAILED      (1 << 4)
%define ADDRESS_SPACE_BUILD_FLAG_SEALED       (1 << 5)
%define ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK    (1 << 6)
%define ADDRESS_SPACE_BUILD_ERROR_NONE       0
%define ADDRESS_SPACE_BUILD_ERROR_INPUT      1
%define ADDRESS_SPACE_BUILD_ERROR_ROOT       2
%define ADDRESS_SPACE_BUILD_ERROR_DIRECT     3
%define ADDRESS_SPACE_BUILD_ERROR_BOOT       4
%define ADDRESS_SPACE_BUILD_ERROR_PARTIAL    5
%define ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE  6
%define ADDRESS_SPACE_BUILD_ERROR_GENERATION  7
%define ADDRESS_SPACE_BUILD_ERROR_LEDGER      8
%define ADDRESS_SPACE_BUILD_ERROR_VERIFY      9

struc ADDRESS_SPACE_BUILD_INFO
    .flags:             resd 1
    .last_error:        resd 1
    .root_physical:     resq 1
    .direct_error:      resd 1
    .boot_error:        resd 1
    .sealed_generation: resq 1
endstruc
%if ADDRESS_SPACE_BUILD_INFO_size != 32
    %error "ADDRESS_SPACE_BUILD_INFO must remain 32 bytes"
%endif

struc ADDRESS_SPACE_BUILD_CONTEXT
    .direct_map_context: resq 1
    .boot_map_context:   resq 1
    .build_info:         resq 1
    .flags:              resd 1
    .reserved:           resd 1
    .paging_space_info:  resq 1 ; required initialized PAGING_SPACE_INFO *
    .paging_space_context: resq 1 ; required PAGING_SPACE_CONTEXT * for the same root
endstruc
%if ADDRESS_SPACE_BUILD_CONTEXT_size != 48
    %error "ADDRESS_SPACE_BUILD_CONTEXT must remain 48 bytes"
%endif

; address_space_build_verify_boot_mappings re-walks every boot-continuity
; page and validates translation, supervisor, W^X, and PAT selector bits.
; address_space_build_seal runs this verification before recording the seal.
; Neither routine activates CR3.
