; Project Assembly bounded AML package-term walker summary ABI.
; This is a diagnostic inventory only; it never evaluates AML or executes methods.

%define AML_WALK_STATUS_COMPLETE       1
%define AML_WALK_STATUS_UNSUPPORTED    2
%define AML_WALK_STATUS_MALFORMED      4
%define AML_WALK_STATUS_LIMIT          8
%define AML_WALK_MAX_TERMS             256

struc AML_WALK_INFO
    .status:                  resd 1
    .term_count:              resd 1
    .scope_count:             resd 1
    .method_count:            resd 1
    .device_count:            resd 1
    .processor_count:         resd 1
    .power_resource_count:    resd 1
    .thermal_zone_count:      resd 1
endstruc

%if AML_WALK_INFO_size != 32
    %error "AML_WALK_INFO layout changed; update the ABI documentation"
%endif

; Expanded namespace inventory summary ABI (Milestone 13).
%define AML_NAMESPACE_MAX_DEPTH       16

struc AML_NAMESPACE_INFO
    .status:                       resd 1
    .term_count:                   resd 1
    .scope_count:                  resd 1
    .method_count:                 resd 1
    .device_count:                 resd 1
    .processor_count:              resd 1
    .power_resource_count:          resd 1
    .thermal_zone_count:            resd 1
    .alias_count:                  resd 1
    .name_count:                   resd 1
    .external_count:               resd 1
    .nested_container_count:       resd 1
    .max_depth:                    resd 1
    .reserved0:                    resd 1
    .reserved1:                    resd 1
    .reserved2:                    resd 1
endstruc

%if AML_NAMESPACE_INFO_size != 64
    %error "AML_NAMESPACE_INFO layout changed; update ABI documentation"
%endif


; Whole-system AML inventory limits and aggregate summary (Milestone 14).
%define AML_SYSTEM_MAX_BYTES           0x00400000
%define AML_SYSTEM_MAX_TABLE_LENGTH    0x00100000
%define AML_SYSTEM_FLAG_DSDT_FOUND     0
%define AML_SYSTEM_FLAG_SSDT_FOUND     1
%define AML_SYSTEM_FLAG_TABLES_TRUNCATED 2
%define AML_SYSTEM_FLAG_BYTE_BUDGET    3
%define AML_SYSTEM_FLAG_PARTIAL        4

struc AML_SYSTEM_INFO
    .flags:                       resd 1
    .table_count:                 resd 1
    .complete_count:              resd 1
    .unsupported_count:           resd 1
    .malformed_count:              resd 1
    .limit_count:                 resd 1
    .total_bytes:                 resd 1
    .term_count:                  resd 1
    .scope_count:                 resd 1
    .method_count:                resd 1
    .device_count:                resd 1
    .processor_count:             resd 1
    .power_resource_count:        resd 1
    .thermal_zone_count:          resd 1
    .alias_count:                 resd 1
    .name_count:                  resd 1
    .external_count:              resd 1
    .nested_container_count:      resd 1
    .max_depth:                   resd 1
endstruc

%if AML_SYSTEM_INFO_size != 76
    %error "AML_SYSTEM_INFO layout changed; update the ABI documentation"
%endif
