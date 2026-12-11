; Project Assembly read-only x86 cache-policy capture and WB range verifier.
; This record snapshots PAT and MTRR MSRs. It never writes PAT, MTRRs, CRs,
; page tables, or TLB state.

%define CACHE_POLICY_MAX_VARIABLE_MTRRS 32

%define CACHE_POLICY_FLAG_VALID          (1 << 0)
%define CACHE_POLICY_FLAG_MTRR_ENABLED   (1 << 1)
%define CACHE_POLICY_FLAG_FIXED_ENABLED  (1 << 2)
%define CACHE_POLICY_FLAG_PAT0_WB        (1 << 3)
%define CACHE_POLICY_FLAG_WC_SUPPORTED   (1 << 4)

%define CACHE_MTRR_RANGE_VALID           (1 << 0)

%define CACHE_TYPE_UC                    0
%define CACHE_TYPE_WC                    1
%define CACHE_TYPE_WT                    4
%define CACHE_TYPE_WP                    5
%define CACHE_TYPE_WB                    6
%define CACHE_TYPE_UC_MINUS              7

%define CACHE_POLICY_ERROR_NONE          0
%define CACHE_POLICY_ERROR_INPUT         1
%define CACHE_POLICY_ERROR_CPU           2
%define CACHE_POLICY_ERROR_PAGING        3
%define CACHE_POLICY_ERROR_CAPACITY      4
%define CACHE_POLICY_ERROR_OVERFLOW      5
%define CACHE_POLICY_ERROR_MSR           6
%define CACHE_POLICY_ERROR_PAT           7
%define CACHE_POLICY_ERROR_MTRR          8
%define CACHE_POLICY_ERROR_NOT_WB        9
%define CACHE_POLICY_ERROR_LEDGER        10
%define CACHE_POLICY_ERROR_NOT_UC         11

struc CACHE_MTRR_RANGE
    .base:          resq 1
    .end:           resq 1
    .memory_type:   resd 1
    .flags:         resd 1
endstruc

%if CACHE_MTRR_RANGE_size != 24
    %error "CACHE_MTRR_RANGE must remain exactly 24 bytes"
%endif

struc CACHE_POLICY_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .physical_address_bits: resd 1
    .variable_count:        resd 1
    .variable_capacity:     resd 1
    .reserved0:             resd 1
    .ranges_pointer:        resq 1
    .pat_msr:               resq 1
    .mtrr_cap:              resq 1
    .mtrr_def_type:         resq 1
    .fixed_mtrrs:           resq 11
    .cr0_snapshot:          resq 1
endstruc

%if CACHE_POLICY_INFO_size != 152
    %error "CACHE_POLICY_INFO must remain exactly 152 bytes"
%endif
