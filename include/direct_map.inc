; Project Assembly direct-map layout ABI.
; This is a validated layout plan for allocator-managed physical RAM only.
; PLAN_ONLY is intentional: these records do not prove that page-table entries
; exist. They must never be dereferenced until a later paging backend installs
; and independently verifies the complete direct-map window.

%define DIRECT_MAP_MAX_RANGES          MEMORY_USABLE_MAX_RANGES
%define DIRECT_MAP_PAGE_SHIFT          12
%define DIRECT_MAP_PAGE_SIZE           4096

%define DIRECT_MAP_FLAG_VALID          (1 << 0)
%define DIRECT_MAP_FLAG_PLAN_ONLY      (1 << 1)
%define DIRECT_MAP_FLAG_LA57           (1 << 2)
%define DIRECT_MAP_FLAG_CACHE_WB_VERIFIED (1 << 3)

%define DIRECT_MAP_RANGE_FLAG_VALID    (1 << 0)

%define DIRECT_MAP_ERROR_NONE          0
%define DIRECT_MAP_ERROR_INPUT         1
%define DIRECT_MAP_ERROR_PAGING        2
%define DIRECT_MAP_ERROR_USABLE        3
%define DIRECT_MAP_ERROR_CAPACITY      4
%define DIRECT_MAP_ERROR_OVERFLOW      5
%define DIRECT_MAP_ERROR_RANGE         6
%define DIRECT_MAP_ERROR_ALIAS         7
%define DIRECT_MAP_ERROR_NOT_COVERED   8
%define DIRECT_MAP_ERROR_LEDGER        9
%define DIRECT_MAP_ERROR_ADDRESS_WIDTH 10
%define DIRECT_MAP_ERROR_CACHE_POLICY 11

; One coalesced, page-aligned allocator-managed RAM extent.
struc DIRECT_MAP_RANGE
    .physical_base: resq 1
    .virtual_base:  resq 1
    .page_count:    resq 1
    .flags:         resd 1
    .reserved:      resd 1
endstruc

%if DIRECT_MAP_RANGE_size != 32
    %error "DIRECT_MAP_RANGE must remain exactly 32 bytes"
%endif

struc DIRECT_MAP_INFO
    .flags:                     resd 1
    .last_error:                resd 1
    .range_count:               resd 1
    .range_capacity:            resd 1
    .ranges_pointer:            resq 1
    .virtual_base:              resq 1
    .total_pages:               resq 1
    .total_bytes:               resq 1
    .highest_physical_end:      resq 1
    .physical_address_bits:     resd 1
    .virtual_address_bits:      resd 1
    .level_count:               resd 1
    .reserved:                  resd 1
endstruc

%if DIRECT_MAP_INFO_size != 72
    %error "DIRECT_MAP_INFO must remain exactly 72 bytes"
%endif
