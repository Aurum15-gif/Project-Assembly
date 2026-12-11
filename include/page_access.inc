; Project Assembly verified physical-to-virtual access registry.
; A mapping is trusted only after the AP resource initializer has checked every
; active-root PTE and cache attribute before calling page_access_register_verified.
; Allocator mutations invalidate registrations through PAGE_ALLOCATOR_INFO.generation.
;
; Exported read-only predicate page_access_owner_contains:
;   RDI = PAGE_ALLOCATOR_INFO *, RSI = physical start, RDX = physical end
;   (exclusive), ECX = required owner ID. EAX=0 only when the entire nonempty
;   page-aligned interval is covered by exactly one matching owner record and
;   overlaps no free range; otherwise EAX is a PAGE_ACCESS_ERROR_* value.
; page_access_free_contains(RDI=allocator, RSI=start, RDX=exclusive end) returns
; EAX=0 only if one coalesced free-range row contains the complete interval and
; no owner row overlaps it. It validates both ledgers and their aggregate page
; sums. Both predicates are read-only; callers serialize mutations and recheck
; allocator generation while using the result.
;
; Callers needing a stable ownership snapshot must serialize allocator
; mutations with the allocator's required global lock and recheck generation.

%define PAGE_ACCESS_MAX_MAPPINGS       256
%define PAGE_ACCESS_PAGE_SHIFT         12
%define PAGE_ACCESS_PAGE_SIZE          4096

%define PAGE_ACCESS_FLAG_VALID         (1 << 0)

%define PAGE_ACCESS_RANGE_VALID        (1 << 0)
%define PAGE_ACCESS_RANGE_PRESENT      (1 << 1)
%define PAGE_ACCESS_RANGE_WRITABLE     (1 << 2)
%define PAGE_ACCESS_RANGE_NORMAL_RAM   (1 << 3)
%define PAGE_ACCESS_RANGE_WRITE_BACK   (1 << 4)
%define PAGE_ACCESS_RANGE_REQUIRED     0x1F

%define PAGE_ACCESS_ERROR_NONE          0
%define PAGE_ACCESS_ERROR_INPUT         1
%define PAGE_ACCESS_ERROR_CAPACITY      2
%define PAGE_ACCESS_ERROR_OVERFLOW      3
%define PAGE_ACCESS_ERROR_NOT_OWNED     4
%define PAGE_ACCESS_ERROR_OWNER_MISMATCH 5
%define PAGE_ACCESS_ERROR_NOT_MAPPED    6
%define PAGE_ACCESS_ERROR_LEDGER        7
%define PAGE_ACCESS_ERROR_NOT_FREE      8

struc PAGE_ACCESS_RANGE
    .virtual_base:  resq 1
    .physical_base: resq 1
    .page_count:    resq 1
    .owner_id:      resd 1
    .flags:         resd 1
endstruc

%if PAGE_ACCESS_RANGE_size != 32
    %error "PAGE_ACCESS_RANGE must remain exactly 32 bytes"
%endif

struc PAGE_ACCESS_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .mapping_count:         resd 1
    .mapping_capacity:      resd 1
    .mappings_pointer:      resq 1
    .allocator_generation:  resq 1
    .virtual_address_bits:  resd 1 ; 48 or 57; fixed at initialization
    .reserved:              resd 1
endstruc

%if PAGE_ACCESS_INFO_size != 40
    %error "PAGE_ACCESS_INFO must remain exactly 40 bytes"
%endif
