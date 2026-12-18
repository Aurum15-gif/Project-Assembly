; Project Assembly bounded physical-page allocator metadata ABI.
; page_allocator_allocate(RDI=allocator, RSI=contiguous page count,
; RDX=power-of-two alignment in pages, ECX=nonzero owner ID,
; R8=caller-owned aligned uint64_t physical-base output) -> EAX=1/0.
; The caller holds the global paging mutation lock with IF=0. The first
; fitting aligned free extent is claimed transactionally. Allocation only
; updates numeric ownership metadata; it never zeros or maps page contents.
; Metadata lives in the kernel's statically reserved BSS. Physical page ranges
; remain numeric addresses: claiming an extent never dereferences, zeros, or maps
; the pages it describes.

%define PAGE_ALLOCATOR_MAX_FREE_RANGES 1024
%define PAGE_ALLOCATOR_MAX_OWNERS      256
%define PAGE_ALLOCATOR_PAGE_SHIFT      12
%define PAGE_ALLOCATOR_PAGE_SIZE       4096

%define PAGE_ALLOCATOR_FLAG_VALID      (1 << 0)

%define PAGE_ALLOCATOR_ERROR_NONE          0
%define PAGE_ALLOCATOR_ERROR_INPUT         1
%define PAGE_ALLOCATOR_ERROR_CAPACITY      2
%define PAGE_ALLOCATOR_ERROR_OVERFLOW      3
%define PAGE_ALLOCATOR_ERROR_NOT_FREE      4
%define PAGE_ALLOCATOR_ERROR_LEDGER        5
%define PAGE_ALLOCATOR_ERROR_COUNTER       6
%define PAGE_ALLOCATOR_ERROR_NOT_OWNED     7
%define PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH 8
%define PAGE_ALLOCATOR_ERROR_LOCK_REQUIRED 9
%define PAGE_ALLOCATOR_ERROR_SMP_BARRIER 10

%define PAGE_OWNER_FLAG_VALID          (1 << 0)

; Owner IDs are stable tags, not pointers or process identifiers.
%define PAGE_OWNER_KERNEL               1
%define PAGE_OWNER_PAGE_TABLE           2
%define PAGE_OWNER_BOOT_METADATA        3
%define PAGE_OWNER_DRIVER               4
%define PAGE_OWNER_GENERIC              5
%define PAGE_OWNER_AP_STACK             6
%define PAGE_OWNER_AP_CPU_LOCAL         7
%define PAGE_OWNER_USER_IMAGE           8

struc PAGE_FREE_RANGE
    .base:          resq 1   ; physical byte address, page-aligned
    .page_count:    resq 1
endstruc

%if PAGE_FREE_RANGE_size != 16
    %error "PAGE_FREE_RANGE must remain exactly 16 bytes"
%endif

struc PAGE_OWNER_RANGE
    .base:          resq 1   ; first physical page in this owned extent
    .page_count:    resq 1
    .owner_id:      resd 1
    .flags:         resd 1
endstruc

%if PAGE_OWNER_RANGE_size != 24
    %error "PAGE_OWNER_RANGE must remain exactly 24 bytes"
%endif

struc PAGE_ALLOCATOR_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .free_range_count:      resd 1
    .free_range_capacity:   resd 1
    .owner_count:           resd 1
    .owner_capacity:        resd 1
    .total_pages:            resq 1
    .free_pages:             resq 1
    .owned_pages:            resq 1
    .free_ranges_pointer:   resq 1
    .owners_pointer:        resq 1
    .generation:            resq 1   ; increments after every successful claim/release
endstruc

%if PAGE_ALLOCATOR_INFO_size != 72
    %error "PAGE_ALLOCATOR_INFO layout changed without ABI review"
%endif

; Bounded BSP smoke for constructing an empty, allocator-owned inactive root.
; It verifies the root page through the active identity alias, zeroes it only
; after page_access registration, adds the empty root to the sealed root
; inventory, and initializes its empty PAGING_SPACE ledger. It does not build
; kernel mappings or make the root activation-ready.
%define PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_VALID (1 << 0)
struc PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT
    .allocator_info:       resq 1
    .page_access_info:     resq 1
    .active_paging_info:   resq 1
    .resolver_cookie:      resq 1
    .cache_policy_info:    resq 1
    .root_set:             resq 1
    .target_paging_info:   resq 1
    .root_descriptor:      resq 1
    .space_info:           resq 1
    .space_context:        resq 1
    .mapping_storage:      resq 1
    .mapping_capacity:     resd 1
    .flags:                resd 1
    .reserved:             resq 1
endstruc

%if PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size != 104
    %error "PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT must remain 104 bytes"
%endif


; Verified writable identity alias supplied to the inactive mapping commit.
%define PAGE_ALLOCATOR_ALIAS_CONTEXT_VALID (1 << 0)
struc PAGE_ALLOCATOR_ALIAS_CONTEXT
    .active_paging_info:  resq 1
    .resolver_cookie:     resq 1
    .cache_policy_info:   resq 1
    .flags:               resd 1
    .reserved:            resd 1
endstruc
%if PAGE_ALLOCATOR_ALIAS_CONTEXT_size != 32
    %error "PAGE_ALLOCATOR_ALIAS_CONTEXT must remain 32 bytes"
%endif

; Active-kernel direct-map alias proof after the firmware-root handoff.
%define PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT_VALID (1 << 0)
struc PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT
    .active_paging_info:        resq 1
    .direct_map_context:        resq 1
    .cache_policy_info:         resq 1
    .flags:                     resd 1
    .reserved:                  resd 1
endstruc
%if PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT_size != 32
    %error "PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT must remain 32 bytes"
%endif

; LIFO journal for the full mapping backend's intermediate-table callbacks.
%define PAGE_ALLOCATOR_MAPPING_MAX_TABLES PAGE_ALLOCATOR_MAX_OWNERS
%define PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES 4
%define PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES 4
%define PAGE_ALLOCATOR_TABLE_COOKIE_VALID (1 << 0)
struc PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE
    .allocator_info:       resq 1
    .table_pages_pointer:  resq 1
    .table_capacity:       resd 1
    .table_count:          resd 1
    .flags:                resd 1
    .reserved:             resd 1
endstruc
%if PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE_size != 32
    %error "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE must remain 32 bytes"
%endif

; Startup-only request to exercise four 4-KiB user mappings in an inactive
; root: two read-only executable pages and two writable NX pages, registered
; as disjoint ledger ranges. The smoke unmaps all four pages and reclaims child
; tables; caller-owned data pages and the root remain owned. No activation is authorized.
%define PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_VALID (1 << 0)
struc PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT
    .root_context:         resq 1
    .mmio_registry:        resq 1
    .virtual_address:      resq 1
    .flags:                resd 1
    .reserved:             resd 1
endstruc
%if PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size != 32
    %error "PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT must remain 32 bytes"
%endif
