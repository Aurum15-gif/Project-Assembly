; Project Assembly read-only x86-64 paging context and page-table walker ABI.
; The walker never assumes physical addresses are directly dereferenceable: a
; trusted caller supplies a resolver for each physical page-table page.

%define PAGING_FLAG_VALID          (1 << 0)
%define PAGING_FLAG_NXE            (1 << 1)
%define PAGING_FLAG_LA57            (1 << 2)
%define PAGING_FLAG_PCID            (1 << 3)
%define PAGING_FLAG_WRITE_PROTECT   (1 << 4)
%define PAGING_FLAG_GLOBAL_PAGES    (1 << 5)
%define PAGING_FLAG_PAGE_1G         (1 << 6)
%define PAGING_FLAG_UEFI_IDENTITY_VALIDATED (1 << 7)

%define PAGING_RESULT_PRESENT       (1 << 0)
%define PAGING_RESULT_WRITABLE      (1 << 1)
%define PAGING_RESULT_USER          (1 << 2)
%define PAGING_RESULT_NO_EXECUTE    (1 << 3)

%define PAGING_ERROR_NONE           0
%define PAGING_ERROR_INPUT          1
%define PAGING_ERROR_CPU            2
%define PAGING_ERROR_INACTIVE       3
%define PAGING_ERROR_UNSUPPORTED    4
%define PAGING_ERROR_NONCANONICAL   5
%define PAGING_ERROR_RESOLVER       6
%define PAGING_ERROR_NOT_PRESENT    7
%define PAGING_ERROR_RESERVED       8
%define PAGING_ERROR_ALIGNMENT      9
%define PAGING_ERROR_OVERFLOW       10

struc PAGING_INFO
    .flags:                     resd 1
    .last_error:                resd 1
    .cr0:                       resq 1
    .cr3_raw:                   resq 1
    .root_physical:             resq 1
    .cr4:                       resq 1
    .efer:                      resq 1
    .physical_address_bits:     resd 1
    .virtual_address_bits:      resd 1
    .level_count:               resd 1
    .reserved:                  resd 1
endstruc

%if PAGING_INFO_size != 64
    %error "PAGING_INFO must remain exactly 64 bytes"
%endif

struc PAGING_RESULT
    .physical_address:          resq 1
    .page_size:                 resq 1
    .leaf_entry:                resq 1
    .effective_flags:           resq 1
endstruc

%if PAGING_RESULT_size != 32
    %error "PAGING_RESULT must remain exactly 32 bytes"
%endif

; Cookie for the conservative UEFI identity resolver. The boot-information
; block must remain valid, and PAGING_INFO must be a validated capture.
struc PAGING_UEFI_RESOLVER_CONTEXT
    .boot_info:                 resq 1
    .paging_info:               resq 1
endstruc

%if PAGING_UEFI_RESOLVER_CONTEXT_size != 16
    %error "PAGING_UEFI_RESOLVER_CONTEXT must remain 16 bytes"
%endif

; Read-only preflight for a future 4-KiB mapping transaction. The preflight
; never writes a page-table entry or allocates an intermediate table.
%define PAGING_MAP_FLAG_WRITE       (1 << 0)
%define PAGING_MAP_FLAG_USER        (1 << 1)
%define PAGING_MAP_FLAG_NX          (1 << 2)
%define PAGING_MAP_FLAG_MASK        0x7

%define PAGING_EDIT_CONTEXT_VALID   (1 << 0)

%define PAGING_PLAN_FLAG_VALID      (1 << 0)
%define PAGING_PLAN_FLAG_MISSING    (1 << 1)
%define PAGING_PLAN_FLAG_COMMITTED  (1 << 2)

%define PAGING_ERROR_MAP_CONFLICT   11
%define PAGING_ERROR_MAP_PERMISSION 12
%define PAGING_ERROR_MAP_TARGET     13
%define PAGING_ERROR_MAP_CONTEXT    14
%define PAGING_ERROR_COMMIT_ACTIVE_ROOT 15
%define PAGING_ERROR_COMMIT_IF_ENABLED 16
%define PAGING_ERROR_COMMIT_LOCKED  17
%define PAGING_ERROR_COMMIT_STALE   18
%define PAGING_ERROR_COMMIT_OWNER   19
%define PAGING_ERROR_COMMIT_ALIAS   20
%define PAGING_ERROR_COMMIT_UNSUPPORTED 21
%define PAGING_ERROR_COMMIT_CONTEXT 22
%define PAGING_ERROR_COMMIT_ALLOC 23
%define PAGING_ERROR_COMMIT_ROLLBACK 24
%define PAGING_ERROR_COMMIT_TABLE 25

%define PAGING_COMMIT_CONTEXT_VALID (1 << 0)

struc PAGING_EDIT_CONTEXT
    .paging_info:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .target_validator:      resq 1
    .target_cookie:         resq 1
    .target_owner_id:       resd 1
    .flags:                 resd 1
    .reserved:              resq 1
endstruc

%if PAGING_EDIT_CONTEXT_size != 56
    %error "PAGING_EDIT_CONTEXT must remain exactly 56 bytes"
%endif

struc PAGING_EDIT_PLAN
    .virtual_address:       resq 1
    .physical_address:      resq 1
    .leaf_entry:            resq 1
    .parent_table_physical: resq 1
    .indices:               resq 5 ; root level through PT, unused entries zero
    .level_count:           resd 1
    .missing_level:         resd 1 ; first absent parent level, zero if PT exists
    .map_flags:             resd 1
    .owner_id:              resd 1
    .plan_flags:            resd 1
    .reserved:              resd 1
    .root_physical:         resq 1 ; stale-root check for a future commit step
    .cr3_raw:               resq 1 ; includes PCID/cache-control context bits
endstruc

%if PAGING_EDIT_PLAN_size != 112
    %error "PAGING_EDIT_PLAN must remain exactly 112 bytes"
%endif


; Controlled first-stage commit backend. This ABI deliberately supports only
; an already-existing hierarchy with one empty PT slot, and only in a
; kernel-owned page-table tree that is NOT the currently active CR3 root.
; The backend performs a single aligned 64-bit leaf store. No intermediate
; tables are allocated, and no TLB invalidation is needed for an inactive root.
struc PAGING_COMMIT_CONTEXT
    .edit_context:              resq 1 ; original PAGING_EDIT_CONTEXT
    .active_paging_info:        resq 1 ; freshly captured current CR3 context
    .table_owner_validator:     resq 1 ; exclusive table-page owner/policy callback
    .table_owner_cookie:        resq 1
    .writable_alias_resolver:   resq 1 ; alias in the currently active address space
    .writable_cookie:           resq 1
    .serialization_lock:        resq 1 ; shared qword lock, initially zero
    .flags:                     resd 1
    .table_owner_id:            resd 1 ; must be PAGE_OWNER_PAGE_TABLE
    .reserved:                  resq 1
endstruc

%if PAGING_COMMIT_CONTEXT_size != 72
    %error "PAGING_COMMIT_CONTEXT must remain exactly 72 bytes"
%endif


; Optional allocator callbacks for constructing missing intermediate tables.
; The allocation callback claims exactly one fresh page as PAGE_OWNER_PAGE_TABLE
; and returns EAX=1, RDX=physical page base. EAX=0 means no allocation occurred.
; The release callback returns EAX=1 only after releasing that exact page/owner.
%define PAGING_TABLE_ALLOC_CONTEXT_VALID (1 << 0)
struc PAGING_TABLE_ALLOC_CONTEXT
    .allocate_page:       resq 1 ; RDI=owner ID, RSI=cookie -> EAX=1, RDX=PA
    .allocate_cookie:     resq 1
    .release_page:        resq 1 ; RDI=PA, RSI=owner ID, RDX=cookie -> EAX=1
    .release_cookie:      resq 1
    .flags:               resd 1
    .reserved:            resd 1
endstruc

%if PAGING_TABLE_ALLOC_CONTEXT_size != 40
    %error "PAGING_TABLE_ALLOC_CONTEXT must remain exactly 40 bytes"
%endif
