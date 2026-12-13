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
%define PAGING_RESULT_WRITE_THROUGH (1 << 4)
%define PAGING_RESULT_CACHE_DISABLE (1 << 5)
%define PAGING_RESULT_PAT           (1 << 6)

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
%if PAGING_INFO.flags != 0
    %error "PAGING_INFO.flags offset changed"
%endif
%if PAGING_INFO.last_error != 4
    %error "PAGING_INFO.last_error offset changed"
%endif
%if PAGING_INFO.cr0 != 8
    %error "PAGING_INFO.cr0 offset changed"
%endif
%if PAGING_INFO.cr3_raw != 16
    %error "PAGING_INFO.cr3_raw offset changed"
%endif
%if PAGING_INFO.root_physical != 24
    %error "PAGING_INFO.root_physical offset changed"
%endif
%if PAGING_INFO.cr4 != 32
    %error "PAGING_INFO.cr4 offset changed"
%endif
%if PAGING_INFO.efer != 40
    %error "PAGING_INFO.efer offset changed"
%endif
%if PAGING_INFO.physical_address_bits != 48
    %error "PAGING_INFO.physical_address_bits offset changed"
%endif
%if PAGING_INFO.virtual_address_bits != 52
    %error "PAGING_INFO.virtual_address_bits offset changed"
%endif
%if PAGING_INFO.level_count != 56
    %error "PAGING_INFO.level_count offset changed"
%endif
%if PAGING_INFO.reserved != 60
    %error "PAGING_INFO.reserved offset changed"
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
%if PAGING_RESULT.physical_address != 0
    %error "PAGING_RESULT.physical_address offset changed"
%endif
%if PAGING_RESULT.page_size != 8
    %error "PAGING_RESULT.page_size offset changed"
%endif
%if PAGING_RESULT.leaf_entry != 16
    %error "PAGING_RESULT.leaf_entry offset changed"
%endif
%if PAGING_RESULT.effective_flags != 24
    %error "PAGING_RESULT.effective_flags offset changed"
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
%if PAGING_UEFI_RESOLVER_CONTEXT.boot_info != 0
    %error "PAGING_UEFI_RESOLVER_CONTEXT.boot_info offset changed"
%endif
%if PAGING_UEFI_RESOLVER_CONTEXT.paging_info != 8
    %error "PAGING_UEFI_RESOLVER_CONTEXT.paging_info offset changed"
%endif

; Read-only preflight for future 4-KiB or 2-MiB mapping transactions. The
; preflight never writes a page-table entry or allocates an intermediate table.
%define PAGING_MAP_FLAG_WRITE       (1 << 0)
%define PAGING_MAP_FLAG_USER        (1 << 1)
%define PAGING_MAP_FLAG_NX          (1 << 2)
%define PAGING_MAP_FLAG_LARGE_2M    (1 << 3) ; request a 2-MiB PDE leaf
%define PAGING_MAP_FLAG_PWT         (1 << 4) ; PAT index bit 0
%define PAGING_MAP_FLAG_PCD         (1 << 5) ; PAT index bit 1
%define PAGING_MAP_FLAG_CACHE_MASK  (PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
%define PAGING_MAP_FLAG_MASK        0x3F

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
%define PAGING_ERROR_COMMIT_POLICY 26
%define PAGING_ERROR_GUARD_RESERVED 27
%define PAGING_ERROR_GUARD_REGISTRY 28

%define PAGING_COMMIT_CONTEXT_VALID (1 << 0)

struc PAGING_EDIT_CONTEXT
    .paging_info:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .target_validator:      resq 1 ; validates full 4-KiB or 2-MiB target extent
    .target_cookie:         resq 1
    .target_owner_id:       resd 1
    .flags:                 resd 1
    .reserved:              resq 1 ; opaque aperture capability; zero for ordinary mappings
endstruc

%if PAGING_EDIT_CONTEXT_size != 56
    %error "PAGING_EDIT_CONTEXT must remain exactly 56 bytes"
%endif
%if PAGING_EDIT_CONTEXT.paging_info != 0
    %error "PAGING_EDIT_CONTEXT.paging_info offset changed"
%endif
%if PAGING_EDIT_CONTEXT.table_resolver != 8
    %error "PAGING_EDIT_CONTEXT.table_resolver offset changed"
%endif
%if PAGING_EDIT_CONTEXT.resolver_cookie != 16
    %error "PAGING_EDIT_CONTEXT.resolver_cookie offset changed"
%endif
%if PAGING_EDIT_CONTEXT.target_validator != 24
    %error "PAGING_EDIT_CONTEXT.target_validator offset changed"
%endif
%if PAGING_EDIT_CONTEXT.target_cookie != 32
    %error "PAGING_EDIT_CONTEXT.target_cookie offset changed"
%endif
%if PAGING_EDIT_CONTEXT.target_owner_id != 40
    %error "PAGING_EDIT_CONTEXT.target_owner_id offset changed"
%endif
%if PAGING_EDIT_CONTEXT.flags != 44
    %error "PAGING_EDIT_CONTEXT.flags offset changed"
%endif
%if PAGING_EDIT_CONTEXT.reserved != 48
    %error "PAGING_EDIT_CONTEXT.reserved offset changed"
%endif

struc PAGING_EDIT_PLAN
    .virtual_address:       resq 1
    .physical_address:      resq 1
    .leaf_entry:            resq 1
    .parent_table_physical: resq 1
    .indices:               resq 5 ; root level through PT, unused entries zero
    .level_count:           resd 1
    .missing_level:         resd 1 ; first absent parent; 4-KiB existing PT=0, 2-MiB existing PD=2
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
%if PAGING_EDIT_PLAN.virtual_address != 0
    %error "PAGING_EDIT_PLAN.virtual_address offset changed"
%endif
%if PAGING_EDIT_PLAN.physical_address != 8
    %error "PAGING_EDIT_PLAN.physical_address offset changed"
%endif
%if PAGING_EDIT_PLAN.leaf_entry != 16
    %error "PAGING_EDIT_PLAN.leaf_entry offset changed"
%endif
%if PAGING_EDIT_PLAN.parent_table_physical != 24
    %error "PAGING_EDIT_PLAN.parent_table_physical offset changed"
%endif
%if PAGING_EDIT_PLAN.indices != 32
    %error "PAGING_EDIT_PLAN.indices offset changed"
%endif
%if PAGING_EDIT_PLAN.level_count != 72
    %error "PAGING_EDIT_PLAN.level_count offset changed"
%endif
%if PAGING_EDIT_PLAN.missing_level != 76
    %error "PAGING_EDIT_PLAN.missing_level offset changed"
%endif
%if PAGING_EDIT_PLAN.map_flags != 80
    %error "PAGING_EDIT_PLAN.map_flags offset changed"
%endif
%if PAGING_EDIT_PLAN.owner_id != 84
    %error "PAGING_EDIT_PLAN.owner_id offset changed"
%endif
%if PAGING_EDIT_PLAN.plan_flags != 88
    %error "PAGING_EDIT_PLAN.plan_flags offset changed"
%endif
%if PAGING_EDIT_PLAN.reserved != 92
    %error "PAGING_EDIT_PLAN.reserved offset changed"
%endif
%if PAGING_EDIT_PLAN.root_physical != 96
    %error "PAGING_EDIT_PLAN.root_physical offset changed"
%endif
%if PAGING_EDIT_PLAN.cr3_raw != 104
    %error "PAGING_EDIT_PLAN.cr3_raw offset changed"
%endif


; Controlled inactive-root commit backend. It supports 4-KiB PTEs and 2-MiB
; PDE leaves. It never edits the active CR3 root or demotes a present large page.
struc PAGING_COMMIT_CONTEXT
    .edit_context:              resq 1 ; original PAGING_EDIT_CONTEXT
    .active_paging_info:        resq 1 ; freshly captured current CR3 context
    .table_owner_validator:     resq 1 ; exclusive table-page owner/policy callback
    .table_owner_cookie:        resq 1
    .writable_alias_resolver:   resq 1 ; alias in the currently active address space
    .writable_cookie:           resq 1
    .serialization_lock:        resq 1 ; must equal &paging_global_mutation_lock
    .flags:                     resd 1
    .table_owner_id:            resd 1 ; must be PAGE_OWNER_PAGE_TABLE
    .reserved:                  resq 1 ; PAGING_SPACE_INFO * for capability-authorized aperture commits; zero otherwise
    .mmio_registry:             resq 1 ; required registry; every new mapping consults it
    .mmio_handle:               resq 1 ; zero for RAM, live resource handle for MMIO
    .cache_policy:              resq 1 ; required for every map; live WB/UC recheck
    .reserved2:                 resq 1
endstruc

%if PAGING_COMMIT_CONTEXT_size != 104
    %error "PAGING_COMMIT_CONTEXT must remain exactly 104 bytes"
%endif
%if PAGING_COMMIT_CONTEXT.edit_context != 0
    %error "PAGING_COMMIT_CONTEXT.edit_context offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.active_paging_info != 8
    %error "PAGING_COMMIT_CONTEXT.active_paging_info offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.table_owner_validator != 16
    %error "PAGING_COMMIT_CONTEXT.table_owner_validator offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.table_owner_cookie != 24
    %error "PAGING_COMMIT_CONTEXT.table_owner_cookie offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.writable_alias_resolver != 32
    %error "PAGING_COMMIT_CONTEXT.writable_alias_resolver offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.writable_cookie != 40
    %error "PAGING_COMMIT_CONTEXT.writable_cookie offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.serialization_lock != 48
    %error "PAGING_COMMIT_CONTEXT.serialization_lock offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.flags != 56
    %error "PAGING_COMMIT_CONTEXT.flags offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.table_owner_id != 60
    %error "PAGING_COMMIT_CONTEXT.table_owner_id offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.reserved != 64
    %error "PAGING_COMMIT_CONTEXT.reserved offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.mmio_registry != 72
    %error "PAGING_COMMIT_CONTEXT.mmio_registry offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.mmio_handle != 80
    %error "PAGING_COMMIT_CONTEXT.mmio_handle offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.cache_policy != 88
    %error "PAGING_COMMIT_CONTEXT.cache_policy offset changed"
%endif
%if PAGING_COMMIT_CONTEXT.reserved2 != 96
    %error "PAGING_COMMIT_CONTEXT.reserved2 offset changed"
%endif


; Optional allocator callbacks for constructing missing intermediate tables.
; The callback claims exactly one fresh 4-KiB page as PAGE_OWNER_PAGE_TABLE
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
%if PAGING_TABLE_ALLOC_CONTEXT.allocate_page != 0
    %error "PAGING_TABLE_ALLOC_CONTEXT.allocate_page offset changed"
%endif
%if PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie != 8
    %error "PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie offset changed"
%endif
%if PAGING_TABLE_ALLOC_CONTEXT.release_page != 16
    %error "PAGING_TABLE_ALLOC_CONTEXT.release_page offset changed"
%endif
%if PAGING_TABLE_ALLOC_CONTEXT.release_cookie != 24
    %error "PAGING_TABLE_ALLOC_CONTEXT.release_cookie offset changed"
%endif
%if PAGING_TABLE_ALLOC_CONTEXT.flags != 32
    %error "PAGING_TABLE_ALLOC_CONTEXT.flags offset changed"
%endif
%if PAGING_TABLE_ALLOC_CONTEXT.reserved != 36
    %error "PAGING_TABLE_ALLOC_CONTEXT.reserved offset changed"
%endif

; Address-space mapping lifecycle metadata. This ledger describes only mappings
; independently verified through the target root. It never grants page access
; to the currently active root and does not itself modify PTEs.
%define PAGING_SPACE_MAX_MAPPINGS       256
%define PAGING_SPACE_MAX_PAGES_PER_MAP  65536
%define PAGING_SPACE_FLAG_VALID         (1 << 0)
%define PAGING_SPACE_FLAG_SEALED        (1 << 1)
%define PAGING_SPACE_FLAG_EVER_ACTIVATED (1 << 2)
%define PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED (1 << 3)
%define PAGING_SPACE_FLAG_RETIRING        (1 << 4)
%define PAGING_SPACE_FLAG_DESTROYED       (1 << 5) ; terminal; caller may now release metadata storage
%define PAGING_SPACE_MAP_FLAG_VALID     (1 << 0)

%define PAGING_SPACE_ERROR_NONE          0
%define PAGING_SPACE_ERROR_INPUT        26
%define PAGING_SPACE_ERROR_CONTEXT      27
%define PAGING_SPACE_ERROR_ACTIVE_ROOT  28
%define PAGING_SPACE_ERROR_IF_ENABLED   29
%define PAGING_SPACE_ERROR_LOCKED       30
%define PAGING_SPACE_ERROR_STALE        31
%define PAGING_SPACE_ERROR_OWNER         32
%define PAGING_SPACE_ERROR_MAPPING      33
%define PAGING_SPACE_ERROR_NOT_ABSENT   34
%define PAGING_SPACE_ERROR_CAPACITY     35
%define PAGING_SPACE_ERROR_OVERFLOW     36
%define PAGING_SPACE_ERROR_SEALED       37
%define PAGING_SPACE_ERROR_LEDGER       38
%define PAGING_SPACE_ERROR_RETIRING      43
%define PAGING_SPACE_ERROR_GUARD          44

%define PAGING_SPACE_CONTEXT_VALID      (1 << 0)
%define PAGING_SPACE_MAP_MASK           0x7 ; lifecycle ledger/unmap currently tracks 4-KiB pages only

struc PAGING_SPACE_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .root_physical:         resq 1
    .generation:            resq 1
    .mapping_count:         resd 1
    .mapping_capacity:      resd 1
    .mappings_pointer:      resq 1
    .pcid:                  resd 1   ; current implementation reserves PCID 0
    .level_count:           resd 1
    .activation_generation: resq 1
    .table_page_release_failures: resd 1 ; saturating count of detached table pages whose release callback failed
    .physical_address_bits: resd 1
endstruc

%if PAGING_SPACE_INFO_size != 64
    %error "PAGING_SPACE_INFO must remain exactly 64 bytes"
%endif
%if PAGING_SPACE_INFO.flags != 0
    %error "PAGING_SPACE_INFO.flags offset changed"
%endif
%if PAGING_SPACE_INFO.last_error != 4
    %error "PAGING_SPACE_INFO.last_error offset changed"
%endif
%if PAGING_SPACE_INFO.root_physical != 8
    %error "PAGING_SPACE_INFO.root_physical offset changed"
%endif
%if PAGING_SPACE_INFO.generation != 16
    %error "PAGING_SPACE_INFO.generation offset changed"
%endif
%if PAGING_SPACE_INFO.mapping_count != 24
    %error "PAGING_SPACE_INFO.mapping_count offset changed"
%endif
%if PAGING_SPACE_INFO.mapping_capacity != 28
    %error "PAGING_SPACE_INFO.mapping_capacity offset changed"
%endif
%if PAGING_SPACE_INFO.mappings_pointer != 32
    %error "PAGING_SPACE_INFO.mappings_pointer offset changed"
%endif
%if PAGING_SPACE_INFO.pcid != 40
    %error "PAGING_SPACE_INFO.pcid offset changed"
%endif
%if PAGING_SPACE_INFO.level_count != 44
    %error "PAGING_SPACE_INFO.level_count offset changed"
%endif
%if PAGING_SPACE_INFO.activation_generation != 48
    %error "PAGING_SPACE_INFO.activation_generation offset changed"
%endif
%if PAGING_SPACE_INFO.table_page_release_failures != 56
    %error "PAGING_SPACE_INFO.table_page_release_failures offset changed"
%endif
%if PAGING_SPACE_INFO.physical_address_bits != 60
    %error "PAGING_SPACE_INFO.physical_address_bits offset changed"
%endif

struc PAGING_SPACE_MAPPING
    .virtual_base:          resq 1
    .physical_base:         resq 1
    .page_count:            resq 1
    .owner_id:              resd 1
    .map_flags:             resd 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_SPACE_MAPPING_size != 40
    %error "PAGING_SPACE_MAPPING must remain exactly 40 bytes"
%endif
%if PAGING_SPACE_MAPPING.virtual_base != 0
    %error "PAGING_SPACE_MAPPING.virtual_base offset changed"
%endif
%if PAGING_SPACE_MAPPING.physical_base != 8
    %error "PAGING_SPACE_MAPPING.physical_base offset changed"
%endif
%if PAGING_SPACE_MAPPING.page_count != 16
    %error "PAGING_SPACE_MAPPING.page_count offset changed"
%endif
%if PAGING_SPACE_MAPPING.owner_id != 24
    %error "PAGING_SPACE_MAPPING.owner_id offset changed"
%endif
%if PAGING_SPACE_MAPPING.map_flags != 28
    %error "PAGING_SPACE_MAPPING.map_flags offset changed"
%endif
%if PAGING_SPACE_MAPPING.flags != 32
    %error "PAGING_SPACE_MAPPING.flags offset changed"
%endif
%if PAGING_SPACE_MAPPING.reserved != 36
    %error "PAGING_SPACE_MAPPING.reserved offset changed"
%endif

struc PAGING_SPACE_CONTEXT
    .target_paging_info:    resq 1
    .active_paging_info:    resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .table_owner_validator: resq 1 ; RDI=table PA, RSI=PAGE_OWNER_PAGE_TABLE, RDX=cookie; proves exclusive one-parent ownership
    .table_owner_cookie:    resq 1
    .target_validator:      resq 1 ; RDI=PA, RSI=owner, RDX=map flags, RCX=cookie
    .target_cookie:         resq 1
    .serialization_lock:    resq 1 ; must equal &paging_global_mutation_lock
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_SPACE_CONTEXT_size != 80
    %error "PAGING_SPACE_CONTEXT must remain exactly 80 bytes"
%endif
%if PAGING_SPACE_CONTEXT.target_paging_info != 0
    %error "PAGING_SPACE_CONTEXT.target_paging_info offset changed"
%endif
%if PAGING_SPACE_CONTEXT.active_paging_info != 8
    %error "PAGING_SPACE_CONTEXT.active_paging_info offset changed"
%endif
%if PAGING_SPACE_CONTEXT.table_resolver != 16
    %error "PAGING_SPACE_CONTEXT.table_resolver offset changed"
%endif
%if PAGING_SPACE_CONTEXT.resolver_cookie != 24
    %error "PAGING_SPACE_CONTEXT.resolver_cookie offset changed"
%endif
%if PAGING_SPACE_CONTEXT.table_owner_validator != 32
    %error "PAGING_SPACE_CONTEXT.table_owner_validator offset changed"
%endif
%if PAGING_SPACE_CONTEXT.table_owner_cookie != 40
    %error "PAGING_SPACE_CONTEXT.table_owner_cookie offset changed"
%endif
%if PAGING_SPACE_CONTEXT.target_validator != 48
    %error "PAGING_SPACE_CONTEXT.target_validator offset changed"
%endif
%if PAGING_SPACE_CONTEXT.target_cookie != 56
    %error "PAGING_SPACE_CONTEXT.target_cookie offset changed"
%endif
%if PAGING_SPACE_CONTEXT.serialization_lock != 64
    %error "PAGING_SPACE_CONTEXT.serialization_lock offset changed"
%endif
%if PAGING_SPACE_CONTEXT.flags != 72
    %error "PAGING_SPACE_CONTEXT.flags offset changed"
%endif
%if PAGING_SPACE_CONTEXT.reserved != 76
    %error "PAGING_SPACE_CONTEXT.reserved offset changed"
%endif

struc PAGING_SPACE_MAP_REQUEST
    .virtual_base:          resq 1
    .physical_base:         resq 1
    .page_count:            resq 1
    .owner_id:              resd 1
    .map_flags:             resd 1
endstruc

%if PAGING_SPACE_MAP_REQUEST_size != 32
    %error "PAGING_SPACE_MAP_REQUEST must remain exactly 32 bytes"
%endif
%if PAGING_SPACE_MAP_REQUEST.virtual_base != 0
    %error "PAGING_SPACE_MAP_REQUEST.virtual_base offset changed"
%endif
%if PAGING_SPACE_MAP_REQUEST.physical_base != 8
    %error "PAGING_SPACE_MAP_REQUEST.physical_base offset changed"
%endif
%if PAGING_SPACE_MAP_REQUEST.page_count != 16
    %error "PAGING_SPACE_MAP_REQUEST.page_count offset changed"
%endif
%if PAGING_SPACE_MAP_REQUEST.owner_id != 24
    %error "PAGING_SPACE_MAP_REQUEST.owner_id offset changed"
%endif
%if PAGING_SPACE_MAP_REQUEST.map_flags != 28
    %error "PAGING_SPACE_MAP_REQUEST.map_flags offset changed"
%endif


; Actual one-page unmap for a private inactive address space. The target root
; must never have been activated and must remain inactive throughout. The
; backend clears one verified 4-KiB leaf, prunes only tables proven empty, and
; updates/splits the mapping ledger under the same serialization lock. Data-page
; ownership is retained for the caller; only detached page-table pages are
; offered to the release callback.
%define PAGING_SPACE_UNMAP_CONTEXT_VALID (1 << 0)
%define PAGING_SPACE_ERROR_UNMAP_CONTEXT 39
%define PAGING_SPACE_ERROR_UNMAP_ALIAS   40
%define PAGING_SPACE_ERROR_UNMAP_TABLE   41
%define PAGING_SPACE_ERROR_UNMAP_POLICY  42

struc PAGING_SPACE_UNMAP_CONTEXT
    .space_context:          resq 1 ; existing PAGING_SPACE_CONTEXT *
    .writable_alias_resolver: resq 1 ; RDI=table PA, RSI=cookie -> RAX=permanent kernel RW/WB alias (not a temporary window)
    .writable_cookie:        resq 1
    .release_table_page:     resq 1 ; RDI=detached PA, RSI=PAGE_OWNER_PAGE_TABLE, RDX=cookie -> EAX=1
    .release_cookie:         resq 1
    .reclaimed_count:        resd 1 ; output: successfully reclaimed table pages
    .leaked_count:           resd 1 ; output: detached pages whose release failed
    .flags:                  resd 1
    .reserved:               resd 1
endstruc

%if PAGING_SPACE_UNMAP_CONTEXT_size != 56
    %error "PAGING_SPACE_UNMAP_CONTEXT must remain exactly 56 bytes"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.space_context != 0
    %error "PAGING_SPACE_UNMAP_CONTEXT.space_context offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver != 8
    %error "PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.writable_cookie != 16
    %error "PAGING_SPACE_UNMAP_CONTEXT.writable_cookie offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.release_table_page != 24
    %error "PAGING_SPACE_UNMAP_CONTEXT.release_table_page offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.release_cookie != 32
    %error "PAGING_SPACE_UNMAP_CONTEXT.release_cookie offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count != 40
    %error "PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.leaked_count != 44
    %error "PAGING_SPACE_UNMAP_CONTEXT.leaked_count offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.flags != 48
    %error "PAGING_SPACE_UNMAP_CONTEXT.flags offset changed"
%endif
%if PAGING_SPACE_UNMAP_CONTEXT.reserved != 52
    %error "PAGING_SPACE_UNMAP_CONTEXT.reserved offset changed"
%endif
