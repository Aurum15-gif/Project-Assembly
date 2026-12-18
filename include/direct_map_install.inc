; Project Assembly direct-map installation ABI.
; Builds only into a kernel-owned INACTIVE address space. DIRECT_MAP_INFO remains
; PLAN_ONLY after success because the root has not been activated or registered
; as the current kernel direct map.

%define DIRECT_MAP_OWNER_RAM                  0x444D4150 ; "DMAP"

%define DIRECT_MAP_INSTALL_CONTEXT_VALID      (1 << 0)

%define DIRECT_MAP_INSTALL_FLAG_VALID         (1 << 0)
%define DIRECT_MAP_INSTALL_FLAG_PREFLIGHT     (1 << 1)
%define DIRECT_MAP_INSTALL_FLAG_BUILDING      (1 << 2)
%define DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE (1 << 3)
%define DIRECT_MAP_INSTALL_FLAG_FAILED        (1 << 4)
%define DIRECT_MAP_INSTALL_FLAG_PARTIAL       (1 << 5)

%define DIRECT_MAP_INSTALL_ERROR_NONE         0
%define DIRECT_MAP_INSTALL_ERROR_INPUT        1
%define DIRECT_MAP_INSTALL_ERROR_CONTEXT      2
%define DIRECT_MAP_INSTALL_ERROR_PAGING       3
%define DIRECT_MAP_INSTALL_ERROR_CACHE        4
%define DIRECT_MAP_INSTALL_ERROR_PLAN         5
%define DIRECT_MAP_INSTALL_ERROR_IF_ENABLED  6
%define DIRECT_MAP_INSTALL_ERROR_LOCKED       7
%define DIRECT_MAP_INSTALL_ERROR_CAPACITY     8
%define DIRECT_MAP_INSTALL_ERROR_COMMIT       9
%define DIRECT_MAP_INSTALL_ERROR_VERIFY       10
%define DIRECT_MAP_INSTALL_ERROR_PARTIAL      11
%define DIRECT_MAP_INSTALL_ERROR_OVERFLOW     12
%define DIRECT_MAP_INSTALL_ERROR_STALE        13
%define DIRECT_MAP_INSTALL_ERROR_OWNER        14

; Context passed to direct_map_install. All callbacks and records remain valid
; for the complete call. install_lock is separate from the paging commit lock.
struc DIRECT_MAP_INSTALL_CONTEXT
    .direct_map_info:      resq 1
    .cache_policy_info:    resq 1
    .target_paging_info:   resq 1
    .edit_context:         resq 1
    .commit_context:       resq 1
    .table_alloc_context:  resq 1
    .page_allocator_info:  resq 1
    .plan_scratch:         resq 1
    .install_info:         resq 1
    .install_lock:         resq 1
    .flags:                resd 1
    .reserved:             resd 1
endstruc

%if DIRECT_MAP_INSTALL_CONTEXT_size != 88
    %error "DIRECT_MAP_INSTALL_CONTEXT must remain 88 bytes"
%endif

struc DIRECT_MAP_INSTALL_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .root_physical:         resq 1
    .expected_4k_leaves:    resq 1
    .expected_2m_leaves:    resq 1
    .estimated_table_pages: resq 1
    .committed_4k_leaves:   resq 1
    .committed_2m_leaves:   resq 1
    .committed_bytes:       resq 1
    .failed_physical:       resq 1
    .current_range:         resd 1
    .reserved:              resd 1
    .allocator_generation:  resq 1
endstruc

%if DIRECT_MAP_INSTALL_INFO_size != 88
    %error "DIRECT_MAP_INSTALL_INFO must remain 88 bytes"
%endif

; Post-activation page-table resolver context (M180). The resolver translates a
; physical page-table page to its high-half direct-map alias only when the
; direct map was fully installed and its root is the live CR3.
%define DIRECT_MAP_RESOLVER_CONTEXT_VALID 1
struc DIRECT_MAP_RESOLVER_CONTEXT
    .plan_info:     resq 1   ; DIRECT_MAP_INFO *
    .install_info:  resq 1   ; DIRECT_MAP_INSTALL_INFO *
    .flags:         resd 1
    .reserved:      resd 1
endstruc

%if DIRECT_MAP_RESOLVER_CONTEXT_size != 24
    %error "DIRECT_MAP_RESOLVER_CONTEXT must remain 24 bytes"
%endif
