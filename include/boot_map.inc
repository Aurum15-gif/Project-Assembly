; Project Assembly boot-continuity identity-map ABI.
; These mappings preserve only the resources required to continue executing the
; kernel after a future CR3 transition. They are built in an inactive,
; kernel-owned root and do not activate or register that root.

%define BOOT_MAP_MAX_RANGES              (MEMORY_MAP_MAX_RANGES + 8)

%define BOOT_MAP_CONTEXT_VALID           (1 << 0)

%define BOOT_MAP_FLAG_VALID              (1 << 0)
%define BOOT_MAP_FLAG_PLAN_ONLY          (1 << 1)
%define BOOT_MAP_FLAG_BUILT_INACTIVE     (1 << 2)
%define BOOT_MAP_FLAG_FAILED             (1 << 3)
%define BOOT_MAP_FLAG_PARTIAL            (1 << 4)
%define BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED (1 << 5)

%define BOOT_MAP_INSTALL_FLAG_VALID          (1 << 0)
%define BOOT_MAP_INSTALL_FLAG_PREFLIGHT      (1 << 1)
%define BOOT_MAP_INSTALL_FLAG_BUILDING       (1 << 2)
%define BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE (1 << 3)
%define BOOT_MAP_INSTALL_FLAG_FAILED         (1 << 4)
%define BOOT_MAP_INSTALL_FLAG_PARTIAL        (1 << 5)

; Memory ownership classes used only by boot_map_target_validate. The callback
; verifies each requested page against the corresponding approved range.
%define BOOT_MAP_OWNER_KERNEL_HEADER      0x4B484452 ; KHDR
%define BOOT_MAP_OWNER_KERNEL_TEXT        0x4B544558 ; KTEX
%define BOOT_MAP_OWNER_KERNEL_RODATA      0x4B524F44 ; KROD
%define BOOT_MAP_OWNER_KERNEL_DATA        0x4B444154 ; KDAT
%define BOOT_MAP_OWNER_LOADER_DATA        0x4C445441 ; LDTA
%define BOOT_MAP_OWNER_ACPI               0x41435049 ; ACPI
%define BOOT_MAP_OWNER_FRAMEBUFFER        0x46524246 ; FRBF

%define BOOT_MAP_ERROR_NONE                0
%define BOOT_MAP_ERROR_INPUT               1
%define BOOT_MAP_ERROR_CONTEXT             2
%define BOOT_MAP_ERROR_MEMORY_MAP          3
%define BOOT_MAP_ERROR_KERNEL_LAYOUT       4
%define BOOT_MAP_ERROR_DESCRIPTOR          5
%define BOOT_MAP_ERROR_CACHE               6
%define BOOT_MAP_ERROR_CANONICAL            7
%define BOOT_MAP_ERROR_OVERFLOW            8
%define BOOT_MAP_ERROR_CAPACITY            9
%define BOOT_MAP_ERROR_OVERLAP             10
%define BOOT_MAP_ERROR_PAGING              11
%define BOOT_MAP_ERROR_DIRECT_MAP          12
%define BOOT_MAP_ERROR_OWNER               13
%define BOOT_MAP_ERROR_LOCKED              14
%define BOOT_MAP_ERROR_IF_ENABLED          15
%define BOOT_MAP_ERROR_STALE               16
%define BOOT_MAP_ERROR_PLAN                17
%define BOOT_MAP_ERROR_COMMIT              18
%define BOOT_MAP_ERROR_VERIFY              19
%define BOOT_MAP_ERROR_PARTIAL             20

; One page-aligned identity interval. map_flags is PAGING_MAP_FLAG_* and must
; use only WB index zero or the explicitly verified UC PAT index three.
struc BOOT_MAP_RANGE
    .base:                  resq 1
    .length:                resq 1
    .map_flags:             resd 1
    .owner_id:              resd 1
endstruc

%if BOOT_MAP_RANGE_size != 24
    %error "BOOT_MAP_RANGE must remain 24 bytes"
%endif

struc BOOT_MAP_PLAN_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .range_count:           resd 1
    .range_capacity:        resd 1
    .level_count:           resd 1
    .reserved:              resd 1
    .ranges_pointer:        resq 1
    .total_pages:           resq 1
    .total_bytes:           resq 1
    .table_pages:           resq 1
    .kernel_pages:          resq 1
    .loader_pages:          resq 1
    .acpi_pages:            resq 1
    .framebuffer_pages:     resq 1
endstruc

%if BOOT_MAP_PLAN_INFO_size != 88
    %error "BOOT_MAP_PLAN_INFO must remain 88 bytes"
%endif

struc BOOT_MAP_INSTALL_INFO
    .flags:                 resd 1
    .last_error:            resd 1
    .root_physical:         resq 1
    .expected_pages:        resq 1
    .committed_pages:       resq 1
    .committed_bytes:       resq 1
    .estimated_table_pages: resq 1
    .failed_physical:       resq 1
    .current_range:         resd 1
    .plan_error:            resd 1 ; underlying PAGING_ERROR_* when last_error is PLAN
    .allocator_generation:  resq 1
endstruc

%if BOOT_MAP_INSTALL_INFO_size != 72
    %error "BOOT_MAP_INSTALL_INFO must remain 72 bytes"
%endif

; All referenced records and callbacks remain stable for the complete call.
; plan_info/range storage are output records; install_info/lock are used by the
; inactive-root commit stage.
struc BOOT_MAP_CONTEXT
    .boot_info:                 resq 1
    .memory_map_info:           resq 1
    .cache_policy_info:         resq 1
    .target_paging_info:        resq 1
    .direct_map_install_info:   resq 1
    .edit_context:              resq 1
    .commit_context:            resq 1
    .table_alloc_context:       resq 1
    .page_allocator_info:       resq 1
    .plan_info:                 resq 1
    .install_info:              resq 1
    .install_lock:              resq 1
    .ranges_pointer:            resq 1
    .ranges_capacity:           resd 1
    .flags:                     resd 1
    .reserved:                  resq 1
endstruc

%if BOOT_MAP_CONTEXT_size != 120
    %error "BOOT_MAP_CONTEXT must remain 120 bytes"
%endif
