; Project Assembly ECAM resource-authorization ABI.
; Authorization establishes a validated, exclusive MMIO resource claim only.
; It does not grant permission to dereference ECAM or install a page mapping.

%define PCIE_ECAM_ALIAS_GUARD_BEGIN       1
%define PCIE_ECAM_ALIAS_GUARD_END         2

%define PCIE_ECAM_AUTH_STATUS_OK          0
%define PCIE_ECAM_AUTH_STATUS_INVALID     1
%define PCIE_ECAM_AUTH_STATUS_UC          2
%define PCIE_ECAM_AUTH_STATUS_OWNERSHIP   3
%define PCIE_ECAM_AUTH_STATUS_ALIAS       4
%define PCIE_ECAM_AUTH_STATUS_CLAIM_BASE  16
%define PCIE_ECAM_AUTH_STATUS_GUARD_END   24

; The alias-guard callback has a strict serialization contract:
;   BEGIN: RDI=operation, RSI=physical base, RDX=length,
;          RCX=CACHE_POLICY_INFO *, R8=cookie -> EAX=1 on success.
;          It must acquire the global page-table mutation lock, enumerate all
;          relevant roots/aliases, prove the entire physical interval has no
;          virtual aliases, and leave that lock held.
;   END:   same arguments with operation=END -> EAX=1 after releasing it.
; All page-table map/unmap mutation paths must use this same lock and consult the MMIO registry
; before creating aliases to claimed device-memory ranges.
; The callback and its lock backend are not supplied by this ABI milestone.

struc PCIE_ECAM_AUTH_CONTEXT
    .mcfg_info:             resq 1
    .cpu_info:              resq 1
    .cache_policy_info:     resq 1
    .memory_map_info:       resq 1
    .mmio_registry:         resq 1
    .alias_guard:           resq 1
    .alias_cookie:          resq 1
    .owner_key:             resq 1
    .handle_output:         resq 1
    .allocation_index:      resd 1
    .reserved0:             resd 1
endstruc

%if PCIE_ECAM_AUTH_CONTEXT_size != 80
    %error "PCIE_ECAM_AUTH_CONTEXT must remain exactly 80 bytes"
%endif


; Verified read-only ECAM access ABI (the mapping/claim must already exist).
%define PCIE_ECAM_READ_STATUS_OK          0
%define PCIE_ECAM_READ_STATUS_INVALID     1
%define PCIE_ECAM_READ_STATUS_BUSY        2
%define PCIE_ECAM_READ_STATUS_PAGING      3
%define PCIE_ECAM_READ_STATUS_APERTURE    4
%define PCIE_ECAM_READ_STATUS_HANDLE      5
%define PCIE_ECAM_READ_STATUS_MAPPING     6
%define PCIE_ECAM_READ_STATUS_CACHE       7
%define PCIE_ECAM_READ_STATUS_LEAF        8
%define PCIE_ECAM_READ_STATUS_NOT_PRESENT 9

struc PCIE_ECAM_READ_CONTEXT
    .mcfg_info:             resq 1
    .cpu_info:              resq 1
    .cache_policy_info:     resq 1
    .mmio_registry:         resq 1
    .mmio_handle:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .mapping_virtual_base:  resq 1 ; VA corresponding to selected MCFG base
    .allocation_index:      resd 1
    .reserved0:             resd 1
    .reserved1:             resq 1
endstruc

%if PCIE_ECAM_READ_CONTEXT_size != 80
    %error "PCIE_ECAM_READ_CONTEXT must remain exactly 80 bytes"
%endif
