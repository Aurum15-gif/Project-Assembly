; Project Assembly page-table alias-scan and physical-MMIO alias-guard ABI.
; The root set is a sealed, closed-world inventory supplied by the address-space
; lifecycle manager. Every live CR3 root and every inactive root must be present.
;
; paging_alias_guard_callback(RDI=operation, RSI=physical base, RDX=length,
;     RCX=CACHE_POLICY_INFO *, R8=PAGING_ALIAS_GUARD_CONTEXT *) -> EAX.
; Operation 1 begins an exact range guard; operation 2 ends that same tuple.
; Operation 3 builds the initial sealed all-root manifest; operation 4 verifies
; it without mutation. Operation 5 refreshes the manifest after an inactive-root
; mapping change while the caller still owns the exact operation-1 guard and
; global mutation lock. Operation 5 borrows (never releases) that lock and
; returns with the original range guard still active. The caller must halt if
; refresh fails after publishing any page-table entry.
; paging_alias_guard_refresh_locked is an alias for the callback entry and uses
; the same operation-5 register contract.

%define PAGING_ROOT_SET_MAX_ROOTS          64
%define PAGING_ALIAS_GUARD_MAX_TABLES      262144
%define PAGING_ALIAS_MANIFEST_MAX_TABLES    32768
%define PAGING_ALIAS_MANIFEST_HASH_SLOTS    65536

%define PAGING_ROOT_SET_FLAG_READY         (1 << 0)
%define PAGING_ROOT_SET_FLAG_COMPLETE      (1 << 1)
%define PAGING_ROOT_SET_FLAG_SEALED        (1 << 2)
%define PAGING_ROOT_SET_FLAGS_REQUIRED     (PAGING_ROOT_SET_FLAG_READY | PAGING_ROOT_SET_FLAG_COMPLETE | PAGING_ROOT_SET_FLAG_SEALED)

%define PAGING_ROOT_FLAG_VALID             (1 << 0)
%define PAGING_ROOT_FLAG_ACTIVE            (1 << 1)
%define PAGING_ROOT_FLAG_INACTIVE          (1 << 2)
%define PAGING_ROOT_FLAG_FIRMWARE_COVERED  (1 << 3)
%define PAGING_ROOT_FLAG_RETIRING          (1 << 4) ; inactive, still scanned, no new mappings
%define PAGING_ROOT_FLAG_KERNEL_COVERED    (1 << 5) ; active kernel-owned root after handoff
%define PAGING_ROOT_FLAG_MASK              0x3F

%define PAGING_ALIAS_GUARD_CONTEXT_VALID   (1 << 0)

%define PAGING_ALIAS_ERROR_NONE             0
%define PAGING_ALIAS_ERROR_INPUT            1
%define PAGING_ALIAS_ERROR_LOCKED           2
%define PAGING_ALIAS_ERROR_ROOT_SET         3
%define PAGING_ALIAS_ERROR_ROOT             4
%define PAGING_ALIAS_ERROR_ACTIVE_ROOT      5
%define PAGING_ALIAS_ERROR_OWNER            6
%define PAGING_ALIAS_ERROR_RESOLVER         7
%define PAGING_ALIAS_ERROR_MALFORMED_TABLE  8
%define PAGING_ALIAS_ERROR_ALIAS_FOUND      9
%define PAGING_ALIAS_ERROR_BUDGET           10
%define PAGING_ALIAS_ERROR_GUARD_MISMATCH   11
%define PAGING_ALIAS_ERROR_MANIFEST          12

struc PAGING_ROOT_SET_INFO
    .flags:                 resd 1
    .count:                 resd 1
    .capacity:              resd 1
    .reserved0:             resd 1
    .generation:            resq 1
    .roots_pointer:         resq 1
    .reserved1:             resq 1
endstruc

%if PAGING_ROOT_SET_INFO_size != 40
    %error "PAGING_ROOT_SET_INFO must remain 40 bytes"
%endif

struc PAGING_ROOT_DESCRIPTOR
    .paging_info:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .table_owner_validator: resq 1
    .owner_cookie:          resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_ROOT_DESCRIPTOR_size != 48
    %error "PAGING_ROOT_DESCRIPTOR must remain 48 bytes"
%endif

struc PAGING_ALIAS_GUARD_CONTEXT
    .root_set:              resq 1
    .visit_limit:           resd 1
    .flags:                 resd 1
    .last_error:            resd 1
    .last_root_index:       resd 1
    .tables_scanned:        resq 1
    .reserved:              resq 1
endstruc

%if PAGING_ALIAS_GUARD_CONTEXT_size != 40
    %error "PAGING_ALIAS_GUARD_CONTEXT must remain 40 bytes"
%endif
