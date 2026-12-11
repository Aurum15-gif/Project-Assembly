; Project Assembly trusted page-table root inventory ABI.
; The set is sealed when idle and modified only under the shared global
; page-table mutation lock. The initial active root is the firmware-inherited
; root; inactive roots are registered only after their build seal succeeds.

%define PAGING_ROOT_SET_INIT_CONTEXT_VALID 1

%define PAGING_ROOT_SET_STATUS_OK          0
%define PAGING_ROOT_SET_STATUS_INVALID     1
%define PAGING_ROOT_SET_STATUS_STATE       2
%define PAGING_ROOT_SET_STATUS_LOCKED      3
%define PAGING_ROOT_SET_STATUS_CAPACITY    4
%define PAGING_ROOT_SET_STATUS_DUPLICATE   5
%define PAGING_ROOT_SET_STATUS_NOT_FOUND   6
%define PAGING_ROOT_SET_STATUS_ACTIVE      7
%define PAGING_ROOT_SET_STATUS_GENERATION  8
%define PAGING_ROOT_SET_STATUS_OWNER       9
%define PAGING_ROOT_SET_STATUS_RETIRE       10
%define PAGING_ROOT_SET_STATUS_SPACE        11

; Init context is fixed-size and caller-owned. For the initial root the
; resolver/owner callbacks must be the audited UEFI identity implementations.
struc PAGING_ROOT_SET_INIT_CONTEXT
    .root_set:              resq 1
    .roots_pointer:         resq 1
    .paging_info:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .table_owner_validator: resq 1
    .owner_cookie:          resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_ROOT_SET_INIT_CONTEXT_size != 64
    %error "PAGING_ROOT_SET_INIT_CONTEXT must remain 64 bytes"
%endif

; Begin irreversible retirement of an inactive, never-activated PCID-0 root.
; RDI=root set, RSI=root physical, RDX=PAGING_SPACE_INFO *, RCX=PAGING_SPACE_CONTEXT *.
; The root remains in the sealed inventory and is still scanned by the alias
; guard. New mapping commits, mapping-ledger registrations, and activation are
; refused. Existing mappings may be unmapped and removed from the ledger. This
; phase deliberately does not unregister or reclaim page-table pages.
; All caller-owned lifecycle records and target/active PAGING_INFO records
; must be pairwise disjoint. Callbacks and storage must remain stable while the
; shared mutation lock is held. The BSP-only lock is not an SMP/IRQ solution.
;
; paging_root_set_retire_inactive(RDI=root set, RSI=root PA,
;                                RDX=PAGING_SPACE_INFO *,
;                                RCX=PAGING_SPACE_CONTEXT *) -> status.
