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
%define PAGING_ROOT_SET_STATUS_NOT_EMPTY    12
%define PAGING_ROOT_SET_STATUS_LEAKED       13
%define PAGING_ROOT_SET_STATUS_RECLAIM      14
%define PAGING_ROOT_SET_STATUS_METADATA     15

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
%if PAGING_ROOT_SET_INIT_CONTEXT.root_set != 0
    %error "PAGING_ROOT_SET_INIT_CONTEXT.root_set offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.roots_pointer != 8
    %error "PAGING_ROOT_SET_INIT_CONTEXT.roots_pointer offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.paging_info != 16
    %error "PAGING_ROOT_SET_INIT_CONTEXT.paging_info offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.table_resolver != 24
    %error "PAGING_ROOT_SET_INIT_CONTEXT.table_resolver offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.resolver_cookie != 32
    %error "PAGING_ROOT_SET_INIT_CONTEXT.resolver_cookie offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.table_owner_validator != 40
    %error "PAGING_ROOT_SET_INIT_CONTEXT.table_owner_validator offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.owner_cookie != 48
    %error "PAGING_ROOT_SET_INIT_CONTEXT.owner_cookie offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.flags != 56
    %error "PAGING_ROOT_SET_INIT_CONTEXT.flags offset changed"
%endif
%if PAGING_ROOT_SET_INIT_CONTEXT.reserved != 60
    %error "PAGING_ROOT_SET_INIT_CONTEXT.reserved offset changed"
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

; Finalize an already-retired inactive root only after all mappings and
; intermediate page tables have been removed. The root page must be empty,
; exclusively PAGE_OWNER_PAGE_TABLE-owned, and free of any known detached-table
; release failures. The callback releases exactly the root page and returns
; EAX=1 only after the allocator has committed the release. On callback failure
; the descriptor remains registered and the root remains owned. On success the
; root descriptor is removed and PAGING_SPACE_INFO is marked DESTROYED; the
; caller may then release PAGING_SPACE_INFO, PAGING_SPACE_CONTEXT, PAGING_INFO,
; and mapping storage. This routine never frees caller-owned metadata.
;
; The callback is invoked while IF=0 and the global page-table mutation lock is
; held. It must not map, access, or mutate page tables and must not reacquire
; that lock. The current contract is BSP-only and is not an SMP allocator API.
%define PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID 1
struc PAGING_ROOT_SET_FINALIZE_CONTEXT
    .root_set:              resq 1
    .root_physical:         resq 1
    .space_info:            resq 1
    .space_context:         resq 1
    .release_root_page:     resq 1 ; RDI=root PA, RSI=PAGE_OWNER_PAGE_TABLE, RDX=cookie -> EAX=1
    .release_cookie:        resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_ROOT_SET_FINALIZE_CONTEXT_size != 56
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT must remain 56 bytes"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set != 0
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical != 8
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info != 16
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context != 24
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page != 32
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.release_cookie != 40
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.release_cookie offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.flags != 48
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.flags offset changed"
%endif
%if PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved != 52
    %error "PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved offset changed"
%endif

; paging_root_set_finalize_retired(RDI=PAGING_ROOT_SET_FINALIZE_CONTEXT *)
; -> PAGING_ROOT_SET_STATUS_*.
