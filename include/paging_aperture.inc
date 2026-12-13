; Root-scoped sparse firmware page-table aperture reservation ABI.
%define PAGING_APERTURE_MAX_RESERVATIONS 16
%define PAGING_APERTURE_SIZE             0x10000000
%define PAGING_APERTURE_REGISTRY_VALID     1
%define PAGING_APERTURE_ROW_RESERVED       1
%define PAGING_APERTURE_ROW_BUILDING       2
%define PAGING_APERTURE_ROW_VERIFIED       3

%define PAGING_APERTURE_ERROR_NONE       0
%define PAGING_APERTURE_ERROR_INPUT      45
%define PAGING_APERTURE_ERROR_IF_ENABLED 46
%define PAGING_APERTURE_ERROR_LOCKED     47
%define PAGING_APERTURE_ERROR_CONTEXT    48
%define PAGING_APERTURE_ERROR_ROOT_SET   49
%define PAGING_APERTURE_ERROR_MANIFEST   50
%define PAGING_APERTURE_ERROR_RANGE      51
%define PAGING_APERTURE_ERROR_MAPPED     52
%define PAGING_APERTURE_ERROR_RESERVED   53
%define PAGING_APERTURE_ERROR_CAPACITY   54
%define PAGING_APERTURE_ERROR_REGISTRY   55
%define PAGING_APERTURE_ERROR_STALE      56
%define PAGING_APERTURE_ERROR_VERIFY     57

; This sparse VA reservation is deliberately distinct from PAGING_SPACE_MAPPING.
struc PAGING_APERTURE_ROW
    .root_physical:        resq 1
    .root_set_pointer:     resq 1
    .root_generation:      resq 1
    .root_set_generation:  resq 1
    .manifest_generation:  resq 1
    .manifest_fingerprint: resq 1
    .manifest_hash:        resq 1
    .virtual_base:         resq 1
    .virtual_end:          resq 1
    .capability:           resq 1
    .manifest_count:       resd 1
    .virtual_address_bits:  resd 1
    .flags:                resd 1
    .reserved:              resd 1
endstruc

%if PAGING_APERTURE_ROW_size != 96
    %error "PAGING_APERTURE_ROW must remain exactly 96 bytes"
%endif

; Immutable callback cookie published only by the atomic resolver-bind path.
; The capability is an opaque integer reservation token, never a pointer.
%define PAGING_APERTURE_RESOLVER_VERIFYING 1
%define PAGING_APERTURE_RESOLVER_BOUND     2

struc PAGING_APERTURE_RESOLVER_CONTEXT
    .root_set_info:         resq 1
    .root_physical:         resq 1
    .root_generation:       resq 1
    .root_set_generation:   resq 1
    .manifest_generation:   resq 1
    .capability:            resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_APERTURE_RESOLVER_CONTEXT_size != 56
    %error "PAGING_APERTURE_RESOLVER_CONTEXT must remain exactly 56 bytes"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info != 0
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_physical != 8
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_physical offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_generation != 16
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation != 24
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation != 32
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.capability != 40
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.capability offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.flags != 48
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.flags offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.reserved != 52
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.reserved offset changed"
%endif

; Reserve an entirely unmapped 256-MiB interval for one inactive root.
; RDI=root-set info, RSI=space info, RDX=space context, RCX=256-MiB-aligned VA.
; Returns EAX=PAGING_APERTURE_ERROR_* and RDX=opaque capability on success.
; Release requires the same root/space records and exact capability.
; Resolver: RDI=table PA, RSI=PAGING_APERTURE_RESOLVER_CONTEXT *; RAX=VA or 0.
; Verify: RDI=root-set info, RSI=space info, RDX=space context, RCX=token;
; EAX=status. Verifies all slots and transitions BUILDING -> VERIFIED.
; Check: RDI=root PA, RSI=VA, RDX=nonzero byte length; EAX=0 only if clear.
