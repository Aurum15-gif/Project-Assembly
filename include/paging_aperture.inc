; Root-scoped sparse firmware page-table aperture reservation ABI.
%define PAGING_APERTURE_MAX_RESERVATIONS 16
%define PAGING_APERTURE_SIZE             0x10000000
%define PAGING_APERTURE_REGISTRY_VALID     1
%define PAGING_APERTURE_ROW_RESERVED       1
%define PAGING_APERTURE_ROW_BUILDING       2
%define PAGING_APERTURE_ROW_VERIFIED       3
%define PAGING_APERTURE_ROW_FAILED         4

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
%define PAGING_APERTURE_ERROR_STATE      58

; Construction authority is stored separately from the stable 96-byte row ABI.
%define PAGING_APERTURE_SIDECAR_EMPTY 0
%define PAGING_APERTURE_SIDECAR_BUILDING 1
%define PAGING_APERTURE_SIDECAR_REVOKED 2
struc PAGING_APERTURE_BUILD_SIDECAR
    .state:                   resd 1
    .reserved:                resd 1
    .capability:              resq 1
    .root_physical:           resq 1
    .root_set_pointer:        resq 1
    .root_set_generation:     resq 1
    .build_context:           resq 1
    .build_info:              resq 1
    .build_sealed_generation: resq 1
    .space_info:              resq 1
    .space_generation:        resq 1
    .manifest_generation:     resq 1
    .manifest_fingerprint:    resq 1
    .manifest_hash:           resq 1
    .manifest_count:          resd 1
    .journal_capacity:        resd 1
    .journal_pointer:         resq 1
    .journal_count:           resd 1
    .reserved2:               resd 1
    .allocate_callback:       resq 1
    .release_callback:        resq 1
    .allocate_cookie:         resq 1
    .release_cookie:          resq 1
endstruc
%if PAGING_APERTURE_BUILD_SIDECAR_size != 160
    %error "PAGING_APERTURE_BUILD_SIDECAR must remain exactly 160 bytes"
%endif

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

; Reserve an entirely unmapped 256-MiB interval for one inactive root.
; RDI=root-set info, RSI=space info, RDX=space context, RCX=256-MiB-aligned VA.
; Returns EAX=PAGING_APERTURE_ERROR_* and RDX=opaque capability on success.
; Release requires the same root/space records and exact capability.
; Resolver: RDI=table PA, RSI=PAGING_APERTURE_RESOLVER_CONTEXT *; RAX=VA or 0.
; Verify: RDI=root-set info, RSI=space info, RDX=space context, RCX=token,
; R8=CACHE_POLICY_INFO *. Verifies every slot and transitions BUILDING -> VERIFIED.
; Check: RDI=root PA, RSI=VA, RDX=nonzero byte length; EAX=0 only if clear.
; Bind a VERIFIED reservation to the target root descriptor after verify.
; RDI=root set, RSI=space info, RDX=space context, RCX=capability, R8=64-byte resolver context,
; R9=CACHE_POLICY_INFO *, [RSP+8]=PAGING_ALIAS_GUARD_CONTEXT *.
; EAX=PAGING_APERTURE_ERROR_*. The reservation must already be VERIFIED.
; Binds with a provisional VERIFYING cookie, runs alias-guard operation 4 under
; the same lock, then publishes BOUND. Context storage remains live until the
; root descriptor is unregistered; the descriptor owner validator is retained.


; Read-only resolver cookie for a verified sparse aperture. The context is
; caller-owned and immutable while a callback is in flight. VERIFYING is
; permitted only by a caller already holding the global mutation lock during
; the atomic bind/scan transaction; BOUND lookups acquire or borrow that lock.
%define PAGING_APERTURE_RESOLVER_VERIFYING 1
%define PAGING_APERTURE_RESOLVER_BOUND     2

struc PAGING_APERTURE_RESOLVER_CONTEXT
    .root_set_info:         resq 1
    .space_info:            resq 1
    .root_physical:         resq 1
    .root_generation:       resq 1
    .root_set_generation:   resq 1
    .manifest_generation:   resq 1
    .capability:            resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if PAGING_APERTURE_RESOLVER_CONTEXT_size != 64
    %error "PAGING_APERTURE_RESOLVER_CONTEXT must remain exactly 64 bytes"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info != 0
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_set_info offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.space_info != 8
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.space_info offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_physical != 16
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_physical offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_generation != 24
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation != 32
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.root_set_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation != 40
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.manifest_generation offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.capability != 48
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.capability offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.flags != 56
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.flags offset changed"
%endif
%if PAGING_APERTURE_RESOLVER_CONTEXT.reserved != 60
    %error "PAGING_APERTURE_RESOLVER_CONTEXT.reserved offset changed"
%endif
