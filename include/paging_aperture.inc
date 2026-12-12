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
; Check: RDI=root PA, RSI=VA, RDX=nonzero byte length; EAX=0 only if clear.

; RDI=root set, RSI=space info, RDX=space context, RCX=exact token, R8=cache policy.
; Verify all 65,536 slots and atomically transition BUILDING -> VERIFIED.
