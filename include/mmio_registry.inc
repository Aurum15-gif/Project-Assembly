; Project Assembly exclusive physical-MMIO claim registry ABI.
; The registry tracks ownership only. It never maps, dereferences, or configures
; MMIO. Callers must initialize before publication and keep header/entry storage
; resident and writable for the registry lifetime. Claim/release and mapping
; authorization require IF=0 and the shared page-table mutation lock. Claims
; and releases additionally require an exact active page-table alias-guard BEGIN.

%define MMIO_REGISTRY_MAX_ENTRIES       64
%define MMIO_REGISTRY_FLAG_READY        (1 << 0)

%define MMIO_REGISTRY_ENTRY_ACTIVE      (1 << 0)

%define MMIO_RESOURCE_KIND_ECAM         1
%define MMIO_RESOURCE_KIND_FRAMEBUFFER  2
%define MMIO_RESOURCE_KIND_LAPIC        3
%define MMIO_RESOURCE_KIND_IOAPIC       4
%define MMIO_RESOURCE_KIND_HPET         5
%define MMIO_RESOURCE_KIND_OTHER        6

%define MMIO_REGISTRY_STATUS_OK          0
%define MMIO_REGISTRY_STATUS_INVALID     1
%define MMIO_REGISTRY_STATUS_CONFLICT    2
%define MMIO_REGISTRY_STATUS_CAPACITY    3
%define MMIO_REGISTRY_STATUS_CORRUPT     4
%define MMIO_REGISTRY_STATUS_GENERATION  5
%define MMIO_REGISTRY_STATUS_STALE       6
%define MMIO_REGISTRY_STATUS_POLICY      7
%define MMIO_REGISTRY_STATUS_GUARD       8
%define MMIO_REGISTRY_STATUS_LOCK        9

struc MMIO_REGISTRY_INFO
    .flags:                 resd 1
    .capacity:              resd 1
    .active_count:          resd 1
    .lock:                  resd 1
    .entries_pointer:       resq 1
    .next_generation:       resq 1
    .reserved0:              resq 1
endstruc

struc MMIO_REGISTRY_ENTRY
    .base:                  resq 1
    .length:                resq 1
    .owner:                 resq 1
    .generation:            resq 1
    .kind:                  resd 1
    .flags:                 resd 1
    .reserved0:             resq 1
endstruc

; mmio_registry_authorize_mapping(RDI=registry, RSI=handle or zero,
;     RDX=physical base, RCX=byte length, R8D=PAGING_MAP_FLAG_*,
;     R9=CACHE_POLICY_INFO * for every mapping).
; Returns STATUS_OK only when a normal mapping does not overlap any registered
; resource, or a resource mapping is fully contained in the exact live handle
; and has UC, supervisor, NX attributes. The caller must then prove the
; complete leaf's effective WB or UC type before publishing any PTE.
struc MMIO_REGISTRY_HANDLE
    .slot_index:            resd 1
    .reserved0:             resd 1
    .generation:            resq 1
    .owner:                 resq 1
endstruc

%if MMIO_REGISTRY_INFO_size != 40
    %error "MMIO_REGISTRY_INFO ABI changed"
%endif
%if MMIO_REGISTRY_ENTRY_size != 48
    %error "MMIO_REGISTRY_ENTRY ABI changed"
%endif
%if MMIO_REGISTRY_HANDLE_size != 24
    %error "MMIO_REGISTRY_HANDLE ABI changed"
%endif
