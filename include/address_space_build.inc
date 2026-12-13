; Ordered inactive address-space construction: RAM direct map, then boot identity map.
%define ADDRESS_SPACE_BUILD_CONTEXT_VALID (1 << 0)
%define ADDRESS_SPACE_BUILD_FLAG_VALID       (1 << 0)
%define ADDRESS_SPACE_BUILD_FLAG_STARTED     (1 << 1)
%define ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK   (1 << 2)
%define ADDRESS_SPACE_BUILD_FLAG_BOOT_OK     (1 << 3)
%define ADDRESS_SPACE_BUILD_FLAG_FAILED      (1 << 4)
%define ADDRESS_SPACE_BUILD_FLAG_SEALED       (1 << 5)
%define ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK    (1 << 6)
%define ADDRESS_SPACE_BUILD_ERROR_NONE       0
%define ADDRESS_SPACE_BUILD_ERROR_INPUT      1
%define ADDRESS_SPACE_BUILD_ERROR_ROOT       2
%define ADDRESS_SPACE_BUILD_ERROR_DIRECT     3
%define ADDRESS_SPACE_BUILD_ERROR_BOOT       4
%define ADDRESS_SPACE_BUILD_ERROR_PARTIAL    5
%define ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE  6
%define ADDRESS_SPACE_BUILD_ERROR_GENERATION  7
%define ADDRESS_SPACE_BUILD_ERROR_LEDGER      8
%define ADDRESS_SPACE_BUILD_ERROR_VERIFY      9
%define ADDRESS_SPACE_BUILD_ERROR_ACTIVATION  10
%define ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR   11
%define ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT 12
%define ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY  13
%define ADDRESS_SPACE_BUILD_ERROR_STALE       14
%define ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY 15
%define ADDRESS_SPACE_BUILD_ERROR_CPU_MODE 16
%define ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER 21
%define ADDRESS_SPACE_BUILD_ERROR_ACCESS_REGISTRY 22

%define ADDRESS_SPACE_TRANSITION_MAP_WRITE      (1 << 0)
%define ADDRESS_SPACE_TRANSITION_MAP_NX         (1 << 1)
%define ADDRESS_SPACE_TRANSITION_MAP_EXEC       (1 << 2)
%define ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY  (1 << 3)
%define ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE (1 << 4)

%define ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID (1 << 0)

%define ADDRESS_SPACE_ACTIVATION_REPORT_VALID             (1 << 0)
%define ADDRESS_SPACE_ACTIVATION_REPORT_READY             (1 << 1)
%define ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED      (1 << 2)
%define ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE   (1 << 3)
%define ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE      (1 << 4)
%define ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED (1 << 5)
%define ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED      (1 << 6)
%define ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0           1

struc ADDRESS_SPACE_BUILD_INFO
    .flags:             resd 1
    .last_error:        resd 1
    .root_physical:     resq 1
    .direct_error:      resd 1
    .boot_error:        resd 1
    .sealed_generation: resq 1
endstruc
%if ADDRESS_SPACE_BUILD_INFO_size != 32
    %error "ADDRESS_SPACE_BUILD_INFO must remain 32 bytes"
%endif
%if ADDRESS_SPACE_BUILD_INFO.flags != 0
    %error "ADDRESS_SPACE_BUILD_INFO.flags offset changed"
%endif
%if ADDRESS_SPACE_BUILD_INFO.last_error != 4
    %error "ADDRESS_SPACE_BUILD_INFO.last_error offset changed"
%endif
%if ADDRESS_SPACE_BUILD_INFO.root_physical != 8
    %error "ADDRESS_SPACE_BUILD_INFO.root_physical offset changed"
%endif
%if ADDRESS_SPACE_BUILD_INFO.direct_error != 16
    %error "ADDRESS_SPACE_BUILD_INFO.direct_error offset changed"
%endif
%if ADDRESS_SPACE_BUILD_INFO.boot_error != 20
    %error "ADDRESS_SPACE_BUILD_INFO.boot_error offset changed"
%endif
%if ADDRESS_SPACE_BUILD_INFO.sealed_generation != 24
    %error "ADDRESS_SPACE_BUILD_INFO.sealed_generation offset changed"
%endif

struc ADDRESS_SPACE_MAPPING_OWNER_CONTEXT
    .allocator_info:    resq 1
    .boot_map_context:  resq 1
    .flags:             resd 1
    .reserved:          resd 1
endstruc
%if ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 24
    %error "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT must remain 24 bytes"
%endif
%if ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info != 0
    %error "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info offset changed"
%endif
%if ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context != 8
    %error "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context offset changed"
%endif
%if ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags != 16
    %error "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags offset changed"
%endif
%if ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved != 20
    %error "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved offset changed"
%endif

struc ADDRESS_SPACE_BUILD_CONTEXT
    .direct_map_context: resq 1
    .boot_map_context:   resq 1
    .build_info:         resq 1
    .flags:              resd 1
    .reserved:           resd 1
    .paging_space_info:  resq 1 ; required initialized PAGING_SPACE_INFO *
    .paging_space_context: resq 1 ; PAGING_SPACE_CONTEXT * for the same root
    .activation_report:  resq 1 ; ADDRESS_SPACE_ACTIVATION_REPORT *
    .root_set:           resq 1 ; sealed PAGING_ROOT_SET_INFO *
    .root_descriptor:    resq 1 ; caller-owned PAGING_ROOT_DESCRIPTOR scratch
    .mapping_owner_context: resq 1 ; allocator + boot-map owner validator context
endstruc
%if ADDRESS_SPACE_BUILD_CONTEXT_size != 80
    %error "ADDRESS_SPACE_BUILD_CONTEXT must remain 80 bytes"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context != 0
    %error "ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context != 8
    %error "ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.build_info != 16
    %error "ADDRESS_SPACE_BUILD_CONTEXT.build_info offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.flags != 24
    %error "ADDRESS_SPACE_BUILD_CONTEXT.flags offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.reserved != 28
    %error "ADDRESS_SPACE_BUILD_CONTEXT.reserved offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info != 32
    %error "ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context != 40
    %error "ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.activation_report != 48
    %error "ADDRESS_SPACE_BUILD_CONTEXT.activation_report offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.root_set != 56
    %error "ADDRESS_SPACE_BUILD_CONTEXT.root_set offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor != 64
    %error "ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor offset changed"
%endif
%if ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context != 72
    %error "ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context offset changed"
%endif

struc ADDRESS_SPACE_ACTIVATION_REPORT
    .flags:                 resd 1
    .last_error:            resd 1
    .root_physical:         resq 1
    .space_generation:      resq 1
    .allocator_generation:  resq 1
    .activation_generation: resq 1
    .required_cr3_flush:    resd 1 ; ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    .pcid:                  resd 1 ; currently always zero
endstruc
%if ADDRESS_SPACE_ACTIVATION_REPORT_size != 48
    %error "ADDRESS_SPACE_ACTIVATION_REPORT must remain 48 bytes"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.flags != 0
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.flags offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.last_error != 4
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.last_error offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.root_physical != 8
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.root_physical offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.space_generation != 16
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.space_generation offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation != 24
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation != 32
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush != 40
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush offset changed"
%endif
%if ADDRESS_SPACE_ACTIVATION_REPORT.pcid != 44
    %error "ADDRESS_SPACE_ACTIVATION_REPORT.pcid offset changed"
%endif

; M182 lifecycle ordering (the aperture API-level binder is implemented,
; but full boot integration remains blocked on the two-phase work tracked by
; issue #70):
;
; 1. Build and verify the inactive candidate root; address_space_build_seal
;    publishes ADDRESS_SPACE_BUILD_FLAG_SEALED and registers the root. This is
;    not the same as PAGING_SPACE_FLAG_SEALED.
; 2. Construct the sparse aperture against that build-sealed candidate using
;    a reservation-scoped construction capability. The capability must bind
;    the exact build context/info, candidate root, root-set identity, and
;    manifest identity. It must authorize only the aperture-specific commit
;    path; it must not relax general paging-space mutation gates.
; 3. Account for all aperture-created intermediate table pages and their
;    allocator ownership in a final readiness proof. Revalidate the mapping
;    ledger, manifest, root inventory, aliases/cache policy, and allocator
;    state under serialization. Do not merely refresh sealed_generation or
;    the activation report's allocator generation.
; 4. Only after the final proof succeeds, seal PAGING_SPACE_INFO metadata,
;    revoke the construction capability, verify the full aperture, and bind
;    the exact resolver context before CR3 activation.
; 5. After the CR3 handoff, exercise the firmware-table walk through the bound
;    aperture resolver. The direct-map smoke walk is a separate test.
;
; address_space_build_bind_aperture_resolver remains the pre-activation
; verification/bind gate; it is not by itself the build-time authorization or
; final readiness mechanism. It returns PAGING_APERTURE_ERROR_*.
; RDI=root set, RSI=space info, RDX=space context, RCX=capability,
; R8=resolver context, R9=CACHE_POLICY_INFO *, stack arg 7=alias-guard context.
; address_space_build_verify_boot_mappings re-walks every boot-continuity
; page and validates translation, supervisor, W^X, and PAT selector bits.
; address_space_build_seal verifies the build before recording its build seal.
; address_space_build_prepare_activation currently requires the exact
; allocator-generation snapshot and seals PAGING_SPACE_INFO; issue #70 must
; extend that final proof to account for authorized aperture construction.
; This routine never loads CR3.

%define ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK 17
%define ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY 18
%define ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE 19
%define ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE 20
