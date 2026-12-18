; Project Assembly virtual guard-page reservation ABI.
;
; Guard pages are virtual reservations, not physical allocator claims. An AP
; stack guard consists of the single unmapped 4-KiB page immediately below
; the mapped AP stack extent. Reservations are keyed by target root physical
; identity and are enforced by paging_plan_map_4k plus the space-ledger writer.

%define PAGING_GUARD_REGISTRY_VALID       1
%define PAGING_GUARD_MAX_RANGES           256
%define PAGING_GUARD_OWNER_AP_STACK       1
%define PAGING_GUARD_RESERVATION_VALID    1

%define PAGING_GUARD_STATUS_OK             0
%define PAGING_GUARD_STATUS_INVALID        1
%define PAGING_GUARD_STATUS_LOCK           2
%define PAGING_GUARD_STATUS_CAPACITY       3
%define PAGING_GUARD_STATUS_CONFLICT       4
%define PAGING_GUARD_STATUS_MAPPED         5
%define PAGING_GUARD_STATUS_LEDGER         6
%define PAGING_GUARD_STATUS_GENERATION     7
%define PAGING_GUARD_STATUS_REGISTRY       8
%define PAGING_GUARD_STATUS_STATE          9

; Request supplied to paging_guard_reserve/release:
;   guard_virtual_base: one unmapped 4-KiB page;
;   stack_virtual_base/page_count: the immediately following mapped stack;
;   launch_generation/APIC ID: stable ownership identity for this AP launch.
struc PAGING_GUARD_RESERVATION
    .guard_virtual_base:    resq 1
    .stack_virtual_base:    resq 1
    .stack_page_count:      resq 1
    .launch_generation:     resq 1
    .apic_id:               resd 1
    .owner_id:              resd 1
    .virtual_address_bits:  resd 1
    .flags:                 resd 1
    .reserved:              resd 1
    .reserved2:             resd 1
endstruc

%if PAGING_GUARD_RESERVATION_size != 56
    %error "PAGING_GUARD_RESERVATION must remain exactly 56 bytes"
%endif

; Internal static registry row. One row reserves one guard page and binds it
; to the exact stack extent and AP launch identity.
struc PAGING_GUARD_RANGE
    .root_physical:         resq 1
    .guard_virtual_base:    resq 1
    .stack_virtual_base:    resq 1
    .stack_page_count:      resq 1
    .launch_generation:     resq 1
    .apic_id:               resd 1
    .owner_id:              resd 1
    .virtual_address_bits:  resd 1
    .flags:                 resd 1
    .reserved:              resd 1
    .reserved2:             resd 1
endstruc

%if PAGING_GUARD_RANGE_size != 64
    %error "PAGING_GUARD_RANGE must remain exactly 64 bytes"
%endif
