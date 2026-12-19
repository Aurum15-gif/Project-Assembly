; Project Assembly - inactive address-space mapping lifecycle ledger.
;
; This layer records mappings only after walking every 4-KiB translation in an
; inactive, never-activated address space. Unregistration is deliberately a
; post-unmap operation: it succeeds only after the target walker proves every
; page is absent. It does not clear PTEs, reclaim page-table pages, load CR3,
; or perform TLB invalidation. Those hardware operations remain a separate
; commit backend with an explicit PCID/TLB contract.
;
; System V AMD64 ABI:
;   paging_space_init(RDI=SPACE_INFO *, RSI=mapping storage, EDX=capacity,
;                     RCX=SPACE_CONTEXT *) -> EAX=error
;   paging_space_register_verified(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                  RDX=SPACE_MAP_REQUEST *) -> EAX=error
;   paging_space_unregister_unmapped(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                    RDX=SPACE_MAP_REQUEST *) -> EAX=error
;   paging_space_seal_for_activation(RDI=SPACE_INFO *, RSI=SPACE_CONTEXT *,
;                                    RDX=expected space generation) -> EAX=error
;
; The target table resolver is wrapped by paging_space_checked_table_resolver,
; which verifies PAGE_OWNER_PAGE_TABLE ownership for every table page before
; delegating the alias lookup. The target validator independently verifies
; every mapped physical page and its owner/policy.
;
; All mutations require IF=0 and a shared non-blocking serialization lock.
; Only PCID 0 is represented. The space must remain inactive until sealed;
; future activation must use a CR3 load that flushes non-global PCID-0 entries
; (CR3 bit 63 clear when PCIDE is enabled). This module does not activate it.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_guard.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_aperture.inc"
%include "include/page_allocator.inc"

EXTERN paging_guard_canonical_range
EXTERN paging_guard_ledger_range_absent
EXTERN paging_guard_registry_state
EXTERN paging_guard_registry_count
EXTERN paging_guard_registry_generation
EXTERN paging_guard_registry_rows
EXTERN paging_guard_registry_validate_internal
EXTERN paging_guard_check_range
EXTERN paging_guard_validate_registry
EXTERN paging_guard_forget_root
EXTERN paging_aperture_registry_validate_internal
EXTERN paging_aperture_check_range
EXTERN paging_aperture_reserve
EXTERN paging_aperture_release
EXTERN paging_aperture_root_has_reservation
EXTERN paging_aperture_authorize_plan
EXTERN paging_aperture_authorize_commit
EXTERN paging_aperture_verify
EXTERN paging_aperture_table_resolver
EXTERN paging_aperture_registry_state
EXTERN paging_aperture_registry_count
EXTERN paging_aperture_token_counter
EXTERN paging_aperture_registry_rows
EXTERN paging_guard_release
EXTERN paging_guard_reserve
EXTERN paging_walk_virtual
EXTERN paging_global_mutation_lock
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release
EXTERN paging_root_set_validate_locked
EXTERN paging_alias_manifest_validate
EXTERN paging_alias_manifest_find
EXTERN paging_alias_manifest_generation
EXTERN paging_alias_manifest_count
EXTERN paging_alias_manifest_hash
EXTERN paging_alias_guard_held_for_range

EXTERN paging_space_check_active_snapshot
EXTERN paging_space_validate_pair
EXTERN paging_space_checked_table_resolver
EXTERN paging_space_ranges_disjoint
EXTERN paging_space_init
EXTERN paging_space_validate_ledger
SECTION .text


; paging_space_check_active_snapshot, paging_space_validate_pair,
; paging_space_checked_table_resolver and paging_space_ranges_disjoint are Rust
; (kernel/rust/src/mm/space_checks.rs).

; paging_space_init and paging_space_validate_ledger are Rust
; (kernel/rust/src/mm/space_ledger.rs).

; paging_space_register_verified, paging_space_unregister_unmapped and
; paging_space_seal_for_activation are Rust (kernel/rust/src/mm/space_ops.rs).

; Registry state/count/generation/rows are Rust statics in mm/guard_registry.rs.
SECTION .text

; paging_guard_canonical_range is implemented in Rust (kernel/rust/src/mm/guard_canonical.rs).

; EAX=1 for a structurally valid registry, zero for corruption/busy state.
; This helper preserves all callee-saved registers and does not take the lock.
; paging_guard_registry_validate_internal is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_check_range is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_ledger_range_absent is implemented in Rust (kernel/rust/src/mm/guard_ledger.rs).

; RDI=PAGING_SPACE_INFO *, RSI=PAGING_SPACE_CONTEXT *,
; RDX=PAGING_GUARD_RESERVATION *. Reserves one absent guard page and binds it
; to the immediately following AP stack extent. Exact re-registration is safe.
; paging_guard_reserve is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; Release is legal only after the guard and all associated stack PTEs are
; absent and the address-space mapping ledger validates under the same lock.
; paging_guard_release is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; Caller holds the global mutation lock and has already proved the root empty.
; This removes all policy rows for a permanently retiring/reclaimed root.
; paging_guard_validate_registry is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; paging_guard_forget_root is implemented in Rust (kernel/rust/src/mm/guard_registry.rs).

; ---------------------------------------------------------------------------
; Sparse firmware page-table aperture reservation registry.
; Publication/removal require IF=0 and the shared mutation lock. Readers are
; lock-free and fail closed while the registry is in its mutation state.
; ---------------------------------------------------------------------------

; EAX=1 only for a structurally valid registry.
; paging_aperture_registry_validate_internal is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_check_range is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_reserve is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_release is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

SECTION .bss
; Aperture registry storage is owned by the Rust mm::aperture_registry module.


SECTION .text

; RDI=root PA. EAX=0 if clear, 1 if reserved, 2 if registry corrupt/busy.
; Root-set teardown calls this while holding the shared mutation lock.
; paging_aperture_root_has_reservation is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_authorize_plan is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_authorize_commit is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_verify is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).

; paging_aperture_table_resolver is implemented in Rust (kernel/rust/src/mm/aperture_registry.rs).
