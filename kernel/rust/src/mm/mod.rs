//! Memory management.

pub mod page_access;
pub mod map_policy;
pub mod records;
pub mod manifest;
pub mod teardown;
pub mod commit;
pub mod unmap;
pub mod full;
pub mod mmio_registry;
pub mod alias_guard;
pub mod alias_scan;
pub mod uefi_resolver;
pub mod walk;
pub mod plan;
pub mod direct_map_resolver;
pub mod direct_map_address;
pub mod direct_map_cache;
pub mod direct_map_build;
pub mod bucket_delta;
pub mod direct_map_estimate;
pub mod direct_map_install;
pub mod root_set_init;
pub mod root_set_validate;
pub mod root_set_lifecycle;
pub mod root_set_activation;
pub mod root_set_finalize;
pub mod space_checks;
pub mod space_ledger;
pub mod space_ops;
pub mod paging_smp_lock;
pub mod guard_canonical;
pub mod guard_ledger;
pub mod guard_registry;

#[cfg(not(test))]
pub mod aperture_registry;
