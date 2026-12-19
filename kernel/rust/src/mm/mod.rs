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
