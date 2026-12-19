//! Cache-policy snapshot captured by `cache_policy_capture`
//! (kernel/mm/cache_policy.asm, still NASM).
//!
//! Mirrors `CACHE_POLICY_INFO` in include/cache_policy.inc; the compile-time
//! assertions fail the build if the layouts diverge.

use core::mem::{offset_of, size_of};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachePolicyInfo {
    pub flags: u32,
    pub last_error: u32,
    pub physical_address_bits: u32,
    pub variable_count: u32,
    pub variable_capacity: u32,
    pub reserved0: u32,
    pub ranges_pointer: u64,
    pub pat_msr: u64,
    pub mtrr_cap: u64,
    pub mtrr_def_type: u64,
    pub fixed_mtrrs: [u64; 11],
    pub cr0_snapshot: u64,
}

const _: () = {
    assert!(size_of::<CachePolicyInfo>() == 152);
    assert!(offset_of!(CachePolicyInfo, physical_address_bits) == 8);
    assert!(offset_of!(CachePolicyInfo, ranges_pointer) == 24);
    assert!(offset_of!(CachePolicyInfo, pat_msr) == 32);
    assert!(offset_of!(CachePolicyInfo, fixed_mtrrs) == 56);
    assert!(offset_of!(CachePolicyInfo, cr0_snapshot) == 144);
};

#[cfg(not(test))]
extern "sysv64" {
    /// Read-only proof that `[base, base + length)` is effectively UC through
    /// PAT entry 3 under the captured policy and the live PAT/CR0 state.
    /// Returns 0 on proof, otherwise a `CACHE_POLICY_ERROR_*` code.
    pub fn cache_policy_range_is_uc(info: *const CachePolicyInfo, base: u64, length: u64) -> u32;
}
