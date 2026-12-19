//! Caller-record separation for checked ECAM reads. Entry code protects its
//! scratch frame before handing off the bounded registry array interval.

use crate::cache_policy::CachePolicyInfo;
use crate::cpu_info::CpuInfo;
use crate::mcfg_info::McfgInfo;
use crate::memory_ownership::{aligned_record, Extent};
use core::mem::{offset_of, size_of};

#[repr(C)]
#[derive(Default)]
pub struct ReadContext {
    mcfg: u64,
    cpu: u64,
    cache: u64,
    registry: u64,
    handle: u64,
    resolver: u64,
    cookie: u64,
    virtual_base: u64,
    index: u32,
    reserved0: u32,
    reserved1: u64,
}

const _: () = {
    assert!(size_of::<ReadContext>() == 80);
    assert!(offset_of!(ReadContext, handle) == 32);
    assert!(offset_of!(ReadContext, virtual_base) == 56);
    assert!(offset_of!(ReadContext, index) == 64);
};

fn separate(context: Extent, c: &ReadContext, entries: Extent) -> Option<()> {
    if entries.start == 0 || entries.start & 7 != 0 || entries.start >= entries.end {
        return None;
    }
    let records = [
        context,
        aligned_record(c.mcfg as *const McfgInfo)?,
        aligned_record(c.cpu as *const CpuInfo)?,
        aligned_record(c.cache as *const CachePolicyInfo)?,
        aligned_record(c.registry as *const [u64; 5])?, // MMIO_REGISTRY_INFO
        aligned_record(c.handle as *const [u64; 3])?,   // MMIO_REGISTRY_HANDLE
    ];
    let mut remaining = records.as_slice();
    while let Some((&record, rest)) = remaining.split_first() {
        if !record.disjoint(entries) || rest.iter().any(|&other| !record.disjoint(other)) {
            return None;
        }
        remaining = rest;
    }
    Some(())
}

/// # Safety
/// The context must be readable and stable. The registry extent must be
/// derived from the live header. No embedded pointer is dereferenced here.
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_records_disjoint(
    ctx: *const ReadContext, start: usize, end: usize,
) -> u64 {
    let Some(context) = aligned_record(ctx) else { return 0 };
    // SAFETY: aligned, non-wrapping and caller-guaranteed readable.
    let c = unsafe { &*ctx };
    u64::from(separate(context, c, Extent { start, end }).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> ReadContext {
        ReadContext {
            mcfg: 0x2000, cpu: 0x3000, cache: 0x4000, registry: 0x5000, handle: 0x6000,
            ..Default::default()
        }
    }

    fn accepts(c: &ReadContext, start: usize, end: usize) -> bool {
        let context = Extent { start: 0x1000, end: 0x1050 };
        separate(context, c, Extent { start, end }).is_some()
    }

    #[test]
    fn entries_may_touch_but_never_intersect_any_record() {
        let c = fixture();
        for (base, bytes) in [
            (0x1000, 80), (0x2000, 528), (0x3000, 64),
            (0x4000, 152), (0x5000, 40), (0x6000, 24),
        ] {
            let end = base + bytes;
            assert!(accepts(&c, base - 48, base));
            assert!(!accepts(&c, base - 40, base + 8));
            assert!(!accepts(&c, end - 8, end + 40));
            assert!(accepts(&c, end, end + 48));
        }
    }

    #[test]
    fn fixed_record_aliases_and_wrapping_addresses_fail_closed() {
        let mut c = fixture();
        for handle in [0x1048, 0x2208, 0x3038, 0x4090, 0x5020, u64::MAX - 7] {
            c.handle = handle;
            assert!(!accepts(&c, 0x7000, 0x7030));
        }
        c.handle = 0x5028;
        assert!(accepts(&c, 0x7000, 0x7030));
        assert!(!accepts(&c, 0x7000, 0x7000));
    }
}
