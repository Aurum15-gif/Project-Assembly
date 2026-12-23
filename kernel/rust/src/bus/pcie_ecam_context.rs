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
    pub(crate) mcfg: u64,
    pub(crate) cpu: u64,
    pub(crate) cache: u64,
    pub(crate) registry: u64,
    pub(crate) handle: u64,
    pub(crate) resolver: u64,
    pub(crate) cookie: u64,
    pub(crate) virtual_base: u64,
    pub(crate) index: u32,
    pub(crate) reserved0: u32,
    pub(crate) reserved1: u64,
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

// Request fields saved by the stack-exclusion shim before it calls the function.
#[repr(C)]
#[derive(Default)]
pub struct Request {
    pub(crate) segment: u32,
    pub(crate) bus: u32,
    pub(crate) device: u32,
    pub(crate) function: u32,
    pub(crate) offset: u32,
}

const _: () = assert!(size_of::<Request>() == 20);

fn resolve(
    info: &McfgInfo,
    index: u32,
    request: &Request,
    virtual_base: u64,
    authorize: impl FnOnce(u64, u64) -> bool,
) -> Result<(u64, u64), u64> {
    let (base, length) = info.bounded_aperture(index).ok_or(1u64)?;
    let physical = super::pcie_ecam_address::calculate_address(
        info, request.segment, request.bus, request.device, request.function, request.offset,
    ).ok_or(1u64)?;
    let offset = physical.checked_sub(base).filter(|&n| n < length).ok_or(1u64)?;
    // Check the token before the virtual addition to preserve error precedence.
    if !authorize(base, length) {
        return Err(5);
    }
    Ok((physical, virtual_base.checked_add(offset).ok_or(1u64)?))
}

fn capture_for_read(
    flags: u64,
    owns_lock: impl FnOnce() -> bool,
    capture: impl FnOnce(&mut [u64; 8]) -> bool,
    aperture_uc: impl FnOnce() -> bool,
) -> Result<[u64; 8], u64> {
    if flags & 0x200 != 0 || !owns_lock() {
        return Err(2);
    }
    let mut snapshot = [0u64; 8];
    if !capture(&mut snapshot) {
        return Err(3);
    }
    if !aperture_uc() {
        return Err(4);
    }
    Ok(snapshot)
}

#[cfg(not(test))]
extern "sysv64" {
    fn paging_global_lock_is_owned() -> u32;
    fn paging_capture_context(snapshot: *mut u64, cpu: u64) -> u32;
    fn paging_walk_virtual(snapshot: *const u64, address: u64, resolver: u64, cookie: u64,
                           result: *mut super::pcie_ecam_leaf::Walk) -> u32;
}

/// # Safety
/// The entry shim has validated the context, request, registry and stack
/// exclusions. The caller maintains live, resident input records and a
/// trusted page-table resolver. A successful walk and claim must allow a
/// non-trapping aligned ECAM read while the paging lock is held.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_read_checked(
    context: *const ReadContext, request: *const Request,
) -> super::pcie_ecam_leaf::ReadResult {
    use super::pcie_ecam_claim::pcie_ecam_matches_claim;
    use super::pcie_ecam_leaf::{authorize_mapping, pcie_ecam_finish_read, ReadResult, Walk};
    use super::pcie_ecam_uc::pcie_ecam_validate_uc_aperture;
    use crate::direct_call::direct_call;

    let flags: u64;
    // SAFETY: balanced push/pop reads RFLAGS without modifying IF.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    // SAFETY: the shim guarantees live, aligned records and a saved request.
    let (c, request) = unsafe { (&*context, &*request) };
    let snapshot = capture_for_read(
        flags,
        // SAFETY: read-only lock ownership query with no arguments.
        || unsafe { direct_call!(paging_global_lock_is_owned) as u32 != 0 },
        // SAFETY: PAGING_INFO is 64 bytes and the CPU snapshot is live.
        |out| unsafe { direct_call!(paging_capture_context, out.as_mut_ptr(), c.cpu) as u32 == 0 },
        // SAFETY: the checked inventory, CPU and cache records are stable.
        || unsafe {
            pcie_ecam_validate_uc_aperture(
                c.mcfg as *const _, c.cpu as *const _, c.cache as *const _, c.index,
            ) == 1
        },
    );
    let snapshot = match snapshot {
        Ok(snapshot) => snapshot,
        Err(status) => return ReadResult::error(status),
    };
    // SAFETY: the checked MCFG record remains resident under the lock.
    let info = unsafe { &*(c.mcfg as *const McfgInfo) };
    let target = resolve(info, c.index, request, c.virtual_base, |base, length| {
        // SAFETY: live token and registry under the paging lock.
        if !unsafe { authorize_mapping(c.registry, c.handle, base, length, c.cache) } {
            return false;
        }
        let registry = c.registry as *const super::pcie_ecam_auth::Registry;
        // SAFETY: the shim bounded registry storage, and the caller keeps
        // the header and selected claim stable throughout this transaction.
        unsafe {
            pcie_ecam_matches_claim(
                (*registry).entries as *const _, (*registry).capacity,
                c.handle as *const _, base, length,
            ) == 1
        }
    });
    let (physical, address) = match target {
        Ok(pair) => pair,
        Err(status) => return ReadResult::error(status),
    };
    let mut walk = Walk::default();
    // SAFETY: live captured root, trusted resolver and writable PAGING_RESULT.
    let status = unsafe {
        direct_call!(paging_walk_virtual, snapshot.as_ptr(), address, c.resolver,
                   c.cookie, &mut walk as *mut Walk) as u32
    };
    if status != 0 {
        return ReadResult::error(6);
    }
    // SAFETY: the walk describes this exact address, and the full aperture
    // was authorized under the same lock. The final step verifies the leaf.
    unsafe { pcie_ecam_finish_read(&walk, physical, address, c.registry, c.handle, c.cache) }
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use crate::mcfg_info::{McfgAllocation, MCFG_FLAG_HAS_ALLOCATIONS, MCFG_FLAG_TABLE_VALID};

    #[test]
    fn interrupt_lock_snapshot_and_aperture_gates_are_ordered() {
        use core::cell::Cell;
        for (flags, fail, status, count) in [
            (0x200, 0, 2, 0), (0, 1, 2, 1), (0, 2, 3, 2),
            (0, 3, 4, 3), (0, 0, 0, 3),
        ] {
            let stage = Cell::new(0);
            let result = capture_for_read(
                flags,
                || { assert_eq!(stage.replace(1), 0); fail != 1 },
                |snapshot| {
                    assert_eq!(stage.replace(2), 1);
                    snapshot.fill(17);
                    fail != 2
                },
                || { assert_eq!(stage.replace(3), 2); fail != 3 },
            );
            assert_eq!(stage.get(), count);
            assert_eq!(result, if status == 0 { Ok([17; 8]) } else { Err(status) });
        }
    }

    fn inventory() -> McfgInfo {
        let mut info = McfgInfo {
            flags: MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS,
            entry_count: 2, source_count: 2, ..Default::default()
        };
        info.allocations[0] = McfgAllocation { base_address: 0xe000_0000, ..Default::default() };
        info.allocations[1] = McfgAllocation {
            base_address: 0xe100_0000, start_bus: 1, end_bus: 2, ..Default::default()
        };
        info
    }

    #[test]
    fn selected_window_must_contain_the_requested_dword() {
        let info = inventory();
        let r = Request { bus: 2, device: 31, function: 7, offset: 4092, ..Default::default() };
        assert_eq!(resolve(&info, 0, &r, 4096, |_, _| unreachable!()), Err(1));
        assert_eq!(resolve(&info, 1, &r, 4096, |base, length| {
            assert_eq!((base, length), (0xe100_0000, 2 << 20));
            true
        }), Ok((0xe11f_fffc, 0x200ffc)));
    }

    #[test]
    fn handle_failure_precedes_virtual_wrap() {
        let info = inventory();
        let r = Request { device: 1, ..Default::default() };
        let last_page = u64::MAX - 4095;
        assert_eq!(resolve(&info, 0, &r, last_page, |_, _| false), Err(5));
        assert_eq!(resolve(&info, 0, &r, last_page, |_, _| true), Err(1));
    }
}
