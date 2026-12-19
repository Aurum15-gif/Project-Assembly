//! ECAM authorization only. No mapping or device access.
use crate::cache_policy::CachePolicyInfo;
use crate::cpu_info::CpuInfo;
use crate::mcfg_info::{McfgInfo, MCFG_MAX_ALLOCATIONS};
use crate::memory_info::{
    MemoryMapInfo, MemoryRange, MemoryReservation, MEMORY_MAP_MAX_RANGES,
    MEMORY_MAP_MAX_RESERVATIONS,
};
use crate::memory_ownership::{aligned_record, Extent};
use core::mem::{offset_of, size_of};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AuthContext {
    mcfg: u64,
    cpu: u64,
    cache: u64,
    map: u64,
    registry: u64,
    guard: u64,
    cookie: u64,
    owner: u64,
    output: u64,
    index: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Default)]
struct Registry {
    flags: u32,
    capacity: u32,
    active: u32,
    lock: u32,
    entries: u64,
    generation: u64,
    reserved: u64,
}

const _: () = {
    assert!(size_of::<AuthContext>() == 80);
    assert!(offset_of!(AuthContext, output) == 64);
    assert!(offset_of!(AuthContext, index) == 72);
    assert!(size_of::<Registry>() == 40);
    assert!(offset_of!(Registry, entries) == 16);
    assert!(offset_of!(Registry, reserved) == 32);
};

fn array(base: u64, count: u32, limit: u32, stride: usize) -> Option<Extent> {
    if base == 0 || base & 7 != 0 || count == 0 || count > limit {
        return None;
    }
    Extent::new(base as usize, (count as usize).checked_mul(stride)?)
}

// Only the immutable registry configuration fields are read before locking.
unsafe fn preflight(ctx: *const AuthContext, guard: u64) -> Option<(AuthContext, u64, u64)> {
    let context = aligned_record(ctx)?;
    // SAFETY: caller guarantees readable, stable context storage.
    let c = unsafe { ctx.read() };
    if c.reserved != 0 || c.owner == 0 || c.guard == 0 || c.guard != guard {
        return None;
    }
    let mcfg = c.mcfg as *const McfgInfo;
    let cache = c.cache as *const CachePolicyInfo;
    let map = c.map as *const MemoryMapInfo;
    let registry = c.registry as *const Registry;
    let output = aligned_record(c.output as *const [u64; 3])?;
    let header = aligned_record(registry)?;
    let fixed = [
        context, aligned_record(mcfg)?, aligned_record(c.cpu as *const CpuInfo)?,
        aligned_record(cache)?, aligned_record(map)?,
    ];
    let mut remaining = fixed.as_slice();
    while let Some((&record, rest)) = remaining.split_first() {
        if !record.disjoint(output) || !record.disjoint(header)
            || rest.iter().any(|&other| !record.disjoint(other))
        {
            return None;
        }
        remaining = rest;
    }

    // SAFETY: aligned records are resident by contract. Avoid referencing the
    // registry as a whole because the lock and active count may change.
    let (cache, map, flags, capacity, entries, reserved) = unsafe {
        (&*cache, &*map, (*registry).flags, (*registry).capacity,
         (*registry).entries, (*registry).reserved)
    };
    if flags != 1 || reserved != 0 || map.reservations_capacity != MEMORY_MAP_MAX_RESERVATIONS {
        return None;
    }
    // MMIO_REGISTRY_ENTRY and CACHE_MTRR_RANGE sizes from their NASM ABIs.
    let slots = array(entries, capacity, 64, 48)?;
    if !slots.disjoint(header) || fixed.iter().any(|&record| !slots.disjoint(record)) {
        return None;
    }
    // The claim routine checks its output against its own header and slots.
    let arrays = [
        array(cache.ranges_pointer, cache.variable_capacity, 32, 24)?,
        array(map.ranges_pointer, map.stored_count, MEMORY_MAP_MAX_RANGES, size_of::<MemoryRange>())?,
        array(map.reservations_pointer, map.reservations_capacity,
              MEMORY_MAP_MAX_RESERVATIONS, size_of::<MemoryReservation>())?,
    ];
    if arrays.iter().any(|&a| !a.disjoint(output) || !a.disjoint(header) || !a.disjoint(slots)) {
        return None;
    }

    // SAFETY: caller guarantees the checked MCFG record is readable.
    let info = unsafe { &*mcfg };
    if info.entry_count as usize > MCFG_MAX_ALLOCATIONS || c.index >= info.entry_count {
        return None;
    }
    let window = info.allocations.get(c.index as usize)?;
    let base = window.base_address;
    if base == 0 || base & 0xfffff != 0 || window.reserved != 0 {
        return None;
    }
    let length = (u64::from(window.end_bus.checked_sub(window.start_bus)?) + 1) << 20;
    base.checked_add(length)?;
    Some((c, base, length))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step { Uc, Ownership, Begin, Claim, End }

fn transaction(mut run: impl FnMut(Step) -> u32) -> u32 {
    if run(Step::Uc) != 1 { return 2; }
    if run(Step::Ownership) != 1 { return 3; }
    if run(Step::Begin) != 1 { return 4; }
    let claim = run(Step::Claim);
    // Release even after a failed claim. A release error takes precedence.
    if run(Step::End) != 1 { return 24; }
    if claim == 0 { 0 } else { 16u32.wrapping_add(claim) }
}

#[cfg(not(test))]
extern "sysv64" {
    fn paging_alias_guard_callback(op: u64, base: u64, len: u64, cache: u64, cookie: u64) -> u32;
    fn mmio_registry_claim(reg: u64, base: u64, len: u64, owner: u64, kind: u64, out: u64) -> u32;
}

/// # Safety
/// The caller supplies resident, initialized inputs and backing arrays, a
/// writable output, a live registry and a trusted guard cookie. Inputs and
/// registry configuration must remain stable throughout the transaction.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_authorize_resource(ctx: *const AuthContext) -> u32 {
    use super::pcie_ecam_ownership::pcie_ecam_validate_resource_ownership;
    use super::pcie_ecam_uc::pcie_ecam_validate_uc_aperture;
    use crate::nasm::nasm_call;

    let guard: u64;
    // SAFETY: obtain the concrete callback address with a PC-relative relocation.
    unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) guard, sym paging_alias_guard_callback,
                         options(nomem, nostack, preserves_flags));
    }
    // SAFETY: the caller guarantees resident records and stable configuration.
    let Some((c, base, len)) = (unsafe { preflight(ctx, guard) }) else { return 1 };
    // SAFETY: preflight bounded the records and selected aperture. The caller
    // supplies live storage. Only the concrete guard runs and Claim is reached
    // exclusively between successful Begin and unconditional End.
    transaction(|step| unsafe {
        match step {
            Step::Uc => pcie_ecam_validate_uc_aperture(
                c.mcfg as *const _, c.cpu as *const _, c.cache as *const _, c.index,
            ) as u32,
            Step::Ownership => pcie_ecam_validate_resource_ownership(
                c.mcfg as *const _, c.map as *const _, c.index,
            ) as u32,
            Step::Begin | Step::End => {
                let op = if step == Step::Begin { 1 } else { 2 };
                nasm_call!(paging_alias_guard_callback, op, base, len, c.cache, c.cookie) as u32
            }
            Step::Claim => nasm_call!(mmio_registry_claim, c.registry, base, len,
                                     c.owner, 1, c.output) as u32,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Step::*;

    #[test]
    fn gates_stop_at_first_failure_and_claim_always_releases() {
        for (failed, expected, trace) in [
            (Some(Uc), 2, &[Uc][..]),
            (Some(Ownership), 3, &[Uc, Ownership][..]),
            (Some(Begin), 4, &[Uc, Ownership, Begin][..]),
            (Some(Claim), 18, &[Uc, Ownership, Begin, Claim, End][..]),
            (Some(End), 24, &[Uc, Ownership, Begin, Claim, End][..]),
            (None, 0, &[Uc, Ownership, Begin, Claim, End][..]),
        ] {
            let mut calls = Vec::new();
            let result = transaction(|step| {
                calls.push(step);
                if step == Claim { 2 * u32::from(failed == Some(step)) }
                else { u32::from(failed != Some(step)) }
            });
            assert_eq!(calls, trace);
            assert_eq!(result, expected);
        }
        assert_eq!(transaction(|s| match s { Claim => 3, End => 0, _ => 1 }), 24);
    }

    #[test]
    fn guard_identity_storage_and_full_bus_extent() {
        let mut info = McfgInfo { entry_count: 1, ..Default::default() };
        info.allocations[0].base_address = 0xe000_0000;
        info.allocations[0].end_bus = 255;
        let cpu = CpuInfo::default();
        let cache = CachePolicyInfo {
            ranges_pointer: 0x1000, variable_capacity: 2, ..Default::default()
        };
        let map = MemoryMapInfo {
            ranges_pointer: 0x2000, stored_count: 1,
            reservations_pointer: 0x3000, reservations_capacity: 5, ..Default::default()
        };
        let reg = Registry { flags: 1, entries: 0x4000, capacity: 1, ..Default::default() };
        let mut c = AuthContext {
            mcfg: &info as *const _ as u64, cpu: &cpu as *const _ as u64,
            cache: &cache as *const _ as u64, map: &map as *const _ as u64,
            registry: &reg as *const _ as u64, guard: 7, owner: 1,
            output: 0x1030, ..Default::default()
        };
        // SAFETY: all inspected records are live. Synthetic array and output
        // addresses are used only for interval arithmetic by preflight.
        let check = |ctx: &AuthContext| unsafe {
            preflight(ctx, 7).map(|(_, base, len)| (base, len))
        };
        assert_eq!(check(&c), Some((0xe000_0000, 0x1000_0000)));
        c.guard = 8;
        assert_eq!(check(&c), None);
        c.guard = 7;
        for output in [0x1028, 0x1ff8, 0x3070, c.cpu, u64::MAX - 7] {
            c.output = output;
            assert_eq!(check(&c), None);
        }
    }
}
