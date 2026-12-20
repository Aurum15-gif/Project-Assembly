//! AP-local resource and cache qualification gate.
//!
//! `ap_trampoline_validate_local_cache(RDI=AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT*)
//! -> EAX=1|0` runs on the target AP in long mode, with the requested root
//! already active, before that AP is admitted or enters its final kernel
//! routine. It installs the BSP's validated PAT/MTRR state on the AP with
//! caches disabled, captures the AP's own CPU, paging and cache state, checks
//! that the capture matches the BSP snapshot, and reruns the complete
//! root/resource proof against those AP-local snapshots. A BSP WB result is
//! therefore never taken as evidence about another CPU's effective caching.
//!
//! It changes only AP-local cache MSRs and the AP's CR0/CR3 cache and TLB
//! state. It does not touch page tables, BSP cache state, APIC registers,
//! allocator state or CPU admission. The BSP must hold the global mutation
//! lock for the whole gate; the gate checks that before and after.

const CONTEXT_SIZE: u64 = 56;
const CONTEXT_VALID: u32 = 1;
mod context {
    pub const REQUEST: u64 = 0;
    pub const CPU_INFO: u64 = 8;
    pub const PAGING_INFO: u64 = 16;
    pub const CACHE_POLICY_INFO: u64 = 24;
    pub const MTRR_RANGES: u64 = 32;
    pub const MTRR_CAPACITY: u64 = 40;
    pub const FLAGS: u64 = 44;
    pub const RESERVED: u64 = 48;
}

const REQUEST_SIZE: u64 = 128;
const REQUEST_APIC_INFO: u64 = 16;
const REQUEST_ROOT_PHYSICAL: u64 = 32;
const REQUEST_COOKIE: u64 = 96;
const REQUEST_VIRTUAL_ADDRESS_BITS: u64 = 104;

const VALIDATE_CONTEXT_SIZE: u64 = 128;
mod validate {
    pub const BOOT_INFO: u64 = 0;
    pub const MEMORY_MAP_INFO: u64 = 8;
    pub const TARGET_PAGING_INFO: u64 = 16;
    pub const CACHE_POLICY_INFO: u64 = 40;
    pub const ALLOCATOR_INFO: u64 = 64;
}

const CPU_INFO_SIZE: u64 = 64;
const CPU_PHYSICAL_ADDRESS_BITS: u64 = 48;
const CPU_FEATURES: u64 = 52;
const REQUIRED_FEATURES: u64 = (1 << 2) // MSR
    | (1 << 18) // MTRR
    | (1 << 19) // PAT
    | (1 << 3) // PAE
    | (1 << 16) // long mode
    | (1 << 13); // NX

const PAGING_INFO_SIZE: u64 = 64;
const PAGING_FLAGS: u64 = 0;
const PAGING_ROOT_PHYSICAL: u64 = 24;
const PAGING_PHYSICAL_ADDRESS_BITS: u64 = 48;
const PAGING_VIRTUAL_ADDRESS_BITS: u64 = 52;
const PAGING_FLAG_VALID: u32 = 1;
const PAGING_FLAG_NXE: u32 = 2;

const POLICY_SIZE: u64 = 152;
const MAX_VARIABLE_MTRRS: u32 = 32;
const MTRR_RANGE_SIZE: u64 = 24;
mod policy {
    pub const FLAGS: u64 = 0;
    pub const VARIABLE_COUNT: u64 = 12;
    pub const VARIABLE_CAPACITY: u64 = 16;
    pub const RANGES_POINTER: u64 = 24;
    pub const PAT_MSR: u64 = 32;
    pub const MTRR_CAP: u64 = 40;
    pub const MTRR_DEF_TYPE: u64 = 48;
    pub const FIXED_MTRRS: u64 = 56;
}
const POLICY_FLAG_VALID: u32 = 1 << 0;
const POLICY_FLAG_MTRR_ENABLED: u32 = 1 << 1;
const POLICY_FLAG_FIXED_ENABLED: u32 = 1 << 2;

const BOOTINFO_SIZE: u64 = 176;
const MEMORY_MAP_INFO_SIZE: u64 = 104;
const MAP_RANGES_POINTER: u64 = 72;
const MAP_RESERVATIONS_POINTER: u64 = 80;
const MAP_RANGES_CAPACITY: u64 = 88;
const MAP_RESERVATIONS_CAPACITY: u64 = 96;
const MEMORY_RANGE_SIZE: u64 = 32;
const MEMORY_RESERVATION_SIZE: u64 = 24;
const MAX_RANGES: u32 = 512;
const MAX_RESERVATIONS: u32 = 5;

const ALLOCATOR_INFO_SIZE: u64 = 72;
const ALLOCATOR_FREE_CAPACITY: u64 = 12;
const ALLOCATOR_OWNER_CAPACITY: u64 = 20;
const ALLOCATOR_FREE_RANGES: u64 = 48;
const ALLOCATOR_OWNERS: u64 = 56;
const FREE_RANGE_SIZE: u64 = 16;
const OWNER_RANGE_SIZE: u64 = 24;
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;

const APIC_INFO_SIZE: u64 = 48;
const APIC_BSP_APIC_ID: u64 = 16;

/// Bytes of the raw BSP variable-MTRR (base, mask) pairs.
pub const MTRR_RAW_SIZE: u64 = MAX_VARIABLE_MTRRS as u64 * 16;

const MSR_MTRR_CAP: u32 = 0xFE;
const MSR_MTRR_PHYS_BASE0: u32 = 0x200;
const MSR_PAT: u32 = 0x277;
const MSR_MTRR_DEF_TYPE: u32 = 0x2FF;
const MTRR_ENABLE: u64 = 1 << 11;
const MASK_VALID: u64 = 1 << 11;
/// IA32_MTRR_FIX64K_00000, FIX16K_80000/A0000, FIX4K_C0000..F8000.
const FIXED_MSRS: [u32; 11] = [0x250, 0x258, 0x259, 0x268, 0x269, 0x26A, 0x26B, 0x26C, 0x26D, 0x26E, 0x26F];

const REGIONS: usize = 19;

/// The processor and kernel services the gate depends on.
pub trait Platform {
    fn stage(&mut self, stage: u32);
    /// True when the CPU with `apic_id` owns the global mutation lock.
    fn lock_held_by(&mut self, apic_id: u32) -> bool;
    fn cpu_detect(&mut self, cpu: u64) -> u64;
    fn rdmsr(&mut self, msr: u32) -> u64;
    fn wrmsr(&mut self, msr: u32, value: u64);
    /// Set CR0.CD, clear CR0.NW, then write back and invalidate caches.
    fn disable_caches(&mut self);
    /// Write back and invalidate, clear CR0.CD/NW, reload CR3, full fence.
    fn enable_caches(&mut self);
    fn capture_paging(&mut self, paging: u64, cpu: u64) -> u32;
    fn capture_cache_policy(&mut self, cpu: u64, paging: u64, policy: u64, ranges: u64, capacity: u32) -> u32;
    /// `ap_trampoline_validate_root` on a request.
    fn validate_root(&mut self, request: u64) -> bool;
    /// Address of the BSP's raw variable-MTRR pairs.
    fn mtrr_raw(&mut self) -> u64;
}

// SAFETY (all helpers): callers pass addresses inside records the gate has
// checked to be nonzero, aligned and non-wrapping, or that the caller's
// contract guarantees.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

fn ensure(condition: bool) -> Option<()> {
    condition.then_some(())
}

struct Regions {
    spans: [(u64, u64); REGIONS],
    count: usize,
}

impl Regions {
    fn add(&mut self, base: u64, size: u64) -> Option<()> {
        ensure(base != 0)?;
        let end = base.checked_add(size)?;
        let slot = self.spans.get_mut(self.count)?;
        *slot = (base, end);
        self.count += 1;
        Some(())
    }
    fn add_aligned(&mut self, base: u64, size: u64) -> Option<()> {
        ensure(base & 7 == 0)?;
        self.add(base, size)
    }
    /// Add an array whose element count must be in `1..=max`.
    fn add_array(&mut self, base: u64, count: u32, max: u32, element: u64) -> Option<()> {
        ensure(count >= 1 && count <= max)?;
        self.add_aligned(base, u64::from(count) * element)
    }
    fn disjoint(&self) -> bool {
        let spans = self.spans.get(..self.count).unwrap_or(&[]);
        spans.iter().enumerate().all(|(index, &(start, end))| {
            spans.iter().skip(index + 1).all(|&(other, other_end)| start >= other_end || other >= end)
        })
    }
}

/// Run the gate. See the module documentation.
///
/// # Safety
/// A nonzero, 16-byte-aligned `ctx` is a live context; every nonzero record
/// pointer reachable from it that passes the checks is a live record of its
/// type. Runs at CPL0 on the AP being qualified.
pub unsafe fn validate_local_cache(ctx: u64, platform: &mut impl Platform) -> bool {
    if ctx == 0 || ctx & 15 != 0 {
        return false;
    }
    // SAFETY: forwarded caller contract.
    unsafe { gate(ctx, platform) }.is_some()
}

unsafe fn gate(ctx: u64, platform: &mut impl Platform) -> Option<()> {
    platform.stage(1);
    // SAFETY: every read goes through a pointer that was checked for zero
    // and alignment, inside a span that was checked not to wrap.
    unsafe {
        let req = r64(ctx + context::REQUEST);
        let cpu = r64(ctx + context::CPU_INFO);
        let paging = r64(ctx + context::PAGING_INFO);
        let policy = r64(ctx + context::CACHE_POLICY_INFO);
        ensure(req != 0 && req & 15 == 0)?;
        let vctx = r64(req + REQUEST_COOKIE);
        ensure(vctx != 0 && vctx & 7 == 0)?;
        ensure(r32(ctx + context::FLAGS) == CONTEXT_VALID)?;
        ensure(r64(ctx + context::RESERVED) == 0)?;
        let capacity = r32(ctx + context::MTRR_CAPACITY);
        ensure(capacity != 0 && capacity <= MAX_VARIABLE_MTRRS)?;

        // Every record the gate reads or the captures write must be
        // pairwise disjoint.
        let mut regions = Regions { spans: [(0, 0); REGIONS], count: 0 };
        regions.add(ctx, CONTEXT_SIZE)?;
        regions.add(req, REQUEST_SIZE)?;
        regions.add(vctx, VALIDATE_CONTEXT_SIZE)?;
        regions.add_aligned(cpu, CPU_INFO_SIZE)?;
        regions.add_aligned(paging, PAGING_INFO_SIZE)?;
        regions.add_aligned(policy, POLICY_SIZE)?;
        let ranges = r64(ctx + context::MTRR_RANGES);
        regions.add_aligned(ranges, u64::from(capacity) * MTRR_RANGE_SIZE)?;
        let target = r64(vctx + validate::TARGET_PAGING_INFO);
        regions.add_aligned(target, PAGING_INFO_SIZE)?;
        let bsp_policy = r64(vctx + validate::CACHE_POLICY_INFO);
        regions.add_aligned(bsp_policy, POLICY_SIZE)?;
        let allocator = r64(vctx + validate::ALLOCATOR_INFO);
        regions.add_aligned(allocator, ALLOCATOR_INFO_SIZE)?;
        regions.add_aligned(r64(vctx + validate::BOOT_INFO), BOOTINFO_SIZE)?;
        let map = r64(vctx + validate::MEMORY_MAP_INFO);
        regions.add_aligned(map, MEMORY_MAP_INFO_SIZE)?;
        regions.add_array(r64(map + MAP_RANGES_POINTER), r32(map + MAP_RANGES_CAPACITY), MAX_RANGES, MEMORY_RANGE_SIZE)?;
        regions.add_array(
            r64(map + MAP_RESERVATIONS_POINTER),
            r32(map + MAP_RESERVATIONS_CAPACITY),
            MAX_RESERVATIONS,
            MEMORY_RESERVATION_SIZE,
        )?;
        regions.add_array(
            r64(allocator + ALLOCATOR_FREE_RANGES),
            r32(allocator + ALLOCATOR_FREE_CAPACITY),
            MAX_FREE_RANGES,
            FREE_RANGE_SIZE,
        )?;
        regions.add_array(
            r64(allocator + ALLOCATOR_OWNERS),
            r32(allocator + ALLOCATOR_OWNER_CAPACITY),
            MAX_OWNERS,
            OWNER_RANGE_SIZE,
        )?;
        let bsp_capacity = r32(bsp_policy + policy::VARIABLE_CAPACITY);
        regions.add_array(r64(bsp_policy + policy::RANGES_POINTER), bsp_capacity, MAX_VARIABLE_MTRRS, MTRR_RANGE_SIZE)?;
        let apic = r64(req + REQUEST_APIC_INFO);
        regions.add_aligned(apic, APIC_INFO_SIZE)?;
        let raw = platform.mtrr_raw();
        regions.add_aligned(raw, MTRR_RAW_SIZE)?;
        ensure(regions.disjoint())?;
        platform.stage(2);

        let bsp = r32(apic + APIC_BSP_APIC_ID);
        ensure(platform.lock_held_by(bsp))?;
        platform.stage(3);

        ensure(platform.cpu_detect(cpu) == 0)?;
        let features = core::ptr::read_unaligned((cpu + CPU_FEATURES) as *const u64);
        ensure(features & REQUIRED_FEATURES == REQUIRED_FEATURES)?;
        platform.stage(4);

        let bsp_flags = r32(bsp_policy + policy::FLAGS);
        ensure(bsp_flags & POLICY_FLAG_VALID != 0 && bsp_flags & POLICY_FLAG_MTRR_ENABLED != 0)?;
        ensure(platform.rdmsr(MSR_MTRR_CAP) == r64(bsp_policy + policy::MTRR_CAP))?;
        // The raw pairs and the snapshot's range table hold at most their
        // capacities; refuse a count that would read past either.
        let variable = r32(bsp_policy + policy::VARIABLE_COUNT);
        ensure(variable <= bsp_capacity)?;
        platform.stage(0x60);

        install_bsp_cache_state(platform, bsp_policy, raw);
        platform.stage(0x61);

        ensure(platform.capture_paging(paging, cpu) == 0)?;
        platform.stage(0x51);
        ensure(r64(paging + PAGING_ROOT_PHYSICAL) == r64(req + REQUEST_ROOT_PHYSICAL))?;
        platform.stage(0x52);
        ensure(r32(paging + PAGING_VIRTUAL_ADDRESS_BITS) == r32(req + REQUEST_VIRTUAL_ADDRESS_BITS))?;
        platform.stage(0x53);
        ensure(target != 0 && target & 7 == 0)?;
        platform.stage(0x54);
        let cpu_bits = u32::from(core::ptr::read_volatile((cpu + CPU_PHYSICAL_ADDRESS_BITS) as *const u8));
        ensure(cpu_bits == r32(target + PAGING_PHYSICAL_ADDRESS_BITS))?;
        platform.stage(0x55);
        let paging_flags = r32(paging + PAGING_FLAGS);
        ensure(paging_flags & PAGING_FLAG_VALID != 0)?;
        platform.stage(0x56);
        ensure(paging_flags & PAGING_FLAG_NXE != 0)?;
        platform.stage(0x57);
        ensure(platform.capture_cache_policy(cpu, paging, policy, ranges, capacity) == 0)?;
        platform.stage(0x62);
        ensure(same_policy(policy, bsp_policy, capacity))?;
        platform.stage(0x63);

        // Rerun the root proof with the AP's own paging and cache snapshots.
        let mut local = LocalRequest { request: [0; 16], context: [0; 16] };
        core::ptr::copy_nonoverlapping(req as *const u64, local.request.as_mut_ptr(), 16);
        core::ptr::copy_nonoverlapping(vctx as *const u64, local.context.as_mut_ptr(), 16);
        local.request[(REQUEST_COOKIE / 8) as usize] = local.context.as_ptr() as u64;
        local.context[(validate::TARGET_PAGING_INFO / 8) as usize] = paging;
        local.context[(validate::CACHE_POLICY_INFO / 8) as usize] = policy;
        ensure(platform.validate_root(local.request.as_ptr() as u64))?;
        platform.stage(7);

        ensure(platform.lock_held_by(bsp))?;
        platform.stage(8);
        platform.stage(9);
    }
    Some(())
}

#[repr(C, align(16))]
struct LocalRequest {
    request: [u64; 16],
    context: [u64; 16],
}

/// Install the BSP's PAT and MTRRs with caches disabled and MTRRs off,
/// following the SDM's MTRR update sequence.
///
/// # Safety
/// `bsp_policy` is a validated snapshot whose variable count is within the
/// raw table at `raw`.
unsafe fn install_bsp_cache_state(platform: &mut impl Platform, bsp_policy: u64, raw: u64) {
    platform.disable_caches();
    let def_type = platform.rdmsr(MSR_MTRR_DEF_TYPE);
    platform.wrmsr(MSR_MTRR_DEF_TYPE, u64::from(def_type as u32) & !MTRR_ENABLE);
    // SAFETY: snapshot and raw table bounds checked by the caller.
    unsafe {
        if r32(bsp_policy + policy::FLAGS) & POLICY_FLAG_FIXED_ENABLED != 0 {
            for (index, msr) in FIXED_MSRS.iter().enumerate() {
                platform.wrmsr(*msr, r64(bsp_policy + policy::FIXED_MTRRS + index as u64 * 8));
            }
        }
        let count = r32(bsp_policy + policy::VARIABLE_COUNT);
        for index in 0..count {
            let pair = raw + u64::from(index) * 16;
            let msr = MSR_MTRR_PHYS_BASE0.wrapping_add(index.wrapping_mul(2));
            let (base, mask) = (r64(pair), r64(pair + 8));
            if mask & MASK_VALID != 0 {
                platform.wrmsr(msr, base);
                platform.wrmsr(msr.wrapping_add(1), mask);
            } else {
                platform.wrmsr(msr, 0);
                platform.wrmsr(msr.wrapping_add(1), 0);
            }
        }
        platform.wrmsr(MSR_PAT, r64(bsp_policy + policy::PAT_MSR));
        platform.wrmsr(MSR_MTRR_DEF_TYPE, r64(bsp_policy + policy::MTRR_DEF_TYPE));
    }
    platform.enable_caches();
}

/// The AP's captured policy must equal the BSP snapshot field for field,
/// including every fixed MTRR and every variable range.
///
/// # Safety
/// Both are validated snapshots; the AP range table holds `capacity` entries.
unsafe fn same_policy(ap: u64, bsp: u64, capacity: u32) -> bool {
    // SAFETY: validated snapshots and range tables.
    unsafe {
        let field32 = |offset: u64| r32(ap + offset) == r32(bsp + offset);
        let field64 = |offset: u64| r64(ap + offset) == r64(bsp + offset);
        if !(field32(policy::FLAGS)
            && field64(policy::PAT_MSR)
            && field64(policy::MTRR_CAP)
            && field64(policy::MTRR_DEF_TYPE)
            && field32(policy::VARIABLE_COUNT))
        {
            return false;
        }
        if !(0..11).all(|index| field64(policy::FIXED_MTRRS + index * 8)) {
            return false;
        }
        let count = r32(ap + policy::VARIABLE_COUNT);
        if count > capacity || count > r32(bsp + policy::VARIABLE_CAPACITY) {
            return false;
        }
        let bytes = u64::from(count) * MTRR_RANGE_SIZE;
        let (left, right) = (r64(ap + policy::RANGES_POINTER), r64(bsp + policy::RANGES_POINTER));
        (0..bytes).all(|offset| {
            core::ptr::read_volatile((left + offset) as *const u8)
                == core::ptr::read_volatile((right + offset) as *const u8)
        })
    }
}

#[cfg(not(test))]
mod kernel {
    use super::{validate_local_cache, Platform};

    extern "sysv64" {
        fn paging_global_lock_is_held_by(apic_id: u64) -> u32;
        fn cpu_detect(info: u64) -> u64;
        fn paging_capture_context(info: u64, cpu: u64) -> u32;
        fn cache_policy_capture(cpu: u64, paging: u64, output: u64, storage: u64, capacity: u32) -> u32;
        fn ap_trampoline_validate_root(request: u64) -> u32;
    }

    extern "C" {
        static mut ap_startup_local_cache_stage: u32;
        static mut ap_startup_mtrr_raw: u8;
    }

    macro_rules! address_of {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    struct Kernel;

    impl Platform for Kernel {
        fn stage(&mut self, stage: u32) {
            let address = address_of!(ap_startup_local_cache_stage);
            // SAFETY: a 4-byte diagnostic global exported by the startup code.
            unsafe { core::ptr::write_volatile(address as *mut u32, stage) }
        }
        fn lock_held_by(&mut self, apic_id: u32) -> bool {
            // SAFETY: read-only lock query.
            unsafe { paging_global_lock_is_held_by(u64::from(apic_id)) != 0 }
        }
        fn cpu_detect(&mut self, cpu: u64) -> u64 {
            // SAFETY: `cpu` is the validated, writable CPU_INFO scratch record.
            unsafe { cpu_detect(cpu) }
        }
        fn rdmsr(&mut self, msr: u32) -> u64 {
            let (low, high): (u32, u32);
            // SAFETY: architectural MSRs present when MSR/MTRR/PAT are reported.
            unsafe {
                core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high,
                    options(nomem, nostack, preserves_flags));
            }
            u64::from(low) | (u64::from(high) << 32)
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            // SAFETY: AP-local cache MSRs written with caches disabled.
            unsafe {
                core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32,
                    in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
            }
        }
        fn disable_caches(&mut self) {
            // SAFETY: CPL0 cache control on the executing AP.
            unsafe {
                core::arch::asm!(
                    "mov {t}, cr0",
                    "bts {t}, 30",
                    "btr {t}, 29",
                    "mov cr0, {t}",
                    "wbinvd",
                    t = out(reg) _,
                    options(nostack),
                );
            }
        }
        fn enable_caches(&mut self) {
            // SAFETY: CPL0 cache control and a TLB flush on the executing AP.
            unsafe {
                core::arch::asm!(
                    "wbinvd",
                    "mov {t}, cr0",
                    "btr {t}, 30",
                    "btr {t}, 29",
                    "mov cr0, {t}",
                    "mov {t}, cr3",
                    "mov cr3, {t}",
                    "mfence",
                    t = out(reg) _,
                    options(nostack),
                );
            }
        }
        fn capture_paging(&mut self, paging: u64, cpu: u64) -> u32 {
            // SAFETY: validated, disjoint scratch records.
            unsafe { paging_capture_context(paging, cpu) }
        }
        fn capture_cache_policy(&mut self, cpu: u64, paging: u64, policy: u64, ranges: u64, capacity: u32) -> u32 {
            // SAFETY: validated, disjoint scratch records and range table.
            unsafe { cache_policy_capture(cpu, paging, policy, ranges, capacity) }
        }
        fn validate_root(&mut self, request: u64) -> bool {
            // SAFETY: a 16-byte-aligned local request copy with a local context.
            unsafe { ap_trampoline_validate_root(request) == 1 }
        }
        fn mtrr_raw(&mut self) -> u64 {
            address_of!(ap_startup_mtrr_raw)
        }
    }

    /// `ap_trampoline_validate_local_cache(RDI=AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT*)
    /// -> EAX=1|0`.
    ///
    /// # Safety
    /// See [`validate_local_cache`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_validate_local_cache(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { validate_local_cache(context, &mut Kernel) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[repr(C, align(16))]
    struct World {
        context: [u64; 7],
        _pad: u64,
        request: [u64; 16],
        vctx: [u64; 16],
        cpu: [u64; 8],
        paging: [u64; 8],
        policy: [u64; 19],
        ranges: [u64; 3 * 4],
        target: [u64; 8],
        bsp_policy: [u64; 19],
        bsp_ranges: [u64; 3 * 4],
        allocator: [u64; 9],
        boot: [u64; 22],
        map: [u64; 13],
        map_ranges: [u64; 4],
        reservations: [u64; 3 * 5],
        free: [u64; 2],
        owners: [u64; 3],
        apic: [u64; 6],
        raw: [u64; 64],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn get32(slot: &[u64], offset: u64) -> u32 {
        (slot[(offset / 8) as usize] >> ((offset % 8) * 8)) as u32
    }
    fn addr<T>(slot: &[T]) -> u64 {
        slot.as_ptr() as u64
    }

    const ROOT: u64 = 0x0020_0000;
    const MTRR_CAP: u64 = 0x0D0A;

    fn fill_policy(slot: &mut [u64], ranges: u64) {
        set32(slot, policy::FLAGS, POLICY_FLAG_VALID | POLICY_FLAG_MTRR_ENABLED | POLICY_FLAG_FIXED_ENABLED);
        set32(slot, policy::VARIABLE_COUNT, 2);
        set32(slot, policy::VARIABLE_CAPACITY, 4);
        slot[3] = ranges;
        slot[4] = 0x0007_0406_0007_0406;
        slot[5] = MTRR_CAP;
        slot[6] = 0xC06;
        for index in 0..11 {
            slot[7 + index] = 0x0606_0606_0606_0606 + index as u64;
        }
    }

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                context: [0; 7],
                _pad: 0,
                request: [0; 16],
                vctx: [0; 16],
                cpu: [0; 8],
                paging: [0; 8],
                policy: [0; 19],
                ranges: [0; 12],
                target: [0; 8],
                bsp_policy: [0; 19],
                bsp_ranges: [0; 12],
                allocator: [0; 9],
                boot: [0; 22],
                map: [0; 13],
                map_ranges: [0; 4],
                reservations: [0; 15],
                free: [0; 2],
                owners: [0; 3],
                apic: [0; 6],
                raw: [0; 64],
            });
            let (request, vctx, cpu, paging, policy, ranges) = (
                addr(&w.request), addr(&w.vctx), addr(&w.cpu), addr(&w.paging), addr(&w.policy), addr(&w.ranges),
            );
            let (target, bsp_policy, bsp_ranges, allocator, boot, map) = (
                addr(&w.target), addr(&w.bsp_policy), addr(&w.bsp_ranges), addr(&w.allocator), addr(&w.boot),
                addr(&w.map),
            );
            let (map_ranges, reservations, free, owners, apic) =
                (addr(&w.map_ranges), addr(&w.reservations), addr(&w.free), addr(&w.owners), addr(&w.apic));

            w.context[0] = request;
            w.context[1] = cpu;
            w.context[2] = paging;
            w.context[3] = policy;
            w.context[4] = ranges;
            set32(&mut w.context, context::MTRR_CAPACITY, 4);
            set32(&mut w.context, context::FLAGS, CONTEXT_VALID);

            w.request[(REQUEST_APIC_INFO / 8) as usize] = apic;
            w.request[(REQUEST_ROOT_PHYSICAL / 8) as usize] = ROOT;
            w.request[(REQUEST_COOKIE / 8) as usize] = vctx;
            set32(&mut w.request, REQUEST_VIRTUAL_ADDRESS_BITS, 48);

            w.vctx[0] = boot;
            w.vctx[1] = map;
            w.vctx[2] = target;
            w.vctx[5] = bsp_policy;
            w.vctx[8] = allocator;
            w.vctx[15] = 0x77;

            set32(&mut w.target, PAGING_PHYSICAL_ADDRESS_BITS, 40);
            fill_policy(&mut w.bsp_policy, bsp_ranges);
            for (index, value) in [0x1000u64, 0x2000, 6, 0x8000_0000, 0xC000_0000, 0].iter().enumerate() {
                w.bsp_ranges[index] = *value;
            }

            w.map[(MAP_RANGES_POINTER / 8) as usize] = map_ranges;
            w.map[(MAP_RESERVATIONS_POINTER / 8) as usize] = reservations;
            set32(&mut w.map, MAP_RANGES_CAPACITY, 1);
            set32(&mut w.map, MAP_RESERVATIONS_CAPACITY, 5);
            w.allocator[(ALLOCATOR_FREE_RANGES / 8) as usize] = free;
            w.allocator[(ALLOCATOR_OWNERS / 8) as usize] = owners;
            set32(&mut w.allocator, ALLOCATOR_FREE_CAPACITY, 1);
            set32(&mut w.allocator, ALLOCATOR_OWNER_CAPACITY, 1);
            set32(&mut w.apic, APIC_BSP_APIC_ID, 3);

            // BSP raw pairs: slot 0 valid, slot 1 invalid.
            w.raw[0] = 0x0000_0006;
            w.raw[1] = 0xF_FFF0_0000 | MASK_VALID;
            w.raw[2] = 0x1234;
            w.raw[3] = 0x5678;
            w
        }
        fn ctx(&self) -> u64 {
            addr(&self.context)
        }
    }

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    enum Event {
        Stage(u32),
        Lock(u32),
        Detect,
        Read(u32),
        Write(u32, u64),
        Disable,
        Enable,
        CapturePaging,
        CapturePolicy,
        Root(u64),
    }

    struct Fake {
        raw: u64,
        events: Vec<Event>,
        lock_failures_after: Option<usize>,
        features: u64,
        diverge_fixed: bool,
        root_ok: bool,
    }

    impl Fake {
        fn new(world: &World) -> Self {
            Fake { raw: addr(&world.raw), events: Vec::new(), lock_failures_after: None, features: REQUIRED_FEATURES, diverge_fixed: false, root_ok: true }
        }
        fn writes(&self) -> Vec<(u32, u64)> {
            self.events.iter().filter_map(|e| if let Event::Write(m, v) = e { Some((*m, *v)) } else { None }).collect()
        }
        fn stages(&self) -> Vec<u32> {
            self.events.iter().filter_map(|e| if let Event::Stage(s) = e { Some(*s) } else { None }).collect()
        }
    }

    impl Platform for Fake {
        fn stage(&mut self, stage: u32) {
            self.events.push(Event::Stage(stage));
        }
        fn lock_held_by(&mut self, apic_id: u32) -> bool {
            self.events.push(Event::Lock(apic_id));
            let locks = self.events.iter().filter(|e| matches!(e, Event::Lock(_))).count();
            self.lock_failures_after.map_or(true, |limit| locks <= limit)
        }
        fn cpu_detect(&mut self, cpu: u64) -> u64 {
            self.events.push(Event::Detect);
            // SAFETY: test CPU_INFO record.
            unsafe {
                core::ptr::write_unaligned((cpu + CPU_FEATURES) as *mut u64, self.features);
                core::ptr::write((cpu + CPU_PHYSICAL_ADDRESS_BITS) as *mut u8, 40);
            }
            0
        }
        fn rdmsr(&mut self, msr: u32) -> u64 {
            self.events.push(Event::Read(msr));
            match msr {
                MSR_MTRR_CAP => MTRR_CAP,
                MSR_MTRR_DEF_TYPE => 0xFFFF_FFFF_0000_0C06,
                _ => panic!("unexpected rdmsr {msr:#x}"),
            }
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            self.events.push(Event::Write(msr, value));
        }
        fn disable_caches(&mut self) {
            self.events.push(Event::Disable);
        }
        fn enable_caches(&mut self) {
            self.events.push(Event::Enable);
        }
        fn capture_paging(&mut self, paging: u64, _: u64) -> u32 {
            self.events.push(Event::CapturePaging);
            // SAFETY: test PAGING_INFO record.
            unsafe {
                core::ptr::write((paging + PAGING_FLAGS) as *mut u32, PAGING_FLAG_VALID | PAGING_FLAG_NXE);
                core::ptr::write((paging + PAGING_ROOT_PHYSICAL) as *mut u64, ROOT);
                core::ptr::write((paging + PAGING_VIRTUAL_ADDRESS_BITS) as *mut u32, 48);
            }
            0
        }
        fn capture_cache_policy(&mut self, _: u64, _: u64, policy: u64, ranges: u64, capacity: u32) -> u32 {
            self.events.push(Event::CapturePolicy);
            assert_eq!(capacity, 4);
            // SAFETY: test policy and range table; copy of the BSP values.
            unsafe {
                let slot = std::slice::from_raw_parts_mut(policy as *mut u64, 19);
                fill_policy(slot, ranges);
                if self.diverge_fixed {
                    slot[17] ^= 1;
                }
                let table = std::slice::from_raw_parts_mut(ranges as *mut u64, 6);
                table.copy_from_slice(&[0x1000, 0x2000, 6, 0x8000_0000, 0xC000_0000, 0]);
            }
            0
        }
        fn validate_root(&mut self, request: u64) -> bool {
            self.events.push(Event::Root(request));
            self.root_ok
        }
        fn mtrr_raw(&mut self) -> u64 {
            self.raw
        }
    }

    fn run(world: &World, fake: &mut Fake) -> bool {
        // SAFETY: the world holds live records.
        unsafe { validate_local_cache(world.ctx(), fake) }
    }

    #[test]
    fn installs_bsp_state_then_reruns_root_proof_on_local_snapshots() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        assert!(run(&world, &mut fake));
        assert_eq!(fake.stages(), [1, 2, 3, 4, 0x60, 0x61, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x62, 0x63, 7, 8, 9]);

        let mut expected = vec![(MSR_MTRR_DEF_TYPE, 0x406)];
        for (index, msr) in FIXED_MSRS.iter().enumerate() {
            expected.push((*msr, 0x0606_0606_0606_0606 + index as u64));
        }
        expected.extend([(0x200, 6), (0x201, 0xF_FFF0_0000 | MASK_VALID), (0x202, 0), (0x203, 0)]);
        expected.extend([(MSR_PAT, 0x0007_0406_0007_0406), (MSR_MTRR_DEF_TYPE, 0xC06)]);
        assert_eq!(fake.writes(), expected);

        // Caches are disabled around every MSR write, and both lock checks
        // name the BSP.
        let disable = fake.events.iter().position(|e| *e == Event::Disable).unwrap();
        let enable = fake.events.iter().position(|e| *e == Event::Enable).unwrap();
        let writes: Vec<usize> = fake.events.iter().enumerate().filter(|(_, e)| matches!(e, Event::Write(..))).map(|(i, _)| i).collect();
        assert!(writes.iter().all(|&i| disable < i && i < enable));
        assert_eq!(fake.events.iter().filter(|e| **e == Event::Lock(3)).count(), 2);
        assert!(enable < fake.events.iter().position(|e| *e == Event::CapturePaging).unwrap());

        // The root proof ran on a copy pointing at the AP-local snapshots.
        let Some(Event::Root(local)) = fake.events.iter().copied().find(|e| matches!(e, Event::Root(_))) else {
            panic!("root proof did not run");
        };
        assert_eq!(local & 15, 0);
        // SAFETY: the gate's local copy is gone; only compare addresses seen.
        assert_ne!(local, addr(&world.request));
    }

    #[test]
    fn skips_fixed_mtrrs_when_snapshot_has_them_disabled() {
        let mut world = World::new();
        set32(&mut world.bsp_policy, policy::FLAGS, POLICY_FLAG_VALID | POLICY_FLAG_MTRR_ENABLED);
        let mut fake = Fake::new(&world);
        // The capture still reports fixed MTRRs enabled, so the gate fails
        // the comparison but must not have written any fixed MSR.
        assert!(!run(&world, &mut fake));
        assert!(fake.writes().iter().all(|(msr, _)| !FIXED_MSRS.contains(msr)));
        assert_eq!(fake.stages().last(), Some(&0x62));
    }

    #[test]
    fn rejects_overlapping_records_before_touching_the_cpu() {
        let mut world = World::new();
        let alias = addr(&world.cpu) + 8;
        world.context[2] = alias; // paging overlaps CPU_INFO
        let mut fake = Fake::new(&world);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.events, [Event::Stage(1)]);
    }

    #[test]
    fn rejects_bad_context_shapes() {
        let reject = |edit: fn(&mut World)| {
            let mut world = World::new();
            edit(&mut world);
            let mut fake = Fake::new(&world);
            let ok = run(&world, &mut fake);
            !ok && !fake.events.iter().any(|e| matches!(e, Event::Write(..)))
        };
        assert!(reject(|w| set32(&mut w.context, context::FLAGS, 0)));
        assert!(reject(|w| set32(&mut w.context, context::MTRR_CAPACITY, 33)));
        assert!(reject(|w| w.context[6] = 1));
        assert!(reject(|w| set32(&mut w.map, MAP_RESERVATIONS_CAPACITY, 6)));
        assert!(reject(|w| set32(&mut w.allocator, ALLOCATOR_OWNER_CAPACITY, 0)));
        assert!(reject(|w| w.request[(REQUEST_APIC_INFO / 8) as usize] += 4));
        assert!(reject(|w| set32(&mut w.bsp_policy, policy::VARIABLE_COUNT, 5)));
        assert!(reject(|w| set32(&mut w.bsp_policy, policy::FLAGS, POLICY_FLAG_VALID)));
        // SAFETY: rejected before any access.
        assert!(!unsafe { validate_local_cache(8, &mut Fake { raw: 0, events: Vec::new(), lock_failures_after: None, features: 0, diverge_fixed: false, root_ok: true }) });
    }

    #[test]
    fn requires_lock_features_and_matching_capability() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.lock_failures_after = Some(0);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages(), [1, 2]);

        let mut fake = Fake::new(&world);
        fake.features = REQUIRED_FEATURES & !(1 << 19);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages(), [1, 2, 3]);

        let mut world = World::new();
        world.bsp_policy[5] = MTRR_CAP + 1;
        let mut fake = Fake::new(&world);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages(), [1, 2, 3, 4]);
        assert!(fake.writes().is_empty());
    }

    #[test]
    fn rejects_divergent_capture_root_failure_and_lost_lock() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.diverge_fixed = true;
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages().last(), Some(&0x62));

        let mut fake = Fake::new(&world);
        fake.root_ok = false;
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages().last(), Some(&0x63));

        let mut fake = Fake::new(&world);
        fake.lock_failures_after = Some(1);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages().last(), Some(&7));

        let mut world = World::new();
        set32(&mut world.target, PAGING_PHYSICAL_ADDRESS_BITS, 39);
        let mut fake = Fake::new(&world);
        assert!(!run(&world, &mut fake));
        assert_eq!(fake.stages().last(), Some(&0x54));
        let _ = get32(&world.target, 0);
    }
}
