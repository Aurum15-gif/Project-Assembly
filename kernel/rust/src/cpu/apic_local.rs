//! BSP APIC discovery and local APIC enable/timer programming.
//!
//! * `apic_probe_bsp(RDI=CPU_INFO*, RSI=MADT_INFO*, RDX=APIC_INFO*)` checks
//!   IA32_APIC_BASE against the MADT, identifies the BSP (CPUID in xAPIC
//!   mode, the x2APIC ID MSR otherwise) and revalidates the processor
//!   inventory: unique enabled IDs, xAPIC IDs that fit 8 bits, and exactly one
//!   enabled entry for the BSP. The output record is cleared first and
//!   published only on success.
//! * `apic_enable_local()` software-enables the executing CPU's local APIC
//!   (switching it to x2APIC mode when the BSP uses x2APIC) with TPR 0 and
//!   the spurious vector 0xFF.
//! * `apic_start_local_timer()` programs the periodic vector-33 timer with
//!   divide-by-1 and an initial count of 100.
//!
//! All return `APIC_STATUS_*` in EAX.

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_UNSUPPORTED: u32 = 2;
pub const STATUS_STATE: u32 = 3;
pub const STATUS_ID_MISMATCH: u32 = 4;
pub const STATUS_BASE_MISMATCH: u32 = 5;
pub const STATUS_DUPLICATE: u32 = 6;
pub const STATUS_CAPACITY: u32 = 7;

pub const MODE_XAPIC: u32 = 1;
pub const MODE_X2APIC: u32 = 2;

pub const MSR_APIC_BASE: u32 = 0x1B;
pub const MSR_X2APIC_ID: u32 = 0x802;
const MSR_X2APIC_TPR: u32 = 0x808;
const MSR_X2APIC_SPURIOUS: u32 = 0x80F;
const MSR_X2APIC_LVT_TIMER: u32 = 0x832;
const MSR_X2APIC_INITIAL_COUNT: u32 = 0x838;
const MSR_X2APIC_DIVIDE: u32 = 0x83E;
const BASE_PHYSICAL_MASK: u64 = 0x0000_000F_FFFF_F000;
const BASE_ALLOWED_MASK: u64 = BASE_PHYSICAL_MASK | 0xD00;
const BASE_BSP: u64 = 1 << 8;
const BASE_X2APIC: u64 = 1 << 10;
const BASE_ENABLE: u64 = 1 << 11;

const XAPIC_TPR: u64 = 0x080;
const XAPIC_SPURIOUS: u64 = 0x0F0;
const XAPIC_LVT_TIMER: u64 = 0x320;
const XAPIC_INITIAL_COUNT: u64 = 0x380;
const XAPIC_DIVIDE: u64 = 0x3E0;
const SPURIOUS_ENABLED: u32 = 0x1FF;
const TIMER_MASKED: u32 = 0x10021;
const TIMER_PERIODIC: u32 = 0x20021;
const TIMER_DIVIDE_BY_1: u32 = 0x3;
const TIMER_INITIAL_COUNT: u32 = 100;

const CPU_INFO_SIZE: u64 = 64;
const CPU_PHYSICAL_ADDRESS_BITS: u64 = 48;
const CPU_RESERVED: u64 = 50;
const CPU_FEATURES: u64 = 52;
const FEATURE_MSR: u64 = 1 << 2;
const FEATURE_APIC: u64 = 1 << 4;
const FEATURE_X2APIC: u64 = 1 << 7;

const MADT_INFO_SIZE: u64 = 40 + 64 * 16 + 16 * 16 + 32 * 16 + 64 * 16;
const MADT_FLAGS: u64 = 0;
const MADT_PROCESSOR_COUNT: u64 = 8;
const MADT_LOCAL_APIC_ADDRESS: u64 = 24;
const MADT_RESERVED: u64 = 36;
const MADT_PROCESSORS: u64 = 40;
const MADT_FLAG_VALID: u32 = 1 << 0;
const MADT_FLAG_TRUNCATED: u32 = 1 << 3;
const MADT_MAX_PROCESSORS: u32 = 64;

const APIC_INFO_SIZE: u64 = 48;
pub mod info {
    pub const FLAGS: u64 = 0;
    pub const MODE: u64 = 4;
    pub const LOCAL_APIC_BASE: u64 = 8;
    pub const BSP_APIC_ID: u64 = 16;
    pub const PROCESSOR_COUNT: u64 = 20;
    pub const AP_CANDIDATE_COUNT: u64 = 24;
    pub const ELIGIBLE_PROCESSOR_COUNT: u64 = 28;
    pub const MADT_INFO: u64 = 32;
}
/// VALID | ENABLED | BSP | TOPOLOGY_COMPLETE.
const INFO_FLAGS_PUBLISHED: u32 = 0x17;
const INFO_FLAG_X2APIC: u32 = 1 << 3;

/// The processor operations APIC setup needs.
pub trait Platform {
    fn rdmsr(&mut self, msr: u32) -> u64;
    fn wrmsr(&mut self, msr: u32, value: u64);
    /// CPUID leaf 1: (EBX, ECX).
    fn cpuid1(&mut self) -> (u32, u32);
    fn mmio_read(&mut self, address: u64) -> u32;
    fn mmio_write(&mut self, address: u64, value: u32);
}

// SAFETY (all helpers): callers pass addresses inside live records.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

fn check(condition: bool, status: u32) -> Result<(), u32> {
    if condition {
        Ok(())
    } else {
        Err(status)
    }
}

fn status(result: Result<(), u32>) -> u32 {
    match result {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

/// `apic_enable_local` against the published BSP `APIC_INFO` at `record`.
///
/// # Safety
/// `record` is the live, published APIC record; in xAPIC mode its base is
/// mapped uncached.
pub unsafe fn enable_local(record: u64, platform: &mut impl Platform) -> u32 {
    // SAFETY: forwarded caller contract.
    status(unsafe { enable_checked(record, platform) })
}

unsafe fn enable_checked(record: u64, platform: &mut impl Platform) -> Result<(), u32> {
    let base_msr = platform.rdmsr(MSR_APIC_BASE);
    check(base_msr & BASE_ENABLE != 0, STATUS_STATE)?;
    // SAFETY: live APIC record.
    let (mode, base) = unsafe { (r32(record + info::MODE), r64(record + info::LOCAL_APIC_BASE)) };
    match mode {
        MODE_X2APIC => {
            check(base_msr & BASE_PHYSICAL_MASK == base, STATUS_BASE_MISMATCH)?;
            if base_msr & BASE_X2APIC == 0 {
                check(platform.cpuid1().1 & (1 << 21) != 0, STATUS_UNSUPPORTED)?;
                let current = platform.rdmsr(MSR_APIC_BASE);
                platform.wrmsr(MSR_APIC_BASE, current | BASE_X2APIC);
                let switched = platform.rdmsr(MSR_APIC_BASE);
                check(switched & BASE_ENABLE != 0 && switched & BASE_X2APIC != 0, STATUS_STATE)?;
            }
            platform.wrmsr(MSR_X2APIC_TPR, 0);
            platform.wrmsr(MSR_X2APIC_SPURIOUS, u64::from(SPURIOUS_ENABLED));
            check(platform.rdmsr(MSR_X2APIC_TPR) == 0, STATUS_STATE)?;
            check(platform.rdmsr(MSR_X2APIC_SPURIOUS) == u64::from(SPURIOUS_ENABLED), STATUS_STATE)
        }
        MODE_XAPIC => {
            check(base_msr & BASE_X2APIC == 0, STATUS_STATE)?;
            check(base_msr & BASE_PHYSICAL_MASK == base, STATUS_BASE_MISMATCH)?;
            check(base != 0, STATUS_STATE)?;
            platform.mmio_write(base + XAPIC_TPR, 0);
            platform.mmio_write(base + XAPIC_SPURIOUS, SPURIOUS_ENABLED);
            check(platform.mmio_read(base + XAPIC_TPR) == 0, STATUS_STATE)?;
            check(platform.mmio_read(base + XAPIC_SPURIOUS) == SPURIOUS_ENABLED, STATUS_STATE)
        }
        _ => Err(STATUS_STATE),
    }
}

/// `apic_start_local_timer`.
///
/// # Safety
/// As for [`enable_local`]; `lapic_mapped` reports whether the xAPIC page
/// is mapped.
pub unsafe fn start_local_timer(record: u64, lapic_mapped: bool, platform: &mut impl Platform) -> u32 {
    // SAFETY: live APIC record.
    let (mode, base) = unsafe { (r32(record + info::MODE), r64(record + info::LOCAL_APIC_BASE)) };
    status(match mode {
        MODE_X2APIC => {
            platform.wrmsr(MSR_X2APIC_LVT_TIMER, u64::from(TIMER_MASKED));
            platform.wrmsr(MSR_X2APIC_DIVIDE, u64::from(TIMER_DIVIDE_BY_1));
            platform.wrmsr(MSR_X2APIC_INITIAL_COUNT, u64::from(TIMER_INITIAL_COUNT));
            platform.wrmsr(MSR_X2APIC_LVT_TIMER, u64::from(TIMER_PERIODIC));
            check(platform.rdmsr(MSR_X2APIC_LVT_TIMER) == u64::from(TIMER_PERIODIC), STATUS_STATE)
                .and_then(|()| check(platform.rdmsr(MSR_X2APIC_DIVIDE) == u64::from(TIMER_DIVIDE_BY_1), STATUS_STATE))
        }
        MODE_XAPIC if lapic_mapped && base != 0 => {
            platform.mmio_write(base + XAPIC_LVT_TIMER, TIMER_MASKED);
            platform.mmio_write(base + XAPIC_DIVIDE, TIMER_DIVIDE_BY_1);
            platform.mmio_write(base + XAPIC_INITIAL_COUNT, TIMER_INITIAL_COUNT);
            platform.mmio_write(base + XAPIC_LVT_TIMER, TIMER_PERIODIC);
            check(platform.mmio_read(base + XAPIC_LVT_TIMER) == TIMER_PERIODIC, STATUS_STATE)
                .and_then(|()| check(platform.mmio_read(base + XAPIC_DIVIDE) == TIMER_DIVIDE_BY_1, STATUS_STATE))
        }
        _ => Err(STATUS_STATE),
    })
}

/// `apic_probe_bsp`. See the module documentation.
///
/// # Safety
/// Nonzero, 8-byte-aligned pointers name live records of their types.
pub unsafe fn probe_bsp(cpu: u64, madt: u64, out: u64, platform: &mut impl Platform) -> u32 {
    if [cpu, madt, out].contains(&0) || (cpu | madt | out) & 7 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    status(unsafe { probe_checked(cpu, madt, out, platform) })
}

unsafe fn probe_checked(cpu: u64, madt: u64, out: u64, platform: &mut impl Platform) -> Result<(), u32> {
    let cpu_end = cpu.checked_add(CPU_INFO_SIZE).ok_or(STATUS_INVALID)?;
    let madt_end = madt.checked_add(MADT_INFO_SIZE).ok_or(STATUS_INVALID)?;
    let out_end = out.checked_add(APIC_INFO_SIZE).ok_or(STATUS_INVALID)?;
    let disjoint = |a: u64, a_end: u64, b: u64, b_end: u64| a >= b_end || b >= a_end;
    check(disjoint(cpu, cpu_end, madt, madt_end), STATUS_INVALID)?;
    check(disjoint(cpu, cpu_end, out, out_end), STATUS_INVALID)?;
    check(disjoint(madt, madt_end, out, out_end), STATUS_INVALID)?;
    // SAFETY: validated, disjoint live records.
    unsafe {
        for word in 0..APIC_INFO_SIZE / 8 {
            w64(out + word * 8, 0);
        }
        let features = core::ptr::read_unaligned((cpu + CPU_FEATURES) as *const u64);
        check(features & FEATURE_APIC != 0 && features & FEATURE_MSR != 0, STATUS_UNSUPPORTED)?;
        let physical_bits = u32::from(core::ptr::read_volatile((cpu + CPU_PHYSICAL_ADDRESS_BITS) as *const u8));
        check((36..=52).contains(&physical_bits), STATUS_INVALID)?;
        check(core::ptr::read_unaligned((cpu + CPU_RESERVED) as *const u16) == 0, STATUS_INVALID)?;

        let madt_flags = r32(madt + MADT_FLAGS);
        check(madt_flags & MADT_FLAG_VALID != 0, STATUS_STATE)?;
        check(madt_flags & MADT_FLAG_TRUNCATED == 0, STATUS_CAPACITY)?;
        check(r32(madt + MADT_RESERVED) == 0, STATUS_INVALID)?;
        let count = r32(madt + MADT_PROCESSOR_COUNT);
        check(count != 0, STATUS_STATE)?;
        check(count <= MADT_MAX_PROCESSORS, STATUS_CAPACITY)?;
        let madt_base = r64(madt + MADT_LOCAL_APIC_ADDRESS);
        check(madt_base != 0 && madt_base & 0xFFF == 0, STATUS_INVALID)?;

        let base_msr = platform.rdmsr(MSR_APIC_BASE);
        check(base_msr & !BASE_ALLOWED_MASK == 0, STATUS_INVALID)?;
        check(base_msr & BASE_ENABLE != 0 && base_msr & BASE_BSP != 0, STATUS_STATE)?;
        let base = base_msr & BASE_PHYSICAL_MASK;
        check(base == madt_base, STATUS_BASE_MISMATCH)?;
        check(base <= (1u64 << physical_bits) - 4096, STATUS_INVALID)?;
        let (bsp, mode) = if base_msr & BASE_X2APIC != 0 {
            check(features & FEATURE_X2APIC != 0, STATUS_UNSUPPORTED)?;
            let id = platform.rdmsr(MSR_X2APIC_ID);
            check(id >> 32 == 0, STATUS_INVALID)?;
            (id as u32, MODE_X2APIC)
        } else {
            (platform.cpuid1().0 >> 24, MODE_XAPIC)
        };

        let (mut eligible, mut aps, mut bsps) = (0u32, 0u32, 0u32);
        for index in 0..count {
            let entry = madt + MADT_PROCESSORS + u64::from(index) * 16;
            let flags = r32(entry + 8);
            check(flags & !3 == 0, STATUS_INVALID)?;
            let kind = r32(entry + 12);
            check(kind == 0 || kind == 9, STATUS_INVALID)?;
            if flags & 3 == 0 {
                continue;
            }
            let id = r32(entry + 4);
            check(mode != MODE_XAPIC || id <= 0xFF, STATUS_UNSUPPORTED)?;
            for earlier in 0..index {
                let other = madt + MADT_PROCESSORS + u64::from(earlier) * 16;
                check(r32(other + 8) & 3 == 0 || r32(other + 4) != id, STATUS_DUPLICATE)?;
            }
            eligible += 1;
            if id == bsp {
                check(flags & 1 != 0, STATUS_ID_MISMATCH)?;
                bsps += 1;
            } else {
                aps += 1;
            }
        }
        check(bsps == 1, STATUS_ID_MISMATCH)?;
        check(eligible != 0, STATUS_STATE)?;

        let x2apic = if mode == MODE_X2APIC { INFO_FLAG_X2APIC } else { 0 };
        w32(out + info::FLAGS, INFO_FLAGS_PUBLISHED | x2apic);
        w32(out + info::MODE, mode);
        w64(out + info::LOCAL_APIC_BASE, base);
        w32(out + info::BSP_APIC_ID, bsp);
        w32(out + info::PROCESSOR_COUNT, count);
        w32(out + info::AP_CANDIDATE_COUNT, aps);
        w32(out + info::ELIGIBLE_PROCESSOR_COUNT, eligible);
        w64(out + info::MADT_INFO, madt);
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use super::{enable_local, probe_bsp, start_local_timer, Platform};

    extern "C" {
        static apic_info_record: u8;
        static lapic_mapping_status: u8;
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
        fn rdmsr(&mut self, msr: u32) -> u64 {
            let (low, high): (u32, u32);
            // SAFETY: architectural APIC MSRs, present when APIC/MSR are reported.
            unsafe {
                core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high,
                    options(nomem, nostack, preserves_flags));
            }
            u64::from(low) | (u64::from(high) << 32)
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            // SAFETY: local APIC configuration of the executing CPU.
            unsafe {
                core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32,
                    in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
            }
        }
        fn cpuid1(&mut self) -> (u32, u32) {
            // SAFETY: CPUID leaf 1 is always available in long mode.
            let leaf = unsafe { core::arch::x86_64::__cpuid_count(1, 0) };
            (leaf.ebx, leaf.ecx)
        }
        fn mmio_read(&mut self, address: u64) -> u32 {
            // SAFETY: the published xAPIC page is mapped uncached.
            unsafe { core::ptr::read_volatile(address as *const u32) }
        }
        fn mmio_write(&mut self, address: u64, value: u32) {
            // SAFETY: the published xAPIC page is mapped uncached.
            unsafe { core::ptr::write_volatile(address as *mut u32, value) }
        }
    }

    /// `apic_enable_local() -> EAX=APIC_STATUS_*`.
    #[no_mangle]
    pub extern "sysv64" fn apic_enable_local() -> u32 {
        // SAFETY: the APIC record is published before any caller runs.
        unsafe { enable_local(address_of!(apic_info_record), &mut Kernel) }
    }

    /// `apic_start_local_timer() -> EAX=APIC_STATUS_*`.
    #[no_mangle]
    pub extern "sysv64" fn apic_start_local_timer() -> u32 {
        let status = address_of!(lapic_mapping_status);
        // SAFETY: a published 4-byte status word.
        let mapped = unsafe { core::ptr::read_volatile(status as *const u32) } == 1;
        // SAFETY: the APIC record is published before any caller runs.
        unsafe { start_local_timer(address_of!(apic_info_record), mapped, &mut Kernel) }
    }

    /// `apic_probe_bsp(RDI=CPU_INFO*, RSI=MADT_INFO*, RDX=APIC_INFO*)`.
    ///
    /// # Safety
    /// See [`probe_bsp`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn apic_probe_bsp(cpu: u64, madt: u64, out: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { probe_bsp(cpu, madt, out, &mut Kernel) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    #[derive(Default)]
    struct Fake {
        msrs: BTreeMap<u32, u64>,
        mmio: BTreeMap<u64, u32>,
        cpuid: (u32, u32),
        writes: Vec<(u32, u64)>,
        sticky: BTreeMap<u32, u64>,
    }

    impl Platform for Fake {
        fn rdmsr(&mut self, msr: u32) -> u64 {
            *self.msrs.get(&msr).unwrap_or(&0)
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            self.writes.push((msr, value));
            let stored = self.sticky.get(&msr).copied().unwrap_or(value);
            self.msrs.insert(msr, stored);
        }
        fn cpuid1(&mut self) -> (u32, u32) {
            self.cpuid
        }
        fn mmio_read(&mut self, address: u64) -> u32 {
            *self.mmio.get(&address).unwrap_or(&0xFFFF_FFFF)
        }
        fn mmio_write(&mut self, address: u64, value: u32) {
            self.mmio.insert(address, value);
        }
    }

    const BASE: u64 = 0xFEE0_0000;

    fn record(mode: u32) -> [u64; 6] {
        let mut r = [0u64; 6];
        r[0] = u64::from(mode) << 32;
        r[1] = BASE;
        r
    }

    #[test]
    fn enable_xapic_programs_tpr_and_spurious() {
        let r = record(MODE_XAPIC);
        let mut fake = Fake::default();
        fake.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE | BASE_BSP);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_OK);
        assert_eq!(fake.mmio[&(BASE + XAPIC_SPURIOUS)], SPURIOUS_ENABLED);
        assert_eq!(fake.mmio[&(BASE + XAPIC_TPR)], 0);

        fake.msrs.insert(MSR_APIC_BASE, (BASE + 0x1000) | BASE_ENABLE);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_BASE_MISMATCH);
        fake.msrs.insert(MSR_APIC_BASE, BASE);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_STATE);
    }

    #[test]
    fn enable_x2apic_switches_mode_when_supported() {
        let r = record(MODE_X2APIC);
        let mut fake = Fake::default();
        fake.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_UNSUPPORTED);
        fake.cpuid = (0, 1 << 21);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_OK);
        assert_eq!(fake.msrs[&MSR_APIC_BASE], BASE | BASE_ENABLE | BASE_X2APIC);
        assert_eq!(fake.msrs[&MSR_X2APIC_SPURIOUS], u64::from(SPURIOUS_ENABLED));
        // A spurious register that does not stick is a state error.
        fake.sticky.insert(MSR_X2APIC_SPURIOUS, 0xFF);
        // SAFETY: live test record.
        assert_eq!(unsafe { enable_local(r.as_ptr() as u64, &mut fake) }, STATUS_STATE);
    }

    #[test]
    fn timer_programs_periodic_vector_33() {
        let r = record(MODE_X2APIC);
        let mut fake = Fake::default();
        // SAFETY: live test record.
        assert_eq!(unsafe { start_local_timer(r.as_ptr() as u64, false, &mut fake) }, STATUS_OK);
        assert_eq!(
            fake.writes,
            [
                (MSR_X2APIC_LVT_TIMER, 0x10021),
                (MSR_X2APIC_DIVIDE, 3),
                (MSR_X2APIC_INITIAL_COUNT, 100),
                (MSR_X2APIC_LVT_TIMER, 0x20021)
            ]
        );
        let r = record(MODE_XAPIC);
        let mut fake = Fake::default();
        // SAFETY: live test record.
        assert_eq!(unsafe { start_local_timer(r.as_ptr() as u64, false, &mut fake) }, STATUS_STATE);
        // SAFETY: live test record.
        assert_eq!(unsafe { start_local_timer(r.as_ptr() as u64, true, &mut fake) }, STATUS_OK);
        assert_eq!(fake.mmio[&(BASE + XAPIC_INITIAL_COUNT)], 100);
        // SAFETY: live test record.
        assert_eq!(unsafe { start_local_timer(record(0).as_ptr() as u64, true, &mut fake) }, STATUS_STATE);
    }

    #[repr(C, align(8))]
    struct World {
        cpu: [u64; 8],
        madt: [u64; (MADT_INFO_SIZE / 8) as usize],
        out: [u64; 6],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn get32(slot: &[u64], offset: u64) -> u32 {
        (slot[(offset / 8) as usize] >> ((offset % 8) * 8)) as u32
    }

    impl World {
        /// BSP 0 enabled, AP 1 enabled, slot 5 disabled, AP 7 online-capable.
        fn new() -> Box<Self> {
            let mut w = Box::new(World { cpu: [0; 8], madt: [0; (MADT_INFO_SIZE / 8) as usize], out: [!0; 6] });
            // physical bits 40 at byte 48; features at byte 52 (APIC | MSR | X2APIC).
            w.cpu[6] = 40 | ((FEATURE_APIC | FEATURE_MSR | FEATURE_X2APIC) << 32);
            set32(&mut w.madt, MADT_FLAGS, MADT_FLAG_VALID);
            set32(&mut w.madt, MADT_PROCESSOR_COUNT, 4);
            w.madt[3] = BASE;
            for (index, (id, flags)) in [(0u32, 1u32), (1, 1), (5, 0), (7, 2)].iter().enumerate() {
                let slot = MADT_PROCESSORS + index as u64 * 16;
                set32(&mut w.madt, slot + 4, *id);
                set32(&mut w.madt, slot + 8, *flags);
            }
            w
        }
        fn probe(&self, fake: &mut Fake) -> u32 {
            // SAFETY: live test records.
            unsafe { probe_bsp(self.cpu.as_ptr() as u64, self.madt.as_ptr() as u64, self.out.as_ptr() as u64, fake) }
        }
    }

    fn bsp_msr() -> Fake {
        let mut fake = Fake::default();
        fake.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE | BASE_BSP);
        fake
    }

    #[test]
    fn probe_publishes_xapic_topology() {
        let world = World::new();
        let mut fake = bsp_msr();
        assert_eq!(world.probe(&mut fake), STATUS_OK);
        let o = &world.out;
        assert_eq!(get32(o, info::FLAGS), INFO_FLAGS_PUBLISHED);
        assert_eq!(get32(o, info::MODE), MODE_XAPIC);
        assert_eq!(o[1], BASE);
        assert_eq!(get32(o, info::BSP_APIC_ID), 0);
        assert_eq!(get32(o, info::PROCESSOR_COUNT), 4);
        assert_eq!(get32(o, info::AP_CANDIDATE_COUNT), 2);
        assert_eq!(get32(o, info::ELIGIBLE_PROCESSOR_COUNT), 3);
        assert_eq!(o[4], world.madt.as_ptr() as u64);
    }

    #[test]
    fn probe_uses_x2apic_id_in_x2apic_mode() {
        let world = World::new();
        let mut fake = Fake::default();
        fake.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE | BASE_BSP | BASE_X2APIC);
        fake.msrs.insert(MSR_X2APIC_ID, 1);
        assert_eq!(world.probe(&mut fake), STATUS_OK);
        assert_eq!(get32(&world.out, info::FLAGS), INFO_FLAGS_PUBLISHED | INFO_FLAG_X2APIC);
        assert_eq!(get32(&world.out, info::BSP_APIC_ID), 1);
    }

    #[test]
    fn probe_rejections_clear_the_output() {
        let cases: [(fn(&mut World, &mut Fake), u32); 10] = [
            (|w, _| w.cpu[6] = 40 | (FEATURE_MSR << 32), STATUS_UNSUPPORTED),
            (|w, _| w.cpu[6] = 35 | ((FEATURE_APIC | FEATURE_MSR) << 32), STATUS_INVALID),
            (|w, _| set32(&mut w.madt, MADT_FLAGS, MADT_FLAG_VALID | MADT_FLAG_TRUNCATED), STATUS_CAPACITY),
            (|w, _| w.madt[3] = BASE + 0x1000, STATUS_BASE_MISMATCH),
            (|_, f| { f.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE); }, STATUS_STATE),
            (|_, f| { f.msrs.insert(MSR_APIC_BASE, BASE | BASE_ENABLE | BASE_BSP | 1); }, STATUS_INVALID),
            (|_, f| f.cpuid = (2 << 24, 0), STATUS_ID_MISMATCH),
            (|w, _| set32(&mut w.madt, MADT_PROCESSORS + 3 * 16 + 4, 1), STATUS_DUPLICATE),
            (|w, _| set32(&mut w.madt, MADT_PROCESSORS + 16 + 4, 0x100), STATUS_UNSUPPORTED),
            (|w, _| set32(&mut w.madt, MADT_PROCESSORS + 8, 2), STATUS_ID_MISMATCH),
        ];
        for (index, (edit, expected)) in cases.iter().enumerate() {
            let mut world = World::new();
            let mut fake = bsp_msr();
            edit(&mut world, &mut fake);
            assert_eq!(world.probe(&mut fake), *expected, "case {index}");
            assert_eq!(world.out, [0; 6], "case {index}");
        }
    }
}
