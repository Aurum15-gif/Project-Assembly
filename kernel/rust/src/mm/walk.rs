//! Read-only paging inspection: capture of the live paging mode and the
//! linear-address walker (ported from `paging_capture_context` and
//! `paging_walk_virtual` in `kernel/mm/paging.asm`).
//!
//! The walker resolves each physical table page through a trusted resolver
//! (RDI = table, RSI = cookie -> canonical, page-aligned alias or zero) and
//! aggregates permissions, NX, PWT/PCD and PAT over the path. It never
//! writes CR0/CR3/CR4/EFER, page tables or TLB state.

use core::ptr;

use super::records::{PagingInfo, PagingResult, PAGING_FLAG_VALID, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT,
    PAGING_RESULT_USER, PAGING_RESULT_WRITABLE};
use crate::cpu_info::CpuInfo;

pub const ERROR_NONE: u32 = 0;
pub const ERROR_INPUT: u32 = 1;
pub const ERROR_CPU: u32 = 2;
pub const ERROR_INACTIVE: u32 = 3;
pub const ERROR_UNSUPPORTED: u32 = 4;
pub const ERROR_NONCANONICAL: u32 = 5;
pub const ERROR_RESOLVER: u32 = 6;
pub const ERROR_NOT_PRESENT: u32 = 7;
pub const ERROR_RESERVED: u32 = 8;
pub const ERROR_ALIGNMENT: u32 = 9;

pub const FLAG_NXE: u32 = 1 << 1;
pub const FLAG_LA57: u32 = 1 << 2;
pub const FLAG_PCID: u32 = 1 << 3;
pub const FLAG_WRITE_PROTECT: u32 = 1 << 4;
pub const FLAG_GLOBAL_PAGES: u32 = 1 << 5;
pub const FLAG_PAGE_1G: u32 = 1 << 6;

pub const RESULT_WRITE_THROUGH: u64 = 1 << 4;
pub const RESULT_CACHE_DISABLE: u64 = 1 << 5;
pub const RESULT_PAT: u64 = 1 << 6;

const CPU_FEAT_MSR: u32 = 2;
const CPU_FEAT_PAGE_1G: u32 = 14;
const CPU_FEAT_LONG_MODE: u32 = 16;
const ENTRY_ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

/// Live control-register reads, in the order capture performs them.
pub trait ControlRegisters {
    fn cr0(&self) -> u64;
    fn cr4(&self) -> u64;
    fn cr3(&self) -> u64;
    fn efer(&self) -> u64;
}

fn canonical(address: u64, bits: u32) -> bool {
    let shift = 64 - bits;
    (((address << shift) as i64) >> shift) as u64 == address
}

/// Fill `info` from the live paging state. Returns 0 or `ERROR_*`; failure
/// clears `info.flags` and records the error, keeping registers read so far.
pub fn capture<R: ControlRegisters>(info: &mut PagingInfo, cpu: &CpuInfo, regs: &R) -> u32 {
    *info = PagingInfo::default();
    let status = capture_into(info, cpu, regs);
    if status != ERROR_NONE {
        info.flags = 0;
        info.last_error = status;
    }
    status
}

fn capture_into<R: ControlRegisters>(info: &mut PagingInfo, cpu: &CpuInfo, regs: &R) -> u32 {
    let features = cpu.features();
    let has = |bit: u32| features >> bit & 1 != 0;
    // EFER is read only after the CPUID record shows MSR and long mode.
    if !has(CPU_FEAT_MSR) || !has(CPU_FEAT_LONG_MODE) {
        return ERROR_CPU;
    }
    info.cr0 = regs.cr0();
    if info.cr0 & (1 << 31) == 0 {
        return ERROR_INACTIVE; // CR0.PG
    }
    info.cr4 = regs.cr4();
    if info.cr4 & (1 << 5) == 0 {
        return ERROR_INACTIVE; // CR4.PAE
    }
    info.cr3_raw = regs.cr3();
    info.efer = regs.efer();
    if info.efer & (1 << 10) == 0 {
        return ERROR_INACTIVE; // EFER.LMA
    }
    let physical_bits = u32::from(cpu.physical_address_bits);
    if !(32..=52).contains(&physical_bits) {
        return ERROR_UNSUPPORTED;
    }
    info.physical_address_bits = physical_bits;
    // CR4.LA57, not CPUID support, decides the active width and depth.
    if info.cr4 & (1 << 12) != 0 {
        if cpu.virtual_address_bits < 57 {
            return ERROR_UNSUPPORTED;
        }
        info.virtual_address_bits = 57;
        info.level_count = 5;
        info.flags |= FLAG_LA57;
    } else {
        if cpu.virtual_address_bits < 48 {
            return ERROR_UNSUPPORTED;
        }
        info.virtual_address_bits = 48;
        info.level_count = 4;
    }
    for (set, flag) in [
        (info.efer & (1 << 11) != 0, FLAG_NXE),
        (info.cr4 & (1 << 17) != 0, FLAG_PCID),
        (info.cr0 & (1 << 16) != 0, FLAG_WRITE_PROTECT),
        (info.cr4 & (1 << 7) != 0, FLAG_GLOBAL_PAGES),
        (has(CPU_FEAT_PAGE_1G), FLAG_PAGE_1G),
    ] {
        if set {
            info.flags |= flag;
        }
    }
    // The low 12 bits of CR3 are PCID or cache controls, never address.
    let mask = ((1u64 << physical_bits) - 1) & !0xFFF;
    info.root_physical = info.cr3_raw & mask;
    info.flags |= PAGING_FLAG_VALID;
    info.last_error = ERROR_NONE;
    ERROR_NONE
}

/// Walk `address` through `info`'s root. `resolve` maps a physical table
/// page to a readable alias (zero on failure). Records the status in
/// `info.last_error` and fills `out` on success.
///
/// # Safety
/// Every alias `resolve` returns must be a readable 4-KiB table page.
pub unsafe fn walk(info: &mut PagingInfo, address: u64, mut resolve: impl FnMut(u64) -> u64, out: &mut PagingResult) -> u32 {
    // SAFETY: forwarded caller contract.
    let status = match unsafe { walk_inner(info, address, &mut resolve) } {
        Ok(result) => {
            *out = result;
            ERROR_NONE
        }
        Err(status) => status,
    };
    info.last_error = status;
    status
}

unsafe fn walk_inner(info: &PagingInfo, address: u64, resolve: &mut impl FnMut(u64) -> u64) -> Result<PagingResult, u32> {
    if info.flags & PAGING_FLAG_VALID == 0 {
        return Err(ERROR_UNSUPPORTED);
    }
    let la57 = info.flags & FLAG_LA57 != 0;
    match (info.level_count, info.virtual_address_bits, la57) {
        (4, 48, false) | (5, 57, true) => {}
        _ => return Err(ERROR_UNSUPPORTED),
    }
    let bits = info.physical_address_bits;
    if !(32..=52).contains(&bits) {
        return Err(ERROR_UNSUPPORTED);
    }
    if info.root_physical & 0xFFF != 0 {
        return Err(ERROR_ALIGNMENT);
    }
    if info.root_physical >> bits != 0 {
        return Err(ERROR_UNSUPPORTED);
    }
    let width = info.virtual_address_bits;
    if !canonical(address, width) {
        return Err(ERROR_NONCANONICAL);
    }
    // Entry bits 12..MAXPHYADDR-1 form the address; higher ones are reserved.
    let address_mask = ((1u64 << bits) - 1) & ENTRY_ADDRESS;
    let mut flags = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER;
    let mut table = info.root_physical;
    let mut level = info.level_count;
    loop {
        let alias = resolve(table);
        if alias == 0 {
            return Err(ERROR_RESOLVER);
        }
        if alias & 0xFFF != 0 {
            return Err(ERROR_ALIGNMENT);
        }
        let last = alias.checked_add(4095).ok_or(ERROR_RESOLVER)?;
        if !canonical(last, width) {
            return Err(ERROR_RESOLVER);
        }
        let index = (address >> ((level - 1) * 9 + 12)) & 0x1FF;
        // SAFETY: the resolver's alias covers the complete table page.
        let entry = unsafe { ptr::read_volatile((alias + index * 8) as *const u64) };
        if entry & 1 == 0 {
            return Err(ERROR_NOT_PRESENT);
        }
        // NX is reserved unless EFER.NXE was set at capture.
        if entry >> 63 != 0 {
            if info.flags & FLAG_NXE == 0 {
                return Err(ERROR_RESERVED);
            }
            flags |= PAGING_RESULT_NO_EXECUTE;
        }
        if entry & 2 == 0 {
            flags &= !PAGING_RESULT_WRITABLE;
        }
        if entry & 4 == 0 {
            flags &= !PAGING_RESULT_USER;
        }
        // PWT and PCD apply at every level, not only the leaf.
        if entry & 8 != 0 {
            flags |= RESULT_WRITE_THROUGH;
        }
        if entry & 16 != 0 {
            flags |= RESULT_CACHE_DISABLE;
        }
        if entry & ENTRY_ADDRESS & !address_mask != 0 {
            return Err(ERROR_RESERVED);
        }
        let (base, size) = if level == 1 {
            // A 4-KiB leaf uses bit 7 for PAT.
            if entry & 0x80 != 0 {
                flags |= RESULT_PAT;
            }
            (entry & address_mask, 4096u64)
        } else if entry & 0x80 == 0 {
            table = entry & address_mask;
            level -= 1;
            continue;
        } else {
            // Bit 7 is a huge leaf at levels 2 and 3 and reserved above.
            match level {
                2 => {}
                3 if info.flags & FLAG_PAGE_1G != 0 => {}
                3 => return Err(ERROR_UNSUPPORTED),
                _ => return Err(ERROR_RESERVED),
            }
            if entry & 0x1000 != 0 {
                flags |= RESULT_PAT; // large-leaf PAT is bit 12
            }
            let size = 1u64 << ((level - 1) * 9 + 12);
            // Bits 13..log2(size)-1 must be clear.
            if entry & (size - 1) & !0x1FFF != 0 {
                return Err(ERROR_RESERVED);
            }
            (entry & address_mask & !(size - 1), size)
        };
        return Ok(PagingResult {
            physical_address: base | (address & (size - 1)),
            page_size: size,
            leaf_entry: entry,
            effective_flags: flags,
        });
    }
}

#[cfg(not(test))]
mod kernel {
    use super::*;

    struct Live;

    impl ControlRegisters for Live {
        fn cr0(&self) -> u64 {
            let value: u64;
            // SAFETY: CPL0 read of CR0.
            unsafe { core::arch::asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags)) };
            value
        }
        fn cr4(&self) -> u64 {
            let value: u64;
            // SAFETY: CPL0 read of CR4.
            unsafe { core::arch::asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags)) };
            value
        }
        fn cr3(&self) -> u64 {
            let value: u64;
            // SAFETY: CPL0 read of CR3.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags)) };
            value
        }
        fn efer(&self) -> u64 {
            let (low, high): (u32, u32);
            // SAFETY: IA32_EFER exists (MSR and long mode were checked).
            unsafe {
                core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high,
                    options(nomem, nostack, preserves_flags));
            }
            u64::from(high) << 32 | u64::from(low)
        }
    }

    type Resolver = unsafe extern "sysv64" fn(u64, u64) -> u64;

    /// Kernel ABI (unchanged): RDI = `PAGING_INFO*`, RSI = `CPU_INFO*`;
    /// EAX = `PAGING_ERROR_*`.
    ///
    /// # Safety
    /// Non-null, aligned pointers name writable/readable records.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_capture_context(info: *mut PagingInfo, cpu: *const CpuInfo) -> u32 {
        if info.is_null() || cpu.is_null() || info as usize & 7 != 0 || cpu as usize & 7 != 0 {
            return ERROR_INPUT;
        }
        // SAFETY: validated caller records.
        unsafe { capture(&mut *info, &*cpu, &Live) }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_INFO*`, RSI = linear address,
    /// RDX = resolver, RCX = resolver cookie, R8 = `PAGING_RESULT*`;
    /// EAX = `PAGING_ERROR_*`.
    ///
    /// # Safety
    /// The resolver honors its contract; the records are valid.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_walk_virtual(
        info: *mut PagingInfo,
        address: u64,
        resolver: u64,
        cookie: u64,
        out: *mut PagingResult,
    ) -> u32 {
        if info.is_null() || resolver == 0 || out.is_null() || info as usize & 7 != 0 || out as usize & 7 != 0 {
            return ERROR_INPUT;
        }
        // SAFETY: a nonzero resolver with the documented ABI.
        let resolve = |table: u64| unsafe { core::mem::transmute::<u64, Resolver>(resolver)(table, cookie) };
        // SAFETY: validated caller records; forwarded resolver contract.
        unsafe { walk(&mut *info, address, resolve, &mut *out) }
    }
}

#[cfg(not(test))]
pub use kernel::paging_walk_virtual;

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    struct Table([u64; 512]);

    fn info() -> PagingInfo {
        PagingInfo {
            flags: PAGING_FLAG_VALID | FLAG_NXE | FLAG_PAGE_1G,
            level_count: 4,
            virtual_address_bits: 48,
            physical_address_bits: 52,
            ..Default::default()
        }
    }

    /// Tables at host addresses; resolve is the identity.
    fn tree() -> Vec<Box<Table>> {
        (0..4).map(|_| Box::new(Table([0; 512]))).collect()
    }

    fn a(t: &Table) -> u64 {
        t as *const Table as u64
    }

    fn run(info: &mut PagingInfo, va: u64) -> Result<PagingResult, u32> {
        let mut out = PagingResult::default();
        // SAFETY: identity aliases of live test tables.
        match unsafe { walk(info, va, |t| t, &mut out) } {
            0 => Ok(out),
            e => Err(e),
        }
    }

    const VA: u64 = 0x0000_7F12_3456_7ABC;

    fn idx(level: u32) -> usize {
        ((VA >> ((level - 1) * 9 + 12)) & 0x1FF) as usize
    }

    #[test]
    fn walks_4k_leaves_and_aggregates_flags() {
        let mut t = tree();
        let (l3, l2, l1) = (a(&t[1]), a(&t[2]), a(&t[3]));
        t[0].0[idx(4)] = l3 | 0x7;
        t[1].0[idx(3)] = l2 | 0x7 | 0x10; // PCD at an upper level
        t[2].0[idx(2)] = l1 | 0x5; // read-only
        t[3].0[idx(1)] = 0x55_5000 | 0x7 | 0x80 | (1 << 63);
        let mut i = info();
        i.root_physical = a(&t[0]);
        let r = run(&mut i, VA).unwrap();
        assert_eq!(r.physical_address, 0x55_5ABC);
        assert_eq!(r.page_size, 4096);
        assert_eq!(r.effective_flags, PAGING_RESULT_PRESENT | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE | RESULT_CACHE_DISABLE | RESULT_PAT);
        assert_eq!(i.last_error, 0);
    }

    #[test]
    fn walks_2m_and_1g_leaves_and_rejects_reserved_bits() {
        let mut t = tree();
        t[0].0[idx(4)] = a(&t[1]) | 3;
        t[1].0[idx(3)] = a(&t[2]) | 3;
        t[2].0[idx(2)] = 0x4000_0000 | 0x83 | 0x1000;
        let mut i = info();
        i.root_physical = a(&t[0]);
        let r = run(&mut i, VA).unwrap();
        assert_eq!((r.physical_address, r.page_size), (0x4000_0000 | (VA & 0x1F_FFFF), 0x20_0000));
        assert_ne!(r.effective_flags & RESULT_PAT, 0);
        t[2].0[idx(2)] |= 0x2000; // reserved bit inside a 2-MiB leaf
        assert_eq!(run(&mut i, VA), Err(ERROR_RESERVED));
        assert_eq!(i.last_error, ERROR_RESERVED);
        t[1].0[idx(3)] = 0x8000_0000 | 0x83;
        assert_eq!(run(&mut i, VA).unwrap().page_size, 0x4000_0000);
        i.flags &= !FLAG_PAGE_1G;
        assert_eq!(run(&mut i, VA), Err(ERROR_UNSUPPORTED));
        t[0].0[idx(4)] |= 0x80; // PS at level 4 is reserved
        assert_eq!(run(&mut i, VA), Err(ERROR_RESERVED));
    }

    #[test]
    fn rejects_bad_contexts_addresses_and_resolvers() {
        let mut t = tree();
        let mut i = info();
        i.root_physical = a(&t[0]);
        assert_eq!(run(&mut i, 0x0000_8000_0000_0000), Err(ERROR_NONCANONICAL));
        assert_eq!(run(&mut i, VA), Err(ERROR_NOT_PRESENT));
        t[0].0[idx(4)] = a(&t[1]) | 3 | (1 << 63);
        i.flags &= !FLAG_NXE;
        assert_eq!(run(&mut i, VA), Err(ERROR_RESERVED), "NX without EFER.NXE");
        let mut out = PagingResult::default();
        // SAFETY: the resolver fails before any table read.
        assert_eq!(unsafe { walk(&mut i, VA, |_| 0, &mut out) }, ERROR_RESOLVER);
        // SAFETY: misaligned aliases are rejected before any read.
        assert_eq!(unsafe { walk(&mut i, VA, |t| t + 8, &mut out) }, ERROR_ALIGNMENT);
        i.level_count = 5;
        assert_eq!(run(&mut i, VA), Err(ERROR_UNSUPPORTED));
        let mut i = info();
        i.root_physical = 0x1008;
        assert_eq!(run(&mut i, VA), Err(ERROR_ALIGNMENT));
    }

    struct Regs([u64; 4]);

    impl ControlRegisters for Regs {
        fn cr0(&self) -> u64 {
            self.0[0]
        }
        fn cr4(&self) -> u64 {
            self.0[1]
        }
        fn cr3(&self) -> u64 {
            self.0[2]
        }
        fn efer(&self) -> u64 {
            self.0[3]
        }
    }

    fn cpu(features: u64, physical: u8, virtual_bits: u8) -> CpuInfo {
        CpuInfo {
            vendor: [0; 12],
            max_basic_leaf: 0,
            max_extended_leaf: 0,
            leaf1_ecx: 0,
            leaf1_edx: 0,
            leaf7_ebx: 0,
            ext1_ecx: 0,
            ext1_edx: 0,
            ext7_edx: 0,
            logical_processors: 1,
            physical_address_bits: physical,
            virtual_address_bits: virtual_bits,
            reserved: 0,
            features_words: [features as u32, (features >> 32) as u32],
            padding: 0,
        }
    }

    #[test]
    fn captures_the_live_mode_and_masks_cr3() {
        let regs = Regs([(1 << 31) | (1 << 16), (1 << 5) | (1 << 7) | (1 << 17), 0x12_3456_7018, (1 << 10) | (1 << 11)]);
        let features = (1 << CPU_FEAT_MSR) | (1 << CPU_FEAT_LONG_MODE) | (1 << CPU_FEAT_PAGE_1G);
        let mut i = PagingInfo::default();
        assert_eq!(capture(&mut i, &cpu(features, 39, 48), &regs), 0);
        assert_eq!((i.level_count, i.virtual_address_bits, i.physical_address_bits), (4, 48, 39));
        assert_eq!(i.root_physical, 0x12_3456_7000 & ((1 << 39) - 1));
        assert_eq!(i.flags, PAGING_FLAG_VALID | FLAG_NXE | FLAG_PCID | FLAG_WRITE_PROTECT | FLAG_GLOBAL_PAGES | FLAG_PAGE_1G);
        let la57 = Regs([1 << 31, (1 << 5) | (1 << 12), 0x1000, 1 << 10]);
        assert_eq!(capture(&mut i, &cpu(features, 52, 48), &la57), ERROR_UNSUPPORTED);
        assert_eq!((i.flags, i.last_error), (0, ERROR_UNSUPPORTED));
        assert_eq!(capture(&mut i, &cpu(features, 52, 57), &la57), 0);
        assert_eq!((i.level_count, i.flags & FLAG_LA57), (5, FLAG_LA57));
        assert_eq!(capture(&mut i, &cpu(1 << CPU_FEAT_MSR, 52, 57), &la57), ERROR_CPU);
        let paging_off = Regs([0, 0, 0, 0]);
        assert_eq!(capture(&mut i, &cpu(features, 52, 57), &paging_off), ERROR_INACTIVE);
        assert_eq!(capture(&mut i, &cpu(features, 31, 48), &regs), ERROR_UNSUPPORTED);
    }
}
