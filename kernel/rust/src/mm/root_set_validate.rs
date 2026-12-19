//! Structural validation of the sealed page-table root inventory (ported
//! from `paging_root_set_validate_locked` in `kernel/mm/paging_root_set.asm`).
//!
//! A cheap ledger check run with the global paging lock held: exactly one
//! live root (the firmware root in slot 0, or a kernel-covered root), every
//! descriptor well-formed with a private, mode-consistent paging record and a
//! unique root, unused slots zero, and the live root matching CR3. The alias
//! guard performs the full page-table tree scan separately.

use core::mem::size_of;

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo, PAGING_FLAG_VALID, PAGING_ROOT_SET_MAX_ROOTS};
use super::root_set_init::{
    PAGING_FLAG_UEFI_IDENTITY_VALIDATED, ROOT_FLAG_ACTIVE, ROOT_FLAG_FIRMWARE_COVERED, ROOT_FLAG_VALID,
};

pub const ROOT_SET_FLAGS_REQUIRED: u32 = 0b111;
pub const ROOT_FLAG_INACTIVE: u32 = 1 << 2;
pub const ROOT_FLAG_RETIRING: u32 = 1 << 4;
pub const ROOT_FLAG_KERNEL_COVERED: u32 = 1 << 5;
pub const ACTIVE_FIRMWARE: u32 = ROOT_FLAG_VALID | ROOT_FLAG_ACTIVE | ROOT_FLAG_FIRMWARE_COVERED;
pub const ACTIVE_KERNEL: u32 = ROOT_FLAG_VALID | ROOT_FLAG_ACTIVE | ROOT_FLAG_KERNEL_COVERED;
pub const INACTIVE: u32 = ROOT_FLAG_VALID | ROOT_FLAG_INACTIVE;
pub const INACTIVE_RETIRING: u32 = INACTIVE | ROOT_FLAG_RETIRING;

const FLAG_NXE: u32 = 1 << 1;
const FLAG_LA57: u32 = 1 << 2;
const FLAG_PCID: u32 = 1 << 3;
const FLAG_WRITE_PROTECT: u32 = 1 << 4;
const FLAG_GLOBAL_PAGES: u32 = 1 << 5;
/// NXE, LA57, PCID, WRITE_PROTECT, GLOBAL_PAGES and PAGE_1G.
pub const MODE_FLAGS: u32 = 0x7E;
/// Every defined `PAGING_FLAG_*` bit.
const KNOWN_FLAGS: u32 = 0xFF;
const CR0_WP: u64 = 1 << 16;
const CR4_PGE: u64 = 1 << 7;
const CR4_LA57: u64 = 1 << 12;
const CR4_PCIDE: u64 = 1 << 17;
const EFER_NXE: u64 = 1 << 11;

/// Services read from the running CPU.
pub trait ValidatePlatform {
    fn lock_owned(&self) -> bool;
    fn cr3(&self) -> u64;
}

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The CR3 physical-address mask for a MAXPHYADDR of `bits` (32..=52).
pub fn cr3_mask(bits: u32) -> u64 {
    ((1u64 << bits) - 1) & !0xFFF
}

/// Whether the paging record's flags agree with its captured control state.
pub(super) fn mode_valid(info: &PagingInfo) -> bool {
    if info.flags & PAGING_FLAG_VALID == 0 || info.reserved != 0 || info.flags & !KNOWN_FLAGS != 0 {
        return false;
    }
    let la57 = info.flags & FLAG_LA57 != 0;
    let shape = match info.level_count {
        4 => info.virtual_address_bits == 48 && !la57 && info.cr4 & CR4_LA57 == 0,
        5 => info.virtual_address_bits == 57 && la57 && info.cr4 & CR4_LA57 != 0,
        _ => false,
    };
    let agrees = |flag: u32, register: u64, bit: u64| (info.flags & flag != 0) == (register & bit != 0);
    shape
        && agrees(FLAG_NXE, info.efer, EFER_NXE)
        && agrees(FLAG_PCID, info.cr4, CR4_PCIDE)
        && agrees(FLAG_WRITE_PROTECT, info.cr0, CR0_WP)
        && agrees(FLAG_GLOBAL_PAGES, info.cr4, CR4_PGE)
}

pub(super) fn same_mode(a: &PagingInfo, b: &PagingInfo) -> bool {
    a.cr0 == b.cr0
        && a.cr4 == b.cr4
        && a.efer == b.efer
        && a.level_count == b.level_count
        && a.virtual_address_bits == b.virtual_address_bits
        && a.physical_address_bits == b.physical_address_bits
        && a.flags & MODE_FLAGS == b.flags & MODE_FLAGS
}

/// Validate the sealed root set at `set`.
///
/// # Safety
/// A non-null, aligned `set` names a readable `PAGING_ROOT_SET_INFO` whose
/// descriptors and their paging records, once validated, are readable.
pub unsafe fn validate(p: &impl ValidatePlatform, set: u64) -> bool {
    if !p.lock_owned() || set == 0 || set & 7 != 0 {
        return false;
    }
    // SAFETY: aligned header (caller contract).
    let header: PagingRootSetInfo = unsafe { core::ptr::read(set as *const PagingRootSetInfo) };
    let (count, capacity, roots) = (header.count, header.capacity, header.roots_pointer);
    if header.flags != ROOT_SET_FLAGS_REQUIRED
        || header.reserved0 != 0
        || header.reserved1 != 0
        || count == 0
        || capacity == 0
        || capacity > PAGING_ROOT_SET_MAX_ROOTS
        || count > capacity
        || header.generation == 0
        || roots == 0
        || roots & 7 != 0
    {
        return false;
    }
    let descriptor_size = size_of::<PagingRootDescriptor>() as u64;
    let Some(array_end) = (u64::from(capacity) * descriptor_size).checked_add(roots) else { return false };
    let Some(header_end) = set.checked_add(size_of::<PagingRootSetInfo>() as u64) else { return false };
    let header_extent = (set, header_end);
    let array_extent = (roots, array_end);
    if overlaps(header_extent, array_extent) {
        return false;
    }
    let descriptor = |index: u32| -> PagingRootDescriptor {
        // SAFETY: index < capacity rows of the validated array.
        unsafe { core::ptr::read((roots + u64::from(index) * descriptor_size) as *const PagingRootDescriptor) }
    };
    let info_at = |address: u64| -> PagingInfo {
        // SAFETY: a validated, aligned paging record.
        unsafe { core::ptr::read(address as *const PagingInfo) }
    };
    let info_size = size_of::<PagingInfo>() as u64;
    let mut live = 0u32;
    for index in 0..count {
        let d = descriptor(index);
        let pointer = d.paging_info;
        if d.reserved != 0 || !matches!(d.flags, ACTIVE_FIRMWARE | ACTIVE_KERNEL | INACTIVE | INACTIVE_RETIRING) {
            return false;
        }
        if pointer == 0 || pointer & 7 != 0 {
            return false;
        }
        let Some(info_end) = pointer.checked_add(info_size) else { return false };
        let info_extent = (pointer, info_end);
        if overlaps(info_extent, header_extent) || overlaps(info_extent, array_extent) {
            return false;
        }
        let info = info_at(pointer);
        let uefi = info.flags & PAGING_FLAG_UEFI_IDENTITY_VALIDATED != 0;
        match d.flags {
            ACTIVE_FIRMWARE if index != 0 || !uefi => return false,
            ACTIVE_KERNEL if uefi => return false,
            ACTIVE_FIRMWARE | ACTIVE_KERNEL => live += 1,
            _ => {}
        }
        if d.table_resolver == 0 || d.resolver_cookie == 0 || d.table_owner_validator == 0 || d.owner_cookie == 0 {
            return false;
        }
        if !mode_valid(&info) {
            return false;
        }
        let first = descriptor(0).paging_info;
        if pointer != first && !same_mode(&info, &info_at(first)) {
            return false;
        }
        let root = info.root_physical;
        let bits = info.physical_address_bits;
        if root & 0xFFF != 0 || !(32..=52).contains(&bits) || root >= 1u64 << bits || info.cr3_raw & cr3_mask(bits) != root {
            return false;
        }
        for previous in 0..index {
            let other = descriptor(previous).paging_info;
            let Some(other_end) = other.checked_add(info_size) else { return false };
            if other == pointer || overlaps(info_extent, (other, other_end)) || info_at(other).root_physical == root {
                return false;
            }
        }
    }
    if live != 1 {
        return false;
    }
    if (count..capacity).any(|index| descriptor(index) != PagingRootDescriptor::default()) {
        return false;
    }
    let Some(active) = (0..count).map(descriptor).find(|d| matches!(d.flags, ACTIVE_FIRMWARE | ACTIVE_KERNEL)) else {
        return false;
    };
    let info = info_at(active.paging_info);
    p.cr3() & cr3_mask(info.physical_address_bits) == info.root_physical
}

#[cfg(not(test))]
pub(crate) mod kernel {
    use super::ValidatePlatform;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
    }

    pub(crate) struct Kernel;

    impl ValidatePlatform for Kernel {
        fn lock_owned(&self) -> bool {
            // SAFETY: queries the global paging lock owner.
            unsafe { paging_global_lock_is_owned() != 0 }
        }

        fn cr3(&self) -> u64 {
            let cr3: u64;
            // SAFETY: CPL0 read of CR3.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
            cr3
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_ROOT_SET_INFO*`; EAX = 1 when the
    /// sealed inventory is valid, else 0.
    ///
    /// # Safety
    /// As for [`super::validate`]; the global paging lock is held.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_validate_locked(set: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { super::validate(&Kernel, set) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        owned: bool,
        cr3: u64,
    }

    impl ValidatePlatform for Fake {
        fn lock_owned(&self) -> bool {
            self.owned
        }
        fn cr3(&self) -> u64 {
            self.cr3
        }
    }

    fn mode(root: u64, uefi: bool) -> Box<PagingInfo> {
        Box::new(PagingInfo {
            flags: PAGING_FLAG_VALID | FLAG_NXE | if uefi { PAGING_FLAG_UEFI_IDENTITY_VALIDATED } else { 0 },
            cr0: 0x8000_0033,
            cr3_raw: root,
            root_physical: root,
            efer: EFER_NXE | 0x500,
            physical_address_bits: 39,
            virtual_address_bits: 48,
            level_count: 4,
            ..Default::default()
        })
    }

    fn descriptor(info: &PagingInfo, flags: u32) -> PagingRootDescriptor {
        PagingRootDescriptor {
            paging_info: info as *const _ as u64,
            table_resolver: 1,
            resolver_cookie: 1,
            table_owner_validator: 1,
            owner_cookie: 1,
            flags,
            reserved: 0,
        }
    }

    struct World {
        infos: Vec<Box<PagingInfo>>,
        roots: Vec<PagingRootDescriptor>,
        set: Box<PagingRootSetInfo>,
    }

    impl World {
        fn new(entries: &[(u64, bool, u32)]) -> Self {
            let infos: Vec<Box<PagingInfo>> = entries.iter().map(|&(root, uefi, _)| mode(root, uefi)).collect();
            let mut roots = vec![PagingRootDescriptor::default(); 8];
            for (slot, (info, entry)) in infos.iter().zip(entries).enumerate() {
                roots[slot] = descriptor(info, entry.2);
            }
            let set = Box::new(PagingRootSetInfo {
                flags: ROOT_SET_FLAGS_REQUIRED,
                count: entries.len() as u32,
                capacity: 8,
                generation: 3,
                roots_pointer: roots.as_ptr() as u64,
                ..Default::default()
            });
            World { infos, roots, set }
        }

        fn valid(&self, cr3: u64) -> bool {
            // SAFETY: test records.
            unsafe { validate(&Fake { owned: true, cr3 }, &*self.set as *const _ as u64) }
        }
    }

    #[test]
    fn accepts_one_live_root_matching_cr3() {
        let w = World::new(&[(0x1000, true, ACTIVE_FIRMWARE), (0x9000, false, INACTIVE), (0xA000, false, INACTIVE_RETIRING)]);
        assert!(w.valid(0x1000));
        assert!(!w.valid(0x9000), "CR3 must hold the live root");
        // SAFETY: test record.
        assert!(!unsafe { validate(&Fake { owned: false, cr3: 0x1000 }, &*w.set as *const _ as u64) });
        let kernel = World::new(&[(0x1000, true, INACTIVE), (0x9000, false, ACTIVE_KERNEL)]);
        assert!(kernel.valid(0x9018), "CR3 low bits are ignored");
    }

    #[test]
    fn rejects_inconsistent_inventories() {
        let two_live = World::new(&[(0x1000, true, ACTIVE_FIRMWARE), (0x9000, false, ACTIVE_KERNEL)]);
        assert!(!two_live.valid(0x1000));
        let firmware_late = World::new(&[(0x9000, false, INACTIVE), (0x1000, true, ACTIVE_FIRMWARE)]);
        assert!(!firmware_late.valid(0x1000));
        let duplicate = World::new(&[(0x1000, true, ACTIVE_FIRMWARE), (0x1000, false, INACTIVE)]);
        assert!(!duplicate.valid(0x1000));

        let mut w = World::new(&[(0x1000, true, ACTIVE_FIRMWARE), (0x9000, false, INACTIVE)]);
        w.infos[1].cr4 |= CR4_PGE;
        assert!(!w.valid(0x1000), "global pages enabled without the flag");
        let mut w = World::new(&[(0x1000, true, ACTIVE_FIRMWARE), (0x9000, false, INACTIVE)]);
        w.roots[5].flags = 1;
        assert!(!w.valid(0x1000), "unused slots must be zero");
        let mut w = World::new(&[(0x1000, true, ACTIVE_FIRMWARE)]);
        w.infos[0].cr3_raw = 0x2000;
        assert!(!w.valid(0x1000));
        let mut w = World::new(&[(0x1000, true, ACTIVE_FIRMWARE)]);
        w.set.flags = 1;
        assert!(!w.valid(0x1000));
    }
}
