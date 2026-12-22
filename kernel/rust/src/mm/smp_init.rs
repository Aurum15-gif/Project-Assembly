//! Initialize the SMP paging inventory once, from the BSP and MADT.

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo, PAGING_ROOT_SET_MAX_ROOTS};
use super::root_set_validate::ROOT_SET_FLAGS_REQUIRED;
use super::smp_lookup::Info;
use super::smp_membership::Cpu;
use crate::madt_info::{
    MadtInfo, MADT_FLAG_TRUNCATED, MADT_FLAG_VALID, MADT_KNOWN_FLAGS, MADT_MAX_PROCESSORS,
};
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

const INVALID: u32 = 1;
const STATE: u32 = 2;
const BUSY: u32 = 3;
const CAPACITY: u32 = 4;
const DUPLICATE: u32 = 5;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Context {
    pub(super) madt: u64,
    pub(super) info: u64,
    pub(super) cpus: u64,
    pub(super) capacity: u32,
    pub(super) flags: u32,
    pub(super) roots: u64,
    pub(super) reserved: u64,
}
const _: [(); 48] = [(); size_of::<Context>()];

trait Platform {
    fn stage(&self, stage: u32);
    fn published(&self) -> u64;
    fn current_id(&self) -> u32;
    fn cr3(&self) -> u64;
    fn acquire(&self) -> bool;
    fn validate(&self, roots: u64) -> bool;
    fn publish(&self, info: u64);
    fn release(&self);
}

#[derive(Clone, Copy)]
struct Span(u64, u64);

impl Span {
    fn new(address: u64, bytes: u64) -> Result<Self, u32> {
        Ok(Self(address, address.checked_add(bytes).ok_or(INVALID)?))
    }

    fn disjoint(self, other: Self) -> bool {
        self.1 <= other.0 || other.1 <= self.0
    }
}

fn aligned(address: u64, mask: u64) -> bool {
    address != 0 && address & mask == 0
}

struct Inventory {
    ids: [u32; 64],
    count: u32,
}

fn inventory(madt: &MadtInfo, capacity: u32, bsp: u32) -> Result<Inventory, u32> {
    let mut result = Inventory { ids: [0; 64], count: 0 };
    let mut found = false;
    for raw in madt.processors.iter().take(madt.processor_count as usize) {
        let [_, _, _, _, a, b, c, d, e, f, g, h, i, j, k, l] = *raw;
        let flags = u32::from_le_bytes([e, f, g, h]);
        if flags & !3 != 0 { return Err(STATE); }
        if flags == 0 { continue; }
        if result.count >= capacity { return Err(CAPACITY); }
        let id = u32::from_le_bytes([a, b, c, d]);
        let kind = u32::from_le_bytes([i, j, k, l]);
        if id == u32::MAX || !matches!(kind, 0 | 9) { return Err(STATE); }
        if result.ids.iter().take(result.count as usize).any(|&v| v == id) {
            return Err(DUPLICATE);
        }
        *result.ids.get_mut(result.count as usize).ok_or(CAPACITY)? = id;
        result.count += 1;
        found |= id == bsp;
    }
    if !found { return Err(STATE); }
    Ok(result)
}

// The caller supplies resident records for every nonzero, aligned pointer.
// All extents are checked before use. No output is cleared during preflight.
unsafe fn initialize(p: &impl Platform, address: u64) -> Result<(), u32> {
    p.stage(0);
    if !aligned(address, 7) { return Err(INVALID); }
    let context = Span::new(address, size_of::<Context>() as u64)?;
    p.stage(1);
    // SAFETY: caller-owned context, aligned and nonwrapping.
    let c = unsafe { (address as *const Context).read() };
    if c.flags != 1 || c.reserved != 0 || !aligned(c.madt, 7) || !aligned(c.info, 7)
        || !aligned(c.cpus, 63) || !aligned(c.roots, 7)
    {
        return Err(INVALID);
    }
    if !(1..=64).contains(&c.capacity) { return Err(CAPACITY); }
    let spans = [
        context,
        Span::new(c.madt, size_of::<MadtInfo>() as u64)?,
        Span::new(c.info, size_of::<Info>() as u64)?,
        Span::new(c.cpus, u64::from(c.capacity) * 128)?,
        Span::new(c.roots, size_of::<PagingRootSetInfo>() as u64)?,
    ];
    // SAFETY: the flags word is aligned and initialized by the caller.
    if unsafe { (*(c.info as *const Info)).flags.load(Ordering::Acquire) } != 0 || p.published() != 0 {
        return Err(STATE);
    }
    for (index, span) in spans.iter().enumerate() {
        if spans.iter().take(index).any(|prior| !span.disjoint(*prior)) {
            return Err(INVALID);
        }
    }

    p.stage(2);
    // SAFETY: the bounded MADT summary is resident and separate from outputs.
    let madt = unsafe { &*(c.madt as *const MadtInfo) };
    if madt.flags & MADT_FLAG_VALID == 0 || madt.flags & (!MADT_KNOWN_FLAGS | MADT_FLAG_TRUNCATED) != 0
        || madt.reserved != 0 || !(1..=MADT_MAX_PROCESSORS).contains(&madt.processor_count)
    {
        return Err(STATE);
    }
    p.stage(3);
    let bsp = p.current_id();
    if bsp == u32::MAX { return Err(STATE); }

    p.stage(4);
    // SAFETY: copy the resident header before acquiring the mutation lock.
    let roots = unsafe { (c.roots as *const PagingRootSetInfo).read() };
    if roots.flags != ROOT_SET_FLAGS_REQUIRED || roots.reserved0 != 0 || roots.reserved1 != 0
        || roots.count == 0 || roots.count > roots.capacity
        || roots.capacity > PAGING_ROOT_SET_MAX_ROOTS || roots.generation == 0
    {
        return Err(STATE);
    }
    p.stage(5);
    if !aligned(roots.roots_pointer, 7) { return Err(STATE); }
    let descriptors = Span::new(roots.roots_pointer,
        u64::from(roots.capacity) * size_of::<PagingRootDescriptor>() as u64).map_err(|_| STATE)?;
    if spans.iter().any(|span| !span.disjoint(descriptors)) { return Err(INVALID); }
    // SAFETY: at least one aligned descriptor is resident in the checked array.
    let paging = unsafe { (*(roots.roots_pointer as *const PagingRootDescriptor)).paging_info };
    if !aligned(paging, 7) || paging.checked_add(size_of::<PagingInfo>() as u64).is_none() {
        return Err(STATE);
    }
    // SAFETY: the BSP supplies a readable first paging record.
    let mode = unsafe { (paging as *const PagingInfo).read() };
    if mode.root_physical == 0 || p.cr3() & !0xfff != mode.root_physical {
        return Err(STATE);
    }
    p.stage(6);
    let cpus = inventory(madt, c.capacity, bsp)?;
    p.stage(7);
    if !p.acquire() { return Err(BUSY); }
    p.stage(8);
    let result = if !p.validate(c.roots) {
        Err(STATE)
    } else {
        p.stage(9);
        // SAFETY: the validated set is stable while the mutation lock is held.
        let current = unsafe { (c.roots as *const PagingRootSetInfo).read() };
        if current.generation != roots.generation || current.roots_pointer != roots.roots_pointer
            || p.published() != 0
        {
            Err(STATE)
        } else {
            p.stage(10);
            // SAFETY: bounds, disjoint output storage and CPU count are validated.
            unsafe { write_inventory(c, &cpus, bsp, &mode, roots.generation) };
            p.publish(c.info);
            Ok(())
        }
    };
    p.release();
    result
}

unsafe fn write_inventory(c: Context, cpus: &Inventory, bsp: u32, mode: &PagingInfo, epoch: u64) {
    // SAFETY: clear every capacity slot, including unused slots and padding.
    unsafe { core::ptr::write_bytes(c.cpus as *mut u8, 0, c.capacity as usize * 128) };
    for (slot, &id) in cpus.ids.iter().take(cpus.count as usize).enumerate() {
        let row = (c.cpus + slot as u64 * 128) as *mut Cpu;
        // SAFETY: write individual naturally aligned fields, preserving zero
        // padding even for a caller providing only the ABI's 64-byte alignment.
        unsafe {
            core::ptr::addr_of_mut!((*row).apic_id).write(id);
            core::ptr::addr_of_mut!((*row).flags).write(if id == bsp { 15 } else { 3 });
            if id == bsp {
                core::ptr::addr_of_mut!((*row).active_root).write(mode.root_physical);
                core::ptr::addr_of_mut!((*row).active_generation).write(epoch);
                core::ptr::addr_of_mut!((*row).virtual_bits).write(mode.virtual_address_bits);
                core::ptr::addr_of_mut!((*row).levels).write(mode.level_count);
                core::ptr::addr_of_mut!((*row).paging_flags).write(mode.flags);
            }
        }
    }
    let header = Info {
        flags: AtomicU32::new(3), cpu_count: cpus.count, capacity: c.capacity,
        online_count: 1, cpus_pointer: c.cpus, root_set: c.roots, generation: 1,
        ..Default::default()
    };
    // SAFETY: this disjoint, aligned output remains unpublished until return.
    unsafe { (c.info as *mut Info).write(header) };
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use core::sync::atomic::AtomicU64;

    #[no_mangle]
    pub static paging_smp_init_failure_stage: AtomicU32 = AtomicU32::new(0);
    #[no_mangle]
    pub static paging_smp_init_failure_status: AtomicU32 = AtomicU32::new(0);
    #[no_mangle]
    pub static paging_smp_global_info_pointer: AtomicU64 = AtomicU64::new(0);

    extern "sysv64" {
        fn paging_smp_current_apic_id() -> u32;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_root_set_validate_locked(set: u64) -> u32;
    }

    // Keep references to the three exported ABI words RIP-relative.
    macro_rules! word {
        ($name:ident, $ty:ty) => {{
            let ptr: *const $ty;
            // SAFETY: LEA names a permanent, naturally aligned kernel atomic.
            unsafe {
                core::arch::asm!(
                    "lea {}, [rip + {}]", out(reg) ptr, sym $name,
                    options(nomem, nostack, preserves_flags),
                );
                &*ptr
            }
        }};
    }

    struct Kernel;

    impl Platform for Kernel {
        fn stage(&self, value: u32) {
            word!(paging_smp_init_failure_stage, AtomicU32).store(value, Ordering::Release);
        }
        fn published(&self) -> u64 { crate::mm::smp_lookup::published() }
        fn current_id(&self) -> u32 {
            // SAFETY: read-only identification of the executing CPU.
            unsafe { paging_smp_current_apic_id() }
        }
        fn cr3(&self) -> u64 {
            let value: u64;
            // SAFETY: initialization runs at CPL0.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) value, options(nostack, preserves_flags)) };
            value
        }
        fn acquire(&self) -> bool {
            // SAFETY: try-acquire also rejects callers with interrupts enabled.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn validate(&self, roots: u64) -> bool {
            // SAFETY: checked caller storage and mutation lock held.
            unsafe { paging_root_set_validate_locked(roots) != 0 }
        }
        fn publish(&self, info: u64) {
            word!(paging_smp_global_info_pointer, AtomicU64).store(info, Ordering::Release);
        }
        fn release(&self) {
            // SAFETY: only the acquiring BSP executes this path.
            unsafe { paging_global_lock_release() }
        }
    }

    /// # Safety
    /// The BSP must supply resident, initialized input records and writable
    /// output storage for the header and every declared CPU slot.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_init(context: u64) -> u32 {
        let status = word!(paging_smp_init_failure_status, AtomicU32);
        status.store(0, Ordering::Release);
        // SAFETY: forwarded startup record contract.
        match unsafe { initialize(&Kernel, context) } {
            Ok(()) => {
                Kernel.stage(0);
                0
            }
            Err(code) => {
                status.store(code, Ordering::Release);
                code
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[derive(Default)]
    struct Fake {
        stage: Cell<u32>,
        published: Cell<u64>,
        held: Cell<bool>,
        busy: bool,
        invalid: bool,
        advance_generation: bool,
    }

    impl Platform for Fake {
        fn stage(&self, stage: u32) { self.stage.set(stage); }
        fn published(&self) -> u64 { self.published.get() }
        fn current_id(&self) -> u32 { 0x1234 }
        fn cr3(&self) -> u64 { 0x1018 }
        fn acquire(&self) -> bool {
            assert!(!self.held.replace(!self.busy));
            !self.busy
        }
        fn validate(&self, roots: u64) -> bool {
            assert!(self.held.get());
            if self.advance_generation {
                // SAFETY: simulate a root change between preflight and locking.
                unsafe { (*(roots as *mut PagingRootSetInfo)).generation += 1 };
            }
            !self.invalid
        }
        fn publish(&self, info: u64) {
            assert!(self.held.get());
            self.published.set(info);
        }
        fn release(&self) { assert!(self.held.replace(false)); }
    }

    fn processor(id: u32, flags: u32, kind: u32) -> [u8; 16] {
        let mut row = [0; 16];
        row[4..8].copy_from_slice(&id.to_le_bytes());
        row[8..12].copy_from_slice(&flags.to_le_bytes());
        row[12..].copy_from_slice(&kind.to_le_bytes());
        row
    }

    #[repr(C, align(128))]
    struct Slots([u64; 48]);

    struct World {
        p: Fake,
        madt: MadtInfo,
        roots: PagingRootSetInfo,
        descriptor: PagingRootDescriptor,
        mode: PagingInfo,
        slots: Slots,
        info: Info,
    }

    impl World {
        fn new() -> Self {
            let mut madt = MadtInfo { flags: 7, processor_count: 3, ..Default::default() };
            madt.processors[0] = processor(2, 2, 0);
            madt.processors[1] = processor(2, 0, 0);
            madt.processors[2] = processor(0x1234, 1, 9);
            Self {
                p: Fake::default(), madt,
                roots: PagingRootSetInfo {
                    flags: ROOT_SET_FLAGS_REQUIRED, count: 1, capacity: 1, generation: 9,
                    ..Default::default()
                },
                descriptor: PagingRootDescriptor::default(),
                mode: PagingInfo {
                    root_physical: 0x1000, virtual_address_bits: 48, level_count: 4, flags: 33,
                    ..Default::default()
                },
                slots: Slots([u64::MAX; 48]),
                info: Info::default(),
            }
        }

        fn run(&mut self, edit: impl FnOnce(&mut Context)) -> Result<(), u32> {
            self.descriptor.paging_info = &self.mode as *const _ as u64;
            self.roots.roots_pointer = &self.descriptor as *const _ as u64;
            let mut c = Context {
                madt: &self.madt as *const _ as u64,
                info: &mut self.info as *mut _ as u64,
                cpus: self.slots.0.as_mut_ptr() as u64,
                capacity: 3, flags: 1, roots: &mut self.roots as *mut _ as u64, reserved: 0,
            };
            edit(&mut c);
            // SAFETY: fixture records and outputs remain resident for this call.
            let result = unsafe { initialize(&self.p, &c as *const _ as u64) };
            assert!(!self.p.held.get());
            result
        }
    }

    #[test]
    fn optional_madt_flags_and_disabled_duplicates_preserve_bsp_only_startup() {
        let mut w = World::new();
        assert_eq!(w.run(|_| {}), Ok(()));
        assert_eq!(w.p.published.get(), &w.info as *const _ as u64);
        assert_eq!((w.info.cpu_count, w.info.online_count, w.info.capacity), (2, 1, 3));
        assert_eq!(w.info.flags.load(Ordering::Acquire), 3);
        assert_eq!(w.slots.0[0], (3 << 32) | 2);
        assert!(w.slots.0[1..16].iter().all(|&word| word == 0));
        assert_eq!(w.slots.0[16], (15 << 32) | 0x1234);
        assert_eq!((w.slots.0[17], w.slots.0[18]), (0x1000, 9));
        assert_eq!(w.slots.0[25], (4 << 32) | 48);
        assert_eq!(w.slots.0[26], 33);
        assert!(w.slots.0[27..].iter().all(|&word| word == 0));
        assert_eq!(w.run(|_| {}), Err(STATE));
    }

    #[test]
    fn bad_metadata_never_clears_outputs() {
        let mut w = World::new();
        assert_eq!(w.run(|c| c.cpus = c.info & !127), Err(INVALID));
        assert_eq!(w.run(|c| c.cpus = u64::MAX - 127), Err(INVALID));
        assert_eq!(w.run(|c| c.capacity = 1), Err(CAPACITY));
        assert_eq!(w.p.stage.get(), 6);
        for flags in [0, 9, 17] {
            w.madt.flags = flags;
            assert_eq!(w.run(|_| {}), Err(STATE));
            assert_eq!(w.p.stage.get(), 2);
        }
        w.madt.flags = 1;
        for row in [processor(u32::MAX, 1, 0), processor(7, 4, 9), processor(7, 1, 3)] {
            w.madt.processors[0] = row;
            assert_eq!(w.run(|_| {}), Err(STATE));
        }
        w.madt.processors[0] = processor(0x1234, 1, 9);
        assert_eq!(w.run(|_| {}), Err(DUPLICATE));
        w.madt.processors[0] = processor(1, 1, 0);
        w.madt.processor_count = 1;
        assert_eq!(w.run(|_| {}), Err(STATE));
        assert_eq!(w.slots.0, [u64::MAX; 48]);
        assert_eq!(w.p.published.get(), 0);
    }

    #[test]
    fn lock_contention_and_failed_revalidation_leave_the_inventory_unpublished() {
        let mut w = World::new();
        w.p.busy = true;
        assert_eq!(w.run(|_| {}), Err(BUSY));
        assert_eq!(w.p.stage.get(), 7);
        w.p.busy = false;
        w.p.invalid = true;
        assert_eq!(w.run(|_| {}), Err(STATE));
        assert_eq!(w.p.stage.get(), 8);
        w.p.invalid = false;
        w.p.advance_generation = true;
        assert_eq!(w.run(|_| {}), Err(STATE));
        assert_eq!(w.p.stage.get(), 9);
        assert_eq!(w.info.flags.load(Ordering::Acquire), 0);
        assert_eq!(w.slots.0, [u64::MAX; 48]);
        assert_eq!(w.p.published.get(), 0);
    }
}
