//! Validate the idle SMP inventory before mapping publication or physical reuse.

use super::smp_lookup::Info;
use core::sync::atomic::Ordering;

const HAS_IPI: u32 = 16;
const BSP: u32 = 4;
const ONLINE: u32 = 8;
const STRIDE: u64 = 128;

fn idle(info: &Info) -> bool {
    let flags = info.flags.load(Ordering::Acquire);
    if flags & !HAS_IPI != 3 || info.generation == 0 {
        return false;
    }
    if flags & HAS_IPI != 0 {
        if info.send_ipi == 0 { return false; }
    } else if info.send_ipi != 0 || info.send_cookie != 0 || info.online_count > 1 {
        return false;
    }
    info.pending_generation == 0 && info.pending_target_mask == 0
        && info.pending_ack_mask == 0 && info.pending_root_physical == 0
        && info.pending_root_generation == 0 && info.pending_virtual_address == 0
        && info.pending_scope == 0 && info.pending_count == 0
}

// The original gate accepts 64-byte alignment even though each row occupies
// 128 bytes. Only borrow the used prefix with its natural alignment.
#[repr(C)]
struct Prefix {
    id: u32,
    flags: u32,
    active: u64,
    epoch: u64,
    request: u64,
    ack: u64,
}

// The lock holder has validated the sealed set and obtained its only live
// physical root. Membership is stable until it releases the mutation lock.
unsafe fn check(info: &Info, active: u64) -> bool {
    let base = info.cpus_pointer;
    let count = info.cpu_count;
    let capacity = info.capacity;
    if !idle(info) || base == 0 || base & 63 != 0
        || count == 0 || count > capacity || capacity > 64
        || info.online_count == 0 || info.online_count > count
        || base.checked_add(u64::from(capacity) * STRIDE).is_none()
    {
        return false;
    }
    let row = |i: u32| base + u64::from(i) * STRIDE;
    let mut online = 0;
    let mut bsp = false;
    for i in 0..count {
        let address = row(i);
        // SAFETY: the bounded, resident array is idle and held under the lock.
        let cpu = unsafe { &*(address as *const Prefix) };
        // SAFETY: the final reserved dword precedes the padding of this row.
        let reserved = unsafe { ((address + 84) as *const u32).read() };
        if cpu.flags & !(BSP | ONLINE) != 3 || reserved != 0
            || cpu.id == u32::MAX || cpu.request != cpu.ack
        {
            return false;
        }
        for prior in 0..i {
            // SAFETY: a previously validated row begins with its APIC ID.
            if unsafe { (row(prior) as *const u32).read() } == cpu.id {
                return false;
            }
        }
        if cpu.flags & BSP != 0 {
            if bsp || cpu.flags & ONLINE == 0 { return false; }
            bsp = true;
        }
        if cpu.flags & ONLINE != 0 {
            // A new inactive root can advance the inventory epoch while the
            // actual mapping remains unchanged. Require a nonzero snapshot.
            if cpu.active == 0 || cpu.active != active || cpu.epoch == 0 { return false; }
            online += 1;
        } else if cpu.active != 0 || cpu.epoch != 0 {
            return false;
        }
    }
    if !bsp || online != info.online_count {
        return false;
    }
    for i in count..capacity {
        for word in 0..STRIDE / 8 {
            // SAFETY: the caller supplies all capacity rows as initialized bytes.
            if unsafe { ((row(i) + word * 8) as *const u64).read() } != 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(target_os = "none")]
pub(crate) mod kernel {
    use super::*;
    use crate::mm::root_set_validate::{active_physical, kernel::Kernel, ValidatePlatform};

    #[no_mangle]
    pub extern "sysv64" fn paging_smp_reclamation_allowed() -> u32 {
        if !Kernel.lock_owned() {
            return 0;
        }
        let address = crate::mm::smp_lookup::published();
        if address == 0 || address & 7 != 0 {
            return 0;
        }
        // SAFETY: the lock protects the permanent, published SMP inventory.
        let info = unsafe { &*(address as *const Info) };
        // SAFETY: the kernel owns the sealed root set and its backing records.
        let Some(active) = (unsafe { active_physical(&Kernel, info.root_set) }) else {
            return 0;
        };
        // SAFETY: initialization guarantees storage for every capacity row.
        u32::from(unsafe { check(info, active) })
    }

    #[no_mangle]
    pub extern "sysv64" fn paging_smp_mutations_allowed() -> u32 {
        paging_smp_reclamation_allowed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    #[repr(C, align(128))]
    #[derive(Default)]
    struct Row {
        id: u32,
        flags: u32,
        root: u64,
        epoch: u64,
        request: u64,
        ack: u64,
        rest: [u32; 11],
        reserved: u32,
        padding: [u64; 5],
    }

    fn records() -> (Info, [Row; 3]) {
        let header = Info {
            flags: AtomicU32::new(3 | HAS_IPI), cpu_count: 2, capacity: 3,
            online_count: 2, generation: 11, send_ipi: 1,
            ..Default::default()
        };
        let bsp = Row { flags: 15, root: 0x9000, epoch: 2, ..Default::default() };
        let ap = Row {
            id: 0x1234, flags: 11, root: 0x9000, epoch: 5, request: 3, ack: 3,
            ..Default::default()
        };
        (header, [bsp, ap, Row::default()])
    }

    fn allowed(header: &mut Info, rows: &[Row; 3]) -> bool {
        header.cpus_pointer = rows.as_ptr() as u64;
        // SAFETY: every capacity slot is an initialized 128-byte record.
        unsafe { check(header, 0x9000) }
    }

    #[test]
    fn live_membership_uses_the_active_root_not_a_fixed_slot_or_epoch() {
        let (mut info, mut rows) = records();
        assert!(allowed(&mut info, &rows));
        rows[1].root = 0x1000;
        assert!(!allowed(&mut info, &rows));
        rows[1].root = 0x9000;
        rows[1].epoch = 0;
        assert!(!allowed(&mut info, &rows));
        rows[1].flags = 3;
        info.online_count = 1;
        assert!(!allowed(&mut info, &rows));
        rows[1].root = 0;
        assert!(allowed(&mut info, &rows));
        info.flags.store(3, Ordering::Relaxed);
        assert!(!allowed(&mut info, &rows));
        info.send_ipi = 0;
        assert!(allowed(&mut info, &rows));
        info.send_cookie = 42;
        assert!(!allowed(&mut info, &rows));
    }

    #[test]
    fn malformed_rows_and_dirty_unused_capacity_block_reuse() {
        let (mut info, mut rows) = records();
        for word in &mut rows[2].padding {
            *word = 1;
        }
        assert!(!allowed(&mut info, &rows));
        rows[2] = Row::default();
        rows[1].reserved = 1;
        assert!(!allowed(&mut info, &rows));
        rows[1].reserved = 0;
        rows[1].id = 0;
        assert!(!allowed(&mut info, &rows));
        rows[1].id = u32::MAX;
        assert!(!allowed(&mut info, &rows));
        rows[1].id = 1;
        rows[1].flags = 15;
        assert!(!allowed(&mut info, &rows));
        rows[1].flags = 11;
        rows[0].flags = 11;
        assert!(!allowed(&mut info, &rows));
        rows[0].flags = 15;
        rows[1].ack = 2;
        assert!(!allowed(&mut info, &rows));
    }

    #[test]
    fn only_an_idle_consistent_inventory_allows_publication() {
        let (mut info, rows) = records();
        for flags in [0, 1, 2, 3, 23, 27, 51] {
            info.flags.store(flags, Ordering::Relaxed);
            assert!(!allowed(&mut info, &rows));
        }
        info.flags.store(19, Ordering::Relaxed);
        info.pending_virtual_address = 0x1000;
        assert!(!allowed(&mut info, &rows));
        info.pending_virtual_address = 0;
        info.online_count = 1;
        assert!(!allowed(&mut info, &rows));
        info.online_count = 2;
        info.send_ipi = 0;
        assert!(!allowed(&mut info, &rows));
        info.send_ipi = 1;
        for capacity in [0, 1, 65] {
            info.capacity = capacity;
            assert!(!allowed(&mut info, &rows));
        }
        info.capacity = 3;
        info.cpus_pointer = u64::MAX - 127;
        // SAFETY: overflow must fail before any CPU row is read.
        assert!(!unsafe { check(&info, 0x9000) });
    }
}
