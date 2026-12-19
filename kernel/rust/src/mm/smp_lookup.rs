//! Read-only SMP inventory and shootdown address checks (include/paging_smp.inc).

use core::sync::atomic::{AtomicU32, Ordering};

const VALID_READY: u32 = 3;
const MAX_CPUS: u32 = 64;
const CPU_BYTES: u64 = 128;

/// Only the prefix of PAGING_SMP_INFO needed by the lock-free IPI path.
/// Count, capacity, array base and APIC IDs are immutable after publication.
#[repr(C)]
struct Inventory {
    flags: AtomicU32,
    count: u32,
    capacity: u32,
    _online: u32,
    cpus: u64,
}

/// Return the first matching descriptor, including present but offline CPUs.
///
/// # Safety
/// A nonzero aligned header and a structurally valid CPU array must be
/// resident. The caller needs the mutation lock to modify a returned row.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_smp_find_cpu(info: u64, apic_id: u32) -> u64 {
    if info == 0 || info & 7 != 0 || info.checked_add(24).is_none() {
        return 0;
    }
    let header = info as *const Inventory;
    // SAFETY: the aligned header is resident by contract. Read only the
    // publication word atomically, without borrowing the mutable online count.
    let flags = unsafe { (*header).flags.load(Ordering::Acquire) };
    if flags & VALID_READY != VALID_READY {
        return 0;
    }
    // SAFETY: the ready inventory publishes these immutable fields together.
    let (count, capacity, base) = unsafe {
        ((*header).count, (*header).capacity, (*header).cpus)
    };
    if count == 0 || count > capacity || capacity > MAX_CPUS
        || base == 0 || base & (CPU_BYTES - 1) != 0
        || base.checked_add(u64::from(count) * CPU_BYTES).is_none()
    {
        return 0;
    }
    for index in 0..count {
        let row = base + u64::from(index) * CPU_BYTES;
        // SAFETY: the bounded resident row starts with an immutable u32 APIC ID.
        if unsafe { (row as *const u32).read() } == apic_id {
            return row;
        }
    }
    0
}

/// A one-byte range uses the same 48/57-bit sign extension rule as AP guards.
#[no_mangle]
pub extern "sysv64" fn paging_smp_is_canonical(address: u64, bits: u32) -> u32 {
    super::guard_canonical::paging_guard_canonical_range(address, 1, bits)
}
