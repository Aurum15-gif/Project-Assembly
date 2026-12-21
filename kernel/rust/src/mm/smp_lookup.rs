//! Read-only SMP inventory and shootdown address checks (include/paging_smp.inc).

use core::sync::atomic::{AtomicU32, Ordering};

const VALID_READY: u32 = 3;
const MAX_CPUS: u32 = 64;
const CPU_BYTES: u64 = 128;

/// PAGING_SMP_INFO from include/paging_smp.inc.
#[repr(C)]
#[derive(Default)]
pub(crate) struct Info {
    pub(crate) flags: AtomicU32,
    pub(crate) cpu_count: u32,
    pub(crate) capacity: u32,
    pub(crate) online_count: u32,
    pub(crate) cpus_pointer: u64,
    pub(crate) root_set: u64,
    pub(crate) generation: u64,
    pub(crate) next_shootdown_generation: u64,
    pub(crate) pending_generation: u64,
    pub(crate) pending_root_physical: u64,
    pub(crate) pending_root_generation: u64,
    pub(crate) pending_virtual_address: u64,
    pub(crate) pending_target_mask: u64,
    pub(crate) pending_ack_mask: u64,
    pub(crate) pending_scope: u32,
    pub(crate) pending_count: u32,
    pub(crate) send_ipi: u64,
    pub(crate) send_cookie: u64,
}

const _: [(); 120] = [(); core::mem::size_of::<Info>()];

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
    let header = info as *const Info;
    // SAFETY: the aligned header is resident by contract. Read only the
    // publication word atomically, without borrowing the mutable online count.
    let flags = unsafe { (*header).flags.load(Ordering::Acquire) };
    if flags & VALID_READY != VALID_READY {
        return 0;
    }
    // SAFETY: the ready inventory publishes these immutable fields together.
    let (count, capacity, base) = unsafe {
        ((*header).cpu_count, (*header).capacity, (*header).cpus_pointer)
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

// A failed integrity check must prevent even reading the global inventory.
// The callback supplies the validated header only after reclamation is allowed.
#[cfg(any(test, target_os = "none"))]
unsafe fn quiescent(root: u64, validated_inventory: impl FnOnce() -> u64) -> bool {
    if root == 0 {
        return false;
    }
    let info = validated_inventory();
    if info == 0 {
        return false;
    }
    // SAFETY: the gate provides a resident header and bounded CPU array
    // under the mutation lock, which remains held throughout this scan.
    let (count, base) = unsafe {
        let header = info as *const Info;
        ((*header).cpu_count, (*header).cpus_pointer)
    };
    for index in 0..count {
        let row = base + u64::from(index) * CPU_BYTES;
        // SAFETY: flags and active root are aligned fields of a validated
        // PAGING_SMP_CPU. Both are stable under the mutation lock.
        let online = unsafe { ((row + 4) as *const u32).read() } & (1 << 3) != 0;
        // SAFETY: the same locked record contains the active root at offset 8.
        if online && unsafe { ((row + 8) as *const u64).read() } == root {
            return false;
        }
    }
    true
}

#[cfg(target_os = "none")]
extern "sysv64" {
    fn paging_smp_reclamation_allowed() -> u32;
    static paging_smp_global_info_pointer: u64;
}

/// Read the permanent singleton without a GOT relocation in the flat kernel.
#[cfg(target_os = "none")]
pub(super) fn published() -> u64 {
    let info: u64;
    // SAFETY: the aligned pointer lives in the resident kernel BSS.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr [rip + {}]",
            out(reg) info, sym paging_smp_global_info_pointer,
            options(readonly, nostack, preserves_flags),
        );
    }
    info
}

/// Root finalization uses RSI for the physical root. RDI is reserved.
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn paging_smp_root_quiescent(_reserved: u64, root: u64) -> u32 {
    let inventory = || {
        // SAFETY: this read-only gate verifies ownership, IF, root membership,
        // CPU records and mailbox state before the global pointer is used.
        if unsafe { paging_smp_reclamation_allowed() } == 0 {
            return 0;
        }
        published()
    };
    // SAFETY: the callback returns zero or a validated, locked inventory.
    u32::from(unsafe { quiescent(root, inventory) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalization_requires_a_valid_inventory_and_no_online_user() {
        #[repr(C, align(128))]
        struct Cpu {
            apic: u32,
            flags: u32,
            root: u64,
        }
        let mut rows = [
            Cpu { apic: 1, flags: 15, root: 0x1000 },
            Cpu { apic: 2, flags: 11, root: 0x2000 },
        ];
        let header = Info {
            flags: AtomicU32::new(VALID_READY),
            cpu_count: 2,
            capacity: 2,
            online_count: 2,
            cpus_pointer: rows.as_ptr() as u64,
            ..Info::default()
        };
        let inventory = || &header as *const Info as u64;
        // SAFETY: these fixtures keep both aligned rows and their header live.
        unsafe {
            assert!(!quiescent(0, || panic!("zero root must bypass the gate")));
            assert!(!quiescent(0x3000, || 0));
            assert!(!quiescent(0x1000, inventory));
            assert!(!quiescent(0x2000, inventory));
            assert!(quiescent(0x3000, inventory));
            rows[1].flags = 3;
            assert!(quiescent(0x2000, inventory));
        }
    }
}
