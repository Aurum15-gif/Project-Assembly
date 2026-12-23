//! Read-only SMP inventory and shootdown address checks.

use core::sync::atomic::{AtomicU32, Ordering};

const VALID_READY: u32 = 3;
const MAX_CPUS: u32 = 64;
const CPU_BYTES: u64 = 128;

/// `PAGING_SMP_INFO`.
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
use crate::mm::smp_init::kernel::PAGING_SMP_GLOBAL_INFO_POINTER;
#[cfg(target_os = "none")]
extern "sysv64" {
    fn paging_smp_reclamation_allowed() -> u32;
}

/// Read the permanent singleton without a GOT relocation in the flat kernel.
#[cfg(target_os = "none")]
pub(super) fn published() -> u64 {
    let info: u64;
    // SAFETY: the aligned pointer lives in the resident kernel BSS.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr [rip + {}]",
            out(reg) info, sym PAGING_SMP_GLOBAL_INFO_POINTER,
            options(readonly, nostack, preserves_flags),
        );
    }
    info
}

/// Root finalization uses RSI for the physical root. RDI is reserved.
#[cfg(target_os = "none")]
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

    #[repr(C, align(128))]
    #[derive(Clone, Copy)]
    struct Row([u32; 32]);

    fn table(flags: u32, cpu_count: u32, capacity: u32, cpus_pointer: u64) -> Info {
        Info { flags: AtomicU32::new(flags), cpu_count, capacity, cpus_pointer, ..Info::default() }
    }

    #[test]
    fn a_processor_is_found_by_its_whole_number_in_a_ready_table() {
        let mut rows = [Row([0; 32]); 64];
        rows[63].0[0] = 0xFFFF_FFFE;
        let base = rows.as_ptr() as u64;
        // SAFETY: the rows and each table outlive the call.
        let find = |table: Info, number| unsafe { paging_smp_find_cpu(&table as *const Info as u64, number) };
        assert_eq!(find(table(0x1F, 64, 64, base), 0xFFFF_FFFE), base + 63 * CPU_BYTES);
        assert_eq!(find(table(0x1F, 64, 64, base), 0), base);
        assert_eq!(find(table(0x1F, 64, 64, base), 0xFE), 0);
        assert_eq!(find(table(3, 63, 64, base), 0xFFFF_FFFE), 0);
        for (flags, count, capacity, pointer) in [
            (1, 1, 1, base), (2, 1, 1, base), (3, 0, 1, base), (3, 2, 1, base),
            (3, 1, 65, base), (3, 65, 65, base), (3, 1, 1, 0), (3, 1, 1, base + 8),
            (3, 1, 1, 0u64.wrapping_sub(CPU_BYTES)),
        ] {
            assert_eq!(find(table(flags, count, capacity, pointer), 0), 0, "{flags} {count} {capacity} {pointer:#x}");
        }
        for address in [0, base + 1, u64::MAX - 7] {
            // SAFETY: these addresses are refused without a read.
            assert_eq!(unsafe { paging_smp_find_cpu(address, 0) }, 0);
        }
    }

    #[test]
    fn single_addresses_are_canonical_up_to_the_hole() {
        for bits in [48, 57] {
            let half = 1u64 << (bits - 1);
            let upper = 0u64.wrapping_sub(half);
            for (address, expected) in [(0, 1), (half - 1, 1), (half, 0), (upper - 1, 0), (upper, 1), (u64::MAX, 1)] {
                assert_eq!(paging_smp_is_canonical(address, bits), expected, "{address:#x} {bits}");
            }
        }
        for bits in [0, 47, 49, 56, 58, 64, u32::MAX] {
            assert_eq!(paging_smp_is_canonical(0, bits), 0);
        }
    }
}
