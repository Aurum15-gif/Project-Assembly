//! The processors that a TLB shootdown waits for, and its end.

use super::smp_lookup::Info;
use core::sync::atomic::{fence, AtomicU64, Ordering};

const PENDING: u32 = 4;
const ONLINE_PRESENT_VALID: u32 = 11;
const CPU_BYTES: u64 = 128;

pub(super) struct Targets {
    pub(super) base: u64,
    pub(super) count: u32,
    pub(super) generation: u64,
    pub(super) mask: u64,
}

impl Targets {
    pub(super) fn missing(&self, acknowledged: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let missing = self.mask & !acknowledged;
        (0..self.count).filter_map(move |index| {
            let bit = 1u64.wrapping_shl(index);
            (missing & bit != 0).then_some((bit, self.base + u64::from(index) * CPU_BYTES))
        })
    }

    // The sender owns the mask. Each target publishes its own acknowledgement.
    pub(super) unsafe fn collect(&self, mut acknowledged: u64) -> u64 {
        fence(Ordering::SeqCst);
        for (bit, row) in self.missing(acknowledged) {
            // SAFETY: the bounded, resident CPU rows remain stable under the
            // mutation lock. Only the aligned acknowledgement changes remotely.
            let matches = unsafe {
                ((row + 4) as *const u32).read() & ONLINE_PRESENT_VALID == ONLINE_PRESENT_VALID
                    && ((row + 24) as *const u64).read() == self.generation
                    && (*((row + 32) as *const AtomicU64)).load(Ordering::Acquire) == self.generation
            };
            if matches {
                acknowledged |= bit;
            }
        }
        acknowledged
    }
}

pub(super) unsafe fn finish(header: *mut Info) {
    // SAFETY: only the lock holder clears the request. Atomic AND
    // preserves a poison bit concurrently set by an IPI handler.
    unsafe {
        (*header).flags.fetch_and(!PENDING, Ordering::SeqCst);
        (*header).pending_generation = 0;
        (*header).pending_root_physical = 0;
        (*header).pending_root_generation = 0;
        (*header).pending_virtual_address = 0;
        (*header).pending_target_mask = 0;
        (*header).pending_ack_mask = 0;
        (*header).pending_scope = 0;
        (*header).pending_count = 0;
    }
}

#[cfg(target_os = "none")]
pub(super) unsafe fn dispatch(address: u64, id: u32, epoch: u64, row: u64, cookie: u64) -> u32 {
    type Sender = unsafe extern "sysv64" fn(u64, u64, u64, u64, u64) -> u32;
    // SAFETY: the BSP installed this permanent callback with the documented
    // SysV ABI before any remote processor came online.
    unsafe {
        let callback: Sender = core::mem::transmute(address);
        callback(u64::from(id), 0xf1, epoch, row, cookie)
    }
}

#[cfg(target_os = "none")]
mod kernel {
    extern "sysv64" {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(128))]
    struct Row {
        id: u32,
        flags: u32,
        roots: [u64; 2],
        request: u64,
        ack: AtomicU64,
    }

    fn row(id: u32, ack: u64) -> Row {
        Row {
            id, flags: 11, roots: [0; 2], request: 5, ack: AtomicU64::new(ack),
        }
    }

    fn targets(rows: &[Row], mask: u64) -> Targets {
        Targets { base: rows.as_ptr() as u64, count: rows.len() as u32, generation: 5, mask }
    }

    #[test]
    fn stale_or_offline_processors_do_not_count_as_done() {
        let mut rows = [row(7, 5), row(8, 5), row(9, 4), row(10, 5)];
        rows[0].request = 4;
        rows[1].flags = 3;
        let targets = targets(&rows, 15);
        // SAFETY: the rows are resident.
        assert_eq!(unsafe { targets.collect(0) }, 8);
        rows[2].ack.store(5, Ordering::Release);
        // SAFETY: as above.
        assert_eq!(unsafe { targets.collect(8) }, 12);
        let missing: Vec<_> = targets.missing(12).map(|(bit, _)| bit).collect();
        assert_eq!(missing, [1, 2]);
    }

    #[test]
    fn last_slot_uses_the_high_mask_bit() {
        let rows: [Row; 64] = core::array::from_fn(|index| row(index as u32, 5));
        // SAFETY: all 64 aligned rows are resident.
        assert_eq!(unsafe { targets(&rows, 1 << 63).collect(0) }, 1 << 63);
    }
}
