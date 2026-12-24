//! Drivers that are files of their own. Only the one of the graphics card is: NVIDIA's
//! code is written in C and too large for the kernel image. See docs/GRAPHICS.md.

#[cfg(target_os = "none")]
pub mod kernel;
mod program;

/// Where drivers are linked. NVIDIA's code must lie in the last 2 GiB.
const BASE: u64 = 0xFFFF_FFFF_8000_0000;
/// The program itself.
const PROGRAM_END: u64 = BASE + (1 << 29);
/// Its stack. The page below stays empty, so that an overflow does not go unnoticed.
const STACK: u64 = PROGRAM_END + PAGE;
const STACK_PAGES: u64 = 16;
/// The memory that it asks for.
const POOL: u64 = BASE + (3 << 28);
const POOL_END: u64 = BASE + (7 << 28);

/// Memory that a card uses too. It may be far from the program, so it has the rest of its
/// entry in the top-level table, which only a driver uses.
const SHARED: u64 = BASE & !((1 << 39) - 1);
const SHARED_END: u64 = BASE - PAGE;

/// When the driver wants to be called for its own work; also in drivers/kernel.h.
#[repr(C)]
struct Schedule {
    /// From this time on, in nanoseconds since the start.
    due: u64,
    /// As soon as this is not zero. A device writes here.
    signal: u32,
}

impl Schedule {
    const NOTHING: Self = Self { due: u64::MAX, signal: 0 };

    /// Whether it wants that now.
    fn has_work(&self, now: u64) -> bool {
        self.signal != 0 || now >= self.due
    }
}

const PAGE: u64 = 4096;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_works_when_its_time_has_come_or_its_device_has_signalled() {
        assert!(!Schedule::NOTHING.has_work(0));
        assert!(!Schedule::NOTHING.has_work(u64::MAX - 1));
        assert!(Schedule { signal: 1, ..Schedule::NOTHING }.has_work(0));
        let timed = Schedule { due: 500, ..Schedule::NOTHING };
        assert_eq!([499, 500, 501].map(|now| timed.has_work(now)), [false, true, true]);
    }
}
