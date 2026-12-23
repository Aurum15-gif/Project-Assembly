//! Launch the other processors one at a time: send INIT, prepare the start-up
//! page, send SIPI, and wait until each runs its own idle thread. They stay
//! offline until `processors_online` admits them.

use crate::irq_frame::IrqFrame;

const MAILBOX_LONG_MODE: u32 = 3;
const MAILBOX_FAILED: u32 = 1 << 31;
const LOCAL_ARRIVED: u32 = 1;
const DESCRIPTORS_READY: u32 = 1;
const CACHE_READY: u32 = 2;
const CACHE_FAILED: u32 = 3;
const SCHEDULER_FAILED: u32 = 3;
const SCHEDULER_RUNNING: u32 = 4;
const SCHEDULER_OFFLINE: u32 = 1;
const KERNEL_CS: u64 = 0x08;
const KERNEL_DS: u64 = 0x10;
/// One thread's stack. The idle thread has the highest one, and its first
/// frame is at the bottom.
const STACK_SLICE: u64 = 0x1000;

/// What a launched processor has published about itself.
#[derive(Clone, Copy, Default)]
pub struct Published {
    pub state: u32,
    pub apic_id: u32,
    pub launch_generation: u64,
    pub root_generation: u64,
    pub stack_top: u64,
    pub descriptor_state: u32,
    pub cache_state: u32,
    pub cache_error: u32,
    pub scheduler_state: u32,
    pub scheduler_flags: u32,
    pub scheduler_error: u32,
    pub current_thread: u64,
    pub idle_entry: u64,
    pub idle_stack_top: u64,
    pub ticks: u64,
}

/// The start-up page's mailbox.
#[derive(Clone, Copy, Default)]
pub struct Mailbox {
    pub state: u32,
    pub error: u32,
    pub apic_id: u32,
}

/// What the launch asked for.
#[derive(Clone, Copy, Default)]
pub struct Launch {
    pub apic_id: u32,
    pub cpu_local: u64,
    pub launch_generation: u64,
    pub root_generation: u64,
    pub idle_entry: u64,
}

/// Failure stages that the serial log reports for an arrival.
pub const STAGE_REPORTED: u32 = 0;
pub const STAGE_ARRIVAL_TIMEOUT: u32 = 1;
pub const STAGE_BAD_RECORD: u32 = 2;
pub const STAGE_CACHE: u32 = 3;
pub const STAGE_CACHE_SNAPSHOT: u32 = 4;
pub const STAGE_SCHEDULER: u32 = 5;
pub const STAGE_IDLE_TIMEOUT: u32 = 6;

impl Published {
    /// Whether the processor has arrived, or the stage at which it failed.
    pub fn arrived(&self, mailbox_state: u32) -> Result<bool, u32> {
        if self.cache_state == CACHE_FAILED {
            Err(STAGE_CACHE)
        } else if self.scheduler_state == SCHEDULER_FAILED {
            Err(STAGE_SCHEDULER)
        } else if self.state == LOCAL_ARRIVED {
            Ok(true)
        } else if mailbox_state == MAILBOX_FAILED {
            Err(STAGE_REPORTED)
        } else {
            Ok(false)
        }
    }

    /// Whether the processor's idle thread runs, or the stage at which it
    /// failed.
    pub fn idles(&self) -> Result<bool, u32> {
        match self.scheduler_state {
            SCHEDULER_FAILED => Err(STAGE_SCHEDULER),
            state => Ok(state == SCHEDULER_RUNNING),
        }
    }

    /// The address of the idle thread's first frame.
    pub fn idle_frame(&self) -> u64 {
        self.stack_top.wrapping_sub(STACK_SLICE)
    }

    /// Whether every published value is what the launch asked for.
    pub fn matches(&self, launch: &Launch) -> bool {
        self.cache_state == CACHE_READY
            && self.cache_error == 0
            && self.descriptor_state == DESCRIPTORS_READY
            && self.scheduler_state == SCHEDULER_RUNNING
            && self.scheduler_flags == SCHEDULER_OFFLINE
            && self.scheduler_error == 0
            && self.current_thread == self.idle_frame()
            && self.idle_entry == launch.idle_entry
            && self.idle_stack_top == self.stack_top
            && self.ticks == 0
            && self.apic_id == launch.apic_id
            && self.launch_generation == launch.launch_generation
            && self.root_generation == launch.root_generation
    }
}

impl Launch {
    /// Whether `frame` starts the idle thread with interrupts off on the
    /// stack that ends at `stack_top`.
    pub fn frame_matches(&self, frame: &IrqFrame, stack_top: u64) -> bool {
        frame.rdi == self.cpu_local
            && frame.rip == self.idle_entry
            && frame.cs == KERNEL_CS
            && frame.rflags == 2
            && frame.rsp == stack_top.wrapping_sub(8)
            && frame.ss == KERNEL_DS
    }

    pub fn mailbox_matches(&self, mailbox: &Mailbox) -> bool {
        mailbox.state == MAILBOX_LONG_MODE && mailbox.error == 0 && mailbox.apic_id == self.apic_id
    }
}

#[cfg(target_os = "none")]
pub(crate) mod kernel;
#[cfg(target_os = "none")]
pub(crate) use kernel::LocalCacheContext;

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCH: Launch = Launch {
        apic_id: 2, cpu_local: 0x7000, launch_generation: 5, root_generation: 9, idle_entry: 0xF000,
    };

    fn running() -> Published {
        Published {
            state: 1, apic_id: 2, launch_generation: 5, root_generation: 9, stack_top: 0x9000,
            descriptor_state: 1, cache_state: 2, cache_error: 0, scheduler_state: 4,
            scheduler_flags: 1, scheduler_error: 0, current_thread: 0x8000, idle_entry: 0xF000,
            idle_stack_top: 0x9000, ticks: 0,
        }
    }

    #[test]
    fn arrival_reports_progress_and_each_failure() {
        let fresh = Published::default();
        assert_eq!(fresh.arrived(1), Ok(false));
        assert_eq!(fresh.arrived(MAILBOX_FAILED), Err(STAGE_REPORTED));
        assert_eq!(running().arrived(3), Ok(true));
        assert_eq!(Published { cache_state: 3, ..running() }.arrived(3), Err(STAGE_CACHE));
        assert_eq!(Published { scheduler_state: 3, ..running() }.arrived(3), Err(STAGE_SCHEDULER));
        assert_eq!(fresh.idles(), Ok(false));
        assert_eq!(running().idles(), Ok(true));
        assert_eq!(Published { scheduler_state: 3, ..fresh }.idles(), Err(STAGE_SCHEDULER));
    }

    #[test]
    fn any_unexpected_value_rejects_the_record() {
        let good = running();
        assert!(good.matches(&LAUNCH));
        for bad in [
            Published { cache_state: 1, ..good },
            Published { cache_error: 1, ..good },
            Published { descriptor_state: 0, ..good },
            Published { scheduler_state: 2, ..good },
            Published { scheduler_flags: 3, ..good },
            Published { scheduler_error: 1, ..good },
            Published { current_thread: 0x8008, ..good },
            Published { idle_entry: 0xF001, ..good },
            Published { idle_stack_top: 0x8FF8, ..good },
            Published { ticks: 1, ..good },
            Published { apic_id: 3, ..good },
            Published { launch_generation: 4, ..good },
            Published { root_generation: 8, ..good },
        ] {
            assert!(!bad.matches(&LAUNCH));
        }
    }

    #[test]
    fn the_idle_frame_and_mailbox_must_belong_to_the_launch() {
        let frame = IrqFrame {
            rdi: 0x7000, rip: 0xF000, cs: 8, rflags: 2, rsp: 0x8FF8, ss: 16, ..IrqFrame::default()
        };
        assert!(LAUNCH.frame_matches(&frame, 0x9000));
        assert!(!LAUNCH.frame_matches(&frame, 0xA000));
        for bad in [
            IrqFrame { rdi: 0, ..frame },
            IrqFrame { rip: 0, ..frame },
            IrqFrame { cs: 0x2B, ..frame },
            IrqFrame { rflags: 0x202, ..frame },
            IrqFrame { ss: 0, ..frame },
        ] {
            assert!(!LAUNCH.frame_matches(&bad, 0x9000));
        }
        let mailbox = Mailbox { state: 3, error: 0, apic_id: 2 };
        assert!(LAUNCH.mailbox_matches(&mailbox));
        assert!(!LAUNCH.mailbox_matches(&Mailbox { state: 2, ..mailbox }));
        assert!(!LAUNCH.mailbox_matches(&Mailbox { error: 1, ..mailbox }));
        assert!(!LAUNCH.mailbox_matches(&Mailbox { apic_id: 1, ..mailbox }));
    }
}
