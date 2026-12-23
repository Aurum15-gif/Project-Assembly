//! Bring the launched processors online: prove inter-processor interrupts on
//! the boot processor, admit each processor, flush every TLB, and wait until
//! each processor's own timer switches between its two threads.

const SCHEDULER_FAILED: u32 = 3;
const FLAG_OFFLINE: u32 = 1 << 0;
const FLAG_ADMIT_REQUEST: u32 = 1 << 1;
const FLAG_ONLINE: u32 = 1 << 2;
const FLAG_INTERRUPTS_ENABLED: u32 = 1 << 3;
const CPU_FLAG_ONLINE: u32 = 1 << 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Waiting,
    Done,
    Failed,
}

/// Progress of a processor that was asked to come online.
pub fn admission(scheduler_state: u32, scheduler_flags: u32) -> Progress {
    if scheduler_state == SCHEDULER_FAILED {
        Progress::Failed
    } else if scheduler_flags == FLAG_ONLINE | FLAG_INTERRUPTS_ENABLED {
        Progress::Done
    } else {
        Progress::Waiting
    }
}

/// What a processor's own scheduler has counted.
#[derive(Clone, Copy, Debug, Default)]
pub struct Dispatch {
    pub error: u32,
    pub ticks: u64,
    pub a_runs: u64,
    pub b_runs: u64,
    pub switches: u64,
}

impl Dispatch {
    /// Done once the timer ticked, both threads ran, and it switched twice.
    pub fn progress(&self) -> Progress {
        if self.error != 0 {
            Progress::Failed
        } else if self.ticks != 0 && self.a_runs != 0 && self.b_runs != 0 && self.switches >= 2 {
            Progress::Done
        } else {
            Progress::Waiting
        }
    }
}

/// Whether an online processor acknowledged shootdown `generation`.
pub fn acknowledged(flags: u32, request: u64, acknowledgement: u64, error: u32, generation: u64) -> bool {
    flags & CPU_FLAG_ONLINE != 0
        && generation != 0
        && request == generation
        && acknowledgement == generation
        && error == 0
}

#[cfg(target_os = "none")]
pub(crate) mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_needs_exactly_online_with_interrupts() {
        assert_eq!(admission(4, FLAG_OFFLINE | FLAG_ADMIT_REQUEST), Progress::Waiting);
        assert_eq!(admission(4, FLAG_ONLINE), Progress::Waiting);
        assert_eq!(admission(4, 12), Progress::Done);
        assert_eq!(admission(4, 13), Progress::Waiting);
        assert_eq!(admission(SCHEDULER_FAILED, 12), Progress::Failed);
    }

    #[test]
    fn dispatch_needs_ticks_both_threads_and_two_switches() {
        let done = Dispatch { error: 0, ticks: 1, a_runs: 1, b_runs: 1, switches: 2 };
        assert_eq!(done.progress(), Progress::Done);
        for waiting in [
            Dispatch { ticks: 0, ..done },
            Dispatch { a_runs: 0, ..done },
            Dispatch { b_runs: 0, ..done },
            Dispatch { switches: 1, ..done },
            Dispatch::default(),
        ] {
            assert_eq!(waiting.progress(), Progress::Waiting);
        }
        assert_eq!(Dispatch { error: 1, ..done }.progress(), Progress::Failed);
    }

    #[test]
    fn acknowledgement_must_match_the_current_generation() {
        assert!(acknowledged(11, 7, 7, 0, 7));
        assert!(!acknowledged(3, 7, 7, 0, 7), "offline");
        assert!(!acknowledged(11, 6, 7, 0, 7), "old request");
        assert!(!acknowledged(11, 7, 6, 0, 7), "old acknowledgement");
        assert!(!acknowledged(11, 7, 7, 1, 7), "error");
        assert!(!acknowledged(11, 0, 0, 0, 0), "no shootdown yet");
    }
}
