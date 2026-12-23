//! The Linux capability sets of the running process.

/// Capabilities 0 to 40.
pub const ALL_CAPABILITIES: u64 = (1 << 41) - 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySets {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
}

/// The sets as the process state has them. A first process has zeros there and
/// may do everything, so the first two sets are what it gave up.
#[derive(Clone, Copy, Default)]
pub struct Stored {
    not_effective: u64,
    not_permitted: u64,
    inheritable: u64,
}

impl Stored {
    const fn new(sets: CapabilitySets) -> Self {
        Self {
            not_effective: ALL_CAPABILITIES ^ sets.effective,
            not_permitted: ALL_CAPABILITIES ^ sets.permitted,
            inheritable: sets.inheritable,
        }
    }

    pub const fn sets(self) -> CapabilitySets {
        CapabilitySets {
            effective: ALL_CAPABILITIES ^ self.not_effective,
            permitted: ALL_CAPABILITIES ^ self.not_permitted,
            inheritable: self.inheritable,
        }
    }
}

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut STORED: Stored = Stored { not_effective: 0, not_permitted: 0, inheritable: 0 };

pub fn current_sets() -> CapabilitySets {
    // SAFETY: system calls run one at a time.
    unsafe { (&raw const STORED).read_volatile() }.sets()
}

/// Where the running process has its `Stored`.
pub fn address() -> u64 {
    &raw const STORED as u64
}

pub fn publish_sets(sets: CapabilitySets) {
    // SAFETY: as in `current_sets`.
    unsafe { (&raw mut STORED).write_volatile(Stored::new(sets)) };
}

/// Every right, as a first process has them.
pub fn reset() {
    publish_sets(Stored::default().sets());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_process_has_every_right() {
        let sets = Stored::default().sets();
        assert_eq!(sets, CapabilitySets {
            effective: 0x1ff_ffff_ffff, permitted: 0x1ff_ffff_ffff, inheritable: 0,
        });
    }

    #[test]
    fn the_three_sets_are_kept_apart() {
        let sets = CapabilitySets { effective: 1 << 33, permitted: 1 << 40 | 1 << 33, inheritable: 1 << 3 };
        assert_eq!(Stored::new(sets).sets(), sets);
    }
}
