//! Linux close_range(2) descriptor closing and CLOEXEC operations.

use super::fd_table;

const CLOSE_RANGE_UNSHARE: u32 = 2;
const CLOSE_RANGE_CLOEXEC: u32 = 4;
const FD_CLOEXEC_STATE: u32 = 0x80;
const ERRNO_EINVAL: i64 = -22;
const NOFILE_LIMIT: u64 = fd_table::NOFILE_LIMIT as u64;

trait DescriptorOps {
    fn state(&self, fd: u64) -> u32;
    fn store(&mut self, fd: u64, state: u32);
    fn release(&mut self, fd: u64);
    /// The lowest open descriptor from this one on.
    fn next_open(&self, first: u64) -> Option<u64>;
}

struct KernelDescriptorOps;

impl DescriptorOps for KernelDescriptorOps {
    fn state(&self, fd: u64) -> u32 {
        fd_table::kernel_user_fd_state_impl(fd)
    }

    fn store(&mut self, fd: u64, state: u32) {
        fd_table::kernel_user_fd_store_impl(fd, state);
    }

    fn release(&mut self, fd: u64) {
        fd_table::kernel_user_fd_release_impl(fd);
    }

    fn next_open(&self, first: u64) -> Option<u64> {
        fd_table::next_open(first)
    }
}

fn close_range_with<O: DescriptorOps>(
    ops: &mut O,
    first: u64,
    last: u64,
    flags: u64,
) -> i64 {
    // The Linux x86-64 syscall ABI uses unsigned 32-bit values for these args.
    let first = u64::from(first as u32);
    let last = u64::from(last as u32);
    let flags = flags as u32;

    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return ERRNO_EINVAL;
    }

    let last = core::cmp::min(last, NOFILE_LIMIT - 1);
    if first > last {
        return 0;
    }

    let mark_cloexec = flags & CLOSE_RANGE_CLOEXEC != 0;
    let mut from = first;
    while let Some(fd) = ops.next_open(from).filter(|&fd| fd <= last) {
        if mark_cloexec {
            ops.store(fd, ops.state(fd) | FD_CLOEXEC_STATE);
        } else {
            ops.release(fd);
        }
        from = fd + 1;
    }

    0
}

/// Linux close_range(first, last, flags).
pub extern "sysv64" fn kernel_user_close_range(
    first: u64,
    last: u64,
    flags: u64,
) -> i64 {
    close_range_with(&mut KernelDescriptorOps, first, last, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDescriptors {
        states: [u32; 16],
        releases: u32,
    }

    impl MockDescriptors {
        fn new() -> Self {
            let mut table = Self {
                states: [0; 16],
                releases: 0,
            };
            table.states[0] = u32::from(fd_table::FD_CONSOLE);
            table.states[1] = u32::from(fd_table::FD_CONSOLE);
            table.states[2] = u32::from(fd_table::FD_CONSOLE);
            table
        }
    }

    impl DescriptorOps for MockDescriptors {
        fn state(&self, fd: u64) -> u32 {
            self.states.get(fd as usize).copied().unwrap_or(0)
        }

        fn store(&mut self, fd: u64, state: u32) {
            if let Some(slot) = self.states.get_mut(fd as usize) {
                *slot = state;
            }
        }

        fn release(&mut self, fd: u64) {
            if self.state(fd) != 0 {
                self.releases = self.releases.saturating_add(1);
                self.store(fd, 0);
            }
        }

        fn next_open(&self, first: u64) -> Option<u64> {
            (first..self.states.len() as u64).find(|&fd| self.state(fd) != 0)
        }
    }

    #[test]
    fn closes_the_inclusive_range_and_accepts_unshare_as_a_noop() {
        let mut table = MockDescriptors::new();
        table.states[3] = fd_table::FD_PIPE_READ | 3;
        table.states[5] = fd_table::FD_EVENTFD | 4;

        assert_eq!(close_range_with(&mut table, 1, 3, u64::from(CLOSE_RANGE_UNSHARE)), 0);
        assert_eq!(table.state(0), u32::from(fd_table::FD_CONSOLE));
        assert_eq!(table.state(1), 0);
        assert_eq!(table.state(2), 0);
        assert_eq!(table.state(3), 0);
        assert_eq!(table.state(5), fd_table::FD_EVENTFD | 4);
        assert_eq!(table.releases, 3);
    }

    #[test]
    fn cloexec_mode_preserves_descriptor_types_and_resource_references() {
        let mut table = MockDescriptors::new();
        table.states[3] = fd_table::FD_EVENTFD | 5;
        table.states[4] = fd_table::FD_PIPE_WRITE | 2;

        assert_eq!(
            close_range_with(
                &mut table,
                1,
                4,
                u64::from(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE),
            ),
            0,
        );
        assert_eq!(table.state(1), u32::from(fd_table::FD_CONSOLE) | FD_CLOEXEC_STATE);
        assert_eq!(table.state(2), u32::from(fd_table::FD_CONSOLE) | FD_CLOEXEC_STATE);
        assert_eq!(table.state(3), fd_table::FD_EVENTFD | 5 | FD_CLOEXEC_STATE);
        assert_eq!(table.state(4), fd_table::FD_PIPE_WRITE | 2 | FD_CLOEXEC_STATE);
        assert_eq!(table.releases, 0);
    }

    #[test]
    fn validates_flags_order_and_unsigned_argument_width() {
        let mut table = MockDescriptors::new();
        table.states[3] = fd_table::FD_PIPE_READ | 3;

        assert_eq!(close_range_with(&mut table, 1, 3, 8), ERRNO_EINVAL);
        assert_eq!(close_range_with(&mut table, 4, 3, 0), ERRNO_EINVAL);
        assert_eq!(table.state(3), fd_table::FD_PIPE_READ | 3);

        // High bits are ignored like the syscall's 32-bit argument loads.
        assert_eq!(close_range_with(&mut table, 0x1_0000_0003, 0x1_0000_0003, 0), 0);
        assert_eq!(table.state(3), 0);

        // The last descriptor is clamped to NOFILE_LIMIT - 1.
        assert_eq!(close_range_with(&mut table, NOFILE_LIMIT, u64::from(u32::MAX), 0), 0);
    }
}
