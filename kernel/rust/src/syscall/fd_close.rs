//! Linux close(2) descriptor release.

use super::fd_table;

const ERRNO_EBADF: i64 = -9;

trait DescriptorOps {
    fn state(&self, fd: u64) -> u32;
    fn release(&mut self, fd: u64);
}

struct KernelDescriptorOps;

impl DescriptorOps for KernelDescriptorOps {
    fn state(&self, fd: u64) -> u32 {
        fd_table::kernel_user_fd_state_impl(fd)
    }

    fn release(&mut self, fd: u64) {
        fd_table::kernel_user_fd_release_impl(fd);
    }
}

fn close_with<O: DescriptorOps>(ops: &mut O, descriptor: u64) -> i64 {
    // Linux x86-64 passes close's descriptor as an unsigned 32-bit argument.
    let fd = u64::from(descriptor as u32);
    if ops.state(fd) == 0 {
        return ERRNO_EBADF;
    }
    ops.release(fd);
    0
}

/// Close one descriptor and release its shared pipe/eventfd/ext4 reference.
pub fn close(descriptor: u64) -> i64 {
    close_with(&mut KernelDescriptorOps, descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDescriptors {
        states: [u32; 8],
        release_calls: u32,
    }

    impl MockDescriptors {
        fn new() -> Self {
            Self {
                states: [1, 1, 1, 0x08 | 2, 0x10 | 3, 0, 0, 0],
                release_calls: 0,
            }
        }
    }

    impl DescriptorOps for MockDescriptors {
        fn state(&self, fd: u64) -> u32 {
            self.states.get(fd as usize).copied().unwrap_or(0)
        }

        fn release(&mut self, fd: u64) {
            self.release_calls = self.release_calls.saturating_add(1);
            if let Some(state) = self.states.get_mut(fd as usize) {
                *state = 0;
            }
        }
    }

    #[test]
    fn closes_open_descriptors_and_reports_bad_fds() {
        let mut descriptors = MockDescriptors::new();

        assert_eq!(close_with(&mut descriptors, 3), 0);
        assert_eq!(descriptors.state(3), 0);
        assert_eq!(descriptors.release_calls, 1);

        assert_eq!(close_with(&mut descriptors, 3), ERRNO_EBADF);
        assert_eq!(close_with(&mut descriptors, 5), ERRNO_EBADF);
        assert_eq!(descriptors.release_calls, 1);

        // High bits are ignored like the assembly entry's zero-extension of EDI.
        assert_eq!(close_with(&mut descriptors, (1u64 << 32) | 4), 0);
        assert_eq!(descriptors.state(4), 0);
        assert_eq!(descriptors.release_calls, 2);
    }
}
