//! Linux descriptor duplication syscalls and fcntl duplication commands.

use super::fd_table;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const FD_CLOEXEC_STATE: u32 = 0x80;
const O_CLOEXEC: u32 = 0x80000;
pub const F_DUPFD: u32 = 0;
pub const F_DUPFD_CLOEXEC: u32 = 1030;
const NOFILE_LIMIT: u64 = fd_table::NOFILE_LIMIT as u64;

const EBADF: i64 = -9;
const EMFILE: i64 = -24;
const EINVAL: i64 = -22;

trait DescriptorOps {
    fn state(&self, fd: u64) -> u32;
    fn store(&mut self, fd: u64, state: u32);
    fn acquire(&mut self, fd: u64, state: u32);
    fn release(&mut self, fd: u64);
    fn lowest_free(&self, first: u64) -> u64;
    /// Whether the process has memory for this descriptor.
    fn make_room(&mut self, fd: u64) -> bool;
    /// One more than the highest number that a new descriptor can have.
    fn end(&self) -> u64;
}

struct KernelDescriptorOps;

impl DescriptorOps for KernelDescriptorOps {
    fn state(&self, fd: u64) -> u32 {
        fd_table::kernel_user_fd_state_impl(fd)
    }

    fn store(&mut self, fd: u64, state: u32) {
        fd_table::kernel_user_fd_store_impl(fd, state);
    }

    fn acquire(&mut self, fd: u64, state: u32) {
        fd_table::kernel_user_fd_acquire_impl(fd, state);
    }

    fn release(&mut self, fd: u64) {
        fd_table::kernel_user_fd_release_impl(fd);
    }

    fn lowest_free(&self, first: u64) -> u64 {
        fd_table::kernel_user_fd_lowest_free_impl(first)
    }

    fn make_room(&mut self, fd: u64) -> bool {
        fd_table::make_room(fd)
    }

    fn end(&self) -> u64 {
        super::rlimit::descriptors()
    }
}

#[inline]
fn linux_fd(value: u64) -> u64 {
    // Linux x86-64 treats these descriptor arguments as unsigned 32-bit ints.
    u64::from(value as u32)
}

fn duplicate_minimum<O: DescriptorOps>(
    ops: &mut O,
    old_fd: u64,
    minimum: u64,
    close_on_exec: bool,
) -> i64 {
    let old_fd = linux_fd(old_fd);
    let old_state = ops.state(old_fd);
    if old_state == 0 {
        return EBADF;
    }
    if minimum >= ops.end() {
        return EINVAL;
    }

    let new_fd = ops.lowest_free(minimum);
    if new_fd == u64::MAX || new_fd >= NOFILE_LIMIT {
        return EMFILE;
    }

    let mut new_state = old_state & FD_TYPE_MASK;
    if close_on_exec {
        new_state |= FD_CLOEXEC_STATE;
    }
    ops.acquire(new_fd, new_state & FD_TYPE_MASK);
    ops.store(new_fd, new_state);
    new_fd as i64
}

fn duplicate_lowest<O: DescriptorOps>(ops: &mut O, old_fd: u64) -> i64 {
    duplicate_minimum(ops, old_fd, 0, false)
}

fn duplicate_to<O: DescriptorOps>(
    ops: &mut O,
    old_fd: u64,
    new_fd: u64,
    close_on_exec: bool,
    reject_equal: bool,
) -> i64 {
    let old_fd = linux_fd(old_fd);
    let new_fd = linux_fd(new_fd);

    if reject_equal && old_fd == new_fd {
        return EINVAL;
    }

    let old_state = ops.state(old_fd);
    if old_state == 0 {
        return EBADF;
    }
    if new_fd >= ops.end() {
        return EBADF;
    }
    if old_fd == new_fd {
        // dup2(oldfd, oldfd) is a no-op and preserves FD_CLOEXEC.
        return new_fd as i64;
    }
    if !ops.make_room(new_fd) {
        return EMFILE;
    }

    let mut new_state = old_state & FD_TYPE_MASK;
    if close_on_exec {
        new_state |= FD_CLOEXEC_STATE;
    }

    // Acquire before closing the destination. This preserves a shared backing
    // resource when source and destination already refer to the same slot.
    ops.acquire(new_fd, new_state & FD_TYPE_MASK);
    ops.release(new_fd);
    ops.store(new_fd, new_state);
    new_fd as i64
}

fn duplicate_three<O: DescriptorOps>(
    ops: &mut O,
    old_fd: u64,
    new_fd: u64,
    flags: u64,
) -> i64 {
    let flags = flags as u32;
    if flags & !O_CLOEXEC != 0 {
        return EINVAL;
    }
    duplicate_to(
        ops,
        old_fd,
        new_fd,
        flags & O_CLOEXEC != 0,
        true,
    )
}

/// F_DUPFD/F_DUPFD_CLOEXEC: allocate the lowest free fd at or above minimum.
pub fn fcntl_dupfd(old_fd: u64, minimum: u64, close_on_exec: bool) -> i64 {
    duplicate_minimum(&mut KernelDescriptorOps, old_fd, minimum, close_on_exec)
}

/// Linux dup(oldfd): duplicate onto the lowest free descriptor.
pub fn dup(old_fd: u64) -> i64 {
    duplicate_lowest(&mut KernelDescriptorOps, old_fd)
}

/// Linux dup2(oldfd, newfd): replace newfd, except when both numbers match.
pub fn dup2(old_fd: u64, new_fd: u64) -> i64 {
    duplicate_to(&mut KernelDescriptorOps, old_fd, new_fd, false, false)
}

/// Linux dup3(oldfd, newfd, flags): only O_CLOEXEC is supported.
pub fn dup3(old_fd: u64, new_fd: u64, flags: u64) -> i64 {
    duplicate_three(&mut KernelDescriptorOps, old_fd, new_fd, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDescriptorOps {
        states: [u32; fd_table::NOFILE_LIMIT],
        acquire_calls: u32,
        release_calls: u32,
    }

    impl MockDescriptorOps {
        fn new() -> Self {
            let mut table = Self {
                states: [0; fd_table::NOFILE_LIMIT],
                acquire_calls: 0,
                release_calls: 0,
            };
            table.states[0] = u32::from(fd_table::FD_CONSOLE);
            table.states[1] = u32::from(fd_table::FD_CONSOLE);
            table.states[2] = u32::from(fd_table::FD_CONSOLE);
            table
        }
    }

    impl DescriptorOps for MockDescriptorOps {
        fn state(&self, fd: u64) -> u32 {
            self.states.get(fd as usize).copied().unwrap_or(0)
        }

        fn store(&mut self, fd: u64, state: u32) {
            if let Some(slot) = self.states.get_mut(fd as usize) {
                *slot = state;
            }
        }

        fn acquire(&mut self, _fd: u64, _state: u32) {
            self.acquire_calls = self.acquire_calls.saturating_add(1);
        }

        fn release(&mut self, fd: u64) {
            if self.state(fd) != 0 {
                self.release_calls = self.release_calls.saturating_add(1);
                self.store(fd, 0);
            }
        }

        fn lowest_free(&self, first: u64) -> u64 {
            let mut fd = first;
            while fd < NOFILE_LIMIT {
                if self.state(fd) == 0 {
                    return fd;
                }
                fd += 1;
            }
            u64::MAX
        }

        fn make_room(&mut self, _fd: u64) -> bool {
            true
        }

        fn end(&self) -> u64 {
            NOFILE_LIMIT
        }
    }

    #[test]
    fn dup_family_preserves_linux_descriptor_semantics() {
        let mut table = MockDescriptorOps::new();

        table.states[1] |= FD_CLOEXEC_STATE;
        assert_eq!(duplicate_lowest(&mut table, 1), 3);
        assert_eq!(table.state(3), u32::from(fd_table::FD_CONSOLE));
        assert_eq!(table.acquire_calls, 1);

        table.states[6] = u32::from(fd_table::FD_CONSOLE) | FD_CLOEXEC_STATE;
        table.states[7] = fd_table::FD_EXT4_READ | 3;
        assert_eq!(duplicate_to(&mut table, 6, 7, false, false), 7);
        assert_eq!(table.state(7), u32::from(fd_table::FD_CONSOLE));
        assert_eq!(table.acquire_calls, 2);
        assert_eq!(table.release_calls, 1);

        table.states[6] |= FD_CLOEXEC_STATE;
        assert_eq!(duplicate_to(&mut table, 6, 6, false, false), 6);
        assert_eq!(table.state(6), u32::from(fd_table::FD_CONSOLE) | FD_CLOEXEC_STATE);

        assert_eq!(duplicate_three(&mut table, 6, 8, O_CLOEXEC as u64), 8);
        assert_eq!(table.state(8), u32::from(fd_table::FD_CONSOLE) | FD_CLOEXEC_STATE);
        assert_eq!(duplicate_three(&mut table, 6, 9, 0), 9);
        assert_eq!(table.state(9), u32::from(fd_table::FD_CONSOLE));

        table.states[10] = fd_table::FD_EXT4_READ | 2;
        assert_eq!(duplicate_minimum(&mut table, 10, 12, true), 12);
        assert_eq!(table.state(12), fd_table::FD_EXT4_READ | 2 | FD_CLOEXEC_STATE);
        assert_eq!(duplicate_minimum(&mut table, 10, NOFILE_LIMIT, false), EINVAL);

        assert_eq!(duplicate_three(&mut table, 6, 6, 0), EINVAL);
        assert_eq!(duplicate_three(&mut table, 6, 10, 1), EINVAL);
        assert_eq!(duplicate_lowest(&mut table, NOFILE_LIMIT), EBADF);
        assert_eq!(duplicate_to(&mut table, NOFILE_LIMIT, 1, false, false), EBADF);
        assert_eq!(duplicate_to(&mut table, 6, NOFILE_LIMIT, false, false), EBADF);

        for state in table.states.iter_mut() {
            *state = u32::from(fd_table::FD_CONSOLE);
        }
        assert_eq!(duplicate_lowest(&mut table, 1), EMFILE);
    }
}
