//! `preadv`, `pwritev` and their second forms: several buffers at a position.

use super::{fd_table, nr, readv, writev, IrqFrame};

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;
/// Look for the end of the call instead of waiting for an interrupt. Linux may ignore it, too.
const RWF_HIPRI: u64 = 1;
const RWF_SUPPORTED_MASK: u64 = 0x7f;
/// `preadv2` and `pwritev2` use the descriptor's position with this one.
const OWN_POSITION: u64 = u64::MAX;
const COMPLETED: u32 = 1;

/// Whether a call with these flags can be made. For files, the others promise what is not done
/// here, such as that the data is on the disk afterwards.
const fn flags_supported(flags: u64, is_file: bool) -> bool {
    flags & !(if is_file { RWF_HIPRI } else { RWF_SUPPORTED_MASK }) == 0
}

pub fn kernel_user_positional_vector(frame: &mut IrqFrame) -> u32 {
    let reads = matches!(frame.rax, nr::PREADV | nr::PREADV2);
    let is_second = matches!(frame.rax, nr::PREADV2 | nr::PWRITEV2);
    let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32));
    let is_file = state & fd_table::FD_TYPE_MASK & fd_table::FD_EXT4_READ != 0;
    let position = frame.r10;
    let result = if is_second && !flags_supported(frame.r9, is_file) {
        ERRNO_EOPNOTSUPP
    } else if is_second && position == OWN_POSITION {
        if !reads {
            return writev::kernel_user_writev(frame);
        }
        readv::kernel_user_readv(frame.rdi, frame.rsi, frame.rdx)
    } else if (position as i64) < 0 {
        ERRNO_EINVAL
    } else if state == 0 {
        ERRNO_EBADF
    } else if reads {
        readv::read_at(state, frame.rsi, frame.rdx, position)
    } else {
        writev::write_at(state, frame.rsi, frame.rdx, position)
    };
    frame.rax = result as u64;
    COMPLETED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_refuse_the_flags_that_promise_more() {
        const ON_THE_DISK: u64 = 2;
        for is_file in [false, true] {
            assert!(flags_supported(0, is_file) && flags_supported(RWF_HIPRI, is_file));
            assert_eq!(flags_supported(ON_THE_DISK, is_file), !is_file);
            assert!(!flags_supported(0x80, is_file) && !flags_supported(u64::MAX, is_file));
        }
    }
}
