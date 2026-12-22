//! Positional vectored syscall routing shared by preadv/pwritev variants.

use super::fd_table;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;
const ERRNO_ESPIPE: i64 = -29;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const RWF_SUPPORTED_MASK: u64 = 0x7f;
const COMPLETED: u32 = 1;
const EXIT: u32 = 2;

/// Match the existing positional-vector fallback's offset and descriptor order.
fn positional_vector_result(state: u32, offset: u64) -> i64 {
    if (offset as i64) < 0 {
        return ERRNO_EINVAL;
    }
    if state == 0 {
        return ERRNO_EBADF;
    }
    if state & FD_TYPE_MASK & fd_table::FD_EXT4_READ != 0 {
        return ERRNO_EOPNOTSUPP;
    }
    ERRNO_ESPIPE
}

const fn positional_flags_supported(flags: u64) -> bool {
    flags & !RWF_SUPPORTED_MASK == 0
}

/// Route preadv/pwritev and their v2 forms through Rust.
///
/// The existing kernel supports the position=-1 preadv2/pwritev2 aliases by
/// reusing readv/writev. Other positional-vector requests preserve the current
/// offset and descriptor error results until file-backed vectored positional
/// I/O is implemented.
#[cfg(not(test))]
pub fn kernel_user_positional_vector(frame: &mut super::IrqFrame) -> u32 {
    let syscall = frame.rax;
    let is_v2 = syscall == super::nr::PREADV2 || syscall == super::nr::PWRITEV2;

    if is_v2 && !positional_flags_supported(frame.r9) {
        frame.rax = ERRNO_EOPNOTSUPP as u64;
        return COMPLETED;
    }

    if is_v2 && frame.r10 == u64::MAX {
        if syscall == super::nr::PREADV2 {
            frame.rax = super::readv::kernel_user_readv(
                frame.rdi,
                frame.rsi,
                frame.rdx,
            ) as u64;
            return COMPLETED;
        }
        if syscall == super::nr::PWRITEV2 {
            return super::writev::kernel_user_writev(frame);
        }
    }

    let descriptor = u64::from(frame.rdi as u32);
    let state = fd_table::kernel_user_fd_state_impl(descriptor);
    frame.rax = positional_vector_result(state, frame.r10) as u64;
    COMPLETED
}

/// Native adapter for exercising the real positional-vector syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_positional_vector_host(
    syscall: u64,
    fd: u64,
    iovecs: u64,
    count: u64,
    offset_low: u64,
    offset_high: u64,
    flags: u64,
) -> i64 {
    let mut frame = super::IrqFrame {
        rax: syscall,
        rdi: fd,
        rsi: iovecs,
        rdx: count,
        r8: offset_high,
        r9: flags,
        r10: offset_low,
        ..super::IrqFrame::default()
    };
    match super::dispatch::kernel_user_dispatch(&mut frame) {
        COMPLETED => frame.rax as i64,
        EXIT => frame.rdi as i64,
        _ => -38,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_offsets_precede_descriptor_lookup() {
        assert_eq!(positional_vector_result(0, u64::MAX), ERRNO_EINVAL);
        assert_eq!(positional_vector_result(0, 0), ERRNO_EBADF);
    }

    #[test]
    fn positional_descriptor_results_preserve_existing_routing() {
        assert_eq!(
            positional_vector_result(fd_table::FD_EXT4_READ | 4, 0),
            ERRNO_EOPNOTSUPP
        );
        assert_eq!(positional_vector_result(fd_table::FD_PIPE_READ | 1, 0), ERRNO_ESPIPE);
        assert_eq!(positional_vector_result(fd_table::FD_PIPE_WRITE | 1, 0), ERRNO_ESPIPE);
        assert_eq!(positional_vector_result(fd_table::FD_EVENTFD | 1, 0), ERRNO_ESPIPE);
        assert_eq!(positional_vector_result(fd_table::FD_EXT4_DIR, 0), ERRNO_ESPIPE);
    }

    #[test]
    fn v2_flag_mask_matches_the_existing_assembly_check() {
        assert!(positional_flags_supported(0));
        assert!(positional_flags_supported(RWF_SUPPORTED_MASK));
        assert!(!positional_flags_supported(0x80));
        assert!(!positional_flags_supported(u64::MAX));
    }
}
