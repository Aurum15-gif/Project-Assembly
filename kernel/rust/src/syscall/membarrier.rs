//! Linux membarrier command handling for the single current process.

use core::sync::atomic::{AtomicU32, Ordering};

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static REGISTERED: AtomicU32 = AtomicU32::new(0);

pub(super) fn reset() {
    REGISTERED.store(0, Ordering::Relaxed);
}

pub(super) fn membarrier(command: u32, flags: u32) -> i64 {
    let result = kernel_user_membarrier_syscall(command, flags, REGISTERED.load(Ordering::Relaxed));
    REGISTERED.store((result >> 32) as u32, Ordering::Relaxed);
    i64::from(result as i32)
}

pub const CMD_GLOBAL: u32 = 1;
pub const CMD_PRIVATE_EXPEDITED: u32 = 8;
pub const CMD_REGISTER_PRIVATE_EXPEDITED: u32 = 16;
pub const SUPPORTED_COMMANDS: u32 = 25;

const ERRNO_EPERM: i32 = -1;
const ERRNO_EINVAL: i32 = -22;

/// Execute membarrier validation and pack the result with registration state.
///
/// The return value's low word is the signed Linux result encoded as u32; its
/// high word is the next private-expedited registration state.
#[no_mangle]
pub extern "sysv64" fn kernel_user_membarrier_syscall(
    command: u32,
    flags: u32,
    registered: u32,
) -> u64 {
    if flags != 0 {
        return pack(ERRNO_EINVAL, registered);
    }

    match command {
        0 => pack(SUPPORTED_COMMANDS as i32, registered),
        CMD_GLOBAL => pack(0, registered),
        CMD_REGISTER_PRIVATE_EXPEDITED => pack(0, 1),
        CMD_PRIVATE_EXPEDITED if registered != 0 => pack(0, registered),
        CMD_PRIVATE_EXPEDITED => pack(ERRNO_EPERM, registered),
        _ => pack(ERRNO_EINVAL, registered),
    }
}

#[inline]
const fn pack(result: i32, registered: u32) -> u64 {
    ((registered as u64) << 32) | (result as u32 as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(value: u64) -> i32 {
        value as u32 as i32
    }

    fn registered(value: u64) -> u32 {
        (value >> 32) as u32
    }

    #[test]
    fn query_and_global_barrier_preserve_registration_state() {
        let query = kernel_user_membarrier_syscall(0, 0, 0);
        assert_eq!(result(query), SUPPORTED_COMMANDS as i32);
        assert_eq!(registered(query), 0);

        let global = kernel_user_membarrier_syscall(CMD_GLOBAL, 0, 1);
        assert_eq!(result(global), 0);
        assert_eq!(registered(global), 1);
    }

    #[test]
    fn private_expedited_requires_registration() {
        let denied = kernel_user_membarrier_syscall(CMD_PRIVATE_EXPEDITED, 0, 0);
        assert_eq!(result(denied), ERRNO_EPERM);
        assert_eq!(registered(denied), 0);

        let registration =
            kernel_user_membarrier_syscall(CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0);
        assert_eq!(result(registration), 0);
        assert_eq!(registered(registration), 1);

        let allowed =
            kernel_user_membarrier_syscall(CMD_PRIVATE_EXPEDITED, 0, registered(registration));
        assert_eq!(result(allowed), 0);
        assert_eq!(registered(allowed), 1);
    }

    #[test]
    fn rejects_unknown_commands_and_nonzero_flags() {
        assert_eq!(
            result(kernel_user_membarrier_syscall(2, 0, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            result(kernel_user_membarrier_syscall(0, 1, 1)),
            ERRNO_EINVAL
        );
        assert_eq!(
            registered(kernel_user_membarrier_syscall(0, 1, 1)),
            1
        );
    }
}
