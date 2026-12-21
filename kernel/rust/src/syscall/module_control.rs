//! Linux init_module(2), finit_module(2) and delete_module(2) validation.

use super::{credentials::current_effective_capabilities, fd_table};

#[cfg(not(test))]
use super::plan_query::kernel_user_range_readable;

const ERRNO_EPERM: i64 = -1;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOEXEC: i64 = -8;

const CAP_SYS_MODULE: u32 = 16;
const ELF_HEADER_SIZE: u64 = 64;
const FINIT_MODULE_ALLOWED_FLAGS: u32 = 7;

#[inline]
const fn has_module_capability(effective: u64) -> bool {
    effective & (1u64 << CAP_SYS_MODULE) != 0
}

/// init_module validates privilege, the minimum ELF header length and the
/// readable image before reporting that no module loader is present.
fn init_module_result<R>(effective: u64, image: u64, length: u64, readable: R) -> i64
where
    R: FnOnce(u64, u64) -> bool,
{
    if !has_module_capability(effective) {
        return ERRNO_EPERM;
    }
    if length < ELF_HEADER_SIZE {
        return ERRNO_ENOEXEC;
    }
    if !readable(image, length) {
        return ERRNO_EFAULT;
    }
    ERRNO_ENOEXEC
}

/// finit_module validates capability, low 32-bit flags and descriptor state.
/// There is no regular-file-backed module loader, so an open descriptor ends
/// in EINVAL after the EBADF check.
fn finit_module_result(effective: u64, descriptor_state: u32, raw_flags: u32) -> i64 {
    if !has_module_capability(effective) {
        return ERRNO_EPERM;
    }
    if raw_flags & !FINIT_MODULE_ALLOWED_FLAGS != 0 {
        return ERRNO_EINVAL;
    }
    if descriptor_state == 0 {
        return ERRNO_EBADF;
    }
    ERRNO_EINVAL
}

/// delete_module requires CAP_SYS_MODULE and a readable first name byte;
/// because no module is loaded, a valid name ends in ENOENT.
fn delete_module_result<R>(effective: u64, name: u64, readable: R) -> i64
where
    R: FnOnce(u64, u64) -> bool,
{
    if !has_module_capability(effective) {
        return ERRNO_EPERM;
    }
    if !readable(name, 1) {
        return ERRNO_EFAULT;
    }
    ERRNO_ENOENT
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_init_module(image: u64, length: u64, _args: u64) -> i64 {
    init_module_result(
        current_effective_capabilities(),
        image,
        length,
        |address, count| kernel_user_range_readable(address, count) != 0,
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_finit_module(fd: u64, _args: u64, flags: u64) -> i64 {
    let capabilities = current_effective_capabilities();
    let state = fd_table::kernel_user_fd_state_impl(fd);
    finit_module_result(capabilities, state, flags as u32)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_delete_module(name: u64, _flags: u64) -> i64 {
    delete_module_result(
        current_effective_capabilities(),
        name,
        |address, count| kernel_user_range_readable(address, count) != 0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_module_requires_capability_before_length_or_pointer_validation() {
        let mut probes = 0;
        assert_eq!(
            init_module_result(0, 0, 0, |_, _| {
                probes += 1;
                true
            }),
            ERRNO_EPERM
        );
        assert_eq!(probes, 0);

        assert_eq!(
            init_module_result(1u64 << CAP_SYS_MODULE, 0, ELF_HEADER_SIZE - 1, |_, _| {
                probes += 1;
                true
            }),
            ERRNO_ENOEXEC
        );
        assert_eq!(probes, 0);

        assert_eq!(
            init_module_result(1u64 << CAP_SYS_MODULE, 0x1000, ELF_HEADER_SIZE, |address, length| {
                probes += 1;
                address == 0x1000 && length == ELF_HEADER_SIZE
            }),
            ERRNO_ENOEXEC
        );
        assert_eq!(probes, 1);
        assert_eq!(
            init_module_result(1u64 << CAP_SYS_MODULE, 0x1000, 4096, |_, _| false),
            ERRNO_EFAULT
        );
    }

    #[test]
    fn finit_module_preserves_capability_flags_and_descriptor_error_order() {
        assert_eq!(finit_module_result(0, 0, u32::MAX), ERRNO_EPERM);
        assert_eq!(
            finit_module_result(1u64 << CAP_SYS_MODULE, 0, 8),
            ERRNO_EINVAL
        );
        assert_eq!(
            finit_module_result(1u64 << CAP_SYS_MODULE, 0, 0),
            ERRNO_EBADF
        );
        assert_eq!(
            finit_module_result(1u64 << CAP_SYS_MODULE, 1, 0),
            ERRNO_EINVAL
        );
        assert_eq!(
            finit_module_result(1u64 << CAP_SYS_MODULE, fd_table::FD_EVENTFD, 7),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn delete_module_checks_capability_before_a_single_name_byte() {
        let mut probes = 0;
        assert_eq!(
            delete_module_result(0, 0, |_, _| {
                probes += 1;
                true
            }),
            ERRNO_EPERM
        );
        assert_eq!(probes, 0);
        assert_eq!(
            delete_module_result(1u64 << CAP_SYS_MODULE, 0x2000, |address, count| {
                probes += 1;
                address == 0x2000 && count == 1
            }),
            ERRNO_ENOENT
        );
        assert_eq!(probes, 1);
        assert_eq!(
            delete_module_result(1u64 << CAP_SYS_MODULE, 0, |_, _| false),
            ERRNO_EFAULT
        );
    }
}

