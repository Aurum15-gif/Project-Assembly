//! Capability-gated system administration syscalls with no mount or log backend.

use super::credentials::current_effective_capabilities;

#[cfg(not(test))]
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

const ERRNO_EPERM: i64 = -1;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENAMETOOLONG: i64 = -36;

const PATH_MAX: u64 = 4096;
const UMOUNT_FLAGS: u64 = 0x0f;
const SYSLOG_BUFFER_SIZE: i64 = 4096;

const CAP_SYS_PACCT: u32 = 20;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_TTY_CONFIG: u32 = 26;
const CAP_SYSLOG: u32 = 34;

#[inline]
const fn has_capability(effective: u64, capability: u32) -> bool {
    effective & (1u64 << capability) != 0
}

/// Read a complete pathname, returning the same errno used by the legacy
/// path-scan adapter for a readable name that is not present in ext4.
fn path_scan_with_hooks<R, C>(path: u64, mut readable: R, mut read_byte: C) -> i64
where
    R: FnMut(u64) -> bool,
    C: FnMut(u64) -> Option<u8>,
{
    let mut offset = 0u64;
    while offset < PATH_MAX {
        let Some(address) = path.checked_add(offset) else {
            return ERRNO_EFAULT;
        };
        if !readable(address) {
            return ERRNO_EFAULT;
        }
        let Some(byte) = read_byte(address) else {
            return ERRNO_EFAULT;
        };
        if byte == 0 {
            return ERRNO_ENOENT;
        }
        offset += 1;
    }
    ERRNO_ENAMETOOLONG
}

/// Require a capability before inspecting a path argument.
fn capability_path_result<P>(
    effective: u64,
    capability: u32,
    path: u64,
    scan_path: P,
) -> i64
where
    P: FnOnce(u64) -> i64,
{
    if !has_capability(effective, capability) {
        return ERRNO_EPERM;
    }
    scan_path(path)
}

fn chroot_result<P>(path: u64, scan_path: P) -> i64
where
    P: FnOnce(u64) -> i64,
{
    scan_path(path)
}

/// acct(NULL) disables an already-disabled accounting stream; other paths
/// are checked only after CAP_SYS_PACCT has been established.
fn acct_result<P>(effective: u64, path: u64, scan_path: P) -> i64
where
    P: FnOnce(u64) -> i64,
{
    if !has_capability(effective, CAP_SYS_PACCT) {
        return ERRNO_EPERM;
    }
    if path == 0 {
        0
    } else {
        scan_path(path)
    }
}

#[inline]
fn vhangup_result(effective: u64, hangup: impl FnOnce()) -> i64 {
    if !has_capability(effective, CAP_SYS_TTY_CONFIG) {
        return ERRNO_EPERM;
    }
    hangup();
    0
}

/// umount2 validates flags before requiring CAP_SYS_ADMIN and scanning target.
fn umount2_result<P>(flags: u64, effective: u64, target: u64, scan_path: P) -> i64
where
    P: FnOnce(u64) -> i64,
{
    if flags & !UMOUNT_FLAGS != 0 {
        return ERRNO_EINVAL;
    }
    capability_path_result(effective, CAP_SYS_ADMIN, target, scan_path)
}

/// syslog over the empty kernel log. READ_ALL (3) and SIZE_BUFFER (10) are
/// unprivileged; the other actions require CAP_SYSLOG.
fn syslog_result<W>(
    action: u32,
    buffer: u64,
    raw_length: u64,
    effective: u64,
    writable: W,
) -> i64
where
    W: FnOnce(u64, u64) -> bool,
{
    if action > 10 {
        return ERRNO_EINVAL;
    }
    if action == 10 {
        return SYSLOG_BUFFER_SIZE;
    }
    if action != 3 && !has_capability(effective, CAP_SYSLOG) {
        return ERRNO_EPERM;
    }
    if action != 2 && action != 3 && action != 4 {
        return 0;
    }

    // The assembly ABI checks NULL before the signed 32-bit length.
    if buffer == 0 {
        return ERRNO_EINVAL;
    }
    let signed_length = raw_length as u32 as i32;
    if signed_length < 0 {
        return ERRNO_EINVAL;
    }
    if signed_length == 0 {
        return 0;
    }
    if !writable(buffer, signed_length as u64) {
        return ERRNO_EFAULT;
    }
    0
}

#[cfg(not(test))]
pub(super) fn scan_user_path(path: u64) -> i64 {
    path_scan_with_hooks(
        path,
        |address| kernel_user_range_readable(address, 1) != 0,
        |address| {
            // SAFETY: the byte-range checker immediately validated this one
            // user byte under the current process root.
            Some(unsafe { core::ptr::read_volatile(address as *const u8) })
        },
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_chroot(path: u64) -> i64 {
    chroot_result(path, scan_user_path)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_pivot_root(new_root: u64, _put_old: u64) -> i64 {
    capability_path_result(
        current_effective_capabilities(),
        CAP_SYS_ADMIN,
        new_root,
        scan_user_path,
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_umount2(target: u64, flags: u64) -> i64 {
    umount2_result(
        flags,
        current_effective_capabilities(),
        target,
        scan_user_path,
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_swapon(path: u64) -> i64 {
    capability_path_result(
        current_effective_capabilities(),
        CAP_SYS_ADMIN,
        path,
        scan_user_path,
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_swapoff(path: u64) -> i64 {
    capability_path_result(
        current_effective_capabilities(),
        CAP_SYS_ADMIN,
        path,
        scan_user_path,
    )
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_acct(path: u64) -> i64 {
    acct_result(current_effective_capabilities(), path, scan_user_path)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_vhangup() -> i64 {
    vhangup_result(current_effective_capabilities(), || {
        #[cfg(target_os = "none")]
        if let Some(group) = super::terminal::vhangup() {
            crate::process::kernel::vhangup_group(group);
        }
    })
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_syslog(action: u64, buffer: u64, length: u64) -> i64 {
    syslog_result(
        action as u32,
        buffer,
        length,
        current_effective_capabilities(),
        |address, count| kernel_user_range_writable(address, count) != 0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_scan_checks_every_byte_and_enforces_path_max() {
        assert_eq!(
            path_scan_with_hooks(
                0x1000,
                |_| true,
                |address| Some(if address < 0x1003 { b'x' } else { 0 }),
            ),
            ERRNO_ENOENT
        );
        assert_eq!(
            path_scan_with_hooks(0x1000, |address| address != 0x1002, |_| Some(b'x')),
            ERRNO_EFAULT
        );
        assert_eq!(
            path_scan_with_hooks(u64::MAX, |_| true, |_| Some(b'x')),
            ERRNO_EFAULT
        );

        let mut reads = 0;
        assert_eq!(
            path_scan_with_hooks(
                0x2000,
                |_| true,
                |_| {
                    reads += 1;
                    Some(b'x')
                },
            ),
            ERRNO_ENAMETOOLONG
        );
        assert_eq!(reads, PATH_MAX as usize);
    }

    #[test]
    fn chroot_scans_a_path_without_a_capability_gate() {
        assert_eq!(chroot_result(0x1000, |_| ERRNO_ENOENT), ERRNO_ENOENT);
    }

    #[test]
    fn pivot_root_and_swap_operations_require_sys_admin_before_path_lookup() {
        let mut scans = 0;
        assert_eq!(
            capability_path_result(0, CAP_SYS_ADMIN, 0x1000, |_| {
                scans += 1;
                ERRNO_ENOENT
            }),
            ERRNO_EPERM
        );
        assert_eq!(scans, 0);
        assert_eq!(
            capability_path_result(1u64 << CAP_SYS_ADMIN, CAP_SYS_ADMIN, 0x1000, |path| {
                assert_eq!(path, 0x1000);
                ERRNO_ENOENT
            }),
            ERRNO_ENOENT
        );
    }

    #[test]
    fn umount2_rejects_unknown_flags_before_the_capability_check() {
        assert_eq!(umount2_result(UMOUNT_FLAGS + 1, 0, 0x1000, |_| 0), ERRNO_EINVAL);
        assert_eq!(umount2_result(UMOUNT_FLAGS, 0, 0x1000, |_| 0), ERRNO_EPERM);
        assert_eq!(
            umount2_result(0, 1u64 << CAP_SYS_ADMIN, 0x1000, |_| ERRNO_ENOENT),
            ERRNO_ENOENT
        );
    }

    #[test]
    fn acct_checks_capability_before_honoring_the_null_disable_path() {
        assert_eq!(acct_result(0, 0, |_| panic!("NULL path is not scanned")), ERRNO_EPERM);
        assert_eq!(
            acct_result(1u64 << CAP_SYS_PACCT, 0, |_| panic!("NULL path is not scanned")),
            0
        );
        assert_eq!(
            acct_result(1u64 << CAP_SYS_PACCT, 0x1000, |_| ERRNO_ENOENT),
            ERRNO_ENOENT
        );
    }

    #[test]
    fn vhangup_requires_sys_tty_config_before_hanging_up() {
        let mut calls = 0;
        assert_eq!(vhangup_result(0, || calls += 1), ERRNO_EPERM);
        assert_eq!(calls, 0);
        assert_eq!(vhangup_result(1u64 << CAP_SYS_TTY_CONFIG, || calls += 1), 0);
        assert_eq!(calls, 1);
    }

    #[test]
    fn syslog_preserves_action_privilege_buffer_and_length_precedence() {
        assert_eq!(syslog_result(11, 1, 1, u64::MAX, |_, _| true), ERRNO_EINVAL);
        assert_eq!(syslog_result(10, 0, 0, 0, |_, _| false), SYSLOG_BUFFER_SIZE);
        assert_eq!(syslog_result(3, 1, 0, 0, |_, _| false), 0);
        assert_eq!(syslog_result(2, 1, 0, 0, |_, _| true), ERRNO_EPERM);
        assert_eq!(
            syslog_result(2, 0, 1, 1u64 << CAP_SYSLOG, |_, _| true),
            ERRNO_EINVAL
        );
        assert_eq!(
            syslog_result(2, 1, u64::MAX, 1u64 << CAP_SYSLOG, |_, _| true),
            ERRNO_EINVAL
        );
        assert_eq!(
            syslog_result(2, 1, 0, 1u64 << CAP_SYSLOG, |_, _| false),
            0
        );
        assert_eq!(
            syslog_result(4, 1, 8, 1u64 << CAP_SYSLOG, |_, _| false),
            ERRNO_EFAULT
        );
        assert_eq!(
            syslog_result(4, 1, 8, 1u64 << CAP_SYSLOG, |address, length| {
                address == 1 && length == 8
            }),
            0
        );
    }
}

