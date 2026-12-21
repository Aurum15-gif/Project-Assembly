//! Linux clone(2), fork(2), vfork(2) and clone3(2) validation.

#[cfg(not(test))]
use super::plan_query::kernel_user_range_readable;

const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_E2BIG: i64 = -7;
const ERRNO_ENOSYS: i64 = -38;

const CLONE_VM: u32 = 0x0000_0100;
const CLONE_FS: u32 = 0x0000_0200;
const CLONE_SIGHAND: u32 = 0x0000_0800;
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;

const CLONE3_ARGS_SIZE_VER0: u64 = 64;
const PAGE_SIZE: u64 = 4096;

/// Preserve the Linux flag-dependency checks before the current task-limit result.
fn clone_result(flags: u32) -> i64 {
    if flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0 {
        return ERRNO_EINVAL;
    }
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return ERRNO_EINVAL;
    }
    if flags & CLONE_FS != 0 && flags & (CLONE_NEWNS | CLONE_NEWUSER) != 0 {
        return ERRNO_EINVAL;
    }
    ERRNO_EAGAIN
}

/// clone3 validates the versioned structure extent and readability before
/// reporting that task creation is not implemented in the single-task kernel.
fn clone3_result<R>(args: u64, size: u64, readable: R) -> i64
where
    R: FnOnce(u64, u64) -> bool,
{
    if size < CLONE3_ARGS_SIZE_VER0 {
        return ERRNO_EINVAL;
    }
    if size > PAGE_SIZE {
        return ERRNO_E2BIG;
    }
    if !readable(args, size) {
        return ERRNO_EFAULT;
    }
    ERRNO_ENOSYS
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_clone(flags: u64) -> i64 {
    clone_result(flags as u32)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fork() -> i64 {
    ERRNO_EAGAIN
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_vfork() -> i64 {
    ERRNO_EAGAIN
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_clone3(args: u64, size: u64) -> i64 {
    clone3_result(args, size, |address, length| {
        kernel_user_range_readable(address, length) != 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_checks_thread_sighand_vm_and_fs_namespace_dependencies() {
        assert_eq!(clone_result(0), ERRNO_EAGAIN);
        assert_eq!(clone_result(CLONE_THREAD), ERRNO_EINVAL);
        assert_eq!(clone_result(CLONE_SIGHAND), ERRNO_EINVAL);
        assert_eq!(clone_result(CLONE_THREAD | CLONE_SIGHAND), ERRNO_EINVAL);
        assert_eq!(
            clone_result(CLONE_THREAD | CLONE_SIGHAND | CLONE_VM),
            ERRNO_EAGAIN
        );
        assert_eq!(clone_result(CLONE_FS | CLONE_NEWNS), ERRNO_EINVAL);
        assert_eq!(clone_result(CLONE_FS | CLONE_NEWUSER), ERRNO_EINVAL);
        assert_eq!(clone_result(CLONE_FS | CLONE_VM), ERRNO_EAGAIN);
    }

    #[test]
    fn clone3_checks_size_bounds_before_touching_the_user_structure() {
        let mut probes = 0;
        assert_eq!(
            clone3_result(0, CLONE3_ARGS_SIZE_VER0 - 1, |_, _| {
                probes += 1;
                true
            }),
            ERRNO_EINVAL
        );
        assert_eq!(
            clone3_result(0, PAGE_SIZE + 1, |_, _| {
                probes += 1;
                true
            }),
            ERRNO_E2BIG
        );
        assert_eq!(probes, 0);
    }

    #[test]
    fn clone3_checks_the_complete_structure_range_then_reports_no_loader() {
        assert_eq!(
            clone3_result(0x1000, CLONE3_ARGS_SIZE_VER0, |address, size| {
                address == 0x1000 && size == CLONE3_ARGS_SIZE_VER0
            }),
            ERRNO_ENOSYS
        );
        assert_eq!(
            clone3_result(0x2000, PAGE_SIZE, |_, _| false),
            ERRNO_EFAULT
        );
        assert_eq!(
            clone3_result(0x3000, PAGE_SIZE, |address, size| {
                address == 0x3000 && size == PAGE_SIZE
            }),
            ERRNO_ENOSYS
        );
    }

    #[test]
    fn fork_and_vfork_share_the_single_task_limit_result() {
        assert_eq!(kernel_user_fork(), ERRNO_EAGAIN);
        assert_eq!(kernel_user_vfork(), ERRNO_EAGAIN);
    }
}

