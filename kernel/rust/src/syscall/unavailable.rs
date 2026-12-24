//! Linux calls for facilities this kernel does not provide yet.
//!
//! Each call still checks privileges, flags, user memory and descriptors in
//! the order Linux does, so programs see the usual errno before the one that
//! reports the missing facility.

use super::{
    credentials::current_effective_capabilities, fd_table::kernel_user_fd_state_impl, nr,
    plan_query::{kernel_user_range_readable, kernel_user_range_writable},
    system_admin::scan_user_path, IrqFrame,
};

#[cfg(target_os = "none")]
use crate::driver::kernel::Source;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const E2BIG: i64 = -7;
const ENOEXEC: i64 = -8;
const EBADF: i64 = -9;
#[cfg(not(target_os = "none"))]
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EXDEV: i64 = -18;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const ENOSYS: i64 = -38;
const ENOTSOCK: i64 = -88;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const ESTALE: i64 = -116;

const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_SYS_MODULE: u32 = 16;
const CAP_SYS_PTRACE: u32 = 19;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_BOOT: u32 = 22;
const CAP_BPF: u32 = 39;

const INIT_PID: u32 = 1;
const PAGE_SIZE: u64 = 4096;
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;
#[cfg(target_os = "none")]
const MODULE_INIT_COMPRESSED_FILE: u32 = 4;
const IPC_CREAT: u32 = 0x200;
const O_CREAT: u64 = 0x40;

/// Load a driver from an open file. Linux would tell it the parameters; the only one
/// there is has none.
#[cfg(target_os = "none")]
fn load_driver(fd: u64, flags: u32) -> Result<i64, i64> {
    let (node, file) = super::read_ext4::mappable(fd).map_err(|_| EINVAL)?;
    require(file.readable, EBADF)?;
    require(flags & MODULE_INIT_COMPRESSED_FILE == 0, EOPNOTSUPP)?;
    crate::driver::kernel::load(Source::File(node), file.size).map(|()| 0)
}

/// Load a driver whose file the program has read. Its memory was checked.
#[cfg(target_os = "none")]
fn load_driver_from_memory(address: u64, size: u64) -> Result<i64, i64> {
    require(size >= 64, ENOEXEC)?;
    crate::driver::kernel::load(Source::Memory(address), size).map(|()| 0)
}

#[cfg(not(target_os = "none"))]
fn load_driver_from_memory(_address: u64, _size: u64) -> Result<i64, i64> {
    Err(ENOEXEC)
}

#[cfg(not(target_os = "none"))]
fn load_driver(_fd: u64, _flags: u32) -> Result<i64, i64> {
    Err(EINVAL)
}

/// Continue only when `condition` holds.
fn require(condition: bool, error: i64) -> Result<(), i64> {
    if condition { Ok(()) } else { Err(error) }
}

fn capability(number: u32) -> Result<(), i64> {
    require(current_effective_capabilities() & (1 << number) != 0, EPERM)
}

fn readable(address: u64, length: u64) -> Result<(), i64> {
    require(kernel_user_range_readable(address, length) != 0, EFAULT)
}

fn writable(address: u64, length: u64) -> Result<(), i64> {
    require(kernel_user_range_writable(address, length) != 0, EFAULT)
}

/// The type bits of an open descriptor, without its close-on-exec bit.
fn open_fd(fd: u64) -> Result<u32, i64> {
    match kernel_user_fd_state_impl(fd) {
        0 => Err(EBADF),
        state => Ok(state & FD_TYPE_MASK),
    }
}

/// Read a word of a user record whose complete range was already checked.
///
/// # Safety
/// The current process must have a readable mapping for all four bytes.
unsafe fn user_u32(address: u64) -> u32 {
    // SAFETY: guaranteed by the caller; user records may be unaligned.
    unsafe { (address as *const u32).read_unaligned() }
}

/// mknod(path, mode, dev): the file type is checked before the path.
fn mknod(mode: u32, path: u64) -> Result<i64, i64> {
    match mode & 0o170000 {
        0 | 0o010000 | 0o020000 | 0o060000 | 0o100000 | 0o140000 => Err(scan_user_path(path)),
        0o040000 => Err(EPERM),
        _ => Err(EINVAL),
    }
}

/// kcmp(pid1, pid2, type, fd1, fd2) for the calling process. Only descriptors
/// can differ; unequal ones get a fixed order.
fn kcmp(pid1: u32, pid2: u32, kind: u32, fd1: u64, fd2: u64) -> Result<i64, i64> {
    let caller = |pid| super::task_identity::caller_as_one(u64::from(pid)) as u32;
    let own = |pid| pid == 0 || pid == INIT_PID;
    let (pid1, pid2) = (caller(pid1), caller(pid2));
    require(own(pid1) && own(pid2), ESRCH)?;
    match kind {
        0 => {
            let (first, second) = (open_fd(fd1)?, open_fd(fd2)?);
            Ok(match first.cmp(&second) {
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Less => 1,
                core::cmp::Ordering::Greater => 2,
            })
        }
        1..=6 => Ok(0),
        _ => Err(EINVAL), // KCMP_EPOLL_TFD is not supported.
    }
}

/// mseal(start, len, flags): the image is never remapped, so sealing a fully
/// mapped range changes nothing.
fn mseal(start: u64, length: u64, flags: u64) -> Result<i64, i64> {
    require(flags == 0 && start % PAGE_SIZE == 0, EINVAL)?;
    let length = length.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
    if length == 0 {
        return Ok(0);
    }
    start.checked_add(length).ok_or(EINVAL)?;
    require(kernel_user_range_readable(start, length) != 0, ENOMEM)?;
    Ok(0)
}

/// futex_requeue(waiters, flags, nr_wake, nr_requeue): both futex_waitv
/// entries are checked, but nobody is woken or moved yet.
fn futex_requeue(waiters: u64, flags: u32) -> Result<i64, i64> {
    require(flags == 0, EINVAL)?;
    readable(waiters, 48)?;
    for entry in [waiters, waiters + 24] {
        // SAFETY: both complete 24-byte entries were checked above.
        let (address, flags, reserved) = unsafe {
            (user_u32(entry + 8), user_u32(entry + 16), user_u32(entry + 20))
        };
        require(futex2_u32(u64::from(flags)) && reserved == 0 && address % 4 == 0, EINVAL)?;
    }
    Ok(0)
}

#[cfg(target_os = "none")]
use super::futex::futex2_wake;
/// Outside the kernel nobody waits.
#[cfg(not(target_os = "none"))]
fn futex2_wake(_address: u64, _mask: u32, _count: u32) -> Result<i64, i64> {
    Ok(0)
}

/// FUTEX2_SIZE_U32, optionally with FUTEX2_PRIVATE.
fn futex2_u32(flags: u64) -> bool {
    flags & !128 == 2
}

/// statmount and listmount: nothing has a mount id.
fn mount_request(request: u64) -> Result<i64, i64> {
    readable(request, 24)?;
    // SAFETY: the 24-byte mnt_id_req was checked above; its size comes first.
    let size = unsafe { user_u32(request) };
    require(size >= 24, EINVAL)?;
    Err(ENOENT)
}

fn cachestat(fd: u64, range: u64, output: u64, flags: u32) -> Result<i64, i64> {
    readable(range, 16)?;
    require(flags == 0, EINVAL)?;
    open_fd(fd)?;
    writable(output, 40)?;
    // SAFETY: the complete 40-byte cachestat record is writable. Nothing is
    // cached, so all five counters are zero.
    unsafe { (output as *mut [u8; 40]).write_volatile([0; 40]) };
    Ok(0)
}

/// With no security modules both LSM queries report a zero size and count.
fn lsm_zero_size(size: u64) -> Result<i64, i64> {
    writable(size, 4)?;
    // SAFETY: the complete size word is writable.
    unsafe { (size as *mut u32).write_unaligned(0) };
    Ok(0)
}

fn quotactl(command: u32, device: u64) -> Result<i64, i64> {
    const Q_SYNC: u32 = 0x800001;
    require(command & 0xff < 3, EINVAL)?;
    if command >> 8 == Q_SYNC && device == 0 {
        return Ok(0);
    }
    Err(scan_user_path(device))
}

/// socket and socketpair: the type is checked, then the family.
fn socket(frame: &IrqFrame) -> Result<i64, i64> {
    const AF_UNIX: u32 = 1;
    let kind = frame.rsi as u32;
    require(kind & !(O_CLOEXEC | O_NONBLOCK | 0xf) == 0, EINVAL)?;
    require(matches!(kind & 0xf, 1 | 2 | 3 | 5 | 6), EINVAL)?;
    const AF_INET: u32 = 2;
    const AF_NETLINK: u32 = 16;
    let protocol = frame.rdx as u32;
    match frame.rdi as u32 {
        AF_UNIX => {}
        AF_NETLINK if frame.rax == nr::SOCKET => return super::sockets::create_netlink(kind, protocol),
        AF_INET if frame.rax == nr::SOCKET => return super::sockets::create_internet(kind, protocol),
        AF_NETLINK | AF_INET => return Err(EOPNOTSUPP),
        _ => return Err(EAFNOSUPPORT),
    }
    if frame.rax == nr::SOCKET {
        super::sockets::create(kind, protocol)
    } else {
        super::sockets::create_pair(kind, protocol, frame.r10)
    }
}

/// No System V object exists, and there is no storage to create one.
fn ipc_get(key: u32, flags: u32) -> Result<i64, i64> {
    require(key != 0 && flags & IPC_CREAT == 0, ENOSPC)?;
    Err(ENOENT)
}

fn io_uring_setup(entries: u32, params: u64) -> Result<i64, i64> {
    const SETUP_CLAMP: u32 = 0x10;
    require(entries != 0, EINVAL)?;
    if entries > 32768 {
        readable(params, 120)?;
        // SAFETY: the complete 120-byte io_uring_params was checked above.
        let flags = unsafe { user_u32(params + 8) };
        require(flags & SETUP_CLAMP != 0, EINVAL)?;
    }
    writable(params, 120)?;
    Err(ENOSYS)
}

/// Create a process or a thread. Tests outside the kernel reach the task limit.
fn new_process(_frame: &IrqFrame) -> Result<i64, i64> {
    #[cfg(target_os = "none")]
    return Ok(crate::process::kernel::create(_frame));
    #[cfg(not(target_os = "none"))]
    Err(EAGAIN)
}

/// clone rejects the same flag combinations as Linux.
fn clone_flags(flags: u32) -> Result<(), i64> {
    const VM: u32 = 0x100;
    const FS: u32 = 0x200;
    const SIGHAND: u32 = 0x800;
    const THREAD: u32 = 0x10000;
    const NEWNS_OR_NEWUSER: u32 = 0x1002_0000;
    const NEWUSER_OR_NEWPID: u32 = 0x3000_0000;
    let has = |bits| flags & bits != 0;
    require(!has(THREAD) || has(SIGHAND) && !has(NEWUSER_OR_NEWPID), EINVAL)?;
    require(!has(SIGHAND) || has(VM), EINVAL)?;
    require(!has(FS) || !has(NEWNS_OR_NEWUSER), EINVAL)
}

/// Consoles, pipes and eventfds carry no extended attributes.
fn fd_xattr(fd: u64, list: bool) -> Result<i64, i64> {
    open_fd(fd)?;
    if list { Ok(0) } else { Err(EOPNOTSUPP) }
}

/// The same for a file with a name. The disk has none either.
fn path_xattr(path: u64, dirfd: i32, follow: bool, list: bool) -> Result<i64, i64> {
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    match super::access::access_common(path, dirfd, 0, if follow { 0 } else { AT_SYMLINK_NOFOLLOW }) {
        0 if list => Ok(0),
        0 => Err(EOPNOTSUPP),
        error => Err(error),
    }
}

fn xattrat(frame: &IrqFrame) -> Result<i64, i64> {
    const AT_EMPTY_PATH: u32 = 0x1000;
    const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
    let (path, flags) = (frame.rsi, frame.rdx as u32);
    require(flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) == 0, EINVAL)?;
    if flags & AT_EMPTY_PATH != 0 {
        readable(path, 1)?;
        // SAFETY: this path byte was checked above.
        if unsafe { (path as *const u8).read_volatile() } == 0 {
            return fd_xattr(frame.rdi, frame.rax == nr::LISTXATTRAT);
        }
    }
    path_xattr(path, frame.rdi as i32, flags & AT_SYMLINK_NOFOLLOW == 0, frame.rax == nr::LISTXATTRAT)
}

/// Return the call's result, or `None` when this module does not own it.
pub(super) fn read_from_frame(frame: &IrqFrame) -> Option<i64> {
    let result = answer(frame)?;
    Some(result.unwrap_or_else(|error| error))
}

fn answer(frame: &IrqFrame) -> Option<Result<i64, i64>> {
    let (a, b, c, d, e) = (frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8);
    Some(match frame.rax {
        nr::MKNOD => mknod(b as u32, a),
        nr::MKNODAT => mknod(c as u32, b),

        nr::INIT_MODULE => capability(CAP_SYS_MODULE)
            .and_then(|()| if b < 64 { Ok(()) } else { readable(a, b) })
            .and_then(|()| load_driver_from_memory(a, b)),
        nr::FINIT_MODULE => capability(CAP_SYS_MODULE)
            .and_then(|()| require(c as u32 & !7 == 0, EINVAL))
            .and_then(|()| open_fd(a))
            .and_then(|_| load_driver(a, c as u32)),
        nr::DELETE_MODULE => capability(CAP_SYS_MODULE)
            .and_then(|()| readable(a, 1))
            .and(Err(ENOENT)),

        nr::MSEAL => mseal(a, b, c),
        nr::QUOTACTL => quotactl(a as u32, b),
        nr::SYSFS => match a as u32 {
            3 => Ok(0), // No filesystem types are registered.
            1 => readable(b, 1).and(Err(EINVAL)),
            _ => Err(EINVAL),
        },
        nr::MOUNT_SETATTR => require(c as u32 & !0x9900 == 0 && e >= 32, EINVAL)
            .and_then(|()| require(e <= PAGE_SIZE, E2BIG))
            .and_then(|()| readable(d, e))
            .and_then(|()| {
                if super::view::is_private() {
                    super::view::set_attributes(a as i32, b, c as u32, d, e).map(|()| 0)
                } else {
                    Err(scan_user_path(b))
                }
            }),
        nr::STATMOUNT => require(d == 0, EINVAL).and_then(|()| mount_request(a)),
        nr::LISTMOUNT => require(d & !1 == 0, EINVAL).and_then(|()| mount_request(a)),

        nr::FUTEX_WAKE => {
            require(futex2_u32(d) && a % 4 == 0 && b as u32 != 0, EINVAL)
                .and_then(|()| futex2_wake(a, b as u32, c as u32))
        }
        nr::FUTEX_REQUEUE => futex_requeue(a, b as u32),

        // No descriptor is a pidfd.
        nr::PROCESS_MADVISE => require(e as u32 == 0 && c <= 1024, EINVAL)
            .and_then(|()| if c == 0 { Ok(()) } else { readable(b, c * 16) })
            .and(Err(EBADF)),
        nr::CACHESTAT => cachestat(a, b, c, d as u32),
        // Without a copy offload, callers fall back to read and write.
        nr::COPY_FILE_RANGE => require(frame.r9 as u32 == 0, EINVAL)
            .and_then(|()| open_fd(a))
            .and_then(|_| open_fd(c))
            .and(Err(EXDEV)),
        // No performance event source is exposed.
        nr::PERF_EVENT_OPEN => require(e & !0xf == 0, EINVAL)
            .and_then(|()| readable(a, 8))
            .and(Err(ENOENT)),

        nr::KEXEC_LOAD => capability(CAP_SYS_BOOT)
            .and_then(|()| require(b <= 16, EINVAL))
            .and(Err(EOPNOTSUPP)),
        nr::KEXEC_FILE_LOAD => capability(CAP_SYS_BOOT)
            .and_then(|()| require(e & !0x1f == 0, EINVAL))
            .and_then(|()| open_fd(a))
            .and(Err(EOPNOTSUPP)),
        // Handling kernel faults (no UFFD_USER_MODE_ONLY) is privileged.
        nr::USERFAULTFD => require(a & !u64::from(O_CLOEXEC | O_NONBLOCK | 1) == 0, EINVAL)
            .and_then(|()| if a & 1 != 0 { Ok(()) } else { capability(CAP_SYS_PTRACE) })
            .and(Err(ENOSYS)),

        // Neither Landlock nor user shadow stacks are enabled. Linux says so
        // before it looks at any argument.
        nr::LANDLOCK_CREATE_RULESET | nr::LANDLOCK_ADD_RULE | nr::LANDLOCK_RESTRICT_SELF
        | nr::MAP_SHADOW_STACK => Err(EOPNOTSUPP),
        nr::LSM_GET_SELF_ATTR => {
            require(d as u32 & !1 == 0, EINVAL).and_then(|()| lsm_zero_size(c))
        }
        nr::LSM_LIST_MODULES => require(c as u32 == 0, EINVAL).and_then(|()| lsm_zero_size(b)),

        nr::NAME_TO_HANDLE_AT => {
            require(e as u32 & !0x1400 == 0, EINVAL).and_then(|()| Err(scan_user_path(b)))
        }
        nr::OPEN_BY_HANDLE_AT => capability(CAP_DAC_READ_SEARCH)
            .and_then(|()| open_fd(a))
            .and_then(|_| readable(b, 8))
            .and(Err(ESTALE)),
        nr::USELIB | nr::MQ_UNLINK => Err(scan_user_path(a)),
        // No block device is mounted; no shared file mapping can exist.
        nr::USTAT | nr::REMAP_FILE_PAGES => Err(EINVAL),
        nr::KCMP => kcmp(a as u32, b as u32, c as u32, d, e),

        nr::SOCKET | nr::SOCKETPAIR => socket(frame),
        // Programs then receive the messages one by one.
        nr::RECVMMSG => {
            open_fd(a).and(Err(if super::sockets::is_socket(a) { ENOSYS } else { ENOTSOCK }))
        }

        nr::MQ_OPEN => {
            require(b & O_CREAT == 0, ENOSPC).and_then(|()| Err(scan_user_path(a)))
        }
        nr::MQ_TIMEDSEND | nr::MQ_TIMEDRECEIVE | nr::MQ_NOTIFY | nr::MQ_GETSETATTR => Err(EBADF),
        nr::SHMGET => ipc_get(a as u32, c as u32),
        nr::SEMGET => {
            require(b as u32 <= 32000, EINVAL).and_then(|()| ipc_get(a as u32, c as u32))
        }
        nr::MSGGET => ipc_get(a as u32, b as u32),
        nr::SHMAT | nr::SHMCTL | nr::SHMDT | nr::SEMOP | nr::SEMCTL | nr::SEMTIMEDOP
        | nr::MSGSND | nr::MSGRCV | nr::MSGCTL => Err(EINVAL),

        nr::ADD_KEY => require(d <= 0xf_ffff, E2BIG)
            .and_then(|()| if d == 0 { Ok(()) } else { readable(c, d) })
            .and_then(|()| readable(a, 1))
            .and(Err(ENOSYS)),
        nr::REQUEST_KEY => readable(a, 1).and(Err(ENOSYS)),
        nr::KEYCTL => require(a as u32 <= 32, EOPNOTSUPP).and(Err(ENOSYS)),

        nr::IO_URING_SETUP => io_uring_setup(a as u32, b),
        nr::IO_URING_ENTER | nr::IO_URING_REGISTER => open_fd(a).and(Err(EOPNOTSUPP)),
        nr::BPF => capability(CAP_BPF)
            .or_else(|_| capability(CAP_SYS_ADMIN))
            .and_then(|()| require(u64::from(c as u32) <= PAGE_SIZE, E2BIG))
            .and_then(|()| readable(b, u64::from(c as u32)))
            .and(Err(ENOSYS)),

        nr::SETXATTRAT | nr::GETXATTRAT | nr::LISTXATTRAT | nr::REMOVEXATTRAT => xattrat(frame),
        nr::SETXATTR | nr::LSETXATTR | nr::GETXATTR | nr::LGETXATTR | nr::LISTXATTR
        | nr::LLISTXATTR | nr::REMOVEXATTR | nr::LREMOVEXATTR => {
            const AT_FDCWD: i32 = -100;
            let follow = !matches!(frame.rax, nr::LSETXATTR | nr::LGETXATTR | nr::LLISTXATTR | nr::LREMOVEXATTR);
            path_xattr(a, AT_FDCWD, follow, matches!(frame.rax, nr::LISTXATTR | nr::LLISTXATTR))
        }
        nr::FSETXATTR | nr::FGETXATTR | nr::FLISTXATTR | nr::FREMOVEXATTR => {
            fd_xattr(a, frame.rax == nr::FLISTXATTR)
        }

        nr::FORK | nr::VFORK => new_process(frame),
        nr::CLONE => clone_flags(a as u32).and_then(|()| new_process(frame)),
        nr::CLONE3 => require(b >= 64, EINVAL)
            .and_then(|()| require(b <= PAGE_SIZE, E2BIG))
            .and_then(|()| readable(a, b))
            .and(Err(ENOSYS)),

        nr::FANOTIFY_INIT => capability(CAP_SYS_ADMIN)
            .and_then(|()| require(a as u32 & !0x3fff == 0, EINVAL))
            .and(Err(ENOSYS)),
        // No open descriptor is a fanotify instance.
        nr::FANOTIFY_MARK => open_fd(a).and(Err(EINVAL)),
        _ => return None,
    })
}
