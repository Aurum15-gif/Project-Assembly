//! Linux x86-64 syscall routing on the validated, normalized interrupt frame.

use super::{
    system_admin,
    fd_close, clock_entry, fd_cloexec, fd_dup, fd_table, flock, futex, getcpu, wait, getrusage, itimer, memory_control as memory, nr, personality, robust_list, rseq,
    sched_priority_range, sched_rr_interval,
    set_tid_address, task_identity as task, credentials, fadvise, getrandom, groups, reboot, rlimit, sleep, sysinfo, umask, user_ids, utsname, IrqFrame,
};

pub(super) const COMPLETED: u32 = 1;
pub(crate) const EXIT: u32 = 2;
const ENOSYS: i64 = -38;

/// A completed syscall updates RAX. An exit supplies the status in RDI.
#[no_mangle]
pub extern "sysv64" fn kernel_user_dispatch(frame: &mut IrqFrame) -> u32 {
    if !task::has_other_numbers() {
        return dispatch(frame);
    }
    let call = frame.rax;
    let old = task::replace_numbers(frame, task::known);
    let result = dispatch(frame);
    if result == COMPLETED {
        if let Some(old) = old {
            [frame.rdi, frame.rsi] = old;
        }
        if task::returns_number(call) && (frame.rax as i64) > 0 {
            frame.rax = task::shown(frame.rax as u32).into();
        }
    }
    result
}

fn dispatch(frame: &mut IrqFrame) -> u32 {
    let (a, b, c) = (frame.rdi, frame.rsi, frame.rdx);
    const EBADF: i64 = -9;
    super::view::forget_path();
    let result = match frame.rax {
        _ if super::open::needs_open_file(frame) => EBADF,
        _ if let Some(error) = super::named_pipes::refusal(frame) => error,
        nr::READ | nr::WRITE | nr::READV | nr::WRITEV if super::sockets::is_socket(a) => {
            return super::sockets::read_or_write(frame);
        }
        nr::READ | nr::WRITE | nr::READV | nr::WRITEV | nr::PREAD64 | nr::PWRITE64 | nr::PREADV | nr::PWRITEV
        | nr::PREADV2 | nr::PWRITEV2 | nr::FSYNC | nr::FDATASYNC
            if let Some(result) = super::disk_device::call(frame) => result,
        nr::SENDTO | nr::SENDMSG => return super::sockets::send_call(frame),
        nr::SENDFILE | nr::COPY_FILE_RANGE => return super::send_file::call(frame),
        nr::SPLICE | nr::TEE => return super::splice::call(frame),
        nr::SENDMMSG => return super::sockets::send_many(frame),
        nr::CONNECT | nr::ACCEPT | nr::ACCEPT4 | nr::RECVFROM | nr::RECVMSG | nr::SHUTDOWN
        | nr::BIND | nr::LISTEN | nr::GETSOCKNAME | nr::GETPEERNAME | nr::SETSOCKOPT
        | nr::GETSOCKOPT => super::sockets::call(frame).unwrap_or_else(|error| error),
        nr::CHROOT => super::places::chroot(a),
        nr::PIVOT_ROOT => system_admin::kernel_user_pivot_root(a, b),
        nr::MOUNT => super::view::mount_call(a, b, c, frame.r10, frame.r8),
        nr::UMOUNT2 => system_admin::kernel_user_umount2(a, b),
        nr::SWAPON => system_admin::kernel_user_swapon(a),
        nr::SWAPOFF => system_admin::kernel_user_swapoff(a),
        nr::ACCT => system_admin::kernel_user_acct(a),
        nr::VHANGUP => system_admin::kernel_user_vhangup(),
        nr::SYSLOG => system_admin::kernel_user_syslog(a, b, c),
        nr::SETHOSTNAME | nr::SETDOMAINNAME => utsname::set_utsname_dispatch(frame),
        nr::REBOOT => reboot::read_from_frame(frame),
        nr::PRLIMIT64 => {
            rlimit::read_from_frame(&IrqFrame { rdi: task::caller_as_one(a), ..*frame })
        }
        nr::GETRLIMIT | nr::SETRLIMIT => rlimit::read_from_frame(frame),
        nr::IOCTL => super::terminal::ioctl(frame),
        nr::CAPGET | nr::CAPSET => super::capabilities::read_from_frame(frame),
        nr::SETUID | nr::SETGID | nr::SETREUID | nr::SETREGID
        | nr::SETRESUID | nr::SETRESGID | nr::SETFSUID | nr::SETFSGID => {
            credentials::read_from_frame(frame)
        }
        nr::SYSINFO => sysinfo::read_from_frame(frame),
        nr::GETGROUPS => groups::read_from_frame(frame),
        nr::SETGROUPS => groups::set_from_frame(frame),
        nr::FLOCK => flock::kernel_user_flock(a, b),
        nr::GETUID | nr::GETGID | nr::GETEUID | nr::GETEGID
        | nr::GETRESUID | nr::GETRESGID => user_ids::read_from_frame(frame),
        nr::GETTIMEOFDAY | nr::TIMES | nr::TIME | nr::CLOCK_GETTIME | nr::CLOCK_GETRES
        | nr::SETTIMEOFDAY | nr::CLOCK_SETTIME | nr::ADJTIMEX | nr::CLOCK_ADJTIME => {
            clock_entry::kernel_user_clock_dispatch(frame)
        }
        nr::UTIME => super::utime::kernel_user_utime(a, b),
        nr::UTIMES => super::utime::kernel_user_utimes(a, b),
        nr::FUTIMESAT => super::utime::kernel_user_futimesat(a, b, c),
        nr::UTIMENSAT => super::utime::kernel_user_utimensat(a, b, c, frame.r10),
        nr::NANOSLEEP => {
            let (_, tsc_hz, _) = clock_entry::clock_snapshot();
            // SAFETY: the sleep helper validates the complete user timespec.
            unsafe { sleep::kernel_user_nanosleep(a, tsc_hz) }
        }
        nr::CLOCK_NANOSLEEP => {
            let (tsc_base, tsc_hz, boot_epoch) = clock_entry::clock_snapshot();
            // SAFETY: the sleep helper validates the complete user timespec.
            unsafe {
                sleep::kernel_user_clock_nanosleep(a, b, c, tsc_base, tsc_hz, boot_epoch)
            }
        }
        nr::TRUNCATE => super::truncate::kernel_user_truncate(a, b),
        nr::FTRUNCATE => super::truncate::kernel_user_ftruncate(a, b),
        nr::FADVISE64 => fadvise::kernel_user_fadvise64(a, b as i64, c as i64, frame.r10),
        nr::READAHEAD => fadvise::kernel_user_readahead(a, b as i64, c as i64),
        nr::GETRANDOM => getrandom::kernel_user_getrandom(a, b, c),
        nr::ACCESS => super::access::kernel_user_access(a, b),
        nr::FACCESSAT => super::access::kernel_user_faccessat(a, b, c),
        nr::FACCESSAT2 => super::access::kernel_user_faccessat2(a, b, c, frame.r10),
        nr::UMASK => umask::kernel_user_umask(a),
        nr::GETCWD => super::getcwd::kernel_user_getcwd(a, b),
        nr::CHDIR => super::places::chdir(a),
        nr::FCHDIR => super::places::fchdir(a),
        nr::UNAME => utsname::kernel_user_uname(a),
        #[cfg(target_os = "none")]
        nr::PTRACE => super::ptrace::ptrace(a, b, c, frame.r10),
        nr::WAIT4 => wait::wait4(a, b, c, frame.r10),
        nr::BRK => super::brk::kernel_user_brk_syscall(a),
        nr::WAITID => wait::waitid(a, b, c, frame.r10, frame.r8),
        nr::WRITE => return super::write::kernel_user_write(frame),
        nr::WRITEV => return super::writev::kernel_user_writev(frame),
        nr::PREADV | nr::PWRITEV | nr::PREADV2 | nr::PWRITEV2 => {
            return super::positional_io::kernel_user_positional_vector(frame);
        }
        nr::PWRITE64 => super::write::kernel_user_pwrite64(a, b, c, frame.r10),
        nr::PREAD64 => super::read_ext4::kernel_user_pread64(frame),
        nr::GETDENTS64 => super::getdents64::kernel_user_getdents64(frame),
        nr::STAT | nr::LSTAT | nr::FSTAT | nr::NEWFSTATAT | nr::STATX => {
            super::stat::read_from_frame(frame)
        }
        #[cfg(target_os = "none")]
        nr::STATFS => super::statfs::of_path(a, b),
        #[cfg(target_os = "none")]
        nr::FSTATFS => super::statfs::of_descriptor(a as u32, b),
        nr::CHMOD | nr::FCHMOD | nr::FCHMODAT | nr::FCHMODAT2
        | nr::CHOWN | nr::FCHOWN | nr::LCHOWN | nr::FCHOWNAT => {
            super::attributes::read_from_frame(frame)
        }
        nr::READ => super::read::kernel_user_read(frame),
        nr::READV => super::readv::kernel_user_readv(a, b, c),
        nr::CLOSE => fd_close::close(a),
        nr::FCNTL => match b as u32 {
            fd_cloexec::F_GETFD => fd_cloexec::kernel_user_fcntl_getfd(a),
            fd_cloexec::F_SETFD => fd_cloexec::kernel_user_fcntl_setfd(a, c),
            fd_table::F_GETFL => fd_table::get_status_flags(a),
            fd_table::F_SETFL => fd_table::set_status_flags(a, c),
            fd_dup::F_DUPFD => fd_dup::fcntl_dupfd(a, c, false),
            fd_dup::F_DUPFD_CLOEXEC => fd_dup::fcntl_dupfd(a, c, true),
            1031 => super::pipe_io::size(a, Some(c)),
            1032 => super::pipe_io::size(a, None),
            #[cfg(target_os = "none")]
            command @ (super::seals::F_ADD_SEALS | super::seals::F_GET_SEALS) => {
                super::seals::fcntl(a, command, c)
            }
            #[cfg(target_os = "none")]
            command @ (5..=7 | 36..=38) => super::locks::fcntl(a, command, c),
            // A closed descriptor is reported before an unknown command.
            _ if fd_table::kernel_user_fd_state_impl(u64::from(a as u32)) == 0 => -9,
            _ => -22,
        },
        nr::DUP => fd_dup::dup(a),
        nr::DUP2 => fd_dup::dup2(a, b),
        nr::DUP3 => fd_dup::dup3(a, b, c),
        #[cfg(target_os = "none")]
        nr::MMAP | nr::MUNMAP | nr::MPROTECT | nr::PKEY_MPROTECT | nr::MREMAP => {
            super::mapping::mapping_dispatch(frame)
        }
        nr::MLOCK | nr::MUNLOCK => memory::lock_pages(a, b, 0),
        nr::MLOCK2 => memory::lock_pages(a, b, c as u32),
        nr::MLOCKALL => memory::lock_all(a as u32),
        nr::MUNLOCKALL => 0,
        nr::MSYNC => memory::msync(a, b, c as u32),
        #[cfg(target_os = "none")]
        nr::MADVISE if c as u32 == memory::MADV_DONTNEED => super::mapping::mapping_dispatch(frame),
        nr::MADVISE => memory::advise(a),
        nr::PKEY_ALLOC => memory::pkey_alloc(a, b),
        nr::PKEY_FREE => memory::EINVAL, // No key can have been allocated.
        nr::MBIND | nr::SET_MEMPOLICY | nr::GET_MEMPOLICY | nr::SET_MEMPOLICY_HOME_NODE => {
            super::mempolicy::kernel_user_memory_policy_dispatch(frame)
        }
        nr::MIGRATE_PAGES => super::numa_pages::kernel_user_migrate_pages(frame),
        nr::MOVE_PAGES => super::numa_pages::kernel_user_move_pages_dispatch(frame),
        nr::MINCORE => super::mincore::kernel_user_mincore(a, b, c),
        nr::MEMBARRIER => super::membarrier::membarrier(a as u32, b as u32),

        nr::PROCESS_VM_READV | nr::PROCESS_VM_WRITEV => super::process_vm::kernel_user_process_vm(frame),
        nr::GETPID => task::current(task::PID_OFFSET, 0),
        nr::GETTID => task::current(task::TID_OFFSET, 0),
        nr::GETPPID => task::current(task::PPID_OFFSET, 0),
        nr::UNSHARE => super::namespace::kernel_user_unshare(a),
        nr::SETNS => super::namespace::kernel_user_setns(a, b),
        nr::GETPGRP => task::current(task::PGID_OFFSET, 0),
        nr::GETPGID => task::current(task::PGID_OFFSET, a as u32),
        nr::GETSID => task::current(task::SID_OFFSET, a as u32),
        nr::SETPGID => task::setpgid(a as u32, b as i32),
        nr::SETSID => task::setsid(),

        #[cfg(target_os = "none")]
        nr::EXECVE | nr::EXECVEAT => match super::exec::execute(frame) {
            // The frame now holds the new program's first registers.
            Ok(super::exec::Outcome::Started) => return COMPLETED,
            Ok(super::exec::Outcome::Lost) => return EXIT,
            Err(error) => error,
        },
        nr::EXIT | nr::EXIT_GROUP => return EXIT,
        nr::PIDFD_SEND_SIGNAL => match super::pidfd::send_signal(frame) {
            super::signal_state::Delivery::Return(result) => result,
            super::signal_state::Delivery::Terminate(status) => {
                frame.rdi = status;
                return EXIT;
            }
        },
        #[cfg(target_os = "none")]
        nr::ARCH_PRCTL => super::arch_prctl::current_arch_prctl(a, b),
        nr::MEMFD_CREATE => super::open::memfd_create(a, b as u32),
        nr::OPEN | nr::OPENAT | nr::CREAT => {
            // SAFETY: the dispatcher owns the live writable frame.
            unsafe { super::open::kernel_user_open_compat(frame) };
            return COMPLETED;
        }
        nr::OPENAT2 => {
            // SAFETY: the dispatcher owns the live writable frame.
            unsafe { super::open::kernel_user_openat2_compat(frame) };
            return COMPLETED;
        }
        nr::SYNC_FILE_RANGE => {
            // SAFETY: the dispatcher owns the live writable frame.
            unsafe { super::sync_file_range::kernel_user_sync_file_range_compat(frame) };
            return COMPLETED;
        }
        nr::FALLOCATE => {
            // SAFETY: the dispatcher owns the live writable frame.
            unsafe { super::fallocate::kernel_user_fallocate_compat(frame) };
            return COMPLETED;
        }
        nr::EVENTFD | nr::EVENTFD2 => {
            let flags = if frame.rax == nr::EVENTFD { 0 } else { b as u32 };
            // SAFETY: the dispatcher owns the live writable frame.
            unsafe { super::eventfd::kernel_user_eventfd_compat(frame, flags) };
            return COMPLETED;
        }
        nr::TIMERFD_CREATE => super::event_files::create_timer(a as u32, b as u32),
        nr::TIMERFD_SETTIME => super::event_files::set_timer(a, b as u32, c, frame.r10),
        nr::TIMERFD_GETTIME => super::event_files::get_timer(a, b),
        nr::SIGNALFD => super::event_files::signals(a, b, c, 0),
        nr::SIGNALFD4 => super::event_files::signals(a, b, c, frame.r10 as u32),
        nr::SHMGET | nr::SHMAT | nr::SHMCTL | nr::SHMDT => super::shared_segments::call(frame),
        nr::SEMGET | nr::SEMCTL | nr::SEMOP | nr::SEMTIMEDOP => super::semaphores::call(frame),
        nr::INOTIFY_INIT => super::inotify::create(0),
        nr::INOTIFY_INIT1 => super::inotify::create(a as u32),
        nr::INOTIFY_ADD_WATCH => {
            super::inotify::add_watch(a, b, c as u32).unwrap_or_else(|error| error)
        }
        nr::INOTIFY_RM_WATCH => super::inotify::remove_watch(a, b as i32).unwrap_or_else(|error| error),
        nr::EPOLL_CREATE => super::epoll::create_sized(a),
        nr::EPOLL_CREATE1 => super::epoll::create(a as u32),
        nr::EPOLL_CTL => super::epoll::control(a, b, c, frame.r10),
        nr::EPOLL_WAIT | nr::EPOLL_PWAIT | nr::EPOLL_PWAIT2 => super::epoll::wait(frame),
        nr::PIPE => super::pipe_io::kernel_user_pipe_create_compat(a, 0),
        nr::PIPE2 => super::pipe_io::kernel_user_pipe_create_compat(a, b as u32),
        nr::READLINK => super::readlink::kernel_user_readlink_compat(
            a, super::ext4_path::AT_FDCWD, b, c,
        ),
        nr::READLINKAT => super::readlink::kernel_user_readlink_compat(b, a as i32, c, frame.r10),
        nr::IOPL => super::io_port::kernel_user_iopl_compat(a),
        nr::IOPERM => super::io_port::kernel_user_ioperm_compat(a, b, c),
        nr::POLL => super::poll::kernel_user_poll(a, b, c as i32),
        nr::PPOLL => super::poll::ppoll(frame),
        nr::SELECT => super::poll::select(frame, 1000),
        nr::PSELECT6 => super::poll::select(frame, 1),
        nr::CLOSE_RANGE => super::close_range::kernel_user_close_range(a, b, c),
        #[cfg(target_os = "none")]
        nr::FUTEX_WAITV => futex::futex_waitv(frame),
        #[cfg(not(target_os = "none"))]
        nr::FUTEX_WAITV => {
            futex::kernel_user_futex_waitv_compat(a, b, c, frame.r10, frame.r8)
        }
        #[cfg(target_os = "none")]
        nr::FUTEX_WAIT => futex::futex2_wait(frame),
        #[cfg(not(target_os = "none"))]
        nr::FUTEX_WAIT => {
            futex::kernel_user_futex2_wait_compat(a, b, c, frame.r10, frame.r8, frame.r9)
        }
        nr::PIDFD_OPEN => super::pidfd::open(a, b),
        nr::PIDFD_GETFD => super::pidfd::get_descriptor(a, b, c),
        nr::PROCESS_MRELEASE => super::pidfd::release_memory(a, b),
        nr::KILL | nr::TKILL | nr::TGKILL | nr::RT_SIGQUEUEINFO | nr::RT_TGSIGQUEUEINFO => match super::signal_state::send(frame) {
            super::signal_state::Delivery::Return(result) => result,
            super::signal_state::Delivery::Terminate(status) => {
                frame.rdi = status;
                return EXIT;
            }
        },
        nr::RT_SIGACTION => super::signal_state::kernel_user_rt_sigaction(a, b, c, frame.r10),
        nr::RT_SIGPROCMASK => super::signal_state::kernel_user_rt_sigprocmask(a, b, c, frame.r10),
        nr::RT_SIGPENDING => super::rt_sigpending::pending(a, b),
        #[cfg(target_os = "none")]
        nr::RT_SIGSUSPEND => super::signal_state::suspend(a, b),
        #[cfg(target_os = "none")]
        nr::RT_SIGTIMEDWAIT => super::signal_state::timed_wait(a, b, c, frame.r10),
        #[cfg(target_os = "none")]
        nr::RT_SIGRETURN => {
            if crate::process::kernel::return_from_handler(frame) {
                return COMPLETED; // With the old registers, RAX included.
            }
            const SIGSEGV: u64 = 11;
            frame.rdi = 128 + SIGSEGV;
            return EXIT;
        }
        nr::SIGALTSTACK => super::sigaltstack::kernel_user_sigaltstack(a, b),

        #[cfg(target_os = "none")]
        nr::SCHED_YIELD => crate::process::kernel::give_way(),
        #[cfg(not(target_os = "none"))]
        nr::SCHED_YIELD => 0,
        #[cfg(target_os = "none")]
        nr::PAUSE => crate::process::kernel::pause(),
        nr::SCHED_SETPARAM | nr::SCHED_SETSCHEDULER => super::scheduling::set_scheduler(frame),
        nr::SCHED_GETPARAM | nr::SCHED_GETSCHEDULER => super::scheduling::get_scheduler(frame),
        nr::IOPRIO_GET | nr::IOPRIO_SET => {
            super::ioprio::read_from_frame(&IrqFrame { rsi: task::caller_as_one(b), ..*frame })
        },
        nr::GETPRIORITY | nr::SETPRIORITY => super::scheduling::priority(frame),
        nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => {
            sched_priority_range::kernel_user_sched_priority_range(frame.rax, a)
        }
        nr::SCHED_RR_GET_INTERVAL => {
            sched_rr_interval::kernel_user_sched_rr_interval(task::caller_as_one(a) as i64, b)
        }
        nr::SCHED_SETAFFINITY => super::affinity::set(a, b, c),
        nr::SCHED_GETAFFINITY => super::affinity::get(a, b, c),
        nr::GETCPU => getcpu::kernel_user_getcpu(a, b),
        nr::GETRUSAGE => getrusage::kernel_user_getrusage(a as i32, b),
        nr::GETITIMER => itimer::kernel_user_getitimer(a, b),
        nr::SETITIMER => itimer::setitimer(a, b, c),
        nr::ALARM => itimer::alarm(a as u32),
        nr::TIMER_CREATE => super::timers::create(a as i32, b, c),
        nr::TIMER_SETTIME => super::timers::set(a as u32, b as u32, c, frame.r10),
        nr::TIMER_GETTIME => super::timers::get(a as u32, b),
        nr::TIMER_GETOVERRUN => super::timers::overrun(a as u32),
        nr::TIMER_DELETE => super::timers::delete(a as u32),
        nr::PRCTL => super::prctl::prctl(frame),
        #[cfg(target_os = "none")]
        nr::SECCOMP => super::seccomp::kernel::seccomp(a as u32, b, c),
        nr::PERSONALITY => personality::kernel_user_personality(a) as i64,
        nr::LSEEK => super::lseek::kernel_user_lseek(a, b, c),
        #[cfg(target_os = "none")]
        nr::FUTEX => futex::futex(frame),
        #[cfg(not(target_os = "none"))]
        nr::FUTEX => futex::kernel_user_futex_syscall(a, b, c),
        nr::SET_TID_ADDRESS => set_tid_address::kernel_user_set_tid_address(a) as i64,
        nr::SET_ROBUST_LIST => robust_list::kernel_user_set_robust_list(a, b),
        nr::GET_ROBUST_LIST => robust_list::kernel_user_get_robust_list(
            task::caller_as_one(a) as u32, b, c,
        ),
        nr::RSEQ => rseq::kernel_user_rseq(a, b, c, frame.r10),
        nr::MKDIR | nr::MKDIRAT | nr::RMDIR | nr::UNLINK | nr::UNLINKAT | nr::RENAME
        | nr::RENAMEAT | nr::RENAMEAT2 | nr::LINK | nr::LINKAT | nr::SYMLINK | nr::SYMLINKAT
        | nr::MKNOD | nr::MKNODAT => {
            super::directory_entries::read_from_frame(frame)
        }
        nr::FSYNC | nr::FDATASYNC | nr::SYNC | nr::SYNCFS => {
            super::directory_entries::sync_from_frame(frame)
        }
        _ => super::unavailable::read_from_frame(frame).unwrap_or(ENOSYS),
    };

    frame.rax = result as u64;
    COMPLETED
}
