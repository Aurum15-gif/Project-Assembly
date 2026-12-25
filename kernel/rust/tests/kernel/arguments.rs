//! Which error a call reports first, above all where the facility it is for
//! does not exist. `CLOSED` is never open, 0 to 2 are the terminal.

use crate::machine::*;

const CLOSED: u64 = 900;

const SYS_ADMIN: u32 = 21;
const DAC_READ_SEARCH: u32 = 2;

/// A page the program may write and a page it may only read.
#[repr(align(4096))]
struct Pages([u8; 8192]);

/// The program's memory: a writable page, a read-only one, and the address
/// behind them, where nothing is.
struct Program {
    machine: Machine,
    pages: Box<Pages>,
    rw: u64,
    ro: u64,
    bad: u64,
}

impl Program {
    fn new() -> Self {
        let machine = Machine::new();
        let mut pages = Box::new(Pages([0xA5; 8192]));
        let rw = at(&mut *pages);
        let (ro, bad) = (rw + 4096, rw + 8192);
        machine.map(&[(rw, 4096, PF_R | PF_W), (ro, 4096, PF_R)]);
        Self { machine, pages, rw, ro, bad }
    }

    /// Store bytes in the writable page and return their address.
    fn put(&mut self, offset: usize, bytes: &[u8]) -> u64 {
        self.pages.0[offset..][..bytes.len()].copy_from_slice(bytes);
        self.rw + offset as u64
    }

    fn put_words(&mut self, offset: usize, words: &[u32]) -> u64 {
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        self.put(offset, &bytes)
    }
}

#[test]
fn unknown_numbers_do_not_exist() {
    let machine = Machine::new();
    for number in [u64::MAX, 1u64 << 32 | nr::GETPID, 1000] {
        assert_eq!(machine.call(number, &[1, 2, 3, 4, 5, 6]), ENOSYS);
    }
}

#[test]
fn calls_with_nothing_to_check() {
    let Program { machine, bad, .. } = &Program::new();
    for number in [nr::LANDLOCK_CREATE_RULESET, nr::LANDLOCK_ADD_RULE, nr::LANDLOCK_RESTRICT_SELF, nr::MAP_SHADOW_STACK] {
        assert_eq!(machine.call(number, &[*bad]), EOPNOTSUPP);
    }
    // There is nothing that these identifiers could name.
    for number in [
        nr::SHMAT, nr::SHMCTL, nr::SHMDT, nr::MSGSND, nr::MSGRCV, nr::MSGCTL, nr::USTAT, nr::REMAP_FILE_PAGES,
    ] {
        assert_eq!(machine.call(number, &[1, 2, 3]), EINVAL);
    }
    for number in [nr::MQ_TIMEDSEND, nr::MQ_TIMEDRECEIVE, nr::MQ_NOTIFY, nr::MQ_GETSETATTR] {
        assert_eq!(machine.call(number, &[]), EBADF);
    }
    calls! { machine; EAGAIN => FORK(); EAGAIN => VFORK(); }
}

#[test]
fn a_path_is_read_after_the_flags() {
    let mut program = Program::new();
    let name = program.put(0, b"missing\0");
    let Program { machine, rw, ro, bad, .. } = &program;
    let (rw, ro, bad) = (*rw, *ro, *bad);
    calls! { machine;
        ENOENT => USELIB(name);
        EFAULT => USELIB(bad);
        // No end within the length of a path, or before the end of the memory.
        ENAMETOOLONG => USELIB(rw + 8);
        ENAMETOOLONG => USELIB(ro);
        EFAULT => USELIB(ro + 1);
        ENOENT => MQ_UNLINK(name);
        ENOENT => MQ_OPEN(name);
        ENOSPC => MQ_OPEN(bad, 0x40);
        ENOENT => NAME_TO_HANDLE_AT(0, name, 0, 0, 0x1400);
        EINVAL => NAME_TO_HANDLE_AT(0, name, 0, 0, 1);
        EINVAL => QUOTACTL(3, name);
        ENOENT => QUOTACTL(0, name);
        0 => QUOTACTL(0x8000_0100, 0);
        EFAULT => QUOTACTL(0x8000_0200, bad);
        0 => SYSFS(3);
        EINVAL => SYSFS(2);
        EINVAL => SYSFS(1, name);
        EFAULT => SYSFS(1, bad);
        EINVAL => MOUNT_SETATTR(0, name, 1, rw, 32);
        EINVAL => MOUNT_SETATTR(0, name, 0, rw, 31);
        E2BIG => MOUNT_SETATTR(0, name, 0, bad, 4097);
        EFAULT => MOUNT_SETATTR(0, name, 0, bad, 32);
        ENOENT => MOUNT_SETATTR(0, name, 0x9900, rw, 32);
    }
}

#[test]
fn a_new_node_needs_a_known_type() {
    let mut program = Program::new();
    let name = program.put(0, b"node\0");
    let Program { machine, bad, .. } = &program;
    for kind in [0, 0o010000, 0o100000, 0o140000] {
        calls! { machine; ENOENT => MKNOD(name, kind | 0o644); ENOENT => MKNODAT(-100i64, name, kind); }
    }
    calls! { machine;
        EPERM => MKNOD(*bad, 0o040000);
        EPERM => MKNOD(name, 0o020666);
        EPERM => MKNOD(name, 0o060666);
        EINVAL => MKNODAT(0, *bad, 0o030000);
        EFAULT => MKNOD(*bad, 0o100000);
    }
}

#[test]
fn modules_and_kernels_need_a_capability_first() {
    let Program { machine, rw, bad, .. } = &Program::new();
    let (rw, bad) = (*rw, *bad);
    for number in [nr::INIT_MODULE, nr::DELETE_MODULE, nr::FINIT_MODULE, nr::KEXEC_LOAD, nr::KEXEC_FILE_LOAD] {
        assert_eq!(machine.call(number, &[bad, 99, 99, 0, 99]), EPERM);
    }
    const SYS_MODULE: u32 = 16;
    machine.allow(&[SYS_MODULE]);
    calls! { machine;
        ENOEXEC => INIT_MODULE(bad, 63);
        EFAULT => INIT_MODULE(bad, 64);
        ENOEXEC => INIT_MODULE(rw, 64);
        EINVAL => FINIT_MODULE(CLOSED, 0, 8);
        EBADF => FINIT_MODULE(CLOSED);
        EINVAL => FINIT_MODULE(1, 0, 7);
        EFAULT => DELETE_MODULE(bad);
        ENOENT => DELETE_MODULE(rw);
    }
    const SYS_BOOT: u32 = 22;
    machine.allow(&[SYS_BOOT]);
    calls! { machine;
        EINVAL => KEXEC_LOAD(0, 17);
        EOPNOTSUPP => KEXEC_LOAD(0, 16);
        EINVAL => KEXEC_FILE_LOAD(1, 0, 0, 0, 0x20);
        EBADF => KEXEC_FILE_LOAD(CLOSED);
        EOPNOTSUPP => KEXEC_FILE_LOAD(1, 0, 0, 0, 0x1F);
    }
}

#[test]
fn other_privileged_calls() {
    let Program { machine, ro, bad, .. } = &Program::new();
    let (ro, bad) = (*ro, *bad);
    calls! { machine;
        EINVAL => USERFAULTFD(2);
        EPERM => USERFAULTFD(0x80800);
        ENOSYS => USERFAULTFD(0x80801);
        EPERM => BPF(0, bad, 5000);
        EPERM => OPEN_BY_HANDLE_AT(CLOSED);
        EPERM => FANOTIFY_INIT(u64::MAX);
    }
    const SYS_PTRACE: u32 = 19;
    machine.allow(&[SYS_PTRACE]);
    calls! { machine; ENOSYS => USERFAULTFD(0); }
    const BPF: u32 = 39;
    for capability in [SYS_ADMIN, BPF] {
        machine.allow(&[capability]);
        calls! { machine; E2BIG => BPF(0, bad, 4097); EFAULT => BPF(0, bad, 8); ENOSYS => BPF(0, ro, 4096); }
    }
    machine.allow(&[SYS_ADMIN]);
    calls! { machine; EINVAL => FANOTIFY_INIT(0x4000); ENOSYS => FANOTIFY_INIT(0x3FFF); }
    machine.allow(&[DAC_READ_SEARCH]);
    calls! { machine;
        EBADF => OPEN_BY_HANDLE_AT(CLOSED, bad);
        EFAULT => OPEN_BY_HANDLE_AT(1, bad);
        ESTALE => OPEN_BY_HANDLE_AT(1, ro);
    }
}

#[test]
fn kcmp_compares_descriptors() {
    let machine = Machine::new();
    // The same event counter twice, one of them closed by `execve`.
    machine.set_descriptor(5, 0x40);
    machine.set_descriptor(6, 0xC0);
    for kind in 1..=6 {
        calls! { machine; 0 => KCMP(1, 0, kind); }
    }
    calls! { machine;
        ESRCH => KCMP(2, 1, 9);
        ESRCH => KCMP(0, 2);
        EINVAL => KCMP(0, 1, 7);
        EBADF => KCMP(0, 0, 0, CLOSED, 1);
        EBADF => KCMP(0, 0, 0, 1, CLOSED);
        0 => KCMP(0, 0, 0, 0, 2);
        0 => KCMP(0, 0, 0, 5, 6);
        1 => KCMP(0, 0, 0, 1, 5);
        2 => KCMP(0, 0, 0, 5, 1);
    }
}

#[test]
fn mseal_wants_a_complete_mapping() {
    let machine = Machine::new();
    let page = 0x4000_0000;
    machine.map(&[(page, 0x2000, PF_R)]);
    calls! { machine;
        EINVAL => MSEAL(page, 1, 1);
        EINVAL => MSEAL(page + 1, 1);
        EINVAL => MSEAL(page, u64::MAX);
        EINVAL => MSEAL(-4096i64, 4096);
        0 => MSEAL(0, 0);
        0 => MSEAL(page, 0x1001);
        ENOMEM => MSEAL(page, 0x2001);
    }
}

#[test]
fn futex_wake_and_requeue() {
    let mut program = Program::new();
    {
        let Program { machine, rw, bad, .. } = &program;
        calls! { machine;
            0 => FUTEX_WAKE(*bad, 1, 1, 0x82);
            EINVAL => FUTEX_WAKE(*rw + 1, 1, 1, 2);
            EINVAL => FUTEX_WAKE(*rw, 1u64 << 32, 1, 2);
            EINVAL => FUTEX_WAKE(*rw, 1, 1, 3);
            EINVAL => FUTEX_WAKE(*rw, 1, 1, 1u64 << 32 | 2);
        }
    }
    // Value, address, flags and a word that must be zero.
    let entry = |address: u32, flags: u32, zero: u32| [0, 0, address, 0, flags, zero];
    let good = entry(8, 2, 0);
    let mut requeue = |first: [u32; 6], second: [u32; 6]| {
        let list = program.put_words(0, &[first, second].concat());
        program.machine.call(nr::FUTEX_REQUEUE, &[list])
    };
    assert_eq!(requeue(good, entry(8, 0x82, 0)), 0);
    for wrong in [entry(6, 2, 0), entry(8, 1, 0), entry(8, 2, 1)] {
        assert_eq!(requeue(wrong, good), EINVAL);
        assert_eq!(requeue(good, wrong), EINVAL);
    }
    let Program { machine, bad, .. } = &program;
    calls! { machine; EINVAL => FUTEX_REQUEUE(*bad, 1); EFAULT => FUTEX_REQUEUE(*bad - 47); }
}

#[test]
fn mount_queries_check_the_size_of_the_request() {
    let mut program = Program::new();
    program.put_words(0, &[24]);
    program.put_words(64, &[23]);
    let Program { machine, rw, bad, .. } = &program;
    for number in [nr::STATMOUNT, nr::LISTMOUNT] {
        assert_eq!(machine.call(number, &[*rw]), ENOENT);
        assert_eq!(machine.call(number, &[*rw + 64]), EINVAL);
        assert_eq!(machine.call(number, &[*bad - 23]), EFAULT);
    }
    calls! { machine;
        EINVAL => STATMOUNT(*bad, 0, 0, 1);
        EINVAL => LISTMOUNT(*bad, 0, 0, 2);
        ENOENT => LISTMOUNT(*rw, 0, 0, 1);
    }
}

#[test]
fn an_answer_is_complete_or_not_written() {
    let program = Program::new();
    let Program { machine, pages, rw, ro, bad } = &program;
    let (rw, ro, bad) = (*rw, *ro, *bad);
    calls! { machine;
        EFAULT => CACHESTAT(CLOSED, bad, rw, 1);
        EINVAL => CACHESTAT(CLOSED, ro, rw, 1);
        EBADF => CACHESTAT(CLOSED, ro, rw);
        EFAULT => CACHESTAT(1, ro, ro - 39);
        EINVAL => LSM_GET_SELF_ATTR(0, 0, rw, 2);
        EFAULT => LSM_GET_SELF_ATTR(0, 0, ro);
        EINVAL => LSM_LIST_MODULES(0, rw, 1);
        EFAULT => LSM_LIST_MODULES(0, ro);
    }
    assert_eq!(pages.0, [0xA5; 8192]);
    calls! { machine;
        0 => CACHESTAT(1, ro, rw + 1);
        0 => LSM_GET_SELF_ATTR(0, 0, rw + 65, 1);
        0 => LSM_LIST_MODULES(0, rw + 81);
    }
    let zeros: Vec<usize> = (0..8192).filter(|&index| pages.0[index] == 0).collect();
    assert_eq!(zeros, (1..41).chain(65..69).chain(81..85).collect::<Vec<_>>());
}

#[test]
fn descriptors_must_be_open_and_of_the_right_kind() {
    let Program { machine, rw, ro, bad, .. } = &Program::new();
    let (rw, ro, bad) = (*rw, *ro, *bad);
    let sockets = [
        nr::CONNECT, nr::ACCEPT, nr::SENDTO, nr::RECVFROM, nr::SENDMSG, nr::RECVMSG, nr::SHUTDOWN, nr::BIND, nr::LISTEN,
        nr::GETSOCKNAME, nr::GETPEERNAME, nr::SETSOCKOPT, nr::GETSOCKOPT, nr::ACCEPT4, nr::RECVMMSG, nr::SENDMMSG,
    ]
    .map(|number| (number, ENOTSOCK));
    let others = [
        (nr::IO_URING_ENTER, EOPNOTSUPP),
        (nr::IO_URING_REGISTER, EOPNOTSUPP),
        (nr::INOTIFY_RM_WATCH, EINVAL),
        (nr::FANOTIFY_MARK, EINVAL),
    ];
    for (number, error) in sockets.into_iter().chain(others) {
        assert_eq!(machine.call(number, &[CLOSED]), EBADF, "{number}");
        assert_eq!(machine.call(number, &[1]), error, "{number}");
    }
    calls! { machine;
        EINVAL => COPY_FILE_RANGE(CLOSED, 0, 1, 0, 0, 1);
        EBADF => COPY_FILE_RANGE(CLOSED, 0, 1);
        EBADF => COPY_FILE_RANGE(1, 0, CLOSED);
        EINVAL => COPY_FILE_RANGE(1, 0, 2);
        EFAULT => SENDFILE(1, 1, bad, 1);
        EBADF => SENDFILE(1, CLOSED, 0, 1);
        EINVAL => SENDFILE(1, 1, 0, 1);
        EINVAL => INOTIFY_ADD_WATCH(CLOSED, 0, 0x1000);
        EBADF => INOTIFY_ADD_WATCH(CLOSED, 0, 1);
        EINVAL => INOTIFY_ADD_WATCH(1, 0, 1);
        EBADF => FCNTL(CLOSED, 99);
        EINVAL => FCNTL(1, 99);
        EINVAL => PROCESS_MADVISE(1, bad, 1, 0, 1);
        EINVAL => PROCESS_MADVISE(1, bad, 1025);
        EFAULT => PROCESS_MADVISE(1, bad, 1);
        EBADF => PROCESS_MADVISE(1, bad, 0);
        EBADF => PROCESS_MADVISE(1, rw, 256);
        EINVAL => PERF_EVENT_OPEN(bad, 0, 0, 0, 16);
        EFAULT => PERF_EVENT_OPEN(bad);
        ENOENT => PERF_EVENT_OPEN(ro);
        EBADF => SYNC_FILE_RANGE(CLOSED);
        EBADF => FALLOCATE(CLOSED);
    }
}

#[test]
fn epoll_and_inotify() {
    let Program { machine, rw, bad, .. } = &Program::new();
    let (rw, bad) = (*rw, *bad);
    calls! { machine;
        EINVAL => EPOLL_CREATE(0);
        EINVAL => EPOLL_CREATE(0x8000_0000);
        3 => EPOLL_CREATE(1);
        0 => CLOSE(3);
        EINVAL => EPOLL_CREATE1(1);
        3 => EPOLL_CREATE1(0x80000);
        0 => CLOSE(3);
        EINVAL => INOTIFY_INIT1(1);
        3 => INOTIFY_INIT1(0x80800);
        EFAULT => INOTIFY_ADD_WATCH(3, 0, 1);
        EINVAL => INOTIFY_RM_WATCH(3, 1);
        EAGAIN => READ(3, rw, 64);
        0 => CLOSE(3);
        3 => INOTIFY_INIT();
        0 => CLOSE(3);
        EBADF => EPOLL_CTL(CLOSED, 2, 1);
        EBADF => EPOLL_CTL(1, 2, CLOSED);
        EINVAL => EPOLL_CTL(1, 2, 2);
        EFAULT => EPOLL_CTL(1, 1, 2, bad);
    }
    // No more events than their length can be expressed for.
    let most = i32::MAX as u64 / 12;
    for number in [nr::EPOLL_WAIT, nr::EPOLL_PWAIT, nr::EPOLL_PWAIT2] {
        for (fd, count, error) in [
            (CLOSED, 0, EINVAL),
            (CLOSED, u64::MAX, EINVAL),
            (CLOSED, most + 1, EINVAL),
            (CLOSED, most, EBADF),
            (1, 1, EINVAL),
        ] {
            assert_eq!(machine.call(number, &[fd, 0, count]), error);
        }
    }
}

#[test]
fn timers_and_signals_as_files() {
    let Program { machine, bad, .. } = &Program::new();
    let bad = *bad;
    calls! { machine;
        EINVAL => TIMERFD_CREATE(2, 0);
        EINVAL => TIMERFD_CREATE(1, 1);
        3 => TIMERFD_CREATE(1, 0x80800);
        EFAULT => TIMERFD_SETTIME(3, 0, bad);
        EFAULT => TIMERFD_GETTIME(3, bad);
        EINVAL => READ(3, 0, 7);
        EAGAIN => READ(3, bad, 8);
        EINVAL => WRITE(3, 0, 8);
        0 => CLOSE(3);
        EBADF => TIMERFD_GETTIME(CLOSED, 0);
        EINVAL => TIMERFD_GETTIME(1, 0);
        EINVAL => SIGNALFD(1, 0, 4);
        EFAULT => SIGNALFD(1, bad, 8);
    }
}

#[test]
fn sockets() {
    const UNIX: u64 = 1;
    const INET: u64 = 2;
    const INET6: u64 = 10;
    const FLAGS: u64 = 0x80800;
    let Program { machine, rw, ro, bad, .. } = &Program::new();
    let (rw, ro, bad) = (*rw, *ro, *bad);
    calls! { machine;
        EPROTONOSUPPORT => SOCKET(UNIX, 1, 2);
        ESOCKTNOSUPPORT => SOCKET(UNIX, 6);
        3 => SOCKET(UNIX, 1 | FLAGS);
        EINVAL => READ(3, rw, 8);
        ENOTCONN => WRITE(3, ro, 8);
        EFAULT => WRITE(3, bad, 8);
        EINVAL => LISTEN(3, 1);
        ENOTCONN => SHUTDOWN(3, 1);
        EFAULT => BIND(3, bad, 8);
        EINVAL => GETSOCKOPT(3, 1, 3, rw, ro);
        EFAULT => SOCKETPAIR(1, 1, 0, bad);
        0 => CLOSE(3);
    }
    // There is no IPv6, and IPv4 has UDP and TCP.
    for number in [nr::SOCKET, nr::SOCKETPAIR] {
        for kind in [1, 2, 3, 5, 6] {
            assert_eq!(machine.call(number, &[INET6, kind | FLAGS]), EAFNOSUPPORT);
        }
        for kind in [0, 4, 7, 15, 0x11] {
            assert_eq!(machine.call(number, &[INET, kind]), EINVAL);
        }
    }
    for kind in [3, 5, 6] {
        calls! { machine; ESOCKTNOSUPPORT => SOCKET(INET, kind | FLAGS); }
    }
    calls! { machine;
        EPROTONOSUPPORT => SOCKET(INET, 2, 6);
        EPROTONOSUPPORT => SOCKET(INET, 1, 17);
        3 => SOCKET(INET, 2 | FLAGS);
        4 => SOCKET(INET, 2, 17);
        5 => SOCKET(INET, 1);
        6 => SOCKET(INET, 1 | FLAGS, 6);
        EOPNOTSUPP => SOCKETPAIR(INET, 2);
        0 => CLOSE_RANGE(3, 6);
    }
}

#[test]
fn queues_and_shared_memory_cannot_be_made() {
    const CREATE: u64 = 0x200;
    let machine = Machine::new();
    calls! { machine;
        // Only the kernel itself has pages for it.
        ENOSPC => SHMGET(0, 1);
        ENOSPC => SHMGET(5, 1, CREATE);
        EINVAL => SHMGET(0);
        ENOENT => SHMGET(5, 1);
        ENOSPC => MSGGET(5, CREATE);
        ENOENT => MSGGET(5, 0, CREATE);
    }
}

#[test]
fn keys_and_io_uring() {
    let mut program = Program::new();
    program.put_words(8, &[0]);
    let (rw, ro, bad) = (program.rw, program.ro, program.bad);
    calls! { program.machine;
        E2BIG => ADD_KEY(bad, 0, 0, 0x100000);
        EFAULT => ADD_KEY(rw, 0, bad, 1);
        EFAULT => ADD_KEY(bad);
        ENOSYS => ADD_KEY(rw, 0, ro, 8);
        EFAULT => REQUEST_KEY(bad);
        ENOSYS => REQUEST_KEY(rw);
        EOPNOTSUPP => KEYCTL(33);
        ENOSYS => KEYCTL(32);
        EINVAL => IO_URING_SETUP(0, bad);
        EFAULT => IO_URING_SETUP(1, ro);
        ENOSYS => IO_URING_SETUP(32768, rw);
        EFAULT => IO_URING_SETUP(32769, bad);
        EINVAL => IO_URING_SETUP(32769, rw);
    }
    // The flag to take as many entries as possible.
    program.put_words(8, &[0x10]);
    calls! { program.machine; ENOSYS => IO_URING_SETUP(32769, rw); }
}

#[test]
fn clone_checks_which_flags_go_together() {
    let Program { machine, ro, bad, .. } = &Program::new();
    for flags in [0x10000, 0x800, 0x20200, 0x1000_0200] {
        calls! { machine; EINVAL => CLONE(flags); }
    }
    for flags in [0x10900, 0x200, 17] {
        calls! { machine; EAGAIN => CLONE(flags); }
    }
    calls! { machine;
        EINVAL => CLONE3(*bad, 63);
        E2BIG => CLONE3(*bad, 4097);
        EFAULT => CLONE3(*bad, 64);
        ENOSYS => CLONE3(*ro, 4096);
    }
}

#[test]
fn extended_attributes() {
    let mut program = Program::new();
    let (name, empty) = (program.put(0, b"file\0"), program.put(16, b"\0"));
    let Program { machine, bad, .. } = &program;
    for number in [
        nr::SETXATTR, nr::LSETXATTR, nr::GETXATTR, nr::LGETXATTR, nr::LISTXATTR, nr::LLISTXATTR, nr::REMOVEXATTR,
        nr::LREMOVEXATTR,
    ] {
        assert_eq!(machine.call(number, &[name]), ENOENT);
        assert_eq!(machine.call(number, &[*bad]), EFAULT);
    }
    // A file has none, so the list is empty.
    for (number, result) in
        [(nr::FSETXATTR, EOPNOTSUPP), (nr::FGETXATTR, EOPNOTSUPP), (nr::FLISTXATTR, 0), (nr::FREMOVEXATTR, EOPNOTSUPP)]
    {
        assert_eq!(machine.call(number, &[CLOSED]), EBADF);
        assert_eq!(machine.call(number, &[1]), result);
    }
    const EMPTY_PATH: u64 = 0x1000;
    for (number, result) in
        [(nr::SETXATTRAT, EOPNOTSUPP), (nr::GETXATTRAT, EOPNOTSUPP), (nr::LISTXATTRAT, 0), (nr::REMOVEXATTRAT, EOPNOTSUPP)]
    {
        for (fd, path, flags, expected) in [
            (1, name, 1, EINVAL),
            (1, name, 0x100 | EMPTY_PATH, ENOENT),
            (1, empty, 0, ENOENT),
            (1, *bad, EMPTY_PATH, EFAULT),
            (CLOSED, empty, EMPTY_PATH, EBADF),
            (1, empty, EMPTY_PATH, result),
        ] {
            assert_eq!(machine.call(number, &[fd, path, flags]), expected);
        }
    }
}

#[test]
fn new_descriptors_take_the_lowest_numbers() {
    let mut program = Program::new();
    let (rw, ro, bad) = (program.rw, program.ro, program.bad);
    calls! { program.machine;
        EINVAL => PIPE2(rw, 1);
        EFAULT => PIPE(bad, 1);
        0 => PIPE(rw, 1);
        EINVAL => EVENTFD2(0, 2);
        5 => EVENTFD(7, 2);
    }
    assert_eq!(program.pages.0[..8], [3, 0, 0, 0, 4, 0, 0, 0]);
    // The counter of seven can be read and written.
    program.put(0, &[5, 0, 0, 0, 5, 0, 0, 0]);
    calls! { program.machine;
        1 => POLL(rw, 1);
        EINVAL => POLL(rw, 1025);
        EFAULT => POLL(ro, 1);
    }
    assert_eq!(program.pages.0[..8], [5, 0, 0, 0, 5, 0, 5, 0]);
    calls! { program.machine; EINVAL => CLOSE_RANGE(4, 3); 0 => CLOSE_RANGE(3, 5); EBADF => FCNTL(5, 99); }
}

#[test]
fn io_ports_are_not_given_away() {
    let machine = Machine::new();
    calls! { machine;
        EINVAL => IOPL(4);
        EPERM => IOPL(1);
        EINVAL => IOPERM(65536, 1, 1);
        0 => IOPERM(0, 1, 0);
    }
}
