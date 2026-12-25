//! The numbers that 32-bit programs know the system calls by.

use super::nr;

/// Calls that both kinds of programs have. The ones in `super::special` also have other
/// arguments. From 424 on, both have the same numbers.
const CALLS: [(u16, u64); 286] = [
    (1, nr::EXIT), (2, nr::FORK), (3, nr::READ), (4, nr::WRITE), (5, nr::OPEN), (6, nr::CLOSE), (7, nr::WAIT4),
    (8, nr::CREAT), (9, nr::LINK), (10, nr::UNLINK), (11, nr::EXECVE), (12, nr::CHDIR), (13, nr::TIME),
    (14, nr::MKNOD), (15, nr::CHMOD), (19, nr::LSEEK), (20, nr::GETPID), (21, nr::MOUNT), (27, nr::ALARM),
    (29, nr::PAUSE), (30, nr::UTIME), (33, nr::ACCESS), (36, nr::SYNC), (37, nr::KILL), (38, nr::RENAME),
    (39, nr::MKDIR), (40, nr::RMDIR), (41, nr::DUP), (42, nr::PIPE), (43, nr::TIMES), (45, nr::BRK),
    (51, nr::ACCT), (52, nr::UMOUNT2), (54, nr::IOCTL), (55, nr::FCNTL), (57, nr::SETPGID), (60, nr::UMASK),
    (61, nr::CHROOT), (63, nr::DUP2), (64, nr::GETPPID), (65, nr::GETPGRP), (66, nr::SETSID),
    (67, nr::RT_SIGACTION), (72, nr::RT_SIGSUSPEND), (73, nr::RT_SIGPENDING), (74, nr::SETHOSTNAME),
    (75, nr::SETRLIMIT), (76, nr::GETRLIMIT), (77, nr::GETRUSAGE), (78, nr::GETTIMEOFDAY),
    (79, nr::SETTIMEOFDAY), (82, nr::SELECT), (83, nr::SYMLINK), (85, nr::READLINK), (87, nr::SWAPON),
    (88, nr::REBOOT), (90, nr::MMAP), (91, nr::MUNMAP), (92, nr::TRUNCATE), (93, nr::FTRUNCATE),
    (94, nr::FCHMOD), (96, nr::GETPRIORITY), (97, nr::SETPRIORITY), (99, nr::STATFS), (100, nr::FSTATFS),
    (101, nr::IOPERM), (103, nr::SYSLOG), (104, nr::SETITIMER), (105, nr::GETITIMER), (106, nr::STAT),
    (107, nr::LSTAT), (108, nr::FSTAT), (110, nr::IOPL), (111, nr::VHANGUP), (114, nr::WAIT4),
    (115, nr::SWAPOFF), (116, nr::SYSINFO), (118, nr::FSYNC), (119, nr::RT_SIGRETURN), (120, nr::CLONE),
    (121, nr::SETDOMAINNAME), (122, nr::UNAME), (125, nr::MPROTECT), (126, nr::RT_SIGPROCMASK),
    (132, nr::GETPGID), (133, nr::FCHDIR), (136, nr::PERSONALITY), (140, nr::LSEEK), (142, nr::SELECT),
    (143, nr::FLOCK), (144, nr::MSYNC), (145, nr::READV), (146, nr::WRITEV), (147, nr::GETSID),
    (148, nr::FDATASYNC), (150, nr::MLOCK), (151, nr::MUNLOCK), (152, nr::MLOCKALL), (153, nr::MUNLOCKALL),
    (154, nr::SCHED_SETPARAM), (155, nr::SCHED_GETPARAM), (156, nr::SCHED_SETSCHEDULER),
    (157, nr::SCHED_GETSCHEDULER), (158, nr::SCHED_YIELD), (159, nr::SCHED_GET_PRIORITY_MAX),
    (160, nr::SCHED_GET_PRIORITY_MIN), (161, nr::SCHED_RR_GET_INTERVAL), (162, nr::NANOSLEEP),
    (163, nr::MREMAP), (168, nr::POLL), (172, nr::PRCTL), (173, nr::RT_SIGRETURN), (174, nr::RT_SIGACTION),
    (175, nr::RT_SIGPROCMASK), (176, nr::RT_SIGPENDING), (177, nr::RT_SIGTIMEDWAIT),
    (178, nr::RT_SIGQUEUEINFO), (179, nr::RT_SIGSUSPEND), (180, nr::PREAD64), (181, nr::PWRITE64),
    (183, nr::GETCWD), (184, nr::CAPGET), (185, nr::CAPSET), (186, nr::SIGALTSTACK), (190, nr::VFORK),
    (191, nr::GETRLIMIT), (192, nr::MMAP), (193, nr::TRUNCATE), (194, nr::FTRUNCATE), (195, nr::STAT),
    (196, nr::LSTAT), (197, nr::FSTAT), (198, nr::LCHOWN), (199, nr::GETUID), (200, nr::GETGID),
    (201, nr::GETEUID), (202, nr::GETEGID), (203, nr::SETREUID), (204, nr::SETREGID), (205, nr::GETGROUPS),
    (206, nr::SETGROUPS), (207, nr::FCHOWN), (208, nr::SETRESUID), (209, nr::GETRESUID),
    (210, nr::SETRESGID), (211, nr::GETRESGID), (212, nr::CHOWN), (213, nr::SETUID), (214, nr::SETGID),
    (215, nr::SETFSUID), (216, nr::SETFSGID), (217, nr::PIVOT_ROOT), (218, nr::MINCORE), (219, nr::MADVISE),
    (220, nr::GETDENTS64), (221, nr::FCNTL), (224, nr::GETTID), (225, nr::READAHEAD), (238, nr::TKILL),
    (187, nr::SENDFILE), (239, nr::SENDFILE), (377, nr::COPY_FILE_RANGE), (313, nr::SPLICE), (315, nr::TEE),
    (240, nr::FUTEX), (241, nr::SCHED_SETAFFINITY), (242, nr::SCHED_GETAFFINITY), (250, nr::FADVISE64),
    (252, nr::EXIT_GROUP), (254, nr::EPOLL_CREATE), (255, nr::EPOLL_CTL), (256, nr::EPOLL_WAIT),
    (258, nr::SET_TID_ADDRESS), (259, nr::TIMER_CREATE), (260, nr::TIMER_SETTIME),
    (261, nr::TIMER_GETTIME), (262, nr::TIMER_GETOVERRUN), (263, nr::TIMER_DELETE),
    (264, nr::CLOCK_SETTIME), (265, nr::CLOCK_GETTIME), (266, nr::CLOCK_GETRES),
    (267, nr::CLOCK_NANOSLEEP), (268, nr::STATFS), (269, nr::FSTATFS), (270, nr::TGKILL), (271, nr::UTIMES),
    (272, nr::FADVISE64), (284, nr::WAITID), (289, nr::IOPRIO_SET), (290, nr::IOPRIO_GET),
    (291, nr::INOTIFY_INIT), (292, nr::INOTIFY_ADD_WATCH), (293, nr::INOTIFY_RM_WATCH), (295, nr::OPENAT),
    (296, nr::MKDIRAT), (297, nr::MKNODAT), (298, nr::FCHOWNAT), (299, nr::FUTIMESAT), (300, nr::NEWFSTATAT),
    (301, nr::UNLINKAT), (302, nr::RENAMEAT), (303, nr::LINKAT), (304, nr::SYMLINKAT), (305, nr::READLINKAT),
    (306, nr::FCHMODAT), (307, nr::FACCESSAT), (308, nr::PSELECT6), (309, nr::PPOLL), (310, nr::UNSHARE),
    (311, nr::SET_ROBUST_LIST), (312, nr::GET_ROBUST_LIST), (314, nr::SYNC_FILE_RANGE), (318, nr::GETCPU),
    (319, nr::EPOLL_PWAIT), (320, nr::UTIMENSAT), (321, nr::SIGNALFD), (322, nr::TIMERFD_CREATE),
    (323, nr::EVENTFD), (324, nr::FALLOCATE), (325, nr::TIMERFD_SETTIME), (326, nr::TIMERFD_GETTIME),
    (327, nr::SIGNALFD4), (328, nr::EVENTFD2), (329, nr::EPOLL_CREATE1), (330, nr::DUP3), (331, nr::PIPE2),
    (332, nr::INOTIFY_INIT1), (333, nr::PREADV), (334, nr::PWRITEV), (335, nr::RT_TGSIGQUEUEINFO),
    (340, nr::PRLIMIT64), (344, nr::SYNCFS), (345, nr::SENDMMSG), (346, nr::SETNS),
    (347, nr::PROCESS_VM_READV), (348, nr::PROCESS_VM_WRITEV), (353, nr::RENAMEAT2), (354, nr::SECCOMP),
    (355, nr::GETRANDOM), (356, nr::MEMFD_CREATE), (358, nr::EXECVEAT), (359, nr::SOCKET),
    (360, nr::SOCKETPAIR), (361, nr::BIND), (362, nr::CONNECT), (363, nr::LISTEN), (364, nr::ACCEPT4),
    (365, nr::GETSOCKOPT), (366, nr::SETSOCKOPT), (367, nr::GETSOCKNAME), (368, nr::GETPEERNAME),
    (369, nr::SENDTO), (370, nr::SENDMSG), (371, nr::RECVFROM), (372, nr::RECVMSG), (373, nr::SHUTDOWN),
    (375, nr::MEMBARRIER), (376, nr::MLOCK2), (378, nr::PREADV2), (379, nr::PWRITEV2),
    (380, nr::PKEY_MPROTECT), (381, nr::PKEY_ALLOC), (382, nr::PKEY_FREE), (383, nr::STATX), (386, nr::RSEQ),
    (393, nr::SEMGET), (394, nr::SEMCTL), (395, nr::SHMGET),
    (396, nr::SHMCTL), (397, nr::SHMAT), (398, nr::SHMDT), (403, nr::CLOCK_GETTIME), (404, nr::CLOCK_SETTIME),
    (406, nr::CLOCK_GETRES), (407, nr::CLOCK_NANOSLEEP), (408, nr::TIMER_GETTIME),
    (409, nr::TIMER_SETTIME), (410, nr::TIMERFD_GETTIME),
    (411, nr::TIMERFD_SETTIME), (412, nr::UTIMENSAT), (413, nr::PSELECT6), (414, nr::PPOLL),
    (420, nr::SEMTIMEDOP), (421, nr::RT_SIGTIMEDWAIT), (422, nr::FUTEX), (423, nr::SCHED_RR_GET_INTERVAL),
];

const LAST: usize = 424;
/// For each number the other one plus 1, or 0.
const TABLE: [u16; LAST] = table();

const fn table() -> [u16; LAST] {
    let mut table = [0; LAST];
    let mut index = 0;
    while index < CALLS.len() {
        let (own, other) = CALLS[index];
        assert!(table[own as usize] == 0);
        table[own as usize] = other as u16 + 1;
        index += 1;
    }
    table
}

/// The number that 64-bit programs know this call by.
pub fn wide(number: u32) -> Option<u64> {
    match TABLE.get(number as usize) {
        Some(0) => None,
        Some(&other) => Some(u64::from(other) - 1),
        None => Some(u64::from(number)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_name_the_same_calls() {
        for (own, other) in [(1, nr::EXIT), (4, nr::WRITE), (192, nr::MMAP), (383, nr::STATX), (435, nr::CLONE3)] {
            assert_eq!(wide(own), Some(other));
        }
        for own in [0, 17, 123, 188, 405, 415] {
            assert_eq!(wide(own), None);
        }
    }
}
