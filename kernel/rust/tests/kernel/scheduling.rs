//! Priorities, processors, limits and what a thread registers.

use crate::machine::*;

const OTHER: u64 = 2;
/// Capabilities.
const NICE: u32 = 23;
const RESOURCE: u32 = 24;

#[test]
fn policies_and_their_priorities() {
    let machine = Machine::new();
    let mut priority = 0u32;
    let address = at(&mut priority);
    machine.map(&[(address, 4, PF_R | PF_W)]);
    for policy in [0, 3, 5] {
        calls! { machine; 0 => SCHED_GET_PRIORITY_MAX(policy); 0 => SCHED_GET_PRIORITY_MIN(policy); }
    }
    for policy in [1, 2] {
        calls! { machine; 99 => SCHED_GET_PRIORITY_MAX(policy); 1 => SCHED_GET_PRIORITY_MIN(policy); }
    }
    for policy in [4, 6, 7, 1u64 << 32, u64::MAX] {
        calls! { machine; EINVAL => SCHED_GET_PRIORITY_MAX(policy); }
    }
    calls! { machine;
        0 => SCHED_YIELD();
        EINVAL => SCHED_SETSCHEDULER(u64::MAX, 0, address);
        EINVAL => SCHED_SETSCHEDULER(1, 0, 0);
        ESRCH => SCHED_SETSCHEDULER(OTHER, 0, address);
        0 => SCHED_SETSCHEDULER(1, 3, address);
        3 => SCHED_GETSCHEDULER(0);
        0 => SCHED_SETSCHEDULER(1, 0, address);
        0 => SCHED_GETSCHEDULER(0);
        0 => SCHED_GETPARAM(0, address);
        EFAULT => SCHED_SETSCHEDULER(0, 0, address + 4);
        EINVAL => SCHED_SETSCHEDULER(0, 1, address);
        ESRCH => SCHED_GETPARAM(OTHER, address);
    }
}

#[test]
fn real_time_priorities() {
    const RESET_ON_FORK: u64 = 0x4000_0000;
    let machine = Machine::new();
    let mut priority = 88u32;
    let address = at(&mut priority);
    machine.map(&[(address, 4, PF_R | PF_W)]);
    calls! { machine; EPERM => SCHED_SETSCHEDULER(0, 1, address); }
    machine.allow(&[NICE]);
    calls! { machine;
        EINVAL => SCHED_SETSCHEDULER(0, 0, address);
        0 => SCHED_SETSCHEDULER(0, 1 | RESET_ON_FORK, address);
        1 | RESET_ON_FORK as i64 => SCHED_GETSCHEDULER(1);
    }
    priority = 7;
    calls! { machine; 0 => SCHED_SETPARAM(0, address); }
    priority = 0;
    calls! { machine; 0 => SCHED_GETPARAM(0, address); }
    assert_eq!(priority, 7);
    priority = 100;
    calls! { machine; EINVAL => SCHED_SETPARAM(0, address); }
    priority = 0;
    calls! { machine; 0 => SCHED_SETSCHEDULER(0, 0, address); 0 => SCHED_GETSCHEDULER(0); }
}

#[test]
fn limits_for_priorities_can_be_set() {
    const PRIORITY: u64 = 14;
    let machine = Machine::new();
    let mut limits = [95u64, 99, 7, 7];
    let (new, old) = (at(&mut limits), at(&mut limits) + 16);
    machine.map(&[(new, 32, PF_R | PF_W)]);
    calls! { machine; EPERM => SETRLIMIT(PRIORITY, new); }
    machine.allow(&[RESOURCE]);
    calls! { machine;
        0 => PRLIMIT64(0, PRIORITY, new, old);
        EFAULT => SETRLIMIT(PRIORITY, 0);
        EFAULT => PRLIMIT64(0, PRIORITY, new + 24, 0);
        0 => PRLIMIT64(0, PRIORITY);
    }
    assert_eq!(limits[2..], [0, 0]);
    calls! { machine; 0 => GETRLIMIT(PRIORITY, old); }
    assert_eq!(limits[2..], [95, 99]);
    limits = [2, 1, 0, 0];
    calls! { machine; EINVAL => SETRLIMIT(PRIORITY, new); }
    limits = [0; 4];
    calls! { machine; 0 => SETRLIMIT(PRIORITY, new); 0 => GETRLIMIT(PRIORITY, new); }
    assert_eq!(limits, [0; 4]);
}

#[test]
fn nice_values_are_kept_in_range() {
    let machine = Machine::new();
    calls! { machine; 0 => SETPRIORITY(0, 0, 5); EACCES => SETPRIORITY(0, 0, 4); 15 => GETPRIORITY(0, 0); }
    machine.allow(&[NICE]);
    for (nice, answer) in [(-100i64, 40), (-20, 40), (19, 1), (100, 1), (0, 20)] {
        calls! { machine; 0 => SETPRIORITY(0, 0, nice); answer => GETPRIORITY(0, 0); }
    }
    calls! { machine;
        EINVAL => GETPRIORITY(3, 0);
        EINVAL => GETPRIORITY(1u64 << 32, 0);
        ESRCH => GETPRIORITY(0, OTHER);
        ESRCH => GETPRIORITY(0, 1u64 << 32 | OTHER);
        ESRCH => GETPRIORITY(2, 1);
    }
}

#[test]
fn priorities_for_reading_and_writing() {
    const BEST_EFFORT: u64 = 2 << 13;
    const IDLE: u64 = 3 << 13;
    let machine = Machine::new();
    for value in [BEST_EFFORT, BEST_EFFORT | 7, IDLE, 0] {
        calls! { machine; 0 => IOPRIO_SET(1, 0, value); value => IOPRIO_GET(1, 0); }
    }
    // Real time needs a capability; the others are malformed.
    for (value, error) in
        [(1 << 13, EPERM), (4 << 13, EINVAL), (BEST_EFFORT | 8, EINVAL), (1, EINVAL), (IDLE | 1, EINVAL)]
    {
        calls! { machine; error => IOPRIO_SET(1, 0, value); 0 => IOPRIO_GET(1, 0); }
    }
    calls! { machine;
        EINVAL => IOPRIO_GET(0, 0);
        EINVAL => IOPRIO_GET(4, 0);
        ESRCH => IOPRIO_GET(1, OTHER);
        ESRCH => IOPRIO_GET(3, 1);
    }
}

#[test]
fn there_is_one_processor() {
    let machine = Machine::new();
    let mut mask = 0u64;
    let address = at(&mut mask);
    machine.map(&[(address, 8, PF_R | PF_W)]);
    calls! { machine;
        8 => SCHED_GETAFFINITY(0, 8, address);
        0 => SCHED_SETAFFINITY(1, 8, address);
        ESRCH => SCHED_GETAFFINITY(OTHER, 8, 0);
        ESRCH => SCHED_GETAFFINITY(u64::MAX, 8, 0);
        EINVAL => SCHED_GETAFFINITY(0, 7, 0);
        EINVAL => SCHED_GETAFFINITY(1, 9, 0);
        EFAULT => SCHED_GETAFFINITY(0, 8, address + 8);
        EFAULT => SCHED_SETAFFINITY(0, 8, address + 8);
        ESRCH => SCHED_SETAFFINITY(OTHER, 8, address);
        0 => SCHED_SETAFFINITY(0, 1, address);
        EINVAL => SCHED_SETAFFINITY(0, 0, address);
        0 => GETCPU(0, 0);
    }
    assert_eq!(mask, 1);
    calls! { machine; EFAULT => GETCPU(address, address + 8); 0 => GETCPU(address, address + 4); }
    assert_eq!(mask, 0);
    // At least one processor that there is.
    mask = 0xFE;
    calls! { machine; EINVAL => SCHED_SETAFFINITY(0, 8, address); }
}

#[test]
fn a_time_slice_is_written_whole_or_not_at_all() {
    let machine = Machine::new();
    let mut bytes = [0xA5u8; 18];
    let address = at(&mut bytes) + 1;
    calls! { machine;
        EINVAL => SCHED_RR_GET_INTERVAL(u64::MAX, 0);
        EINVAL => SCHED_RR_GET_INTERVAL(1u64 << 63, 0);
        ESRCH => SCHED_RR_GET_INTERVAL(OTHER, 0);
        ESRCH => SCHED_RR_GET_INTERVAL(i64::MAX, 0);
        EFAULT => SCHED_RR_GET_INTERVAL(0, 0);
    }
    for (length, access) in [(15, PF_W), (16, PF_R)] {
        machine.map(&[(address, length, access)]);
        calls! { machine; EFAULT => SCHED_RR_GET_INTERVAL(1, address); }
    }
    assert_eq!(bytes, [0xA5; 18]);
    machine.map(&[(address, 16, PF_W)]);
    calls! { machine; 0 => SCHED_RR_GET_INTERVAL(0, address); }
    assert_eq!((bytes[0], &bytes[1..17], bytes[17]), (0xA5, &[0; 16][..], 0xA5));
}

#[test]
fn a_process_can_limit_itself() {
    const DATA: u64 = 2;
    const STACK: u64 = 3;
    const FILES: u64 = 7;
    const EIGHT_MIB: u64 = 8 << 20;
    let machine = Machine::new();
    let mut limits = [0u64; 2];
    let address = at(&mut limits);
    machine.map(&[(address, 16, PF_R | PF_W)]);
    for (resource, value) in [(STACK, [0x8000, EIGHT_MIB]), (FILES, [1024, 4096]), (DATA, [u64::MAX; 2])] {
        calls! { machine; 0 => GETRLIMIT(resource, address); }
        assert_eq!(limits, value);
        limits = [0; 2];
        calls! { machine; 0 => PRLIMIT64(0, resource, 0, address); 0 => SETRLIMIT(resource, address); }
        assert_eq!(limits, value);
    }
    limits = [1 << 30, 1 << 31];
    calls! { machine; 0 => SETRLIMIT(DATA, address); }
    limits[1] = u64::MAX;
    calls! { machine; EPERM => SETRLIMIT(DATA, address); 0 => GETRLIMIT(DATA, address); }
    assert_eq!(limits, [1 << 30, 1 << 31]);
    machine.allow(&[RESOURCE]);
    limits = [u64::MAX; 2];
    calls! { machine;
        0 => SETRLIMIT(DATA, address);
        EPERM => SETRLIMIT(FILES, address);
        EPERM => SETRLIMIT(STACK, address);
        EINVAL => SETRLIMIT(16, address);
        EFAULT => SETRLIMIT(STACK);
        EINVAL => GETRLIMIT(16);
        EFAULT => GETRLIMIT(STACK, address + 1);
        ESRCH => PRLIMIT64(OTHER, STACK, 0, address);
        EINVAL => PRLIMIT64(1, 16, 0, address);
        EFAULT => PRLIMIT64(1, STACK, 0, address + 1);
        0 => PRLIMIT64(0, STACK);
    }
}

#[test]
fn descriptors_end_at_their_limit() {
    const FILES: u64 = 7;
    const TAKE: u64 = 0;
    let machine = Machine::new();
    let mut limits = [5u64, 1024];
    let address = at(&mut limits);
    machine.map(&[(address, 16, PF_R | PF_W)]);
    calls! { machine;
        9 => DUP2(1, 9);
        0 => SETRLIMIT(FILES, address);
        3 => DUP(1);
        4 => FCNTL(1, TAKE, 4);
        EMFILE => DUP(1);
        EINVAL => FCNTL(1, TAKE, 5);
        EBADF => DUP2(1, 5);
        4 => DUP2(9, 4);
    }
    limits[0] = 6;
    calls! { machine; 0 => SETRLIMIT(FILES, address); 5 => DUP(1); }
}

#[test]
fn a_process_can_ask_for_more_descriptors_than_usual() {
    const FILES: u64 = 7;
    const TAKE: u64 = 0;
    let machine = Machine::new();
    let mut limits = [4096u64; 2];
    let address = at(&mut limits);
    machine.map(&[(address, 16, PF_R | PF_W)]);
    calls! { machine;
        EBADF => DUP2(1, 1024);
        EINVAL => FCNTL(1, TAKE, 1024);
        0 => SETRLIMIT(FILES, address);
        4095 => DUP2(1, 4095);
        1024 => FCNTL(1, TAKE, 1024);
        EMFILE => FCNTL(1, TAKE, 4095);
        EBADF => DUP2(1, 4096);
    }
}

#[test]
fn what_a_process_has_used() {
    let machine = Machine::new();
    let mut limit = [0u64; 2];
    let address = at(&mut limit);
    machine.map(&[(address, 16, PF_W)]);
    calls! { machine;
        EINVAL => GETRUSAGE(-2i64, 0);
        EINVAL => GETRUSAGE(2, 0);
        // Only the lower half counts, and C programs leave the upper one of -1 empty.
        EFAULT => GETRUSAGE(1u64 << 63, 0);
        EFAULT => GETRUSAGE(0xFFFF_FFFFu64, 0);
        EFAULT => GETRUSAGE(0, address);
    }
}

#[test]
fn a_futex_word_is_compared_before_waiting() {
    const WAIT: u64 = 0;
    const WAKE: u64 = 1;
    const PRIVATE: u64 = 128;
    let machine = Machine::new();
    let mut word = 7u32;
    let address = at(&mut word);
    machine.map(&[(address, 4, PF_R)]);
    // Nobody else runs here, so a wait can only time out.
    calls! { machine;
        ETIMEDOUT => FUTEX(address, WAIT | PRIVATE, 7);
        EAGAIN => FUTEX(address, WAIT | PRIVATE, 8);
        EINVAL => FUTEX(address + 1, WAIT, 7);
        EFAULT => FUTEX(address + 4, WAIT, 7);
        0 => FUTEX(address, WAKE | PRIVATE, 1);
        0 => FUTEX(address, WAKE, 1);
        EFAULT => FUTEX(address + 4, WAKE, 1);
        EINVAL => FUTEX(address + 1, WAKE | PRIVATE, 1);
        ENOSYS => FUTEX(address, 2, 0);
    }
}

#[test]
fn a_thread_registers_one_area_for_restartable_sequences() {
    const END: u64 = 1;
    #[repr(align(32))]
    struct Areas([u8; 64]);
    let machine = Machine::new();
    let mut areas = Areas([0xA5; 64]);
    let area = at(&mut areas);
    calls! { machine; EFAULT => RSEQ(area, 32, 0, 5); }
    machine.map(&[(area, 64, PF_R | PF_W)]);
    calls! { machine;
        EINVAL => RSEQ(0, 32, 0, 5);
        EINVAL => RSEQ(area + 1, 32, 0, 5);
        EINVAL => RSEQ(area, 31, 0, 5);
        EINVAL => RSEQ(area, 32, 2, 5);
        EINVAL => RSEQ(area, 32, END, 5);
        // The upper halves do not count.
        0 => RSEQ(area, 1u64 << 32 | 32, 1u64 << 32, 1u64 << 32 | 5);
        EBUSY => RSEQ(area, 32, 0, 5);
        EINVAL => RSEQ(area + 32, 32, 0, 5);
        EPERM => RSEQ(area, 32, 0, 6);
        EPERM => RSEQ(area, 32, END, 6);
        0 => RSEQ(area, 32, 1u64 << 32 | END, 5);
        EINVAL => RSEQ(area, 32, END, 5);
    }
    assert_eq!((&areas.0[..8], areas.0[8]), (&[0; 8][..], 0xA5));
}

#[test]
fn addresses_for_the_end_of_a_thread() {
    let machine = Machine::new();
    let mut answer = [0u64; 2];
    let (head, size) = (at(&mut answer), at(&mut answer) + 8);
    machine.map(&[(head, 16, PF_W)]);
    calls! { machine;
        1 => SET_TID_ADDRESS(0x1234_5678_9ABC_DEF0);
        1 => SET_TID_ADDRESS(0);
        0 => SET_ROBUST_LIST(0x1234_5678_9ABC_DEF0, 24);
        ESRCH => GET_ROBUST_LIST(OTHER, 0, 0);
        ESRCH => GET_ROBUST_LIST(0xFFFF_FFFF, 0, 0);
        0 => GET_ROBUST_LIST(0, head, size);
    }
    for length in [0, 23, 25, 1u64 << 32, u64::MAX] {
        calls! { machine; EINVAL => SET_ROBUST_LIST(1, length); }
    }
    assert_eq!(answer, [0x1234_5678_9ABC_DEF0, 24]);
    calls! { machine; 0 => SET_ROBUST_LIST(0, 24); }
}
