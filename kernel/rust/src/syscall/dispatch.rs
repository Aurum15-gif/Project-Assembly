//! Linux x86-64 syscall routing on the validated, normalized interrupt frame.

use super::{
    futex, getcpu, getrusage, itimer, nr, personality, robust_list, rseq,
    sched_getaffinity, sched_priority_range, sched_rr_interval, sched_setaffinity,
    set_tid_address, task_identity as task, IrqFrame,
};

/// Return one after writing the syscall result, including negative errno values.
/// A zero return leaves the entire frame intact for the remaining entry code.
#[no_mangle]
pub extern "sysv64" fn kernel_user_dispatch(frame: &mut IrqFrame) -> u32 {
    let (a, b, c) = (frame.rdi, frame.rsi, frame.rdx);
    let result = match frame.rax {
        nr::GETPID => task::current(task::PID_OFFSET, 0),
        nr::GETTID => task::current(task::TID_OFFSET, 0),
        nr::GETPPID => task::current(task::PPID_OFFSET, 0),
        nr::GETPGRP => task::current(task::PGID_OFFSET, 0),
        nr::GETPGID => task::current(task::PGID_OFFSET, a as u32),
        nr::GETSID => task::current(task::SID_OFFSET, a as u32),
        nr::SETPGID => task::setpgid(a as u32, b as i32),
        nr::SETSID => task::setsid(),

        nr::SCHED_YIELD => 0, // No other runnable user task.
        nr::SCHED_GET_PRIORITY_MAX | nr::SCHED_GET_PRIORITY_MIN => {
            sched_priority_range::kernel_user_sched_priority_range(frame.rax, a)
        }
        nr::SCHED_RR_GET_INTERVAL => {
            sched_rr_interval::kernel_user_sched_rr_interval(a as i64, b)
        }
        nr::SCHED_SETAFFINITY => sched_setaffinity::kernel_user_sched_setaffinity(a, b, c),
        nr::SCHED_GETAFFINITY => sched_getaffinity::kernel_user_sched_getaffinity(a, b, c),
        nr::GETCPU => getcpu::kernel_user_getcpu(a, b),
        nr::GETRUSAGE => getrusage::kernel_user_getrusage(a as i64, b),
        nr::GETITIMER => itimer::kernel_user_getitimer(a, b),
        nr::PRCTL => super::prctl::prctl(frame),
        nr::PERSONALITY => personality::kernel_user_personality(a) as i64,
        nr::FUTEX => futex::kernel_user_futex_syscall(a, b, c),
        nr::SET_TID_ADDRESS => set_tid_address::kernel_user_set_tid_address(a) as i64,
        nr::SET_ROBUST_LIST => robust_list::kernel_user_set_robust_list(a, b),
        nr::GET_ROBUST_LIST => robust_list::kernel_user_get_robust_list(a as u32, b, c),
        nr::RSEQ => rseq::kernel_user_rseq(a, b, c, frame.r10),
        _ => return 0,
    };

    frame.rax = result as u64;
    1
}
