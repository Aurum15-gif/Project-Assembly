//! What a program has used, for `getrusage` and `wait4`: processor time. The rest is zero.

pub const RUSAGE_SIZE: usize = 144;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

use super::scheduling;
use crate::elf64::plan_query::kernel_user_range_writable;

fn record(time: u64, hz: u64) -> [u64; RUSAGE_SIZE / 8] {
    let used = super::clock::nanoseconds(time, hz) / 1000;
    let mut record = [0; RUSAGE_SIZE / 8];
    [record[0], record[1]] = [used / 1_000_000, used % 1_000_000];
    record
}

/// Write a `struct rusage` with this processor time. All of it counts as time
/// outside the kernel, because telling the two apart would slow down every system call.
///
/// # Safety
/// The program may write the 144 bytes there.
pub unsafe fn write(usage: u64, time: u64) {
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    // SAFETY: guaranteed by the caller.
    unsafe { (usage as *mut [u64; RUSAGE_SIZE / 8]).write_unaligned(record(time, hz)) };
}

pub extern "sysv64" fn kernel_user_getrusage(who: i32, usage: u64) -> i64 {
    const CHILDREN: i32 = -1;
    const PROCESS: i32 = 0;
    const THREAD: i32 = 1;
    let time = match who {
        CHILDREN => scheduling::time_of_children(),
        PROCESS => scheduling::used_time().1,
        THREAD => scheduling::used_time().0,
        _ => return ERRNO_EINVAL,
    };
    if kernel_user_range_writable(usage, RUSAGE_SIZE as u64) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: just checked.
    unsafe { write(usage, time) };
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_time_is_told_in_seconds_and_microseconds() {
        let record = super::record(2345, 1000);
        assert_eq!((record[0], record[1]), (2, 345_000));
        assert!(record[2..].iter().all(|&word| word == 0));
    }
}
