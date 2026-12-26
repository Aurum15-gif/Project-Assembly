//! On which processors a thread may run: `sched_getaffinity` and `sched_setaffinity`.
//!
//! A mask has one bit for each processor. The first process always stays on the first one,
//! whatever its mask says.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::scheduling::{caller, table};
use super::task_identity::known;

const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
/// The longest mask that the kernel looks at.
const BYTES: u64 = 8;

/// The mask of the processors that run programs.
pub(super) fn active() -> u64 {
    #[cfg(target_os = "none")]
    return crate::process::processors::kernel::active_mask();
    #[cfg(not(target_os = "none"))]
    1
}

pub(super) fn get(thread: u64, length: u64, mask: u64) -> i64 {
    let Some(thread) = table().find_running(known(thread as u32)) else { return ESRCH };
    if length < BYTES || length % BYTES != 0 {
        return EINVAL;
    }
    if kernel_user_range_writable(mask, BYTES) == 0 {
        return EFAULT;
    }
    // SAFETY: just checked.
    unsafe { (mask as *mut u64).write_unaligned(active() & !thread.excluded) };
    BYTES as i64
}

pub(super) fn set(thread: u64, length: u64, mask: u64) -> i64 {
    let read = length.min(BYTES);
    if read != 0 && kernel_user_range_readable(mask, read) == 0 {
        return EFAULT;
    }
    let allowed = (0..read).fold(0, |allowed, index| {
        // SAFETY: just checked.
        allowed | u64::from(unsafe { ((mask + index) as *const u8).read() }) << (8 * index)
    });
    let table = table();
    let caller = caller(table);
    let number = known(thread as u32);
    if let Err(error) = table.may_exclude(number, caller) {
        return error;
    }
    if allowed & active() == 0 {
        return EINVAL;
    }
    table.exclude(number, !allowed);
    #[cfg(target_os = "none")]
    crate::process::kernel::obey_exclusions();
    0
}
