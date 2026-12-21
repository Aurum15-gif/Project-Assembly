//! Linux page-location queries for the one-node, one-process system.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::IrqFrame;

const MOVE: u32 = 2;
const MOVE_ALL: u32 = 4;
const CAP_SYS_NICE: u64 = 1 << 23;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const ENODEV: i32 = -19;
const EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_caps_load() -> u64;
}

/// Rust dispatcher entry preserving the current effective CAP_SYS_NICE set.
#[no_mangle]
pub extern "sysv64" fn kernel_user_move_pages_dispatch(frame: &IrqFrame) -> i64 {
    // SAFETY: the capability helper reads only kernel-owned capability state.
    let effective = unsafe { kernel_user_caps_load() };
    kernel_user_move_pages(frame, effective)
}

/// Either task spelling (self or PID 1) refers to the same set of pages.
/// The single available node has no migration destination.
#[no_mangle]
pub extern "sysv64" fn kernel_user_migrate_pages(frame: &IrqFrame) -> i64 {
    if frame.rdi as u32 > 1 {
        return ESRCH;
    }
    if frame.rsi > 1 {
        for mask in [frame.rdx, frame.r10] {
            if mask != 0 && kernel_user_range_readable(mask, 8) == 0 {
                return EFAULT;
            }
        }
    }
    0
}

/// Report a status for each page. An invalid target node takes precedence
/// over an unreadable page. Invalid arrays fail before any status is stored.
#[no_mangle]
pub extern "sysv64" fn kernel_user_move_pages(frame: &IrqFrame, effective: u64) -> i64 {
    let flags = frame.r9 as u32;
    if flags & !(MOVE | MOVE_ALL) != 0 {
        return EINVAL;
    }
    if flags & MOVE_ALL != 0 && effective & CAP_SYS_NICE == 0 {
        return EPERM;
    }
    if frame.rdi as u32 > 1 {
        return ESRCH;
    }

    let (count, pages, nodes, status) = (frame.rsi, frame.rdx, frame.r10, frame.r8);
    if count == 0 {
        return 0;
    }
    // Preserve the entry path's count ceiling. It also bounds every offset
    // and byte count below before multiplication.
    if count >= 1 << 28
        || kernel_user_range_readable(pages, count * 8) == 0
        || (nodes != 0 && kernel_user_range_readable(nodes, count * 4) == 0)
        || kernel_user_range_writable(status, count * 4) == 0
    {
        return EFAULT;
    }

    // Use unaligned raw accesses in index order. User arrays may overlap.
    for index in 0..count as usize {
        // SAFETY: a non-null node array was checked for count full words.
        let other_node = nodes != 0
            && unsafe { (nodes as *const u32).add(index).read_unaligned() != 0 };
        let result = if other_node {
            ENODEV
        } else {
            // SAFETY: the complete address array was validated. The address
            // itself is only queried against the plan, never dereferenced.
            let page = unsafe { (pages as *const u64).add(index).read_unaligned() };
            if kernel_user_range_readable(page, 1) != 0 { 0 } else { EFAULT as i32 }
        };
        // SAFETY: the full count of output words is writable in the active plan.
        unsafe { (status as *mut i32).add(index).write_unaligned(result) };
    }
    0
}
#[cfg(test)]
mod dispatch_tests {
    use super::*;

    #[test]
    fn migrate_pages_checks_pid_before_mask_access() {
        let mut frame = IrqFrame::default();
        frame.rdi = 2;
        frame.rsi = 2;
        frame.rdx = 0;
        frame.r10 = 0;
        assert_eq!(kernel_user_migrate_pages(&frame), ESRCH);

        frame.rdi = 1;
        frame.rsi = 1;
        assert_eq!(kernel_user_migrate_pages(&frame), 0);
    }

    #[test]
    fn move_pages_preserves_flag_capability_pid_precedence_and_empty_query() {
        let mut frame = IrqFrame::default();
        frame.rdi = 2;
        frame.r9 = u64::from(MOVE_ALL);
        assert_eq!(kernel_user_move_pages(&frame, 0), EPERM);

        frame.r9 = 0;
        assert_eq!(kernel_user_move_pages(&frame, 0), ESRCH);

        frame.rdi = 1;
        frame.rsi = 0;
        assert_eq!(kernel_user_move_pages(&frame, 0), 0);
    }
}

