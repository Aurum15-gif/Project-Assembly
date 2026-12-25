//! What a process may use: `getrlimit`, `setrlimit` and `prlimit64`.
//!
//! The limits for descriptors and for the stack of the next program count, as
//! do those for priorities, which `scheduling` has. The others are only kept.

use super::fd_table::{NOFILE_LIMIT, USUAL_LIMIT};
use super::{nr, scheduling, IrqFrame};
use crate::elf64::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

const RESOURCES: usize = 16;
const STACK: u64 = 3;
const DESCRIPTORS: u64 = 7;
const INIT_PID: u64 = 1;
const RECORD_BYTES: u64 = 16;
const CAP_SYS_RESOURCE: u32 = 24;
/// The most that a stack can have, and what it has without a limit.
const STACK_BYTES: u64 = 8 << 20;
/// A stack has room for its first arguments, whatever the limit says.
#[cfg(any(test, target_os = "none"))]
const LEAST_STACK: u64 = 1 << 20;

const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// What counts now, and how far the process may raise that again.
type Limit = [u64; 2];

/// Inverted, so that a process begins without limits. A child has those of
/// its parent, and a new program keeps them.
#[allow(non_upper_case_globals)]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_limits: [Limit; RESOURCES] = [[0; 2]; RESOURCES];

#[cfg(target_os = "none")]
use crate::storage::kernel_user_stack_bytes;

#[cfg(not(target_os = "none"))]
#[allow(non_upper_case_globals)]
static mut kernel_user_stack_bytes: u64 = 0x8000;

fn row(resource: u64) -> Option<*mut Limit> {
    let index = usize::try_from(resource).ok().filter(|&index| index < RESOURCES)?;
    Some(address!(kernel_user_limits, *mut Limit).wrapping_add(index))
}

/// The most that anyone can have of it.
fn most(resource: u64) -> u64 {
    match resource {
        STACK => STACK_BYTES,
        DESCRIPTORS => NOFILE_LIMIT as u64,
        _ => u64::MAX,
    }
}

fn limit(resource: u64) -> Option<Limit> {
    if let Some(limit) = scheduling::limit(resource) {
        return Some(limit);
    }
    // SAFETY: a row of the running process, whose system calls run one at a time.
    let stored = unsafe { row(resource)?.read() };
    let mut limit = stored.map(|word| most(resource).min(!word));
    if let (STACK, [0, _]) = (resource, stored) {
        // SAFETY: a word of the running process.
        limit[0] = unsafe { address!(kernel_user_stack_bytes, *const u64).read() };
    }
    if resource == DESCRIPTORS {
        limit[0] = descriptors();
    }
    Some(limit)
}

fn set(resource: u64, new: Limit) -> Result<(), i64> {
    let old = limit(resource).ok_or(EINVAL)?;
    if new[0] > new[1] {
        return Err(EINVAL);
    }
    if new[1] > most(resource) || new[1] > old[1] && !scheduling::has(CAP_SYS_RESOURCE) {
        return Err(EPERM);
    }
    if scheduling::limit(resource).is_some() {
        scheduling::set_limit(resource, new);
    } else if let Some(row) = row(resource) {
        // SAFETY: as in `limit`.
        unsafe { row.write(new.map(|word| !word)) };
    }
    Ok(())
}

/// One more than the highest descriptor that the process may open.
pub(super) fn descriptors() -> u64 {
    // SAFETY: as in `limit`.
    let stored = unsafe { address!(kernel_user_limits, *const Limit).add(DESCRIPTORS as usize).read() };
    if stored[0] == 0 { USUAL_LIMIT as u64 } else { (NOFILE_LIMIT as u64).min(!stored[0]) }
}

/// The bytes of the stack of a program that starts now. It gets memory only
/// where it is used.
#[cfg(target_os = "none")]
pub(super) fn new_stack() -> u64 {
    // SAFETY: as in `limit`.
    let stored = unsafe { address!(kernel_user_limits, *const Limit).add(STACK as usize).read() };
    stack_within(!stored[0])
}

#[cfg(any(test, target_os = "none"))]
fn stack_within(limit: u64) -> u64 {
    const PAGE: u64 = 4096;
    limit.clamp(LEAST_STACK, STACK_BYTES) & !(PAGE - 1)
}

/// `prlimit64` may leave out either record, which is then at zero.
fn change(pid: u64, resource: u64, new: Option<u64>, old: Option<u64>) -> Result<(), i64> {
    if pid > INIT_PID {
        return Err(ESRCH);
    }
    let before = limit(resource).ok_or(EINVAL)?;
    if let Some(new) = new {
        if kernel_user_range_readable(new, RECORD_BYTES) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: the whole record can be read; programs need not align it.
        set(resource, unsafe { (new as *const Limit).read_unaligned() })?;
    }
    if let Some(old) = old {
        if kernel_user_range_writable(old, RECORD_BYTES) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: the whole record can be written.
        unsafe { (old as *mut Limit).write_unaligned(before) };
    }
    Ok(())
}

pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    let given = |address: u64| (address != 0).then_some(address);
    match frame.rax {
        nr::GETRLIMIT => change(0, frame.rdi, None, Some(frame.rsi)),
        nr::SETRLIMIT => change(0, frame.rdi, Some(frame.rsi), None),
        _ => change(frame.rdi, frame.rsi, given(frame.rdx), given(frame.r10)),
    }
    .err()
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_stack_follows_the_limit_within_bounds() {
        for (limit, bytes) in [
            (u64::MAX, STACK_BYTES), (STACK_BYTES, STACK_BYTES), (0x20_0fff, 0x20_0000), (0, LEAST_STACK),
        ] {
            assert_eq!(stack_within(limit), bytes);
        }
    }
}
