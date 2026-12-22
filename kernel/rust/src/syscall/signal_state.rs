//! Linux signal dispositions and blocked-signal mask for the current task.

use super::{nr, IrqFrame};

const SIGNAL_COUNT: usize = 64;
const SIGNAL_COUNT_U64: u64 = 64;
const SIGSET_SIZE: u64 = 8;
const SIGACTION_SIZE: u64 = 32;

const SIGKILL: u64 = 9;
const SIGSTOP: u64 = 19;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const UNBLOCKABLE_MASK: u64 = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[derive(Clone, Copy)]
struct SignalAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

impl SignalAction {
    const DEFAULT: Self = Self { handler: 0, flags: 0, restorer: 0, mask: 0 };
}

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut SIGNAL_ACTIONS: [SignalAction; SIGNAL_COUNT] = [SignalAction::DEFAULT; SIGNAL_COUNT];
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut SIGNAL_MASK: u64 = 0;

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[inline]
fn valid_signal(signum: u64) -> bool {
    signum != 0 && signum <= SIGNAL_COUNT_U64
}

/// Copy a user sigaction record using unaligned word reads.
///
/// # Safety
/// The caller must have validated the complete 32-byte input range.
unsafe fn read_user_action(address: u64) -> SignalAction {
    // SAFETY: the caller validated all four 8-byte words before this read.
    unsafe {
        SignalAction {
            handler: core::ptr::read_unaligned(address as *const u64),
            flags: core::ptr::read_unaligned(address.wrapping_add(8) as *const u64),
            restorer: core::ptr::read_unaligned(address.wrapping_add(16) as *const u64),
            mask: core::ptr::read_unaligned(address.wrapping_add(24) as *const u64),
        }
    }
}

/// Copy a sigaction record to a user buffer using unaligned word writes.
///
/// # Safety
/// The caller must have validated the complete 32-byte output range.
unsafe fn write_user_action(address: u64, action: SignalAction) {
    // SAFETY: the caller validated all four 8-byte words before this write.
    unsafe {
        core::ptr::write_unaligned(address as *mut u64, action.handler);
        core::ptr::write_unaligned(address.wrapping_add(8) as *mut u64, action.flags);
        core::ptr::write_unaligned(address.wrapping_add(16) as *mut u64, action.restorer);
        core::ptr::write_unaligned(address.wrapping_add(24) as *mut u64, action.mask);
    }
}

fn action_from_table(actions: &[SignalAction; SIGNAL_COUNT], signum: u64) -> SignalAction {
    if !valid_signal(signum) {
        return SignalAction::DEFAULT;
    }
    let slot = unsafe { actions.as_ptr().add((signum - 1) as usize) };
    // SAFETY: signum is in 1..=64, so slot points into the fixed-size table.
    unsafe { core::ptr::read_volatile(slot) }
}

/// Implement rt_sigaction with injectable user-range validation.
///
/// The complete new action is copied before oldact is written, so act and
/// oldact may alias without losing the requested disposition.
unsafe fn rt_sigaction_with_validator<F>(
    actions: &mut [SignalAction; SIGNAL_COUNT],
    signum: u64,
    act: u64,
    oldact: u64,
    sigset_size: u64,
    mut is_accessible: F,
) -> i64
where
    F: FnMut(u64, u64, bool) -> bool,
{
    if sigset_size != SIGSET_SIZE || !valid_signal(signum) {
        return ERRNO_EINVAL;
    }
    let replacement = if act == 0 {
        None
    } else {
        if signum == SIGKILL || signum == SIGSTOP {
            return ERRNO_EINVAL;
        }
        if !is_accessible(act, SIGACTION_SIZE, false) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the complete new action was accepted by the range validator.
        Some(unsafe { read_user_action(act) })
    };
    if oldact != 0 && !is_accessible(oldact, SIGACTION_SIZE, true) {
        return ERRNO_EFAULT;
    }

    let previous = action_from_table(actions, signum);
    if oldact != 0 {
        // SAFETY: the complete old-action output range was validated above.
        unsafe { write_user_action(oldact, previous) };
    }
    if let Some(next) = replacement {
        let slot = unsafe { actions.as_mut_ptr().add((signum - 1) as usize) };
        // SAFETY: signum was range-checked and slot is within the action table.
        unsafe { core::ptr::write_volatile(slot, next) };
    }
    0
}

/// Implement rt_sigprocmask with injectable user-range validation.
///
/// The new mask is copied before oldset is written, so set and oldset may alias.
/// SIGKILL and SIGSTOP are always removed from the requested blocked set.
unsafe fn rt_sigprocmask_with_validator<F>(
    mask: &mut u64,
    how: u64,
    set: u64,
    oldset: u64,
    sigset_size: u64,
    mut is_accessible: F,
) -> i64
where
    F: FnMut(u64, u64, bool) -> bool,
{
    if sigset_size != SIGSET_SIZE {
        return ERRNO_EINVAL;
    }
    let requested = if set == 0 {
        None
    } else {
        if how > SIG_SETMASK {
            return ERRNO_EINVAL;
        }
        if !is_accessible(set, SIGSET_SIZE, false) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the complete 8-byte input mask was accepted by the validator.
        Some(unsafe { core::ptr::read_unaligned(set as *const u64) } & !UNBLOCKABLE_MASK)
    };
    if oldset != 0 && !is_accessible(oldset, SIGSET_SIZE, true) {
        return ERRNO_EFAULT;
    }

    let previous = *mask;
    if oldset != 0 {
        // SAFETY: the complete 8-byte output mask was validated above.
        unsafe { core::ptr::write_unaligned(oldset as *mut u64, previous) };
    }
    if let Some(next) = requested {
        *mask = match how {
            SIG_BLOCK => previous | next,
            SIG_UNBLOCK => previous & !next,
            SIG_SETMASK => next,
            _ => return ERRNO_EINVAL,
        };
    }
    0
}

/// Linux rt_sigaction syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_rt_sigaction(
    signum: u64,
    act: u64,
    oldact: u64,
    sigset_size: u64,
) -> i64 {
    // SAFETY: syscall entry serializes access to the current task's signal state.
    unsafe {
        let actions = &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS);
        rt_sigaction_with_validator(actions, signum, act, oldact, sigset_size,
            |address, length, writable| {
                if writable {
                    // SAFETY: kernel checker validates the requested write range.
                    unsafe { kernel_user_range_writable(address, length) != 0 }
                } else {
                    // SAFETY: kernel checker validates the requested read range.
                    unsafe { kernel_user_range_readable(address, length) != 0 }
                }
            })
    }
}

/// Linux rt_sigprocmask syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_rt_sigprocmask(
    how: u64,
    set: u64,
    oldset: u64,
    sigset_size: u64,
) -> i64 {
    // SAFETY: syscall entry serializes access to the current task's signal state.
    unsafe {
        let mask = &mut *core::ptr::addr_of_mut!(SIGNAL_MASK);
        rt_sigprocmask_with_validator(mask, how, set, oldset, sigset_size,
            |address, length, writable| {
                if writable {
                    // SAFETY: kernel checker validates the requested write range.
                    unsafe { kernel_user_range_writable(address, length) != 0 }
                } else {
                    // SAFETY: kernel checker validates the requested read range.
                    unsafe { kernel_user_range_readable(address, length) != 0 }
                }
            })
    }
}

pub(super) enum Delivery {
    Return(i64),
    Terminate(u64),
}

/// kill, tkill and tgkill. Only the calling process can be sent a signal yet;
/// signal zero finds any process.
pub(super) fn send(frame: &IrqFrame) -> Delivery {
    const ESRCH: i64 = -3;
    const ENOSYS: i64 = -38;
    const SIG_IGN: u64 = 1;
    let own = super::task_identity::own_pid();
    let exists = |pid: u64| {
        super::task_identity::current(super::task_identity::PID_OFFSET, pid as u32) == pid as i64
    };

    let (signal, pid) = match frame.rax {
        nr::KILL => (frame.rsi, if frame.rdi == 0 { own } else { frame.rdi }),
        nr::TKILL => (frame.rsi, frame.rdi),
        nr::TGKILL if frame.rdi != frame.rsi => (frame.rdx, 0),
        nr::TGKILL => (frame.rdx, frame.rdi),
        _ => return Delivery::Return(ERRNO_EINVAL),
    };
    if signal > SIGNAL_COUNT_U64 {
        return Delivery::Return(ERRNO_EINVAL);
    }
    if pid == 0 || !exists(pid) {
        return Delivery::Return(ESRCH);
    }
    if signal == 0 {
        return Delivery::Return(0);
    }

    if pid != own {
        return Delivery::Return(ENOSYS);
    }

    match kernel_user_signal_handler(signal) {
        SIG_IGN => Delivery::Return(0),
        // Default-ignore signals and job-control stops in the single-task model.
        0 if matches!(signal, 17..=23 | 28) => Delivery::Return(0),
        0 => Delivery::Terminate(128 + signal),
        // User handler frames are not implemented yet.
        _ => Delivery::Return(ENOSYS),
    }
}

/// Return the registered handler pointer for a valid signal number.
///
/// Shared by signal dispatch and the pipe write path.
#[no_mangle]
pub extern "sysv64" fn kernel_user_signal_handler(signum: u64) -> u64 {
    if !valid_signal(signum) {
        return 0;
    }
    // SAFETY: signum was checked and the table is private to the current task.
    unsafe {
        let slot = core::ptr::addr_of!(SIGNAL_ACTIONS)
            .cast::<SignalAction>()
            .add((signum - 1) as usize);
        core::ptr::read_volatile(slot).handler
    }
}

/// Host-harness adapter for rt_sigaction using live process buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rt_sigaction_host(
    signum: u64, act: u64, oldact: u64, sigset_size: u64,
) -> i64 {
    // SAFETY: host tests pass live buffers; the range validator is injected.
    unsafe {
        let actions = &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS);
        rt_sigaction_with_validator(actions, signum, act, oldact, sigset_size, |_, _, _| true)
    }
}

/// Host-harness adapter for rt_sigprocmask using live process buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rt_sigprocmask_host(
    how: u64, set: u64, oldset: u64, sigset_size: u64,
) -> i64 {
    // SAFETY: host tests pass live buffers; the range validator is injected.
    unsafe {
        let mask = &mut *core::ptr::addr_of_mut!(SIGNAL_MASK);
        rt_sigprocmask_with_validator(mask, how, set, oldset, sigset_size, |_, _, _| true)
    }
}

/// `execve` keeps ignored signals and the mask, and forgets handlers.
#[cfg(target_os = "none")]
pub(super) fn forget_handlers() {
    // SAFETY: the running system call owns its process's state.
    let actions = unsafe { &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS) };
    for action in actions.iter_mut() {
        let handler = if action.handler == 1 { 1 } else { 0 };
        *action = SignalAction { handler, ..SignalAction::DEFAULT };
    }
}

/// Clear all dispositions and the blocked mask before entering a fresh task.
#[no_mangle]
pub extern "sysv64" fn kernel_user_signal_state_reset() {
    // SAFETY: process setup runs while no user task can access the state.
    unsafe {
        let actions = &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS);
        for action in actions.iter_mut() {
            *action = SignalAction::DEFAULT;
        }
        core::ptr::write_volatile(core::ptr::addr_of_mut!(SIGNAL_MASK), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sigaction_size_signal_and_unmodifiable_dispositions() {
        let mut actions = [SignalAction::DEFAULT; SIGNAL_COUNT];
        let mut calls = 0;
        // SAFETY: invalid requests return before pointer reads or writes.
        let wrong_size = unsafe {
            rt_sigaction_with_validator(&mut actions, 0, 0, 0, 4, |_, _, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(wrong_size, ERRNO_EINVAL);
        let bad_signal = unsafe {
            rt_sigaction_with_validator(&mut actions, 65, 0, 0, SIGSET_SIZE, |_, _, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(bad_signal, ERRNO_EINVAL);
        let unmodifiable = unsafe {
            rt_sigaction_with_validator(&mut actions, SIGKILL, 0x1000, 0, SIGSET_SIZE, |_, _, _| {
                calls += 1;
                true
            })
        };
        assert_eq!(unmodifiable, ERRNO_EINVAL);
        assert_eq!(calls, 0);
    }

    #[test]
    fn installs_reads_back_and_preserves_aliased_action_input() {
        let mut actions = [SignalAction::DEFAULT; SIGNAL_COUNT];
        let mut shared = [0x1234_5678_9abc_def0u64, 0x55, 0xfedc_ba98_7654_3210, 0xaa];
        let pointer = shared.as_mut_ptr() as u64;
        // SAFETY: shared is a complete 32-byte input/output record.
        let result = unsafe {
            rt_sigaction_with_validator(&mut actions, 13, pointer, pointer, SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(result, 0);
        assert_eq!(shared, [0; 4]);
        assert_eq!(action_from_table(&actions, 13).handler, 0x1234_5678_9abc_def0);
        assert_eq!(action_from_table(&actions, 13).flags, 0x55);
        assert_eq!(action_from_table(&actions, 13).restorer, 0xfedc_ba98_7654_3210);
        assert_eq!(action_from_table(&actions, 13).mask, 0xaa);
    }

    #[test]
    fn output_validation_failure_does_not_install_a_new_action() {
        let mut actions = [SignalAction::DEFAULT; SIGNAL_COUNT];
        let input = [0x1234, 0, 0, 0];
        let mut calls = 0;
        // SAFETY: input is readable, while the injected validator rejects oldact.
        let result = unsafe {
            rt_sigaction_with_validator(&mut actions, 2, input.as_ptr() as u64, 0x2000,
                SIGSET_SIZE, |_, _, writable| { calls += 1; !writable })
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(calls, 2);
        assert_eq!(action_from_table(&actions, 2).handler, 0);
    }

    #[test]
    fn sigprocmask_blocks_unblocks_and_filters_unblockable_signals() {
        let mut mask = 0u64;
        let requested = (1u64 << 1) | UNBLOCKABLE_MASK;
        let mut previous = u64::MAX;
        // SAFETY: both scalar buffers are valid and fully accessible.
        let set = unsafe {
            rt_sigprocmask_with_validator(&mut mask, SIG_SETMASK,
                &requested as *const u64 as u64, &mut previous as *mut u64 as u64,
                SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(set, 0);
        assert_eq!(previous, 0);
        assert_eq!(mask, 1 << 1);

        let blocked = 1u64 << 3;
        // SAFETY: the input scalar is a live readable buffer.
        let block = unsafe {
            rt_sigprocmask_with_validator(&mut mask, SIG_BLOCK,
                &blocked as *const u64 as u64, 0, SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(block, 0);
        assert_eq!(mask, (1 << 1) | (1 << 3));

        let unblocked = 1u64 << 1;
        // SAFETY: the input scalar is a live readable buffer.
        let unblock = unsafe {
            rt_sigprocmask_with_validator(&mut mask, SIG_UNBLOCK,
                &unblocked as *const u64 as u64, 0, SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(unblock, 0);
        assert_eq!(mask, 1 << 3);
    }

    #[test]
    fn sigprocmask_snapshots_aliased_input_before_copying_old_mask() {
        let mut mask = 1u64 << 2;
        let mut shared = 1u64 << 7;
        let pointer = &mut shared as *mut u64 as u64;
        // SAFETY: shared is a valid 8-byte input/output buffer.
        let result = unsafe {
            rt_sigprocmask_with_validator(&mut mask, SIG_SETMASK, pointer, pointer,
                SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(result, 0);
        assert_eq!(shared, 1 << 2);
        assert_eq!(mask, 1 << 7);
    }

    #[test]
    fn sigprocmask_errors_leave_state_unchanged_and_null_set_ignores_how() {
        let mut mask = 1u64 << 5;
        let requested = 1u64;
        // SAFETY: invalid how is rejected before reading the set.
        let bad_how = unsafe {
            rt_sigprocmask_with_validator(&mut mask, 3, &requested as *const u64 as u64, 0,
                SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(bad_how, ERRNO_EINVAL);
        // SAFETY: range rejection occurs before any read or state change.
        let bad_range = unsafe {
            rt_sigprocmask_with_validator(&mut mask, SIG_BLOCK, 0x1000, 0,
                SIGSET_SIZE, |_, _, _| false)
        };
        assert_eq!(bad_range, ERRNO_EFAULT);
        assert_eq!(mask, 1 << 5);

        let mut previous = 0u64;
        // SAFETY: set is null, so only the live old-mask output is accessed.
        let query = unsafe {
            rt_sigprocmask_with_validator(&mut mask, 99, 0, &mut previous as *mut u64 as u64,
                SIGSET_SIZE, |_, _, _| true)
        };
        assert_eq!(query, 0);
        assert_eq!(previous, 1 << 5);
        assert_eq!(mask, 1 << 5);
    }
}
