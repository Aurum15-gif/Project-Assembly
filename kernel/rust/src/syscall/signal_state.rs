//! Linux signal dispositions and blocked-signal mask for the current task.

use super::{nr, IrqFrame};

pub(super) const SIGNAL_COUNT: usize = 64;
const SIGNAL_COUNT_U64: u64 = 64;
const SIGSET_SIZE: u64 = 8;
const SIGACTION_SIZE: u64 = 32;

const SIGKILL: u64 = 9;
const SIGSTOP: u64 = 19;
const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;
const UNBLOCKABLE_MASK: u64 = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));

const ERRNO_EPERM: i64 = -1;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[derive(Clone, Copy)]
pub struct SignalAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

/// Marks the actions of 32-bit programs, whose handlers expect another frame. Programs do
/// not see it.
const NARROW_FRAME: u64 = 0x0200_0000;

impl SignalAction {
    const DEFAULT: Self = Self { handler: 0, flags: 0, restorer: 0, mask: 0 };
}

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut SIGNAL_ACTIONS: [SignalAction; SIGNAL_COUNT] = [SignalAction::DEFAULT; SIGNAL_COUNT];
#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
static mut SIGNAL_MASK: u64 = 0;

use crate::elf64::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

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
            flags: core::ptr::read_unaligned(address.wrapping_add(8) as *const u64) & !NARROW_FRAME,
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
        core::ptr::write_unaligned(address.wrapping_add(8) as *mut u64, action.flags & !NARROW_FRAME);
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
                    kernel_user_range_writable(address, length) != 0
                } else {
                    // SAFETY: kernel checker validates the requested read range.
                    kernel_user_range_readable(address, length) != 0
                }
            })
    }
}

/// Linux rt_sigprocmask syscall implementation.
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
                    kernel_user_range_writable(address, length) != 0
                } else {
                    // SAFETY: kernel checker validates the requested read range.
                    kernel_user_range_readable(address, length) != 0
                }
            })
    }
}

pub(super) enum Delivery {
    Return(i64),
    Terminate(u64),
}

/// Signals about children, urgent data, the window size and job control. No
/// process can be stopped yet.
fn ignored_by_default(signal: u64) -> bool {
    matches!(signal, 17..=23 | 28)
}

/// What a program tells about a signal that it sends: the code, two numbers and a
/// value, from its `siginfo_t`.
fn read_information(address: u64) -> Option<(i32, [u32; 2], u64)> {
    if kernel_user_range_readable(address, 128) == 0 {
        return None;
    }
    // SAFETY: just checked; user memory may be unaligned.
    let words = unsafe { (address as *const [u32; 8]).read_unaligned() };
    let [_, _, code, _, pid, uid, low, high] = words;
    Some((code as i32, [pid, uid], u64::from(high) << 32 | u64::from(low)))
}

/// `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo`. A signal that ends the caller does so at
/// once; the others are acted on when the call returns.
pub(super) fn send(frame: &IrqFrame) -> Delivery {
    const ESRCH: i64 = -3;
    const SIG_IGN: u64 = 1;
    const SI_TKILL: i32 = -6;
    let (signal, pid, code) = match frame.rax {
        nr::KILL => (frame.rsi, frame.rdi as i32, 0),
        nr::TKILL => (frame.rsi, frame.rdi as i32, SI_TKILL),
        nr::TGKILL | nr::RT_TGSIGQUEUEINFO => (frame.rdx, frame.rsi as i32, SI_TKILL),
        nr::RT_SIGQUEUEINFO => (frame.rsi, frame.rdi as i32, 0),
        _ => return Delivery::Return(ERRNO_EINVAL),
    };
    let information = match frame.rax {
        nr::RT_SIGQUEUEINFO => Some(read_information(frame.rdx)),
        nr::RT_TGSIGQUEUEINFO => Some(read_information(frame.r10)),
        _ => None,
    };
    if information == Some(None) {
        return Delivery::Return(ERRNO_EFAULT);
    }
    let (code, numbers, value) = information.flatten().unwrap_or((code, [0; 2], 0));
    let one = !matches!(frame.rax, nr::KILL | nr::RT_SIGQUEUEINFO);
    let own = if one { super::task_identity::own_tid() } else { super::task_identity::own_pid() } as i32;
    if signal > SIGNAL_COUNT_U64 || (one && pid <= 0) {
        return Delivery::Return(ERRNO_EINVAL);
    }
    #[cfg(target_os = "none")]
    let process = crate::process::kernel::find_thread(pid as u32).map(|thread| thread.pid as i32);
    #[cfg(not(target_os = "none"))]
    let process = Some(pid);
    if information.is_some() {
        if pid <= 0 {
            return Delivery::Return(ESRCH);
        }
        // Only the kernel and `kill` say to others what they are.
        if (code >= 0 || code == SI_TKILL) && process != Some(super::task_identity::own_pid() as i32) {
            return Delivery::Return(if process.is_some() { ERRNO_EPERM } else { ESRCH });
        }
    }
    if matches!(frame.rax, nr::TGKILL | nr::RT_TGSIGQUEUEINFO) && process != Some(frame.rdi as i32) {
        return Delivery::Return(ESRCH);
    }

    // Outside the kernel the caller is alone in its group.
    let alone = cfg!(not(target_os = "none")) && pid == 0;
    if (pid == own || alone) && signal != 0 {
        // SAFETY: the running process's own word.
        let blocked = unsafe { core::ptr::addr_of!(SIGNAL_MASK).read() } >> (signal - 1) & 1 != 0;
        match kernel_user_signal_handler(signal) {
            SIG_IGN => return Delivery::Return(0),
            0 if ignored_by_default(signal) => return Delivery::Return(0),
            // The first process of a namespace cannot end itself this way.
            #[cfg(target_os = "none")]
            0 if crate::process::kernel::leads_space() => return Delivery::Return(0),
            0 if !blocked => return Delivery::Terminate(128 + signal),
            _ => {}
        }
    }
    #[cfg(target_os = "none")]
    return Delivery::Return({
        use crate::process::{kernel, Selection, Sender};
        let group = super::task_identity::current(super::task_identity::PGID_OFFSET, 0) as u32;
        let receivers = if one { Selection::Thread(pid as u32) } else { Selection::from_argument(pid, group) };
        if code > 0 {
            // It speaks of a fault, for example, and not of a sender.
            let [pid, uid] = numbers;
            kernel::send_signal_as(receivers, signal as u32, Sender { code, pid, uid, status: value, is_timer: false })
        } else {
            kernel::send_signal(receivers, signal as u32, code, value)
        }
    });
    // Outside the kernel there is one process and nothing is delivered.
    #[cfg(not(target_os = "none"))]
    {
        let _ = (numbers, value);
        Delivery::Return(if !matches!(pid, 0 | 1) { ESRCH } else if signal == 0 { 0 } else { -38 })
    }
}

/// Send the caller a signal about its own system call, if it handles it.
#[cfg(target_os = "none")]
pub(super) fn raise_handled(signal: u64) {
    if kernel_user_signal_handler(signal) > 1 {
        use crate::process::{kernel, Selection};
        let own = super::task_identity::own_tid() as u32;
        kernel::send_signal(Selection::Thread(own), signal as u32, 0, 0);
    }
}

/// Return the registered handler pointer for a valid signal number.
///
/// Shared by signal dispatch and the pipe write path.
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

/// The mask to return to when a call that brought its own one ends.
#[cfg(target_os = "none")]
#[link_section = ".bss.thread_state"]
static mut SAVED_MASK: Option<u64> = None;

/// What a signal does.
#[cfg(target_os = "none")]
pub(crate) enum Response {
    Ignore,
    End,
    Run(SignalAction),
}

#[cfg(target_os = "none")]
impl SignalAction {
    pub(crate) fn restarts_calls(&self) -> bool {
        self.flags & 0x1000_0000 != 0
    }

    /// Whether the handler expects the frame of a 32-bit program.
    pub(crate) fn expects_narrow_frame(&self) -> bool {
        self.flags & NARROW_FRAME != 0
    }

    pub(crate) fn wants_information(&self) -> bool {
        self.flags & 4 != 0
    }

    pub(crate) fn uses_own_stack(&self) -> bool {
        self.flags & 0x0800_0000 != 0
    }

    /// The handler and the code it returns to, if they can be started.
    pub(crate) fn entry(&self, end: u64) -> Option<(u64, u64)> {
        const SA_RESTORER: u64 = 0x0400_0000;
        (self.flags & SA_RESTORER != 0 && self.handler < end).then_some((self.handler, self.restorer))
    }
}

#[cfg(target_os = "none")]
pub(crate) fn response(signal: u32) -> Response {
    // SAFETY: the running process owns its table.
    let action = action_from_table(unsafe { &*core::ptr::addr_of!(SIGNAL_ACTIONS) }, u64::from(signal));
    match action.handler {
        1 => Response::Ignore,
        0 if ignored_by_default(u64::from(signal)) => Response::Ignore,
        0 => Response::End,
        _ => Response::Run(action),
    }
}

/// The action that was just set is that of a 32-bit program.
#[cfg(target_os = "none")]
pub(super) fn expect_narrow_frame(signal: u64) {
    // SAFETY: the running process owns its table.
    let actions = unsafe { &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS) };
    if let Some(action) = actions.get_mut(signal.wrapping_sub(1) as usize) {
        action.flags |= NARROW_FRAME;
    }
}

/// Block what the action asks for while its handler runs. Returns the mask to
/// restore afterwards.
#[cfg(target_os = "none")]
pub(crate) fn enter_handler(signal: u32, action: SignalAction) -> u64 {
    const SA_NODEFER: u64 = 0x4000_0000;
    const SA_RESETHAND: u64 = 0x8000_0000;
    let own = 1u64.checked_shl(signal.wrapping_sub(1)).unwrap_or(0);
    let blocked = blocked();
    // SAFETY: the running process's own state.
    unsafe {
        if action.flags & SA_RESETHAND != 0 {
            let actions = &mut *core::ptr::addr_of_mut!(SIGNAL_ACTIONS);
            if let Some(slot) = actions.get_mut(signal.wrapping_sub(1) as usize) {
                slot.handler = 0;
            }
        }
        let saved = (*core::ptr::addr_of_mut!(SAVED_MASK)).take();
        set_blocked(blocked | action.mask | if action.flags & SA_NODEFER != 0 { 0 } else { own });
        saved.unwrap_or(blocked)
    }
}

/// Where the kernel has the blocked signals of the running thread.
#[cfg(target_os = "none")]
pub(super) fn mask_address() -> u64 {
    core::ptr::addr_of!(SIGNAL_MASK) as u64
}

/// Where the kernel has what the running process does about signals.
#[cfg(target_os = "none")]
pub(super) fn actions_address() -> u64 {
    core::ptr::addr_of!(SIGNAL_ACTIONS) as u64
}

/// The signals that a process ignores, and those it has a handler for.
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
pub(super) fn ignored_and_caught(actions: impl IntoIterator<Item = SignalAction>) -> [u64; 2] {
    let mut sets = [0; 2];
    for (signal, action) in actions.into_iter().enumerate() {
        let [ignored, caught] = &mut sets;
        match action.handler {
            0 => {}
            1 => *ignored |= 1 << (signal & 63),
            _ => *caught |= 1 << (signal & 63),
        }
    }
    sets
}

#[cfg(target_os = "none")]
pub(crate) fn blocked() -> u64 {
    // SAFETY: the running process's own word.
    unsafe { core::ptr::addr_of!(SIGNAL_MASK).read() }
}

#[cfg(target_os = "none")]
pub(crate) fn set_blocked(mask: u64) {
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(SIGNAL_MASK).write(mask & !UNBLOCKABLE_MASK) }
}

/// Whether ended children leave no trace.
#[cfg(target_os = "none")]
pub(crate) fn forgets_children() -> bool {
    const SA_NOCLDWAIT: u64 = 2;
    // SAFETY: the running process owns its table.
    let action = action_from_table(unsafe { &*core::ptr::addr_of!(SIGNAL_ACTIONS) }, 17);
    action.handler == 1 || action.flags & SA_NOCLDWAIT != 0
}

/// Read a signal set of the caller.
#[cfg(target_os = "none")]
fn read_set(address: u64, size: u64) -> Result<u64, i64> {
    if size != SIGSET_SIZE {
        return Err(ERRNO_EINVAL);
    }
    // SAFETY: the read follows the check of all eight bytes.
    unsafe {
        if kernel_user_range_readable(address, SIGSET_SIZE) == 0 {
            return Err(ERRNO_EFAULT);
        }
        Ok((address as *const u64).read_unaligned())
    }
}

/// Block these signals instead, until the system call in progress completes.
/// A null address changes nothing.
#[cfg(target_os = "none")]
pub(super) fn use_mask(address: u64, size: u64) -> Result<(), i64> {
    if address == 0 {
        return Ok(());
    }
    let mask = read_set(address, size)?;
    // SAFETY: the running process's own word.
    unsafe { (*core::ptr::addr_of_mut!(SAVED_MASK)).get_or_insert(blocked()) };
    set_blocked(mask);
    Ok(())
}

/// The system call in progress completes.
#[cfg(target_os = "none")]
pub(crate) fn restore_mask() {
    // SAFETY: the running process's own word.
    if let Some(mask) = unsafe { (*core::ptr::addr_of_mut!(SAVED_MASK)).take() } {
        set_blocked(mask);
    }
}

#[cfg(target_os = "none")]
pub(super) fn suspend(set: u64, size: u64) -> i64 {
    if set == 0 {
        return ERRNO_EFAULT;
    }
    match use_mask(set, size) {
        Ok(()) => crate::process::kernel::pause(),
        Err(error) => error,
    }
}

/// `rt_sigtimedwait`: take a blocked signal without a handler.
#[cfg(target_os = "none")]
pub(super) fn timed_wait(set: u64, info: u64, timeout: u64, size: u64) -> i64 {
    const ERRNO_EAGAIN: i64 = -11;
    const INFO_SIZE: u64 = 128;
    let wanted = match read_set(set, size) {
        Ok(wanted) => wanted & !UNBLOCKABLE_MASK,
        Err(error) => return error,
    };
    let limit = match super::poll::time_limit(timeout, 1) {
        Ok(limit) => limit,
        Err(error) => return error,
    };
    if info != 0 && kernel_user_range_writable(info, INFO_SIZE) == 0 {
        return ERRNO_EFAULT;
    }
    let Some((signal, record)) = crate::process::kernel::take_signal(wanted) else {
        super::poll::wait(limit);
        return ERRNO_EAGAIN;
    };
    if info != 0 {
        // SAFETY: checked above.
        unsafe { (info as *mut [u32; 32]).write_unaligned(record) };
    }
    i64::from(signal)
}

/// Clear all dispositions and the blocked mask before entering a fresh task.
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
    fn a_process_ignores_or_handles_signals() {
        let action = |handler| SignalAction { handler, ..SignalAction::DEFAULT };
        assert_eq!(ignored_and_caught([1, 0, 0x40_1000, 1].map(action)), [0b1001, 0b100]);
        assert_eq!(ignored_and_caught([action(2); SIGNAL_COUNT]), [0, u64::MAX]);
    }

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
