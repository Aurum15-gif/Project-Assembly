//! Process controls for the current Linux task.

use core::sync::atomic::{AtomicU8, Ordering};

use super::prctl_name::{kernel_user_prctl_name_get, kernel_user_prctl_name_set, TASK_COMM_LEN};
use super::IrqFrame;

const SET_PDEATHSIG: u64 = 1;
const GET_PDEATHSIG: u64 = 2;
const GET_DUMPABLE: u64 = 3;
const SET_DUMPABLE: u64 = 4;
const GET_KEEPCAPS: u64 = 7;
const SET_KEEPCAPS: u64 = 8;
const SET_NAME: u64 = 15;
const GET_NAME: u64 = 16;
const GET_SECCOMP: u64 = 21;
#[cfg(target_os = "none")]
const SET_SECCOMP: u64 = 22;
const CAPBSET_READ: u64 = 23;
const SET_TIMERSLACK: u64 = 29;
const GET_TIMERSLACK: u64 = 30;
const SET_CHILD_SUBREAPER: u64 = 36;
const GET_CHILD_SUBREAPER: u64 = 37;
const SET_NO_NEW_PRIVS: u64 = 38;
const GET_NO_NEW_PRIVS: u64 = 39;
const SET_THP_DISABLE: u64 = 41;
const GET_THP_DISABLE: u64 = 42;

const SIGNAL_MAX: u64 = 64;
const CAP_LAST_CAP: u64 = 40;
const TIMER_SLACK_NS: u64 = 50_000;
const DEFAULT_NAME: &[u8; TASK_COMM_LEN] = b"init\0\0\0\0\0\0\0\0\0\0\0\0";
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

struct Controls {
    timer_slack: u64,
    name: [u8; TASK_COMM_LEN],
    name_set: u8,
    parent_signal: u8,
    dumpable: bool,
    subreaper: bool,
    thp_disabled: bool,
}

impl Controls {
    /// All zero, as the kernel's per-process variables start. `reset` comes
    /// before the first program that uses these controls.
    const UNSET: Self = Self { timer_slack: 0, dumpable: false, ..Self::INITIAL };

    const INITIAL: Self = Self {
        timer_slack: TIMER_SLACK_NS,
        name: [0; TASK_COMM_LEN],
        name_set: 0,
        parent_signal: 0,
        dumpable: true,
        subreaper: false,
        thp_disabled: false,
    };

    fn set_name(&mut self, ptr: u64) -> i64 {
        // SAFETY: the validator accepts arbitrary user addresses and checks the whole record.
        if unsafe { kernel_user_range_readable(ptr, TASK_COMM_LEN as u64) } == 0 {
            return EFAULT;
        }
        // SAFETY: the input was validated and is disjoint from the task's kernel storage.
        unsafe { kernel_user_prctl_name_set(ptr as *const u8, self.name.as_mut_ptr(), &mut self.name_set) }
    }

    fn get_name(&self, ptr: u64) -> i64 {
        // SAFETY: the validator checks the complete output before the copy.
        if unsafe { kernel_user_range_writable(ptr, TASK_COMM_LEN as u64) } == 0 {
            return EFAULT;
        }
        // SAFETY: the user range is writable and disjoint from the live kernel records.
        unsafe {
            kernel_user_prctl_name_get(
                ptr as *mut u8,
                self.name.as_ptr(),
                &self.name_set,
                DEFAULT_NAME.as_ptr(),
            )
        }
    }

    fn apply(&mut self, frame: &IrqFrame) -> i64 {
        let arg = frame.rsi;
        let rest_zero = frame.rdx | frame.r10 | frame.r8 == 0;
        match frame.rdi {
            SET_PDEATHSIG if arg <= SIGNAL_MAX => self.parent_signal = arg as u8,
            GET_PDEATHSIG => return put_int(arg, u32::from(self.parent_signal)),
            SET_DUMPABLE if arg <= 1 => self.dumpable = arg != 0,
            GET_DUMPABLE => return self.dumpable as i64,
            SET_KEEPCAPS if arg <= 1 => KEEP_CAPS.store(arg as u8, Ordering::Relaxed),
            GET_KEEPCAPS => return keep_caps() as i64,
            SET_NAME => return self.set_name(arg),
            GET_NAME => return self.get_name(arg),
            #[cfg(target_os = "none")]
            GET_SECCOMP => return super::seccomp::kernel::mode(),
            #[cfg(not(target_os = "none"))]
            GET_SECCOMP => return 0,
            #[cfg(target_os = "none")]
            SET_SECCOMP if arg == 1 => return super::seccomp::kernel::set_strict(),
            #[cfg(target_os = "none")]
            SET_SECCOMP if arg == 2 => return super::seccomp::kernel::set_filter(0, frame.rdx),
            CAPBSET_READ if arg <= CAP_LAST_CAP => return 1,
            SET_TIMERSLACK => self.timer_slack = if arg == 0 { TIMER_SLACK_NS } else { arg },
            GET_TIMERSLACK => return self.timer_slack as i64,
            SET_CHILD_SUBREAPER => self.subreaper = arg != 0,
            GET_CHILD_SUBREAPER => return put_int(arg, u32::from(self.subreaper)),
            SET_NO_NEW_PRIVS if arg == 1 && rest_zero => set_no_new_privs(),
            GET_NO_NEW_PRIVS if arg == 0 && rest_zero => return has_no_new_privs() as i64,
            SET_THP_DISABLE if rest_zero => self.thp_disabled = arg != 0,
            GET_THP_DISABLE if arg == 0 && rest_zero => return self.thp_disabled as i64,
            _ => return EINVAL,
        }
        0
    }
}

fn put_int(ptr: u64, value: u32) -> i64 {
    // SAFETY: the validator accepts arbitrary user addresses.
    if unsafe { kernel_user_range_writable(ptr, 4) } == 0 {
        return EFAULT;
    }
    // SAFETY: the entire word is writable, with no alignment requirement.
    unsafe { core::ptr::write_unaligned(ptr as *mut u32, value) };
    0
}

#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
static mut CONTROLS: Controls =
    if cfg!(target_os = "none") { Controls::UNSET } else { Controls::INITIAL };

// UID changes also read this flag. Keep the single-byte ABI for the host harness.
#[cfg_attr(not(target_os = "none"), export_name = "kernel_user_keepcaps")]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static KEEP_CAPS: AtomicU8 = AtomicU8::new(0);

pub(super) fn keep_caps() -> bool {
    KEEP_CAPS.load(Ordering::Relaxed) != 0
}

/// Never give this thread more rights when it starts a program.
#[cfg(target_os = "none")]
use crate::process::kernel::{has_no_new_privs, set_no_new_privs};

#[cfg(not(target_os = "none"))]
static NO_NEW_PRIVS: AtomicU8 = AtomicU8::new(0);
#[cfg(not(target_os = "none"))]
fn set_no_new_privs() {
    NO_NEW_PRIVS.store(1, Ordering::Relaxed);
}
#[cfg(not(target_os = "none"))]
fn has_no_new_privs() -> bool {
    NO_NEW_PRIVS.load(Ordering::Relaxed) != 0
}

/// Where the kernel has the running thread's name.
#[cfg(target_os = "none")]
pub(super) fn name_address() -> u64 {
    // SAFETY: only the address of a field is computed.
    unsafe { core::ptr::addr_of!(CONTROLS.name) as u64 }
}

pub(super) fn reset() {
    // SAFETY: process setup has exclusive access before the new task is entered.
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(CONTROLS), Controls::INITIAL) };
    KEEP_CAPS.store(0, Ordering::Relaxed);
    #[cfg(not(target_os = "none"))]
    NO_NEW_PRIVS.store(0, Ordering::Relaxed);
}

/// Take the name of a new program and drop what does not survive `execve`.
#[cfg(target_os = "none")]
pub(crate) fn start_program(name: &[u8]) {
    // SAFETY: as for `prctl`.
    let controls = unsafe { &mut *core::ptr::addr_of_mut!(CONTROLS) };
    controls.name = [0; TASK_COMM_LEN];
    for (to, from) in controls.name.iter_mut().take(TASK_COMM_LEN - 1).zip(name) {
        *to = *from;
    }
    controls.name_set = 1;
    controls.dumpable = true;
    KEEP_CAPS.store(0, Ordering::Relaxed);
}

pub(super) fn prctl(frame: &IrqFrame) -> i64 {
    // SAFETY: only the serialized syscall path of the bootstrap task accesses this state.
    let controls = unsafe { &mut *core::ptr::addr_of_mut!(CONTROLS) };
    controls.apply(frame)
}
