//! `PR_SET_SYSCALL_USER_DISPATCH`: a program gets the system calls of its own code as signals.
//!
//! Wine uses this for Windows programs that make the calls of Windows themselves. A byte in
//! the program's memory says whether they are meant for Windows at the moment. The calls of
//! one range of addresses, where the C library is, always go to the kernel.

use crate::mm::user_memory::USER_END;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// What the running thread asked for. All zero is off.
#[derive(Clone, Copy)]
struct Settings {
    start: u64,
    length: u64,
    /// The address of the byte, or zero for all calls outside the range.
    selector: u64,
    is_on: bool,
}

const OFF: Settings = Settings { start: 0, length: 0, selector: 0, is_on: false };

#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
static mut SETTINGS: Settings = OFF;

/// What happens to a system call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Call,
    /// `SIGSYS` with the call's number, and the call is not made.
    Signal,
    /// This signal ends the process, because the byte makes no sense.
    End(u32),
}

fn settings(mode: u64, start: u64, length: u64, selector: u64) -> Result<Settings, i64> {
    match mode {
        0 if start | length | selector == 0 => Ok(OFF),
        1 if start != 0 && start.wrapping_add(length) <= start => Err(EINVAL),
        1 if selector >= USER_END => Err(EFAULT),
        1 => Ok(Settings { start, length, selector, is_on: true }),
        _ => Err(EINVAL),
    }
}

/// `next` is the address behind the instruction. `read` reads a byte of the program.
#[cfg(any(test, target_os = "none"))]
fn decide(settings: &Settings, next: u64, read: impl FnOnce(u64) -> Option<u8>) -> Fate {
    const SIGSEGV: u32 = 11;
    const SIGSYS: u32 = 31;
    if !settings.is_on || next.wrapping_sub(settings.start) < settings.length {
        return Fate::Call;
    }
    if settings.selector == 0 {
        return Fate::Signal;
    }
    match read(settings.selector) {
        Some(0) => Fate::Call,
        Some(1) => Fate::Signal,
        Some(_) => Fate::End(SIGSYS),
        None => Fate::End(SIGSEGV),
    }
}

/// The arguments of `prctl` behind the first.
pub(super) fn set(mode: u64, start: u64, length: u64, selector: u64) -> i64 {
    match settings(mode, start, length, selector) {
        Ok(new) => {
            // SAFETY: the running thread's own state; system calls run one at a time.
            unsafe { core::ptr::addr_of_mut!(SETTINGS).write(new) };
            0
        }
        Err(error) => error,
    }
}

/// New threads, processes and programs start without it.
#[cfg(target_os = "none")]
pub fn reset() {
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(SETTINGS).write(OFF) };
}

/// What happens to the system call that the running thread makes before `next`.
#[cfg(target_os = "none")]
pub fn fate(next: u64) -> Fate {
    // SAFETY: as above.
    let settings = unsafe { &*core::ptr::addr_of!(SETTINGS) };
    decide(settings, next, |address| {
        // SAFETY: just checked.
        (super::plan_query::kernel_user_range_readable(address, 1) != 0)
            .then(|| unsafe { (address as *const u8).read_volatile() })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_checked_as_on_linux() {
        assert!(settings(0, 0, 0, 0).is_ok_and(|new| !new.is_on));
        for (arguments, error) in [
            ((0, 1, 0, 0), EINVAL), ((0, 0, 1, 0), EINVAL), ((0, 0, 0, 1), EINVAL), ((2, 0, 0, 0), EINVAL),
            ((1, 5, 0, 0), EINVAL), ((1, 5, u64::MAX, 0), EINVAL), ((1, 0, 0, USER_END), EFAULT),
        ] {
            let (mode, start, length, selector) = arguments;
            assert_eq!(settings(mode, start, length, selector).err(), Some(error), "{arguments:?}");
        }
        assert!(settings(1, 0, 0, 0).is_ok_and(|new| new.is_on));
        assert!(settings(1, 0, u64::MAX, USER_END - 1).is_ok());
    }

    #[test]
    fn the_range_and_the_byte_decide() {
        let unread = |_| -> Option<u8> { panic!("the byte does not matter") };
        assert_eq!(decide(&OFF, 5, unread), Fate::Call);
        let all = settings(1, 100, 10, 0).unwrap();
        for (next, fate) in [(99, Fate::Signal), (100, Fate::Call), (109, Fate::Call), (110, Fate::Signal)] {
            assert_eq!(decide(&all, next, unread), fate, "{next}");
        }
        let chosen = settings(1, 100, 10, 77).unwrap();
        assert_eq!(decide(&chosen, 105, unread), Fate::Call);
        for (byte, fate) in [
            (Some(0), Fate::Call), (Some(1), Fate::Signal), (Some(2), Fate::End(31)), (None, Fate::End(11)),
        ] {
            let read = |address| {
                assert_eq!(address, 77);
                byte
            };
            assert_eq!(decide(&chosen, 5, read), fate);
        }
    }
}
