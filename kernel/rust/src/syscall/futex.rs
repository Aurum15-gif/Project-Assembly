//! Linux futex calls. The checks of each call come first; in the kernel the
//! process table then lets threads wait and wakes them. Outside it there is one
//! thread, so nobody waits and every wait times out.

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_CMD_MASK: u64 = 0x7f;
pub const FUTEX_PRIVATE_FLAG: u64 = 128;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_ETIMEDOUT: i64 = -110;
const ERRNO_ENOSYS: i64 = -38;
const FUTEX_WORD_SIZE: u64 = 4;

use crate::elf64::plan_query::kernel_user_range_readable;

/// Execute WAIT/WAKE with an injectable user-range validator.
///
/// Here there are no futex waiters: WAKE always returns zero, while
/// WAIT returns EAGAIN for a value mismatch and ETIMEDOUT when it matches.
#[cfg(not(target_os = "none"))]
unsafe fn futex_with_validator<F>(
    address: u64,
    operation: u64,
    expected: u64,
    mut is_readable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    match operation & FUTEX_CMD_MASK {
        FUTEX_WAKE => {
            if address & (FUTEX_WORD_SIZE - 1) != 0 {
                return ERRNO_EINVAL;
            }
            if operation & FUTEX_PRIVATE_FLAG == 0
                && !is_readable(address, FUTEX_WORD_SIZE)
            {
                return ERRNO_EFAULT;
            }
            0
        }
        FUTEX_WAIT => {
            if address & (FUTEX_WORD_SIZE - 1) != 0 {
                return ERRNO_EINVAL;
            }
            if !is_readable(address, FUTEX_WORD_SIZE) {
                return ERRNO_EFAULT;
            }
            // SAFETY: the validator accepted the complete aligned 4-byte word.
            let actual = unsafe { core::ptr::read_volatile(address as *const u32) };
            if actual != expected as u32 {
                ERRNO_EAGAIN
            } else {
                ERRNO_ETIMEDOUT
            }
        }
        _ => ERRNO_ENOSYS,
    }
}

/// Linux futex(uaddr, op, val, ...) syscall implementation.
///
/// # Safety
/// User addresses are validated by the kernel range checker before dereference.
#[cfg(not(target_os = "none"))]
pub extern "sysv64" fn kernel_user_futex_syscall(
    address: u64,
    operation: u64,
    expected: u64,
) -> i64 {
    // SAFETY: kernel_user_range_readable validates the complete user range.
    unsafe {
        futex_with_validator(address, operation, expected, |user_address, length| {
            // SAFETY: the kernel range checker validates this user address range.
            kernel_user_range_readable(user_address, length) != 0
        })
    }
}

/// The arithmetic of FUTEX_WAKE_OP: the new value of the second word, and
/// whether its old value also wakes threads that wait for it.
#[cfg(any(test, target_os = "none"))]
fn wake_operation(encoded: u32, old: u32) -> Option<(u32, bool)> {
    // Both operands are signed numbers of twelve bits.
    let operand = ((encoded << 8) as i32 >> 20) as u32;
    let compared = (encoded << 20) as i32 >> 20;
    let operand = if encoded >> 31 != 0 { 1u32.wrapping_shl(operand) } else { operand };
    let new = match encoded >> 28 & 7 {
        0 => operand,
        1 => old.wrapping_add(operand),
        2 => old | operand,
        3 => old & !operand,
        4 => old ^ operand,
        _ => return None,
    };
    let value = old as i32;
    let wakes = match encoded >> 24 & 15 {
        0 => value == compared,
        1 => value != compared,
        2 => value < compared,
        3 => value <= compared,
        4 => value > compared,
        5 => value >= compared,
        _ => return None,
    };
    Some((new, wakes))
}

#[cfg(target_os = "none")]
pub(super) use kernel::{futex, futex2_requeue, futex2_wait, futex2_wake, futex_waitv};

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::process::threads;
    use crate::syscall::{clock_entry, plan_query, sleep, IrqFrame};

    const REQUEUE: u64 = 3;
    const CMP_REQUEUE: u64 = 4;
    const WAKE_OP: u64 = 5;
    const LOCK_PI: u64 = 6;
    const UNLOCK_PI: u64 = 7;
    const TRYLOCK_PI: u64 = 8;
    /// As `LOCK_PI`, whose time is always that of the day.
    const LOCK_PI2: u64 = 13;
    const WAIT_BITSET: u64 = 9;
    const WAKE_BITSET: u64 = 10;
    const CLOCK_REALTIME_FLAG: u64 = 256;
    const ALL: u32 = u32::MAX;
    const NEVER: u64 = u64::MAX;

    /// The processor time at which a timeout ends.
    fn deadline(address: u64, absolute: bool, realtime: bool) -> Result<u64, i64> {
        const SECOND: u64 = 1_000_000_000;
        if address == 0 {
            return Ok(NEVER);
        }
        if plan_query::kernel_user_range_readable(address, 16) == 0 {
            return Err(ERRNO_EFAULT);
        }
        // SAFETY: both words were just checked; they may be unaligned.
        let [seconds, nanoseconds] = unsafe { (address as *const [i64; 2]).read_unaligned() };
        if seconds < 0 || !(0..SECOND as i64).contains(&nanoseconds) {
            return Err(ERRNO_EINVAL);
        }
        let (base, hz, epoch) = clock_entry::clock_snapshot();
        let mut seconds = seconds as u64;
        if absolute && realtime {
            let Some(rest) = seconds.checked_sub(epoch) else { return Ok(0) };
            seconds = rest;
        }
        // Nobody waits for more than thirty years.
        let time = seconds.min(SECOND) * SECOND + nanoseconds as u64;
        // SAFETY: RDTSC only reads the processor's counter.
        let start = if absolute { base } else { unsafe { core::arch::x86_64::_rdtsc() } };
        Ok(start.saturating_add(sleep::ticks_for_nanoseconds(time, hz)))
    }

    /// futex(address, operation, value, timeout or second count, second
    /// address, third value).
    pub(in crate::syscall) fn futex(frame: &IrqFrame) -> i64 {
        let (address, operation, value) = (frame.rdi, frame.rsi & 0xffff_ffff, frame.rdx as u32);
        let (second_count, second, third) = (frame.r10 as u32, frame.r8, frame.r9 as u32);
        let command = operation & FUTEX_CMD_MASK;
        let realtime = operation & CLOCK_REALTIME_FLAG != 0;
        if operation & !(FUTEX_CMD_MASK | FUTEX_PRIVATE_FLAG | CLOCK_REALTIME_FLAG) != 0
            || realtime && !matches!(command, FUTEX_WAIT | WAIT_BITSET | LOCK_PI2)
        {
            return ERRNO_ENOSYS;
        }
        let result = match command {
            FUTEX_WAIT => deadline(frame.r10, false, false)
                .and_then(|until| threads::futex_wait(address, value, ALL, until)),
            WAIT_BITSET => deadline(frame.r10, true, realtime)
                .and_then(|until| threads::futex_wait(address, value, third, until)),
            FUTEX_WAKE => threads::futex_wake(address, ALL, value),
            WAKE_BITSET => threads::futex_wake(address, third, value),
            REQUEUE => threads::futex_requeue(address, second, value, second_count, None),
            CMP_REQUEUE => threads::futex_requeue(address, second, value, second_count, Some(third)),
            WAKE_OP => threads::futex_wake_and_change(
                address, second, value, second_count, |old| wake_operation(third, old),
            ),
            LOCK_PI | LOCK_PI2 => deadline(frame.r10, true, realtime || command == LOCK_PI)
                .and_then(|until| threads::futex_lock(address, Some(until))),
            TRYLOCK_PI => threads::futex_lock(address, None),
            UNLOCK_PI => threads::futex_unlock(address),
            _ => Err(ERRNO_ENOSYS),
        };
        result.unwrap_or_else(|error| error)
    }

    /// futex_wait(address, value, mask, flags, timeout, clock).
    pub(in crate::syscall) fn futex2_wait(frame: &IrqFrame) -> i64 {
        let (address, value, mask) = (frame.rdi, frame.rsi, frame.rdx);
        match kernel_user_futex2_wait_compat(address, value, mask, frame.r10, frame.r8, frame.r9) {
            // The value is the expected one.
            ERRNO_ETIMEDOUT => deadline(frame.r8, true, frame.r9 == 0)
                .and_then(|until| threads::futex_wait(address, value as u32, mask as u32, until))
                .unwrap_or_else(|error| error),
            result => result,
        }
    }

    /// futex_waitv(waiters, count, flags, timeout, clock).
    pub(in crate::syscall) fn futex_waitv(frame: &IrqFrame) -> i64 {
        let (waiters, count) = (frame.rdi, frame.rsi);
        match kernel_user_futex_waitv_compat(waiters, count, frame.rdx, frame.r10, frame.r8) {
            // All have the expected values.
            ERRNO_ETIMEDOUT => deadline(frame.r10, true, frame.r8 as u32 == 0)
                .and_then(|until| threads::futex_wait_for_any(count as u32, until, |place| {
                    let entry = waiters + u64::from(place) * WAITV_ENTRY_SIZE;
                    // SAFETY: the check covered all entries.
                    unsafe { (read_user_u64(entry + 8), read_user_u32(entry)) }
                }))
                .unwrap_or_else(|error| error),
            result => result,
        }
    }

    /// futex_requeue(waiters, flags, count to wake, count to move), after its checks.
    pub(in crate::syscall) fn futex2_requeue(
        [from, to]: [u64; 2], value: u32, wake: u32, requeue: u32,
    ) -> Result<i64, i64> {
        threads::futex_requeue(from, to, wake, requeue, Some(value))
    }

    /// futex_wake(address, mask, count, flags), after its checks.
    pub(in crate::syscall) fn futex2_wake(address: u64, mask: u32, count: u32) -> Result<i64, i64> {
        // Unlike the old call, this one can wake nobody.
        if count == 0 { Ok(0) } else { threads::futex_wake(address, mask, count) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_operations_change_and_compare_the_old_value() {
        let encode = |shift: u32, change: u32, compare: u32, operand: i32, compared: i32| {
            shift << 31 | change << 28 | compare << 24
                | (operand as u32 & 0xfff) << 12 | compared as u32 & 0xfff
        };
        assert_eq!(wake_operation(encode(0, 0, 0, 7, 1), 1), Some((7, true)));
        assert_eq!(wake_operation(encode(0, 1, 4, -1, 1), 1), Some((0, false)));
        assert_eq!(wake_operation(encode(1, 2, 1, 5, 0), 1), Some((33, true)));
        assert_eq!(wake_operation(encode(0, 3, 2, 3, 0), u32::MAX), Some((u32::MAX - 3, true)));
        assert_eq!(wake_operation(encode(0, 4, 5, 3, 3), 2), Some((1, false)));
        assert_eq!(wake_operation(encode(0, 5, 0, 0, 0), 0), None);
        assert_eq!(wake_operation(encode(0, 0, 6, 0, 0), 0), None);
    }

    fn run<F>(address: u64, operation: u64, expected: u64, validator: F) -> i64
    where
        F: FnMut(u64, u64) -> bool,
    {
        // SAFETY: tests either provide a live address accepted by validator
        // or reject before the supplied address can be dereferenced.
        unsafe { futex_with_validator(address, operation, expected, validator) }
    }

    #[test]
    fn wake_returns_zero_and_private_wake_skips_readability_check() {
        let mut calls = 0;
        assert_eq!(run(0x1000, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 0, |_, _| {
            calls += 1;
            false
        }), 0);
        assert_eq!(calls, 0);
        assert_eq!(run(0x1000, FUTEX_WAKE, 0, |address, length| {
            address == 0x1000 && length == FUTEX_WORD_SIZE
        }), 0);
    }

    #[test]
    fn wake_checks_alignment_before_range_validation() {
        let mut calls = 0;
        assert_eq!(run(0x1001, FUTEX_WAKE, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_EINVAL);
        assert_eq!(calls, 0);
    }

    #[test]
    fn shared_wake_returns_efault_when_address_is_not_readable() {
        assert_eq!(run(0x1000, FUTEX_WAKE, 0, |_, _| false), ERRNO_EFAULT);
    }

    #[test]
    fn wait_compares_the_low_32_bits_of_the_expected_value() {
        let mut word = 0x1234_5678u32;
        let address = &mut word as *mut u32 as u64;
        assert_eq!(run(address, FUTEX_WAIT, 0xFFFF_1234_5678, |_, length| {
            length == FUTEX_WORD_SIZE
        }), ERRNO_ETIMEDOUT);
        assert_eq!(run(address, FUTEX_WAIT, 0x8765_4321, |_, _| true), ERRNO_EAGAIN);
    }

    #[test]
    fn wait_validates_alignment_and_readability_before_loading() {
        let mut calls = 0;
        assert_eq!(run(0x1001, FUTEX_WAIT, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_EINVAL);
        assert_eq!(calls, 0);
        assert_eq!(run(0x1000, FUTEX_WAIT, 0, |_, _| false), ERRNO_EFAULT);
    }

    #[test]
    fn unknown_commands_return_enosys_without_range_checks() {
        let mut calls = 0;
        assert_eq!(run(0x1000, 2, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_ENOSYS);
        assert_eq!(calls, 0);
    }
}

pub const FUTEX_32: u64 = 2;
pub const FUTEX_WAITV_MAX: u32 = 128;
const WAITV_ENTRY_SIZE: u64 = 24;
const WAITV_PRIVATE: u32 = 128;

/// # Safety
/// The caller must have validated four readable bytes at the supplied address.
unsafe fn read_user_u32(address:u64)->u32 {
    // SAFETY: callers validate the containing user range first.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
/// # Safety
/// The caller must have validated eight readable bytes at the supplied address.
unsafe fn read_user_u64(address:u64)->u64 {
    // SAFETY: callers validate the containing user range first.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}
/// # Safety
/// The caller must have validated four readable bytes at an aligned address.
unsafe fn read_word(address:u64)->u32 {
    // SAFETY: callers validate the aligned four-byte futex word first.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}

/// futex_waitv validation and value comparison.
///
/// # Safety
/// A validator result of true must guarantee that the complete supplied byte
/// range is readable for the duration of the call.
unsafe fn waitv_with_validator<F>(
    waiters:u64,nr:u64,flags:u64,timeout:u64,clockid:u64,mut readable:F
)->i64 where F:FnMut(u64,u64)->bool {
    let count=nr as u32;
    if flags as u32!=0 || count==0 || count>FUTEX_WAITV_MAX {
        return ERRNO_EINVAL;
    }
    if timeout!=0 && clockid>1 {
        return ERRNO_EINVAL;
    }
    let bytes=u64::from(count)*WAITV_ENTRY_SIZE;
    if waiters.checked_add(bytes).is_none() || !readable(waiters,bytes) {
        return ERRNO_EFAULT;
    }

    let mut i=0u32;
    while i<count {
        let offset=u64::from(i)*WAITV_ENTRY_SIZE;
        let Some(flags_at)=waiters.checked_add(offset+16) else { return ERRNO_EFAULT; };
        let Some(reserved_at)=waiters.checked_add(offset+20) else { return ERRNO_EFAULT; };
        let Some(address_at)=waiters.checked_add(offset+8) else { return ERRNO_EFAULT; };
        // SAFETY: the entire waiter array has passed readable().
        let entry_flags=unsafe { read_user_u32(flags_at) };
        if entry_flags & !WAITV_PRIVATE != FUTEX_32 as u32 {
            return ERRNO_EINVAL;
        }
        // SAFETY: the entire waiter array has passed readable().
        if unsafe { read_user_u32(reserved_at) }!=0 {
            return ERRNO_EINVAL;
        }
        // SAFETY: the entire waiter array has passed readable().
        let address=unsafe { read_user_u64(address_at) };
        if address & (FUTEX_WORD_SIZE-1)!=0 {
            return ERRNO_EINVAL;
        }
        i+=1;
    }

    i=0;
    while i<count {
        let offset=u64::from(i)*WAITV_ENTRY_SIZE;
        let Some(value_at)=waiters.checked_add(offset) else { return ERRNO_EFAULT; };
        let Some(address_at)=waiters.checked_add(offset+8) else { return ERRNO_EFAULT; };
        // SAFETY: the entire waiter array has passed readable().
        let expected=unsafe { read_user_u32(value_at) };
        // SAFETY: the entire waiter array has passed readable().
        let address=unsafe { read_user_u64(address_at) };
        if !readable(address,FUTEX_WORD_SIZE) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the per-word readable check accepted this aligned word.
        if unsafe { read_word(address) }!=expected {
            return ERRNO_EAGAIN;
        }
        i+=1;
    }
    ERRNO_ETIMEDOUT
}

/// Single-task futex2_wait validation and value comparison.
///
/// # Safety
/// A validator result of true must guarantee that the complete supplied byte
/// range is readable for the duration of the call.
unsafe fn futex2_wait_with_validator<F>(
    address:u64,expected:u64,mask:u64,flags:u64,_timeout:u64,clockid:u64,mut readable:F
)->i64 where F:FnMut(u64,u64)->bool {
    if flags & 0xffff_ffff_0000_0000!=0
        || (flags as u32) & !WAITV_PRIVATE != FUTEX_32 as u32
        || address & (FUTEX_WORD_SIZE-1)!=0
        || mask as u32==0
        || clockid>1
    {
        return ERRNO_EINVAL;
    }
    if !readable(address,FUTEX_WORD_SIZE) {
        return ERRNO_EFAULT;
    }
    // SAFETY: the readable check accepted the aligned four-byte word.
    if unsafe { read_word(address) }!=expected as u32 {
        ERRNO_EAGAIN
    } else {
        ERRNO_ETIMEDOUT
    }
}

pub extern "sysv64" fn kernel_user_futex_waitv_compat(
    waiters:u64,nr:u64,flags:u64,timeout:u64,clockid:u64
)->i64 {
    // SAFETY: the kernel range checker validates each address before access.
    unsafe {
        waitv_with_validator(waiters,nr,flags,timeout,clockid,|address,length| {
            // SAFETY: the kernel range checker validates this user range.
            kernel_user_range_readable(address,length)!=0
        })
    }
}

pub extern "sysv64" fn kernel_user_futex2_wait_compat(
    address:u64,expected:u64,mask:u64,flags:u64,timeout:u64,clockid:u64
)->i64 {
    // SAFETY: the kernel range checker validates the word before access.
    unsafe {
        futex2_wait_with_validator(address,expected,mask,flags,timeout,clockid,|at,len| {
            // SAFETY: the kernel range checker validates this user range.
            kernel_user_range_readable(at,len)!=0
        })
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    use core::cell::Cell;

    #[repr(C)]
    struct Waiter { value:u64, address:u64, flags:u32, reserved:u32 }

    fn run_waitv(entries:&[Waiter],flags:u64,timeout:u64,clockid:u64,validator:impl FnMut(u64,u64)->bool)->i64 {
        // SAFETY: entries and every futex word referenced by them are live.
        unsafe {
            waitv_with_validator(entries.as_ptr() as u64,entries.len() as u64,flags,timeout,clockid,validator)
        }
    }

    #[test]
    fn waitv_matches_all_words_and_reports_any_mismatch() {
        let mut a=0x1234_5678u32;
        let mut b=0xABCD_EF01u32;
        let entries=[
            Waiter{value:u64::from(a),address:&mut a as *mut u32 as u64,flags:FUTEX_32 as u32,reserved:0},
            Waiter{value:u64::from(b),address:&mut b as *mut u32 as u64,flags:(FUTEX_32 as u32)|WAITV_PRIVATE,reserved:0},
        ];
        assert_eq!(run_waitv(&entries,0,0,9,|_,_|true),ERRNO_ETIMEDOUT);
        b^=1;
        assert_eq!(run_waitv(&entries,0,0,0,|_,_|true),ERRNO_EAGAIN);
    }

    #[test]
    fn waitv_validates_arguments_and_array_before_word_checks() {
        let mut word=4u32;
        let entries=[Waiter{value:4,address:&mut word as *mut u32 as u64,flags:FUTEX_32 as u32,reserved:0}];
        let calls=Cell::new(0);
        let mk_validator=|| {
            let calls=&calls;
            move |_,_| { calls.set(calls.get()+1); true }
        };
        assert_eq!(unsafe{waitv_with_validator(0,1,1,0,0,mk_validator())},ERRNO_EINVAL);
        assert_eq!(unsafe{waitv_with_validator(0,0,0,0,0,mk_validator())},ERRNO_EINVAL);
        assert_eq!(unsafe{waitv_with_validator(0,129,0,0,0,mk_validator())},ERRNO_EINVAL);
        assert_eq!(unsafe{waitv_with_validator(0,1,0,1,2,mk_validator())},ERRNO_EINVAL);
        assert_eq!(calls.get(),0);
        assert_eq!(run_waitv(&entries,1u64<<32,0,u64::MAX,|_,_|true),ERRNO_ETIMEDOUT);
        // Only the low halves of the count, the flags and the clock count.
        assert_eq!(
            unsafe{waitv_with_validator(entries.as_ptr() as u64,1u64<<32|1,1u64<<32,0,1u64<<32|99,|_,_|true)},
            ERRNO_ETIMEDOUT
        );
        assert_eq!(
            unsafe{waitv_with_validator(u64::MAX-8,1,0,0,0,|_,_|true)},
            ERRNO_EFAULT
        );
    }

    #[test]
    fn waitv_checks_all_metadata_before_any_futex_word() {
        let mut word=0u32;
        for (flags,reserved,address) in [
            (1,0,&mut word as *mut u32 as u64),
            (FUTEX_32 as u32,1,&mut word as *mut u32 as u64),
            (FUTEX_32 as u32,0,(&mut word as *mut u32 as u64)+1),
        ] {
            let entries=[Waiter{value:0,address,flags,reserved}];
            let calls=Cell::new(0);
            assert_eq!(run_waitv(&entries,0,0,0,|_,_|{calls.set(calls.get()+1);true}),ERRNO_EINVAL);
            assert_eq!(calls.get(),1);
        }
    }

    #[test]
    fn waitv_returns_efault_for_unreadable_futex_word() {
        let mut word=1u32;
        let entries=[Waiter{value:1,address:&mut word as *mut u32 as u64,flags:FUTEX_32 as u32,reserved:0}];
        let calls=Cell::new(0);
        assert_eq!(
            run_waitv(&entries,0,0,0,|_,_|{let n=calls.get();calls.set(n+1);n<1}),
            ERRNO_EFAULT
        );
        assert_eq!(calls.get(),2);
    }

    #[test]
    fn futex2_wait_checks_low_word_and_validates_flags_mask_alignment_clock() {
        let mut word=0x1234_5678u32;
        let address=&mut word as *mut u32 as u64;
        assert_eq!(
            unsafe{futex2_wait_with_validator(address,0xFFFF_1234_5678,u64::MAX,FUTEX_32,100,1,|_,_|true)},
            ERRNO_ETIMEDOUT
        );
        assert_eq!(
            unsafe{futex2_wait_with_validator(address,0x1234_5678,1,FUTEX_32|u64::from(WAITV_PRIVATE),u64::MAX,0,|_,_|true)},
            ERRNO_ETIMEDOUT
        );
        assert_eq!(
            unsafe{futex2_wait_with_validator(address,1,1,FUTEX_32,0,0,|_,_|true)},
            ERRNO_EAGAIN
        );
        for (at,mask,flags,clock) in [
            (address,0,FUTEX_32,0),
            (address+1,1,FUTEX_32,0),
            (address,1,0,0),
            (address,1,FUTEX_32|(1u64<<32),0),
            (address,1,1,0),
            (address,1,FUTEX_32,2),
        ] {
            assert_eq!(
                unsafe{futex2_wait_with_validator(at,0,mask,flags,0,clock,|_,_|true)},
                ERRNO_EINVAL
            );
        }
    }

    #[test]
    fn futex2_wait_returns_efault_when_word_is_unreadable() {
        let mut word=0u32;
        assert_eq!(
            unsafe{futex2_wait_with_validator(&mut word as *mut u32 as u64,0,1,FUTEX_32,0,0,|_,_|false)},
            ERRNO_EFAULT
        );
    }
}
