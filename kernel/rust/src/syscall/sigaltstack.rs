//! Linux sigaltstack state and stack_t validation for the single current task.

pub const STACK_T_SIZE: u64 = 24;
pub const SS_DISABLE: u32 = 2;
pub const MINSIGSTKSZ: u64 = 2048;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOMEM: i64 = -12;

#[derive(Clone, Copy)]
struct UserStack {
    sp: u64,
    flags: u32,
    size: u64,
}

#[derive(Clone, Copy)]
struct AltStackState {
    sp: u64,
    size: u64,
    enabled: bool,
}

const DISABLED: AltStackState = AltStackState {
    sp: 0,
    size: 0,
    enabled: false,
};

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut ALTSTACK_STATE: AltStackState = DISABLED;

pub(super) fn reset() {
    // SAFETY: process setup has exclusive access to the single task's stack record.
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(ALTSTACK_STATE), DISABLED) };
}

/// The end of the alternate stack, if there is one and `rsp` is not on it.
#[cfg(target_os = "none")]
pub(crate) fn top(rsp: u64) -> Option<u64> {
    // SAFETY: the running process's own record.
    let state = unsafe { core::ptr::addr_of!(ALTSTACK_STATE).read() };
    let on_it = rsp.wrapping_sub(state.sp).wrapping_sub(1) < state.size;
    (state.enabled && !on_it).then(|| state.sp.wrapping_add(state.size))
}

/// The `stack_t` words a signal frame keeps.
#[cfg(target_os = "none")]
pub(crate) fn record(rsp: u64) -> [u64; 3] {
    // SAFETY: as above.
    let state = unsafe { core::ptr::addr_of!(ALTSTACK_STATE).read() };
    if state.enabled {
        [state.sp, u64::from(top(rsp).is_none()), state.size]
    } else {
        [0, u64::from(SS_DISABLE), 0]
    }
}

/// Take back such words after a handler, which may have changed them.
#[cfg(target_os = "none")]
pub(crate) fn set([sp, flags, size]: [u64; 3]) {
    let enabled = flags as u32 & SS_DISABLE == 0 && size >= MINSIGSTKSZ;
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(ALTSTACK_STATE).write(AltStackState { sp, size, enabled }) };
}

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

unsafe fn read_stack(address: u64) -> UserStack {
    // SAFETY: the caller validated all 24 input bytes before reading any field.
    unsafe {
        UserStack {
            sp: core::ptr::read_unaligned(address as *const u64),
            flags: core::ptr::read_unaligned(address.wrapping_add(8) as *const u32),
            size: core::ptr::read_unaligned(address.wrapping_add(16) as *const u64),
        }
    }
}

unsafe fn write_stack(address: u64, stack: UserStack) {
    // SAFETY: the caller validated all 24 output bytes before writing.
    unsafe {
        core::ptr::write_unaligned(address as *mut u64, stack.sp);
        core::ptr::write_unaligned(address.wrapping_add(8) as *mut u64, u64::from(stack.flags));
        core::ptr::write_unaligned(address.wrapping_add(16) as *mut u64, stack.size);
    }
}

/// Apply sigaltstack semantics using an injectable range validator.
///
/// The new stack is snapshotted before old_stack is written, so the pointers
/// may alias. No state is changed until all requested ranges pass.
unsafe fn sigaltstack_with_validator<F>(
    state: &mut AltStackState,
    new_stack: u64,
    old_stack: u64,
    mut is_accessible: F,
) -> i64
where
    F: FnMut(u64, u64, bool) -> bool,
{
    let requested = if new_stack == 0 {
        None
    } else {
        if !is_accessible(new_stack, STACK_T_SIZE, false) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the validator accepted the complete input stack_t.
        let stack = unsafe { read_stack(new_stack) };
        if stack.flags != 0 && stack.flags != SS_DISABLE {
            return ERRNO_EINVAL;
        }
        if stack.flags != SS_DISABLE && stack.size < MINSIGSTKSZ {
            return ERRNO_ENOMEM;
        }
        Some(stack)
    };

    if old_stack != 0 {
        if !is_accessible(old_stack, STACK_T_SIZE, true) {
            return ERRNO_EFAULT;
        }
        let current = if state.enabled {
            UserStack { sp: state.sp, flags: 0, size: state.size }
        } else {
            UserStack { sp: 0, flags: SS_DISABLE, size: 0 }
        };
        // SAFETY: the validator accepted the complete output stack_t.
        unsafe { write_stack(old_stack, current) };
    }

    if let Some(stack) = requested {
        state.enabled = false;
        if stack.flags != SS_DISABLE {
            state.sp = stack.sp;
            state.size = stack.size;
            state.enabled = true;
        }
    }
    0
}

/// Linux sigaltstack(ss, old_ss) syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_sigaltstack(new_stack: u64, old_stack: u64) -> i64 {
    // SAFETY: one current task owns this state; syscall entry serializes updates.
    unsafe {
        let state = &mut *core::ptr::addr_of_mut!(ALTSTACK_STATE);
        sigaltstack_with_validator(
            state,
            new_stack,
            old_stack,
            |address, length, writable| {
                // SAFETY: the kernel range check validates the complete range.
                if writable {
                    // SAFETY: the kernel checker validates the requested write range.
                    unsafe { kernel_user_range_writable(address, length) != 0 }
                } else {
                    // SAFETY: the kernel checker validates the requested read range.
                    unsafe { kernel_user_range_readable(address, length) != 0 }
                }
            },
        )
    }
}

/// Host-only entry point that exercises the same state machine with test buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_sigaltstack_host(new_stack: u64, old_stack: u64) -> i64 {
    // SAFETY: the host harness supplies live buffers and serializes these calls.
    unsafe {
        let state = &mut *core::ptr::addr_of_mut!(ALTSTACK_STATE);
        sigaltstack_with_validator(state, new_stack, old_stack, |_, _, _| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply<F>(
        state: &mut AltStackState,
        new_stack: u64,
        old_stack: u64,
        validator: F,
    ) -> i64
    where
        F: FnMut(u64, u64, bool) -> bool,
    {
        // SAFETY: tests pass live local buffers or validators that reject
        // before the supplied addresses can be accessed.
        unsafe { sigaltstack_with_validator(state, new_stack, old_stack, validator) }
    }

    unsafe fn seed_stack(address: u64, stack: UserStack) {
        // SAFETY: tests provide a live 24-byte buffer.
        unsafe { write_stack(address, stack) };
    }

    unsafe fn read_stack_for_test(address: u64) -> UserStack {
        // SAFETY: tests provide a live 24-byte buffer.
        unsafe { read_stack(address) }
    }

    #[test]
    fn enables_reads_back_and_disables_the_alternate_stack() {
        let mut state = AltStackState { sp: 0, size: 0, enabled: false };
        let mut input = [0u8; 24];
        let mut output = [0xA5u8; 24];
        let input_ptr = input.as_mut_ptr() as u64;
        let output_ptr = output.as_mut_ptr() as u64;
        // SAFETY: both arrays contain complete stack_t records.
        unsafe { seed_stack(input_ptr, UserStack { sp: 0x1234, flags: 0, size: 2048 }) };
        assert_eq!(apply(&mut state, input_ptr, output_ptr, |_, _, _| true), 0);
        // SAFETY: output is a live 24-byte record.
        let old = unsafe { read_stack_for_test(output_ptr) };
        assert_eq!((old.sp, old.flags, old.size), (0, SS_DISABLE, 0));
        assert_eq!((state.sp, state.size, state.enabled), (0x1234, 2048, true));

        assert_eq!(apply(&mut state, 0, output_ptr, |_, _, _| true), 0);
        // SAFETY: output is a live 24-byte record.
        let current = unsafe { read_stack_for_test(output_ptr) };
        assert_eq!((current.sp, current.flags, current.size), (0x1234, 0, 2048));

        // SAFETY: input is still a live 24-byte record.
        unsafe { seed_stack(input_ptr, UserStack { sp: 0, flags: SS_DISABLE, size: 0 }) };
        assert_eq!(apply(&mut state, input_ptr, 0, |_, _, _| true), 0);
        assert!(!state.enabled);
    }

    #[test]
    fn snapshots_input_before_writing_an_aliased_output() {
        let mut state = AltStackState { sp: 0, size: 0, enabled: false };
        let mut shared = [0u8; 24];
        let ptr = shared.as_mut_ptr() as u64;
        // SAFETY: shared contains a complete input/output stack_t record.
        unsafe { seed_stack(ptr, UserStack { sp: 0xFEDC, flags: 0, size: 4096 }) };
        assert_eq!(apply(&mut state, ptr, ptr, |_, _, _| true), 0);
        // SAFETY: shared now contains the old disabled stack_t output.
        let old = unsafe { read_stack_for_test(ptr) };
        assert_eq!((old.sp, old.flags, old.size), (0, SS_DISABLE, 0));
        assert_eq!((state.sp, state.size, state.enabled), (0xFEDC, 4096, true));
    }

    #[test]
    fn invalid_flags_and_small_sizes_do_not_change_state() {
        let mut state = AltStackState { sp: 0xABCD, size: 4096, enabled: true };
        let mut input = [0u8; 24];
        let ptr = input.as_mut_ptr() as u64;
        // SAFETY: input is a live stack_t record.
        unsafe { seed_stack(ptr, UserStack { sp: 1, flags: 1, size: 4096 }) };
        assert_eq!(apply(&mut state, ptr, 0, |_, _, _| true), ERRNO_EINVAL);
        // SAFETY: input is a live stack_t record.
        unsafe { seed_stack(ptr, UserStack { sp: 1, flags: 0, size: 2047 }) };
        assert_eq!(apply(&mut state, ptr, 0, |_, _, _| true), ERRNO_ENOMEM);
        assert_eq!((state.sp, state.size, state.enabled), (0xABCD, 4096, true));
    }

    #[test]
    fn rejects_unreadable_input_and_unwritable_output_before_state_changes() {
        let mut state = AltStackState { sp: 0x1234, size: 4096, enabled: true };
        assert_eq!(apply(&mut state, 0x1000, 0, |_, _, _| false), ERRNO_EFAULT);
        let mut input = [0u8; 24];
        let ptr = input.as_mut_ptr() as u64;
        // SAFETY: input is a live stack_t record.
        unsafe { seed_stack(ptr, UserStack { sp: 2, flags: 0, size: 2048 }) };
        let mut calls = 0;
        assert_eq!(
            apply(&mut state, ptr, 0x2000, |_, _, writable| {
                calls += 1;
                !writable
            }),
            ERRNO_EFAULT
        );
        assert_eq!(calls, 2);
        assert_eq!((state.sp, state.size, state.enabled), (0x1234, 4096, true));
    }
}
