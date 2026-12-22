//! Linux rseq registration state for the current task.

const RSEQ_MIN_SIZE: u32 = 32;
const RSEQ_ALIGNMENT: u64 = 32;
const RSEQ_UNREGISTER: u32 = 1;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EPERM: i64 = -1;
const ERRNO_EBUSY: i64 = -16;

#[derive(Clone, Copy)]
struct RseqRegistration {
    pointer: u64,
    length: u32,
    signature: u32,
    registered: bool,
}

impl RseqRegistration {
    const EMPTY: Self = Self {
        pointer: 0,
        length: 0,
        signature: 0,
        registered: false,
    };
}

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut RSEQ_STATE: RseqRegistration = RseqRegistration::EMPTY;

fn rseq_with_validator<F>(
    state: &mut RseqRegistration,
    pointer: u64,
    length: u64,
    flags: u64,
    signature: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    // The original x86 entry path reads these three syscall arguments into
    // 32-bit registers, so preserve its truncation of their upper halves.
    let length = length as u32;
    let flags = flags as u32;
    let signature = signature as u32;

    if flags & !RSEQ_UNREGISTER != 0 {
        return ERRNO_EINVAL;
    }

    if flags == RSEQ_UNREGISTER {
        if !state.registered {
            return ERRNO_EINVAL;
        }
        if state.pointer != pointer || state.length != length {
            return ERRNO_EINVAL;
        }
        if state.signature != signature {
            return ERRNO_EPERM;
        }
        state.pointer = 0;
        state.registered = false;
        return 0;
    }

    if state.registered {
        if state.pointer != pointer || state.length != length {
            return ERRNO_EINVAL;
        }
        if state.signature != signature {
            return ERRNO_EPERM;
        }
        return ERRNO_EBUSY;
    }

    if length < RSEQ_MIN_SIZE || pointer == 0 || pointer & (RSEQ_ALIGNMENT - 1) != 0 {
        return ERRNO_EINVAL;
    }
    if !is_writable(pointer, u64::from(length)) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the complete registered area was validated as writable and
    // its address is 32-byte aligned. The ABI begins with two u32 CPU IDs.
    unsafe {
        core::ptr::write_volatile(pointer as *mut u64, 0);
    }
    state.pointer = pointer;
    state.length = length;
    state.signature = signature;
    state.registered = true;
    0
}

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Linux rseq(ptr, len, flags, sig) registration and unregistration.
#[no_mangle]
pub extern "sysv64" fn kernel_user_rseq(
    pointer: u64,
    length: u64,
    flags: u64,
    signature: u64,
) -> i64 {
    // SAFETY: syscall entry serializes access to the current task's state word.
    unsafe {
        let state = &mut *core::ptr::addr_of_mut!(RSEQ_STATE);
        rseq_with_validator(
            state,
            pointer,
            length,
            flags,
            signature,
            |address, bytes| {
                // SAFETY: kernel_user_range_writable validates the complete user range.
                unsafe { kernel_user_range_writable(address, bytes) != 0 }
            },
        )
    }
}

/// Host harness entry point with an injectable range-check result.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rseq_host(
    pointer: u64,
    length: u64,
    flags: u64,
    signature: u64,
    range_writable: u64,
) -> i64 {
    // SAFETY: host tests pass live aligned buffers when range_writable is true.
    unsafe {
        let state = &mut *core::ptr::addr_of_mut!(RSEQ_STATE);
        rseq_with_validator(
            state,
            pointer,
            length,
            flags,
            signature,
            |address, bytes| range_writable != 0 && address != 0 && bytes >= u64::from(RSEQ_MIN_SIZE),
        )
    }
}

/// Forget the registration, for a new program.
pub(super) fn reset() {
    // SAFETY: the running system call owns its process's state.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(RSEQ_STATE),
            RseqRegistration::EMPTY,
        );
    }
}

/// Reset the registration state between host tests.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rseq_reset() {
    reset();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(32))]
    struct AlignedArea([u8; 64]);

    #[test]
    fn registration_clears_cpu_ids_and_duplicate_registration_is_busy() {
        let mut state = RseqRegistration::EMPTY;
        let mut area = AlignedArea([0xA5; 64]);
        let pointer = area.0.as_mut_ptr() as u64;
        assert_eq!(
            rseq_with_validator(&mut state, pointer, 32, 0, 5, |address, length| {
                address == pointer && length == 32
            }),
            0
        );
        // SAFETY: the registration path just initialized the first eight bytes.
        assert_eq!(unsafe { core::ptr::read_unaligned(pointer as *const u64) }, 0);
        assert_eq!(state.pointer, pointer);
        assert_eq!(state.length, 32);
        assert_eq!(state.signature, 5);
        assert!(state.registered);
        assert_eq!(
            rseq_with_validator(&mut state, pointer, 32, 0, 5, |_, _| true),
            ERRNO_EBUSY
        );
    }

    #[test]
    fn matching_rules_preserve_einval_eperm_and_unregister_order() {
        let mut state = RseqRegistration {
            pointer: 0x9000,
            length: 32,
            signature: 5,
            registered: true,
        };
        assert_eq!(rseq_with_validator(&mut state, 0x9020, 32, 1, 5, |_, _| false), ERRNO_EINVAL);
        assert_eq!(rseq_with_validator(&mut state, 0x9000, 64, 1, 5, |_, _| false), ERRNO_EINVAL);
        assert_eq!(rseq_with_validator(&mut state, 0x9000, 32, 1, 6, |_, _| false), ERRNO_EPERM);
        assert!(state.registered);
        assert_eq!(rseq_with_validator(&mut state, 0x9000, 32, 1, 5, |_, _| false), 0);
        assert!(!state.registered);
        assert_eq!(state.pointer, 0);
        assert_eq!(rseq_with_validator(&mut state, 0x9000, 32, 1, 5, |_, _| false), ERRNO_EINVAL);
    }

    #[test]
    fn rejects_invalid_flags_and_registration_arguments_before_range_check() {
        let mut state = RseqRegistration::EMPTY;
        let mut calls = 0;
        for (pointer, length, flags) in [
            (0x9000, 32, 2),
            (0, 32, 0),
            (0x9001, 32, 0),
            (0x9000, 31, 0),
        ] {
            assert_eq!(
                rseq_with_validator(&mut state, pointer, length, flags, 5, |_, _| {
                    calls += 1;
                    true
                }),
                ERRNO_EINVAL
            );
        }
        assert_eq!(calls, 0);
    }

    #[test]
    fn writable_range_failure_does_not_publish_registration_or_touch_memory() {
        let mut state = RseqRegistration::EMPTY;
        let mut area = AlignedArea([0xA5; 64]);
        let pointer = area.0.as_mut_ptr() as u64;
        assert_eq!(
            rseq_with_validator(&mut state, pointer, 48, 0, 5, |address, length| {
                address == pointer && length == 48 && false
            }),
            ERRNO_EFAULT
        );
        assert!(!state.registered);
        // SAFETY: the failed validator prevented the registration write.
        assert_eq!(unsafe { core::ptr::read_unaligned(pointer as *const u64) }, 0xA5A5_A5A5_A5A5_A5A5);
    }

    #[test]
    fn syscall_arguments_keep_the_existing_32_bit_truncation() {
        let mut state = RseqRegistration::EMPTY;
        let mut area = AlignedArea([0xA5; 64]);
        let pointer = area.0.as_mut_ptr() as u64;
        assert_eq!(
            rseq_with_validator(
                &mut state,
                pointer,
                (1u64 << 32) | 32,
                1u64 << 32,
                (1u64 << 32) | 5,
                |_, _| true,
            ),
            0
        );
        assert_eq!(state.length, 32);
        assert_eq!(state.signature, 5);
    }
}
