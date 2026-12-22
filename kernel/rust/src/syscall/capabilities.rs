//! Linux capget(2) and capset(2) for the initial task's capability sets.

use super::{plan_query, IrqFrame};

const ERRNO_EPERM: i64 = -1;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

const CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_SETPCAP: u64 = 1 << 8;
const CAPABILITY_HEADER_SIZE: u64 = 8;
const CAPABILITY_DATA_SIZE: u64 = 24;

const COMPLETED: u32 = 1;
const EXIT: u32 = 2;

use crate::user_capabilities::{CapabilitySets, ALL_CAPABILITIES};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapabilityOperation {
    Get,
    Set,
}

/// Validate the fixed v3 header and preserve the syscall-specific PID errors.
#[cfg(not(test))]
fn validate_header(address: u64, operation: CapabilityOperation) -> Result<(), i64> {
    if plan_query::kernel_user_range_writable(address, CAPABILITY_HEADER_SIZE) == 0 {
        return Err(ERRNO_EFAULT);
    }

    // SAFETY: the complete 8-byte header was checked writable before these
    // unaligned reads. The header may be only byte-aligned in user memory.
    let (version, pid) = unsafe {
        (
            core::ptr::read_unaligned(address as *const u32),
            core::ptr::read_unaligned(address.wrapping_add(4) as *const i32),
        )
    };
    if version != CAPABILITY_VERSION_3 {
        // SAFETY: the writable header check above covers this 4-byte store.
        unsafe {
            core::ptr::write_unaligned(
                address as *mut u32,
                CAPABILITY_VERSION_3,
            )
        };
        return Err(ERRNO_EINVAL);
    }
    if pid < 0 {
        return Err(ERRNO_EINVAL);
    }
    if pid != 0 && ![super::task_identity::own_pid(), super::task_identity::own_tid()].contains(&(pid as u64)) {
        return Err(match operation {
            CapabilityOperation::Get => ERRNO_ESRCH,
            CapabilityOperation::Set => ERRNO_EPERM,
        });
    }
    Ok(())
}

#[inline]
const fn combine_words(low: u32, high: u32) -> u64 {
    low as u64 | ((high as u64) << 32)
}

#[inline]
const fn split_low(value: u64) -> u32 {
    value as u32
}

#[inline]
const fn split_high(value: u64) -> u32 {
    (value >> 32) as u32
}

/// Apply Linux's root capability drop-only rules to a requested replacement.
fn capset_transition(
    current: CapabilitySets,
    requested: CapabilitySets,
) -> Result<CapabilitySets, i64> {
    let next = CapabilitySets {
        effective: requested.effective & ALL_CAPABILITIES,
        permitted: requested.permitted & ALL_CAPABILITIES,
        inheritable: requested.inheritable & ALL_CAPABILITIES,
    };

    if current.effective & CAP_SETPCAP == 0 {
        let inheritable_allowed = current.inheritable | current.permitted;
        if next.inheritable & !inheritable_allowed != 0 {
            return Err(ERRNO_EPERM);
        }
    }
    if next.permitted & !current.permitted != 0 {
        return Err(ERRNO_EPERM);
    }
    if next.effective & !next.permitted != 0 {
        return Err(ERRNO_EPERM);
    }
    Ok(next)
}

#[cfg(not(test))]
fn capget(frame: &IrqFrame) -> i64 {
    if let Err(error) = validate_header(frame.rdi, CapabilityOperation::Get) {
        return error;
    }
    if frame.rsi == 0 {
        // A null data pointer is the supported version-only probe.
        return 0;
    }
    if plan_query::kernel_user_range_writable(frame.rsi, CAPABILITY_DATA_SIZE) == 0 {
        return ERRNO_EFAULT;
    }

    let sets = crate::user_capabilities::current_sets();
    // cap_user_data_t is three unaligned u32 words; the two-record array stores
    // low words first, then high words. The full 24-byte output range passed
    // writable validation before any field is changed.
    unsafe {
        core::ptr::write_unaligned(frame.rsi as *mut u32, split_low(sets.effective));
        core::ptr::write_unaligned(
            frame.rsi.wrapping_add(4) as *mut u32,
            split_low(sets.permitted),
        );
        core::ptr::write_unaligned(
            frame.rsi.wrapping_add(8) as *mut u32,
            split_low(sets.inheritable),
        );
        core::ptr::write_unaligned(
            frame.rsi.wrapping_add(12) as *mut u32,
            split_high(sets.effective),
        );
        core::ptr::write_unaligned(
            frame.rsi.wrapping_add(16) as *mut u32,
            split_high(sets.permitted),
        );
        core::ptr::write_unaligned(
            frame.rsi.wrapping_add(20) as *mut u32,
            split_high(sets.inheritable),
        );
    }
    0
}

#[cfg(not(test))]
fn capset(frame: &IrqFrame) -> i64 {
    if let Err(error) = validate_header(frame.rdi, CapabilityOperation::Set) {
        return error;
    }
    if plan_query::kernel_user_range_readable(frame.rsi, CAPABILITY_DATA_SIZE) == 0 {
        return ERRNO_EFAULT;
    }

    // SAFETY: the complete 24-byte input array was validated readable above.
    let requested = unsafe {
        CapabilitySets {
            effective: combine_words(
                core::ptr::read_unaligned(frame.rsi as *const u32),
                core::ptr::read_unaligned(frame.rsi.wrapping_add(12) as *const u32),
            ),
            permitted: combine_words(
                core::ptr::read_unaligned(frame.rsi.wrapping_add(4) as *const u32),
                core::ptr::read_unaligned(frame.rsi.wrapping_add(16) as *const u32),
            ),
            inheritable: combine_words(
                core::ptr::read_unaligned(frame.rsi.wrapping_add(8) as *const u32),
                core::ptr::read_unaligned(frame.rsi.wrapping_add(20) as *const u32),
            ),
        }
    };
    let current = crate::user_capabilities::current_sets();
    let next = match capset_transition(current, requested) {
        Ok(next) => next,
        Err(error) => return error,
    };
    crate::user_capabilities::publish_sets(next);
    0
}

/// Dispatch capget/capset after validating their complete user buffers.
#[cfg(not(test))]
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    match frame.rax {
        super::nr::CAPGET => capget(frame),
        super::nr::CAPSET => capset(frame),
        _ => ERRNO_EINVAL,
    }
}

/// Native adapter that exercises the production Rust syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_capability_host(
    syscall: u64,
    header: u64,
    data: u64,
) -> i64 {
    let mut frame = IrqFrame {
        rax: syscall,
        rdi: header,
        rsi: data,
        ..IrqFrame::default()
    };
    match super::dispatch::kernel_user_dispatch(&mut frame) {
        COMPLETED => frame.rax as i64,
        EXIT => frame.rdi as i64,
        _ => -38,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: u64 = ALL_CAPABILITIES;

    fn root_sets() -> CapabilitySets {
        CapabilitySets {
            effective: ALL,
            permitted: ALL,
            inheritable: 0,
        }
    }

    #[test]
    fn capset_allows_only_dropping_effective_and_permitted_sets() {
        let current = root_sets();
        let requested = CapabilitySets {
            effective: (1 << 1) | (1 << 8),
            permitted: (1 << 1) | (1 << 8) | (1 << 9),
            inheritable: (1 << 2) | (1 << 40),
        };
        assert_eq!(
            capset_transition(current, requested),
            Ok(requested)
        );
    }

    #[test]
    fn capset_requires_effective_to_be_a_subset_of_new_permitted() {
        let current = root_sets();
        let requested = CapabilitySets {
            effective: 1 << 5,
            permitted: 1 << 4,
            inheritable: 0,
        };
        assert_eq!(capset_transition(current, requested), Err(ERRNO_EPERM));
    }

    #[test]
    fn capset_cannot_restore_a_dropped_permitted_capability() {
        let current = CapabilitySets {
            effective: 1 << 1,
            permitted: (1 << 1) | (1 << 3),
            inheritable: 0,
        };
        let requested = CapabilitySets {
            effective: 1 << 1,
            permitted: (1 << 1) | (1 << 3) | (1 << 9),
            inheritable: 0,
        };
        assert_eq!(capset_transition(current, requested), Err(ERRNO_EPERM));
    }

    #[test]
    fn capset_without_setpcap_can_only_add_inheritable_from_old_inheritable_or_permitted() {
        let current = CapabilitySets {
            effective: 1 << 1,
            permitted: (1 << 1) | (1 << 4),
            inheritable: 1 << 2,
        };
        let allowed = CapabilitySets {
            effective: 1 << 1,
            permitted: (1 << 1) | (1 << 4),
            inheritable: (1 << 2) | (1 << 4),
        };
        assert_eq!(capset_transition(current, allowed), Ok(allowed));

        let denied = CapabilitySets {
            inheritable: (1 << 2) | (1 << 6),
            ..allowed
        };
        assert_eq!(capset_transition(current, denied), Err(ERRNO_EPERM));
    }

    #[test]
    fn capset_with_setpcap_can_expand_inheritable_but_not_permitted() {
        let current = CapabilitySets {
            effective: 1 << 8,
            permitted: (1 << 8) | (1 << 1),
            inheritable: 0,
        };
        let requested = CapabilitySets {
            effective: 1 << 8,
            permitted: (1 << 8) | (1 << 1),
            inheritable: 1 << 40,
        };
        assert_eq!(capset_transition(current, requested), Ok(requested));
        let too_many_permitted = CapabilitySets {
            permitted: current.permitted | (1 << 9),
            ..requested
        };
        assert_eq!(
            capset_transition(current, too_many_permitted),
            Err(ERRNO_EPERM)
        );
    }

    #[test]
    fn capset_ignores_requested_bits_above_capability_forty() {
        let current = root_sets();
        let requested = CapabilitySets {
            effective: 1 << 63,
            permitted: ALL | (1 << 63),
            inheritable: 1 << 63,
        };
        assert_eq!(
            capset_transition(current, requested),
            Ok(CapabilitySets {
                effective: 0,
                permitted: ALL,
                inheritable: 0,
            })
        );
    }

    #[test]
    fn capability_abi_word_split_round_trips_all_forty_one_bits() {
        let value = (1_u64 << 40) | 0x8123_4567;
        assert_eq!(combine_words(split_low(value), split_high(value)), value);
    }
}
