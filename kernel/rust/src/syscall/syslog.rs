//! Linux syslog(2) action and output-buffer validation for the empty log.

use super::{credentials, plan_query, IrqFrame};

const CAP_SYSLOG: u64 = 1 << 34;
const SYSLOG_BUFFER_SIZE: i64 = 4096;

const ACTION_CLOSE: u32 = 0;
const ACTION_OPEN: u32 = 1;
const ACTION_READ: u32 = 2;
const ACTION_READ_ALL: u32 = 3;
const ACTION_READ_CLEAR: u32 = 4;
const ACTION_SIZE_BUFFER: u32 = 10;

const ERRNO_EPERM: i64 = -1;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

/// Apply the syslog action contract using injected capability and user-range
/// queries. The capability callback is lazy: READ_ALL and SIZE_BUFFER do not
/// consult it, matching Linux's unprivileged actions.
fn syslog_result<C, W>(
    action: u32,
    buffer: u64,
    length: i32,
    mut load_effective_capabilities: C,
    mut is_writable: W,
) -> i64
where
    C: FnMut() -> u64,
    W: FnMut(u64, u64) -> bool,
{
    if action > ACTION_SIZE_BUFFER {
        return ERRNO_EINVAL;
    }
    if action == ACTION_SIZE_BUFFER {
        return SYSLOG_BUFFER_SIZE;
    }
    if action != ACTION_READ_ALL && load_effective_capabilities() & CAP_SYSLOG == 0 {
        return ERRNO_EPERM;
    }

    if action == ACTION_READ || action == ACTION_READ_ALL || action == ACTION_READ_CLEAR {
        if buffer == 0 || length < 0 {
            return ERRNO_EINVAL;
        }
        if length == 0 {
            return 0;
        }
        if !is_writable(buffer, length as u64) {
            return ERRNO_EFAULT;
        }
        // The kernel log is currently empty, so a valid read copies no bytes.
        return 0;
    }

    // CLOSE, OPEN, CONSOLE_OFF/ON, CONSOLE_LEVEL, SIZE_UNREAD and SIZE_MIN
    // are successful no-ops for the empty-log implementation.
    0
}

/// Handle the legacy syslog action set from the normalized syscall frame.
pub(super) fn kernel_user_syslog(frame: &IrqFrame) -> i64 {
    let action = frame.rdi as u32;
    let buffer = frame.rsi;
    // The assembly ABI sign-extended the low 32 bits of the int length.
    let length = frame.rdx as u32 as i32;
    syslog_result(
        action,
        buffer,
        length,
        credentials::current_effective_capabilities,
        |address, length| plan_query::kernel_user_range_writable(address, length) != 0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn rejects_unknown_actions_without_loading_capabilities() {
        let calls = Cell::new(0);
        let result = syslog_result(11, 0, -1, || {
            calls.set(calls.get() + 1);
            0
        }, |_, _| false);
        assert_eq!(result, ERRNO_EINVAL);
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn buffer_size_query_is_unprivileged_and_does_not_validate_a_buffer() {
        let cap_calls = Cell::new(0);
        let range_calls = Cell::new(0);
        let result = syslog_result(ACTION_SIZE_BUFFER, 0, -1, || {
            cap_calls.set(cap_calls.get() + 1);
            0
        }, |_, _| {
            range_calls.set(range_calls.get() + 1);
            false
        });
        assert_eq!(result, SYSLOG_BUFFER_SIZE);
        assert_eq!(cap_calls.get(), 0);
        assert_eq!(range_calls.get(), 0);
    }

    #[test]
    fn read_all_is_unprivileged_but_requires_a_nonnull_buffer() {
        let cap_calls = Cell::new(0);
        let range_calls = Cell::new(0);
        let null = syslog_result(ACTION_READ_ALL, 0, 8, || {
            cap_calls.set(cap_calls.get() + 1);
            0
        }, |_, _| {
            range_calls.set(range_calls.get() + 1);
            true
        });
        assert_eq!(null, ERRNO_EINVAL);

        let result = syslog_result(ACTION_READ_ALL, 0x400000, 8, || {
            cap_calls.set(cap_calls.get() + 1);
            0
        }, |address, length| {
            range_calls.set(range_calls.get() + 1);
            address == 0x400000 && length == 8
        });
        assert_eq!(result, 0);
        assert_eq!(cap_calls.get(), 0);
        assert_eq!(range_calls.get(), 1);
    }

    #[test]
    fn privileged_actions_check_capabilities_before_read_arguments() {
        let result = syslog_result(ACTION_READ, 0, -1, || 0, |_, _| true);
        assert_eq!(result, ERRNO_EPERM);

        let result = syslog_result(ACTION_CLOSE, 0, 0, || 0, |_, _| true);
        assert_eq!(result, ERRNO_EPERM);

        let result = syslog_result(ACTION_READ_CLEAR, 0, 0, || CAP_SYSLOG, |_, _| true);
        assert_eq!(result, ERRNO_EINVAL);
    }

    #[test]
    fn read_actions_validate_pointer_length_and_writable_range_in_order() {
        let checks = Cell::new(0);
        assert_eq!(
            syslog_result(ACTION_READ_ALL, 0x400000, -1, || 0, |_, _| {
                checks.set(checks.get() + 1);
                true
            }),
            ERRNO_EINVAL
        );
        assert_eq!(checks.get(), 0);

        assert_eq!(
            syslog_result(ACTION_READ_ALL, 0x400000, 0, || 0, |_, _| {
                checks.set(checks.get() + 1);
                true
            }),
            0
        );
        assert_eq!(checks.get(), 0);

        assert_eq!(
            syslog_result(ACTION_READ_ALL, 0x400000, 16, || 0, |address, length| {
                checks.set(checks.get() + 1);
                address == 0x400000 && length == 16
            }),
            0
        );
        assert_eq!(checks.get(), 1);

        assert_eq!(
            syslog_result(ACTION_READ_ALL, 0x400000, 16, || 0, |_, _| false),
            ERRNO_EFAULT
        );
    }

    #[test]
    fn other_actions_are_capability_gated_successful_noops() {
        for action in [
            ACTION_CLOSE,
            ACTION_OPEN,
            5, // CONSOLE_OFF
            6, // CONSOLE_ON
            7, // CONSOLE_LEVEL
            8, // SIZE_UNREAD
            9, // SIZE_MIN
        ] {
            assert_eq!(syslog_result(action, 0, 0, || CAP_SYSLOG, |_, _| false), 0);
        }
    }

    #[test]
    fn syscall_frame_truncates_action_and_length_to_linux_int_widths() {
        let frame = IrqFrame {
            rdi: (1u64 << 32) | u64::from(ACTION_SIZE_BUFFER),
            rdx: 1u64 << 32,
            ..IrqFrame::default()
        };
        assert_eq!(
            syslog_result(
                frame.rdi as u32,
                frame.rsi,
                frame.rdx as u32 as i32,
                || 0,
                |_, _| false
            ),
            SYSLOG_BUFFER_SIZE
        );
    }
}
