//! Linux getrlimit/prlimit64 fixed resource limits for the current task.

use super::IrqFrame;

const RLIMIT_COUNT: u64 = 16;
const RLIMIT_STACK: u64 = 3;
const RLIMIT_NOFILE: u64 = 7;
const NOFILE_LIMIT: u64 = 1024;
const INIT_PID: u64 = 1;
const SYS_GETRLIMIT: u64 = 97;
const SYS_SETRLIMIT: u64 = 160;
const RLIMIT_RECORD_SIZE: u64 = 16;

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EPERM: i64 = -1;

const SYS_PRLIMIT64: u64 = 302;

#[cfg(target_os = "none")]
extern "C" {
    static mut kernel_user_stack_bytes: u64;
}

#[cfg(not(target_os = "none"))]
static mut HOST_STACK_BYTES: u64 = 0x8000;

#[cfg(target_os = "none")]
fn current_stack_bytes() -> u64 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the NASM-owned stack-size word address
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_stack_bytes,
            options(nomem, nostack, preserves_flags)
        );
    }
    // SAFETY: the process stack-size word is kernel-owned and remains resident.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

#[cfg(not(target_os = "none"))]
fn current_stack_bytes() -> u64 {
    // SAFETY: host harness tests serialize access to this local process fixture.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(HOST_STACK_BYTES)) }
}

/// Dispatch the limits syscalls through the existing Rust behavior routines.
fn dispatch_with_stack_bytes(frame: &IrqFrame, stack_bytes: u64) -> i64 {
    match frame.rax {
        SYS_GETRLIMIT | SYS_SETRLIMIT => {
            #[cfg(target_os = "none")]
            {
                kernel_user_getrlimit(frame.rax, frame.rdi, frame.rsi, stack_bytes)
            }
            #[cfg(not(target_os = "none"))]
            {
                kernel_user_getrlimit_host(frame.rax, frame.rdi, frame.rsi, stack_bytes)
            }
        }
        SYS_PRLIMIT64 => {
            #[cfg(target_os = "none")]
            {
                kernel_user_prlimit64(frame.rdi, frame.rsi, frame.rdx, frame.r10, stack_bytes)
            }
            #[cfg(not(target_os = "none"))]
            {
                kernel_user_prlimit64_host(frame.rdi, frame.rsi, frame.rdx, frame.r10, stack_bytes)
            }
        }
        _ => ERRNO_EINVAL,
    }
}

/// Read the current stack-size state and route the limits syscall in Rust.
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    dispatch_with_stack_bytes(frame, current_stack_bytes())
}

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[inline]
fn limit_value(resource: u64, stack_bytes: u64) -> u64 {
    if resource == RLIMIT_STACK {
        stack_bytes
    } else if resource == RLIMIT_NOFILE {
        NOFILE_LIMIT
    } else {
        u64::MAX
    }
}

/// Validate and copy out the fixed limit selected by getrlimit.
///
/// setrlimit is routed through this handler as well; as in the current kernel
/// behavior, resource validation precedes the -EPERM result for updates.
///
/// # Safety
/// The supplied validator must accept only a complete writable rlimit record.
unsafe fn getrlimit_with_validator<F>(
    syscall_number: u64,
    resource: u64,
    old_limit: u64,
    stack_bytes: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if resource >= RLIMIT_COUNT {
        return ERRNO_EINVAL;
    }
    if syscall_number == SYS_SETRLIMIT {
        return ERRNO_EPERM;
    }
    if syscall_number != SYS_GETRLIMIT {
        return ERRNO_EINVAL;
    }
    if !is_writable(old_limit, RLIMIT_RECORD_SIZE) {
        return ERRNO_EFAULT;
    }

    let value = limit_value(resource, stack_bytes);
    // SAFETY: the validator accepted the complete 16-byte output record.
    unsafe {
        core::ptr::write_unaligned(old_limit as *mut u64, value);
        core::ptr::write_unaligned(old_limit.wrapping_add(8) as *mut u64, value);
    }
    0
}

/// Validate and copy out the fixed limits selected by prlimit64.
///
/// The one-task model accepts PID zero (current) and PID one (init). Changing
/// limits remains unsupported and returns -EPERM before validating old_limit.
///
/// # Safety
/// The supplied validator must accept only a complete writable rlimit record.
unsafe fn prlimit64_with_validator<F>(
    pid: u64,
    resource: u64,
    new_limit: u64,
    old_limit: u64,
    stack_bytes: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if pid != 0 && pid != INIT_PID {
        return ERRNO_ESRCH;
    }
    if resource >= RLIMIT_COUNT {
        return ERRNO_EINVAL;
    }
    if new_limit != 0 {
        return ERRNO_EPERM;
    }
    if old_limit == 0 {
        return 0;
    }
    if !is_writable(old_limit, RLIMIT_RECORD_SIZE) {
        return ERRNO_EFAULT;
    }

    let value = limit_value(resource, stack_bytes);
    // SAFETY: the validator accepted the complete 16-byte output record.
    unsafe {
        core::ptr::write_unaligned(old_limit as *mut u64, value);
        core::ptr::write_unaligned(old_limit.wrapping_add(8) as *mut u64, value);
    }
    0
}

/// Linux getrlimit/setrlimit syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_getrlimit(
    syscall_number: u64,
    resource: u64,
    old_limit: u64,
    stack_bytes: u64,
) -> i64 {
    // SAFETY: kernel_user_range_writable validates the full user record.
    unsafe {
        getrlimit_with_validator(syscall_number, resource, old_limit, stack_bytes,
            |address, length| {
                // SAFETY: the kernel checker validates this complete write range.
                unsafe { kernel_user_range_writable(address, length) != 0 }
            })
    }
}

/// Linux prlimit64 syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_prlimit64(
    pid: u64,
    resource: u64,
    new_limit: u64,
    old_limit: u64,
    stack_bytes: u64,
) -> i64 {
    // SAFETY: kernel_user_range_writable validates the full user record.
    unsafe {
        prlimit64_with_validator(pid, resource, new_limit, old_limit, stack_bytes,
            |address, length| {
                // SAFETY: the kernel checker validates this complete write range.
                unsafe { kernel_user_range_writable(address, length) != 0 }
            })
    }
}

/// Host-harness adapter using live process buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_getrlimit_host(
    syscall_number: u64,
    resource: u64,
    old_limit: u64,
    stack_bytes: u64,
) -> i64 {
    // SAFETY: host tests use live output buffers; null is rejected explicitly.
    unsafe {
        getrlimit_with_validator(
            syscall_number, resource, old_limit, stack_bytes,
            |address, length| address != 0 && length == RLIMIT_RECORD_SIZE,
        )
    }
}

/// Host-harness adapter using live process buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_prlimit64_host(
    pid: u64,
    resource: u64,
    new_limit: u64,
    old_limit: u64,
    stack_bytes: u64,
) -> i64 {
    // SAFETY: host tests use live output buffers; null is rejected explicitly.
    unsafe {
        prlimit64_with_validator(
            pid, resource, new_limit, old_limit, stack_bytes,
            |address, length| address != 0 && length == RLIMIT_RECORD_SIZE,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatcher_routes_getrlimit_and_setrlimit_from_the_frame() {
        let mut output = [0u64; 2];
        let mut frame = IrqFrame::default();
        frame.rax = SYS_GETRLIMIT;
        frame.rdi = RLIMIT_STACK;
        frame.rsi = output.as_mut_ptr() as u64;
        assert_eq!(dispatch_with_stack_bytes(&frame, 0x9000), 0);
        assert_eq!(output, [0x9000, 0x9000]);

        output = [11, 22];
        frame.rax = SYS_SETRLIMIT;
        assert_eq!(dispatch_with_stack_bytes(&frame, 0x9000), ERRNO_EPERM);
        assert_eq!(output, [11, 22]);
    }

    #[test]
    fn dispatcher_routes_prlimit64_arguments_from_the_frame() {
        let mut output = [0u64; 2];
        let mut frame = IrqFrame::default();
        frame.rax = SYS_PRLIMIT64;
        frame.rdi = INIT_PID;
        frame.rsi = RLIMIT_NOFILE;
        frame.rdx = 0;
        frame.r10 = output.as_mut_ptr() as u64;
        assert_eq!(dispatch_with_stack_bytes(&frame, 0x9000), 0);
        assert_eq!(output, [NOFILE_LIMIT, NOFILE_LIMIT]);

        frame.rdi = INIT_PID + 1;
        assert_eq!(dispatch_with_stack_bytes(&frame, 0x9000), ERRNO_ESRCH);
    }

    #[test]
    fn returns_stack_nofile_and_infinite_resource_values() {
        assert_eq!(limit_value(RLIMIT_STACK, 0x9000), 0x9000);
        assert_eq!(limit_value(RLIMIT_NOFILE, 0x9000), NOFILE_LIMIT);
        assert_eq!(limit_value(0, 0x9000), u64::MAX);
        assert_eq!(limit_value(15, 0x9000), u64::MAX);
    }

    #[test]
    fn getrlimit_validates_resource_then_set_permission() {
        let mut calls = 0;
        // SAFETY: invalid resource and setrlimit exit before touching old_limit.
        assert_eq!(
            unsafe { getrlimit_with_validator(SYS_SETRLIMIT, RLIMIT_COUNT, 0, 0, |_, _| {
                calls += 1;
                false
            }) },
            ERRNO_EINVAL
        );
        assert_eq!(
            unsafe { getrlimit_with_validator(SYS_SETRLIMIT, RLIMIT_STACK, 0, 0, |_, _| {
                calls += 1;
                false
            }) },
            ERRNO_EPERM
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn getrlimit_copies_both_values_to_unaligned_output() {
        let mut bytes = [0xA5u8; 18];
        let output = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: the buffer contains the complete unaligned 16-byte record.
        let result = unsafe {
            getrlimit_with_validator(SYS_GETRLIMIT, RLIMIT_STACK, output, 0x8000,
                |address, length| address == output && length == RLIMIT_RECORD_SIZE)
        };
        assert_eq!(result, 0);
        assert_eq!(bytes[0], 0xA5);
        assert_eq!(&bytes[1..9], &0x8000u64.to_ne_bytes());
        assert_eq!(&bytes[9..17], &0x8000u64.to_ne_bytes());
        assert_eq!(bytes[17], 0xA5);
    }

    #[test]
    fn getrlimit_reports_efault_without_writing() {
        let mut bytes = [0xA5u8; 16];
        let output = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects before any write occurs.
        let result = unsafe {
            getrlimit_with_validator(SYS_GETRLIMIT, RLIMIT_NOFILE, output, 0x8000, |_, _| false)
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0xA5; 16]);
    }

    #[test]
    fn prlimit64_checks_pid_resource_and_update_before_output_validation() {
        let mut calls = 0;
        // SAFETY: the invalid requests return without touching any output pointer.
        assert_eq!(
            unsafe { prlimit64_with_validator(2, RLIMIT_STACK, 1, 0, 0, |_, _| {
                calls += 1;
                false
            }) },
            ERRNO_ESRCH
        );
        assert_eq!(
            unsafe { prlimit64_with_validator(1, RLIMIT_COUNT, 0, 0, 0, |_, _| {
                calls += 1;
                false
            }) },
            ERRNO_EINVAL
        );
        assert_eq!(
            unsafe { prlimit64_with_validator(1, RLIMIT_STACK, 1, 0, 0, |_, _| {
                calls += 1;
                false
            }) },
            ERRNO_EPERM
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn prlimit64_allows_null_old_limit_and_copies_complete_record() {
        let mut calls = 0;
        // SAFETY: null old_limit returns success without pointer validation.
        assert_eq!(
            unsafe { prlimit64_with_validator(0, RLIMIT_STACK, 0, 0, 0x7000, |_, _| {
                calls += 1;
                false
            }) },
            0
        );
        assert_eq!(calls, 0);

        let mut output = [0u64; 2];
        // SAFETY: output is a valid 16-byte record.
        assert_eq!(
            unsafe { prlimit64_with_validator(1, RLIMIT_NOFILE, 0, output.as_mut_ptr() as u64, 0x7000, |_, length| {
                length == RLIMIT_RECORD_SIZE
            }) },
            0
        );
        assert_eq!(output, [NOFILE_LIMIT, NOFILE_LIMIT]);
    }
}
