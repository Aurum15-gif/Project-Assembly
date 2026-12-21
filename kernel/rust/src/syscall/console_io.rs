//! Serial-console read/write behavior for the Linux standard descriptors.

use super::{
    plan_query::{kernel_user_range_readable, kernel_user_range_writable},
    IrqFrame,
};

const ERRNO_EFAULT: i64 = -14;
const WRITE_MAX_BYTES: u64 = 4096;

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_write_count: u64;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn arch_serial_write_bytes(data: *const u8, count: usize);
}

#[cfg(target_os = "none")]
#[inline]
fn write_count_pointer() -> *mut u64 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the exported kernel counter without
    // introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_write_count,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u64
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn write_count_pointer() -> *mut u64 {
    // SAFETY: the native harness exports the same counter symbol.
    unsafe { core::ptr::addr_of_mut!(kernel_user_write_count) }
}

#[cfg(not(test))]
fn increment_write_count() {
    let counter = write_count_pointer();
    // SAFETY: syscall entry serializes this diagnostic counter update.
    unsafe {
        core::ptr::write_volatile(
            counter,
            core::ptr::read_volatile(counter).wrapping_add(1),
        );
    }
}

/// Preserve the console write's short-write limit and validate before output.
fn console_write_with_hooks<R, W, U>(
    requested: u64,
    mut readable: R,
    mut write: W,
    mut update_count: U,
) -> i64
where
    R: FnMut(usize) -> bool,
    W: FnMut(usize),
    U: FnMut(),
{
    if requested == 0 {
        return 0;
    }
    let count = core::cmp::min(requested, WRITE_MAX_BYTES) as usize;
    if !readable(count) {
        return ERRNO_EFAULT;
    }
    write(count);
    update_count();
    count as i64
}

/// The current console has no input source: a positive read validates one byte
/// and returns EOF, while a zero-count read does not inspect the user pointer.
fn console_read_with_hook<W>(requested: u64, mut first_byte_writable: W) -> i64
where
    W: FnMut() -> bool,
{
    if requested == 0 {
        return 0;
    }
    if first_byte_writable() {
        0
    } else {
        ERRNO_EFAULT
    }
}

#[cfg(not(test))]
fn write_console(buffer: u64, count: u64) -> i64 {
    console_write_with_hooks(
        count,
        |length| kernel_user_range_readable(buffer, length as u64) != 0,
        |length| {
            // SAFETY: the complete counted source range was validated above.
            unsafe { arch_serial_write_bytes(buffer as *const u8, length) };
        },
        increment_write_count,
    )
}

#[cfg(not(test))]
fn read_console(buffer: u64, count: u64) -> i64 {
    console_read_with_hook(count, || kernel_user_range_writable(buffer, 1) != 0)
}

/// SysV adapter for the console branch of read(fd, buffer, count).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_console_read_compat(
    frame: *mut IrqFrame,
) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: entry.asm passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = read_console(frame.rsi, frame.rdx) as u64;
    0
}

/// SysV adapter for the console branch of write(fd, buffer, count).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_console_write_compat(
    frame: *mut IrqFrame,
) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: entry.asm passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = write_console(frame.rsi, frame.rdx) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_write_zero_count_skips_validation_output_and_accounting() {
        let mut checks = 0;
        let mut writes = 0;
        let mut updates = 0;
        let result = console_write_with_hooks(
            0,
            |_| {
                checks += 1;
                true
            },
            |_| writes += 1,
            || updates += 1,
        );
        assert_eq!(result, 0);
        assert_eq!((checks, writes, updates), (0, 0, 0));
    }

    #[test]
    fn console_write_clips_to_the_linux_serial_limit_and_accounts_once() {
        let mut validated = 0;
        let mut emitted = 0;
        let mut updates = 0;
        let result = console_write_with_hooks(
            WRITE_MAX_BYTES + 17,
            |length| {
                validated = length;
                true
            },
            |length| emitted = length,
            || updates += 1,
        );
        assert_eq!(result, WRITE_MAX_BYTES as i64);
        assert_eq!(validated, WRITE_MAX_BYTES as usize);
        assert_eq!(emitted, WRITE_MAX_BYTES as usize);
        assert_eq!(updates, 1);
    }

    #[test]
    fn console_write_faults_before_emitting_or_incrementing_the_counter() {
        let mut emitted = false;
        let mut updates = 0;
        let result = console_write_with_hooks(
            12,
            |_| false,
            |_| emitted = true,
            || updates += 1,
        );
        assert_eq!(result, ERRNO_EFAULT);
        assert!(!emitted);
        assert_eq!(updates, 0);
    }

    #[test]
    fn console_read_zero_count_skips_pointer_validation_and_positive_read_is_eof() {
        let mut checks = 0;
        assert_eq!(
            console_read_with_hook(0, || {
                checks += 1;
                false
            }),
            0
        );
        assert_eq!(checks, 0);
        assert_eq!(console_read_with_hook(32, || true), 0);
        assert_eq!(console_read_with_hook(32, || false), ERRNO_EFAULT);
    }
}

