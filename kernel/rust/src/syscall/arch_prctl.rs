//! Linux arch_prctl FS-base syscalls for the single current task.

pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;
pub const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
const FS_BASE_SIZE: u64 = 8;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EPERM: i64 = -1;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_fs_saved: u8 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_saved_fs_base: u64 = 0;

#[cfg(target_os = "none")]
macro_rules! fs_state_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains Rust-owned BSS state without a GOT
        // relocation; the NASM syscall-exit path references these same symbols.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut _
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn fs_saved_pointer() -> *mut u8 { fs_state_pointer!(kernel_user_fs_saved) }
#[cfg(not(target_os = "none"))]
#[inline]
fn fs_saved_pointer() -> *mut u8 { core::ptr::addr_of_mut!(kernel_user_fs_saved) }

#[cfg(target_os = "none")]
#[inline]
fn saved_fs_base_pointer() -> *mut u64 { fs_state_pointer!(kernel_user_saved_fs_base) }
#[cfg(not(target_os = "none"))]
#[inline]
fn saved_fs_base_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_saved_fs_base) }

/// Discard the previous task's saved FS state after exit restored the MSR.
pub(super) fn reset() {
    // SAFETY: process replacement exclusively owns both Rust statics.
    unsafe {
        core::ptr::write_volatile(fs_saved_pointer(), 0);
        core::ptr::write_volatile(saved_fs_base_pointer(), 0);
    }
}

/// Rust dispatcher entry while retaining state consumed by syscall-exit FS restore.
#[no_mangle]
pub extern "sysv64" fn kernel_user_arch_prctl_dispatch(
    operation: u64,
    argument: u64,
) -> i64 {
    // SAFETY: state words are Rust-owned globals shared with the NASM exit
    // path; syscall entry serializes access for the single current task.
    unsafe {
        kernel_user_arch_prctl(
            operation,
            argument,
            fs_saved_pointer(),
            saved_fs_base_pointer(),
        )
    }
}

/// Execute arch_prctl using injected range and MSR operations.
///
/// The exit path reads the saved words to restore the original FS base.
unsafe fn arch_prctl_with_ops<F, R, W>(
    operation: u64,
    argument: u64,
    fs_saved: &mut u8,
    saved_fs_base: &mut u64,
    mut is_writable: F,
    mut read_fs_base: R,
    mut write_fs_base: W,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
    R: FnMut() -> u64,
    W: FnMut(u64),
{
    match operation {
        ARCH_SET_FS => {
            if argument >= USER_ADDRESS_LIMIT {
                return ERRNO_EPERM;
            }
            if *fs_saved == 0 {
                *saved_fs_base = read_fs_base();
                *fs_saved = 1;
            }
            write_fs_base(argument);
            0
        }
        ARCH_GET_FS => {
            if !is_writable(argument, FS_BASE_SIZE) {
                return ERRNO_EFAULT;
            }
            let value = read_fs_base();
            // SAFETY: the caller validated the complete output word. An
            // unaligned store matches the original x86 syscall behavior.
            unsafe { core::ptr::write_unaligned(argument as *mut u64, value) };
            0
        }
        _ => ERRNO_EINVAL,
    }
}

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Read the current IA32_FS_BASE MSR.
///
/// # Safety
/// This must execute in ring 0 on an x86-64 CPU that supports the FS-base MSR.
unsafe fn read_fs_base() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: this ring-0 syscall path reads the architectural FS-base MSR.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") MSR_FS_BASE,
            lateout("eax") low,
            lateout("edx") high,
            options(nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Write the current IA32_FS_BASE MSR.
///
/// # Safety
/// This must execute in ring 0 on an x86-64 CPU that supports the FS-base MSR.
unsafe fn write_fs_base(value: u64) {
    // SAFETY: this ring-0 syscall path updates the architectural FS-base MSR.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") MSR_FS_BASE,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}

/// Linux arch_prctl(operation, argument) implementation.
///
/// The exit path shares the saved state with the Rust dispatcher.
///
/// # Safety
/// fs_saved and saved_fs_base must point to live writable kernel state words
/// for the current task. A successful ARCH_GET_FS range check guarantees the
/// output word remains writable through the unaligned store.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_arch_prctl(
    operation: u64,
    argument: u64,
    fs_saved: *mut u8,
    saved_fs_base: *mut u64,
) -> i64 {
    if fs_saved.is_null() || saved_fs_base.is_null() {
        return ERRNO_EINVAL;
    }
    // SAFETY: the caller supplies the current task's exclusive state words.
    unsafe {
        arch_prctl_with_ops(
            operation,
            argument,
            &mut *fs_saved,
            &mut *saved_fs_base,
            |address, length| {
                // SAFETY: kernel_user_range_writable checks the complete user range.
                unsafe { kernel_user_range_writable(address, length) != 0 }
            },
            || {
                // SAFETY: this function is reached from ring-0 syscall entry.
                unsafe { read_fs_base() }
            },
            |value| {
                // SAFETY: this function is reached from ring-0 syscall entry.
                unsafe { write_fs_base(value) }
            },
        )
    }
}

/// Host-only implementation that substitutes a normal memory word for the FS MSR.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_arch_prctl_host(
    operation: u64,
    argument: u64,
    fs_saved: *mut u8,
    saved_fs_base: *mut u64,
    current_fs_base: *mut u64,
    output_writable: u64,
) -> i64 {
    if fs_saved.is_null() || saved_fs_base.is_null() || current_fs_base.is_null() {
        return ERRNO_EINVAL;
    }
    // SAFETY: host tests pass live state words and a simulated FS-base word.
    unsafe {
        arch_prctl_with_ops(
            operation,
            argument,
            &mut *fs_saved,
            &mut *saved_fs_base,
            |_, length| output_writable != 0 && length == FS_BASE_SIZE,
            || core::ptr::read_volatile(current_fs_base),
            |value| core::ptr::write_volatile(current_fs_base, value),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn execute<F>(
        operation: u64,
        argument: u64,
        saved: &mut u8,
        previous: &mut u64,
        current: &Cell<u64>,
        validator: F,
    ) -> i64
    where
        F: FnMut(u64, u64) -> bool,
    {
        // SAFETY: GET_FS tests provide a live output buffer or a validator that
        // rejects before access. The state references are live local words.
        unsafe {
            arch_prctl_with_ops(
                operation,
                argument,
                saved,
                previous,
                validator,
                || current.get(),
                |value| current.set(value),
            )
        }
    }

    #[test]
    fn set_fs_saves_the_original_value_only_on_first_use() {
        let mut saved = 0;
        let mut previous = 0;
        let current = Cell::new(0x1234_5678_9abc_def0);
        assert_eq!(
            execute(
                ARCH_SET_FS, 0x0000_2222_3333_4444,
                &mut saved, &mut previous, &current, |_, _| false
            ),
            0
        );
        assert_eq!(saved, 1);
        assert_eq!(previous, 0x1234_5678_9abc_def0);
        assert_eq!(current.get(), 0x0000_2222_3333_4444);
        assert_eq!(
            execute(
                ARCH_SET_FS, 0x0000_5555_6666_7777,
                &mut saved, &mut previous, &current, |_, _| false
            ),
            0
        );
        assert_eq!(previous, 0x1234_5678_9abc_def0);
        assert_eq!(current.get(), 0x0000_5555_6666_7777);
    }

    #[test]
    fn get_fs_writes_the_full_unaligned_value() {
        let mut saved = 0;
        let mut previous = 0;
        let current = Cell::new(0x1234_5678_9abc_def0);
        let mut bytes = [0xA5u8; 10];
        let output = bytes.as_mut_ptr().wrapping_add(1) as u64;
        assert_eq!(
            execute(
                ARCH_GET_FS, output,
                &mut saved, &mut previous, &current,
                |_, size| size == FS_BASE_SIZE
            ),
            0
        );
        assert_eq!(bytes[0], 0xA5);
        assert_eq!(bytes[9], 0xA5);
        assert_eq!(u64::from_ne_bytes(bytes[1..9].try_into().unwrap()), current.get());
    }

    #[test]
    fn rejects_invalid_addresses_and_preserves_state() {
        let mut saved = 0;
        let mut previous = 0xDEAD_BEEF;
        let current = Cell::new(0x1234);
        assert_eq!(
            execute(
                ARCH_SET_FS, USER_ADDRESS_LIMIT,
                &mut saved, &mut previous, &current, |_, _| true
            ),
            ERRNO_EPERM
        );
        assert_eq!((saved, previous, current.get()), (0, 0xDEAD_BEEF, 0x1234));
        assert_eq!(
            execute(
                ARCH_GET_FS, 0,
                &mut saved, &mut previous, &current, |_, _| false
            ),
            ERRNO_EFAULT
        );
        assert_eq!((saved, previous, current.get()), (0, 0xDEAD_BEEF, 0x1234));
    }

    #[test]
    fn unknown_operations_return_einval_before_user_range_checks() {
        let mut calls = 0;
        let mut saved = 0;
        let mut previous = 0;
        let current = Cell::new(0);
        assert_eq!(
            execute(
                0x9999, 0, &mut saved, &mut previous, &current,
                |_, _| { calls += 1; false }
            ),
            ERRNO_EINVAL
        );
        assert_eq!(calls, 0);
    }
}
