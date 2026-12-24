//! Linux `arch_prctl`: the FS and GS bases, through which a thread finds its own data.
//! Linux programs use FS and Windows programs GS. The kernel uses neither.

pub const ARCH_SET_GS: u64 = 0x1001;
pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;
pub const ARCH_GET_GS: u64 = 0x1004;
pub const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;
const BASE_SIZE: u64 = 8;

/// One of the two bases, as the number of its register in the processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Base {
    Fs = 0xC000_0100,
    Gs = 0xC000_0101,
}

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EPERM: i64 = -1;

/// Execute arch_prctl using injected range and register operations.
///
/// The exit path owns the two persistence words so it can restore
/// the kernel FS base even after the syscall returns to user mode.
unsafe fn arch_prctl_with_ops<F, R, W>(
    operation: u64,
    argument: u64,
    fs_saved: &mut u8,
    saved_fs_base: &mut u64,
    mut is_writable: F,
    mut read_base: R,
    mut write_base: W,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
    R: FnMut(Base) -> u64,
    W: FnMut(Base, u64),
{
    match operation {
        ARCH_SET_FS | ARCH_SET_GS => {
            if argument >= USER_ADDRESS_LIMIT {
                return ERRNO_EPERM;
            }
            if operation == ARCH_SET_GS {
                write_base(Base::Gs, argument);
                return 0;
            }
            if *fs_saved == 0 {
                *saved_fs_base = read_base(Base::Fs);
                *fs_saved = 1;
            }
            write_base(Base::Fs, argument);
            0
        }
        ARCH_GET_FS | ARCH_GET_GS => {
            if !is_writable(argument, BASE_SIZE) {
                return ERRNO_EFAULT;
            }
            let value = read_base(if operation == ARCH_GET_GS { Base::Gs } else { Base::Fs });
            // SAFETY: the caller validated the complete output word. An
            // unaligned store matches the original x86 syscall behavior.
            unsafe { core::ptr::write_unaligned(argument as *mut u64, value) };
            0
        }
        _ => ERRNO_EINVAL,
    }
}

use crate::elf64::plan_query::kernel_user_range_writable;

/// Read a base.
///
/// # Safety
/// The processor is in kernel mode.
pub unsafe fn read_base(base: Base) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: every x86-64 processor has both registers.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") base as u32, out("eax") low, out("edx") high,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(high) << 32 | u64::from(low)
}

/// Change a base.
///
/// # Safety
/// The processor is in kernel mode, and the value is an address of a program.
pub unsafe fn write_base(base: Base, value: u64) {
    // SAFETY: every x86-64 processor has both registers, and the address is canonical.
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") base as u32, in("eax") value as u32,
            in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}

/// Linux arch_prctl(operation, argument) implementation.
///
/// The state pointers are words also consumed by the exit-time
/// FS-base restore path.
///
/// # Safety
/// fs_saved and saved_fs_base must point to live writable kernel state words
/// for the current task. A successful ARCH_GET_FS range check guarantees the
/// output word remains writable through the unaligned store.
pub unsafe extern "sysv64" fn kernel_user_arch_prctl(
    operation: u64,
    argument: u64,
    fs_saved: *mut u8,
    saved_fs_base: *mut u64,
) -> i64 {
    if fs_saved.is_null() || saved_fs_base.is_null() {
        return ERRNO_EINVAL;
    }
    // SAFETY: the caller passes addresses of the current task's kernel-owned BSS words.
    unsafe {
        arch_prctl_with_ops(
            operation,
            argument,
            &mut *fs_saved,
            &mut *saved_fs_base,
            |address, length| {
                // SAFETY: kernel_user_range_writable checks the complete user range.
                kernel_user_range_writable(address, length) != 0
            },
            // SAFETY: this function is reached from ring-0 syscall entry.
            |base| read_base(base),
            // SAFETY: as above, and the address was checked.
            |base, value| write_base(base, value),
        )
    }
}

/// arch_prctl for the running task, with its saved FS-base words.
#[cfg(target_os = "none")]
pub(super) fn current_arch_prctl(operation: u64, argument: u64) -> i64 {
    use crate::storage::{kernel_user_fs_saved, kernel_user_saved_fs_base};
    let fs_saved = address!(kernel_user_fs_saved, *mut u8);
    let saved_fs_base = address!(kernel_user_saved_fs_base, *mut u64);
    // SAFETY: both words are live BSS state owned by the serialized syscall.
    let result = unsafe { kernel_user_arch_prctl(operation, argument, fs_saved, saved_fs_base) };
    if operation == ARCH_SET_GS && result == 0 && argument != 0 {
        crate::process::kernel::use_gs();
    }
    result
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
                |base| {
                    assert_eq!(base, Base::Fs);
                    current.get()
                },
                |base, value| {
                    assert_eq!(base, Base::Fs);
                    current.set(value)
                },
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
                |_, size| size == BASE_SIZE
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
    fn both_bases_are_separate() {
        let bases = Cell::new([1, 2]);
        let place = |base| usize::from(base == Base::Gs);
        let call = |operation, argument| {
            let write = |base, value| {
                let mut all = bases.get();
                all[place(base)] = value;
                bases.set(all);
            };
            // SAFETY: `argument` is a word of the test where the operation writes one.
            unsafe {
                arch_prctl_with_ops(operation, argument, &mut 1, &mut 0, |_, _| true,
                    |base| bases.get()[place(base)], write)
            }
        };
        assert_eq!((call(ARCH_SET_GS, 0x7FFC_0000), bases.get()), (0, [1, 0x7FFC_0000]));
        assert_eq!((call(ARCH_SET_FS, 0x5000), bases.get()), (0, [0x5000, 0x7FFC_0000]));
        assert_eq!(call(ARCH_SET_GS, USER_ADDRESS_LIMIT), ERRNO_EPERM);
        let mut read = [0u64; 2];
        let words = read.each_mut().map(|word| word as *mut u64 as u64);
        assert_eq!((call(ARCH_GET_FS, words[0]), call(ARCH_GET_GS, words[1])), (0, 0));
        assert_eq!(read, [0x5000, 0x7FFC_0000]);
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
