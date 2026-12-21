//! Linux UID/GID read syscalls backed by the six-word process identity table.

use super::IrqFrame;

pub const SYS_GETUID: u64 = 102;
pub const SYS_GETGID: u64 = 104;
pub const SYS_GETEUID: u64 = 107;
pub const SYS_GETEGID: u64 = 108;
pub const SYS_GETRESUID: u64 = 118;
pub const SYS_GETRESGID: u64 = 120;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

extern "C" {
    static mut kernel_user_ids: [u32; 6];
}

#[cfg(target_os = "none")]
#[inline]
fn kernel_ids_pointer() -> *const u32 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the NASM-owned identity table address
    // without adding an unsupported GOT relocation to the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ids,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *const u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn kernel_ids_pointer() -> *const u32 {
    core::ptr::addr_of!(kernel_user_ids).cast::<u32>()
}

/// Route a normalized syscall frame to the existing UID/GID reader.
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    // SAFETY: the fixed six-word identity table is kernel-owned; the reader
    // validates all three output ranges before copying the requested IDs.
    unsafe {
        kernel_user_ids_read(
            frame.rax,
            frame.rdi,
            frame.rsi,
            frame.rdx,
            kernel_ids_pointer(),
        )
    }
}

/// Read current IDs or write the real/effective/saved triplet to user memory.
///
/// ID-table layout is [real UID, effective UID, saved UID, real GID,
/// effective GID, saved GID].
///
/// # Safety
/// ids must be null or point to six readable, aligned u32 values. If the
/// writable callback accepts an output range, that four-byte range must remain
/// writable for the duration of the corresponding unaligned store.
unsafe fn read_with_validator<F>(
    operation: u64,
    real: u64,
    effective: u64,
    saved: u64,
    ids: *const u32,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if ids.is_null() {
        return ERRNO_EINVAL;
    }

    let base = match operation {
        SYS_GETUID | SYS_GETEUID | SYS_GETRESUID => 0usize,
        SYS_GETGID | SYS_GETEGID | SYS_GETRESGID => 3usize,
        _ => return ERRNO_EINVAL,
    };

    if operation == SYS_GETRESUID || operation == SYS_GETRESGID {
        if !is_writable(real, 4) {
            return ERRNO_EFAULT;
        }
        if !is_writable(effective, 4) {
            return ERRNO_EFAULT;
        }
        if !is_writable(saved, 4) {
            return ERRNO_EFAULT;
        }

        // SAFETY: ids is a six-word kernel table; base is either 0 or 3.
        let real_id = unsafe { core::ptr::read_volatile(ids.add(base)) };
        // SAFETY: base + 1 is within the validated six-word table.
        let effective_id = unsafe { core::ptr::read_volatile(ids.add(base + 1)) };
        // SAFETY: base + 2 is within the validated six-word table.
        let saved_id = unsafe { core::ptr::read_volatile(ids.add(base + 2)) };

        // SAFETY: all three user ranges were validated before any store.
        unsafe {
            core::ptr::write_unaligned(real as *mut u32, real_id);
            core::ptr::write_unaligned(effective as *mut u32, effective_id);
            core::ptr::write_unaligned(saved as *mut u32, saved_id);
        }
        return 0;
    }

    let index = match operation {
        SYS_GETUID | SYS_GETGID => base,
        SYS_GETEUID | SYS_GETEGID => base + 1,
        _ => return ERRNO_EINVAL,
    };
    // SAFETY: ids points to six u32 values and index is within 0..6.
    let value = unsafe { core::ptr::read_volatile(ids.add(index)) };
    i64::from(value)
}

/// SysV64 entry for getuid/geteuid/getgid/getegid/getresuid/getresgid.
///
/// # Safety
/// ids must point to the kernel-owned six-word ID table passed by the NASM
/// syscall entry. User output addresses are checked by the kernel range helper.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_ids_read(
    operation: u64,
    real: u64,
    effective: u64,
    saved: u64,
    ids: *const u32,
) -> i64 {
    // SAFETY: the assembly caller passes the live six-word BSS table; each
    // user output range is validated immediately before the values are copied.
    unsafe {
        read_with_validator(operation, real, effective, saved, ids, |address, length| {
            // SAFETY: kernel_user_range_writable validates user virtual ranges.
            kernel_user_range_writable(address, length) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(
        operation: u64,
        real: u64,
        effective: u64,
        saved: u64,
        ids: *const u32,
        is_writable: impl FnMut(u64, u64) -> bool,
    ) -> i64 {
        // SAFETY: test callers pass a live local six-word ID array or null;
        // the injected validator controls all user-buffer stores.
        unsafe { read_with_validator(operation, real, effective, saved, ids, is_writable) }
    }

    fn sample_ids() -> [u32; 6] {
        [1000, 1001, 1002, 2000, 2001, 2002]
    }

    #[test]
    fn scalar_syscalls_read_real_and_effective_ids() {
        let ids = sample_ids();
        let cases = [
            (SYS_GETUID, 1000),
            (SYS_GETEUID, 1001),
            (SYS_GETGID, 2000),
            (SYS_GETEGID, 2001),
        ];
        for (operation, expected) in cases {
            assert_eq!(read(operation, 0, 0, 0, ids.as_ptr(), |_, _| false), expected);
        }
    }

    #[test]
    fn getresuid_writes_all_three_values_after_validating_each_pointer() {
        let ids = sample_ids();
        let mut real = 0u32;
        let mut effective = 0u32;
        let mut saved = 0u32;
        let addresses = [
            &mut real as *mut u32 as u64,
            &mut effective as *mut u32 as u64,
            &mut saved as *mut u32 as u64,
        ];
        let mut checked = 0;
        let result = read(
            SYS_GETRESUID,
            addresses[0],
            addresses[1],
            addresses[2],
            ids.as_ptr(),
            |address, length| {
                assert_eq!(length, 4);
                assert_eq!(address, addresses[checked]);
                checked += 1;
                true
            },
        );
        assert_eq!(result, 0);
        assert_eq!(checked, 3);
        assert_eq!((real, effective, saved), (1000, 1001, 1002));
    }

    #[test]
    fn getresgid_uses_the_group_triplet() {
        let ids = sample_ids();
        let mut real = 0u32;
        let mut effective = 0u32;
        let mut saved = 0u32;
        let result = read(
            SYS_GETRESGID,
            &mut real as *mut u32 as u64,
            &mut effective as *mut u32 as u64,
            &mut saved as *mut u32 as u64,
            ids.as_ptr(),
            |_, length| length == 4,
        );
        assert_eq!(result, 0);
        assert_eq!((real, effective, saved), (2000, 2001, 2002));
    }

    #[test]
    fn validates_all_three_user_ranges_before_writing_any_value() {
        let ids = sample_ids();
        let mut real = 11u32;
        let mut effective = 22u32;
        let mut saved = 33u32;
        let addresses = [
            &mut real as *mut u32 as u64,
            &mut effective as *mut u32 as u64,
            &mut saved as *mut u32 as u64,
        ];
        let mut checked = 0;
        let result = read(
            SYS_GETRESUID,
            addresses[0],
            addresses[1],
            addresses[2],
            ids.as_ptr(),
            |address, _| {
                assert_eq!(address, addresses[checked]);
                checked += 1;
                checked < 3
            },
        );
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(checked, 3);
        assert_eq!((real, effective, saved), (11, 22, 33));
    }

    #[test]
    fn rejects_unknown_operations_and_null_id_tables() {
        assert_eq!(read(999, 0, 0, 0, sample_ids().as_ptr(), |_, _| true), ERRNO_EINVAL);
        assert_eq!(read(SYS_GETUID, 0, 0, 0, core::ptr::null(), |_, _| true), ERRNO_EINVAL);
    }
}
