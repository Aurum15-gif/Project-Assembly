//! Linux sysinfo() output backed by the calibrated TSC and page allocator.

const SYSINFO_SIZE: usize = 112;
const TOTALRAM_OFFSET: usize = 32;
const FREERAM_OFFSET: usize = 40;
const PROCS_OFFSET: usize = 80;
const MEM_UNIT_OFFSET: usize = 104;
const PAGE_SIZE_BYTES: u32 = 4096;
const ERRNO_EFAULT: i64 = -14;

#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available on the target x86-64 CPU. It reads the
    // timestamp counter without accessing memory or changing the flags.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            lateout("eax") low,
            lateout("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn uptime_seconds_at(tsc_now: u64, tsc_base: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    tsc_now.wrapping_sub(tsc_base) / tsc_hz
}

/// Fill the fixed Linux x86-64 struct sysinfo layout.
///
/// # Safety
/// info must point to a writable 112-byte range. The pointer may be unaligned.
unsafe fn write_record(
    info: *mut u8,
    uptime: u64,
    total_pages: u64,
    free_pages: u64,
) {
    // SAFETY: the caller guarantees the complete 112-byte output range.
    unsafe {
        core::ptr::write_bytes(info, 0, SYSINFO_SIZE);
        core::ptr::write_unaligned(info.cast::<u64>(), uptime);
        core::ptr::write_unaligned(info.add(TOTALRAM_OFFSET).cast::<u64>(), total_pages);
        core::ptr::write_unaligned(info.add(FREERAM_OFFSET).cast::<u64>(), free_pages);
        core::ptr::write_unaligned(info.add(PROCS_OFFSET).cast::<u16>(), 1);
        core::ptr::write_unaligned(info.add(MEM_UNIT_OFFSET).cast::<u32>(), PAGE_SIZE_BYTES);
    }
}

/// Write sysinfo(), returning zero or -EFAULT for a null output.
///
/// # Safety
/// A non-null info pointer must point to a writable 112-byte range which the
/// syscall entry has validated. The output may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_sysinfo_write(
    info: *mut u8,
    tsc_base: u64,
    tsc_hz: u64,
    total_pages: u64,
    free_pages: u64,
) -> i64 {
    if info.is_null() {
        return ERRNO_EFAULT;
    }
    let uptime = if tsc_hz == 0 {
        0
    } else {
        uptime_seconds_at(read_tsc(), tsc_base, tsc_hz)
    };
    // SAFETY: the syscall entry validated the complete output range before
    // calling this function; all field offsets fit within SYSINFO_SIZE.
    unsafe { write_record(info, uptime, total_pages, free_pages) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_is_zero_without_tsc_calibration() {
        assert_eq!(uptime_seconds_at(u64::MAX, 100, 0), 0);
    }

    #[test]
    fn uptime_uses_unsigned_wrapping_tsc_delta() {
        assert_eq!(uptime_seconds_at(1_050, 50, 100), 10);
        assert_eq!(uptime_seconds_at(5, u64::MAX - 4, 2), 5);
    }

    #[test]
    fn writes_linux_sysinfo_fields_and_zeroes_reserved_fields() {
        let mut storage = [0xa5u8; SYSINFO_SIZE + 1];
        // SAFETY: offset one leaves a complete unaligned sysinfo output range.
        let output = unsafe { storage.as_mut_ptr().add(1) };
        // SAFETY: output points to SYSINFO_SIZE writable bytes in storage.
        unsafe { write_record(output, 123, 4096, 2048) };

        assert_eq!(storage[0], 0xa5);
        assert_eq!(u64::from_le_bytes(storage[1..9].try_into().unwrap()), 123);
        assert_eq!(
            u64::from_le_bytes(storage[1 + TOTALRAM_OFFSET..1 + TOTALRAM_OFFSET + 8].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u64::from_le_bytes(storage[1 + FREERAM_OFFSET..1 + FREERAM_OFFSET + 8].try_into().unwrap()),
            2048
        );
        assert_eq!(
            u16::from_le_bytes(storage[1 + PROCS_OFFSET..1 + PROCS_OFFSET + 2].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_le_bytes(storage[1 + MEM_UNIT_OFFSET..1 + MEM_UNIT_OFFSET + 4].try_into().unwrap()),
            PAGE_SIZE_BYTES
        );
        for (offset, byte) in storage[1..].iter().enumerate() {
            let field = (0..8).contains(&offset)
                || (TOTALRAM_OFFSET..TOTALRAM_OFFSET + 8).contains(&offset)
                || (FREERAM_OFFSET..FREERAM_OFFSET + 8).contains(&offset)
                || (PROCS_OFFSET..PROCS_OFFSET + 2).contains(&offset)
                || (MEM_UNIT_OFFSET..MEM_UNIT_OFFSET + 4).contains(&offset);
            if !field {
                assert_eq!(*byte, 0, "nonzero reserved byte at offset {offset}");
            }
        }
    }

    #[test]
    fn ffi_returns_efault_for_null_output() {
        // SAFETY: null is handled before any dereference.
        assert_eq!(unsafe { kernel_user_sysinfo_write(core::ptr::null_mut(), 0, 0, 1, 1) }, ERRNO_EFAULT);
    }
}
