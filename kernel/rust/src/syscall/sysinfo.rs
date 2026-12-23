//! Linux sysinfo() output backed by the calibrated TSC and page allocator.

const SYSINFO_SIZE: usize = 112;
const TOTALRAM_OFFSET: usize = 32;
const FREERAM_OFFSET: usize = 40;
const PROCS_OFFSET: usize = 80;
const MEM_UNIT_OFFSET: usize = 104;
const PAGE_SIZE_BYTES: u32 = 4096;
const ERRNO_EFAULT: i64 = -14;

use super::IrqFrame;

const PAGE_ALLOCATOR_INFO_SIZE: usize = 72;
const TOTAL_PAGES_OFFSET: usize = 24;
const FREE_PAGES_OFFSET: usize = 32;
const SYSINFO_TOTALRAM_OFFSET: usize = 32;
const SYSINFO_FREERAM_OFFSET: usize = 40;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

extern "C" {
    static mut kernel_tsc_base: u64;
    static mut kernel_tsc_hz: u64;
}

#[cfg(target_os = "none")]
extern "C" {
    static mut page_allocator_info_record: [u8; PAGE_ALLOCATOR_INFO_SIZE];
}

#[cfg(not(target_os = "none"))]
static mut HOST_PAGE_ALLOCATOR_INFO: [u8; PAGE_ALLOCATOR_INFO_SIZE] =
    [0; PAGE_ALLOCATOR_INFO_SIZE];

#[cfg(target_os = "none")]
macro_rules! sysinfo_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains the flat-image symbol address
        // without introducing an unsupported GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    sysinfo_symbol_pointer!(kernel_tsc_base) as *const u64
}

#[cfg(not(target_os = "none"))]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    core::ptr::addr_of!(kernel_tsc_base)
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    sysinfo_symbol_pointer!(kernel_tsc_hz) as *const u64
}

#[cfg(not(target_os = "none"))]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    core::ptr::addr_of!(kernel_tsc_hz)
}

#[cfg(target_os = "none")]
#[inline]
fn allocator_info_pointer() -> *const u8 {
    sysinfo_symbol_pointer!(page_allocator_info_record) as *const u8
}

#[cfg(not(target_os = "none"))]
#[inline]
fn allocator_info_pointer() -> *const u8 {
    core::ptr::addr_of!(HOST_PAGE_ALLOCATOR_INFO).cast::<u8>()
}

/// All pages of memory, and those that programs can still get.
#[cfg(target_os = "none")]
pub(super) fn pages() -> (u64, u64) {
    let info = allocator_info_pointer();
    // SAFETY: the allocator's record has the number at this place, and system
    // calls run one at a time.
    let all = unsafe { info.add(TOTAL_PAGES_OFFSET).cast::<u64>().read_unaligned() };
    (all, crate::mm::user_memory::kernel::free_pages())
}

#[cfg(not(target_os = "none"))]
pub(super) fn pages() -> (u64, u64) {
    let info = allocator_info_pointer();
    // SAFETY: the allocator's record has both numbers at these places, and
    // system calls run one at a time.
    unsafe {
        (info.add(TOTAL_PAGES_OFFSET).cast::<u64>().read_unaligned(),
            info.add(FREE_PAGES_OFFSET).cast::<u64>().read_unaligned())
    }
}

/// Keep the writable-range check ahead of all kernel state reads, matching
/// the syscall entry's prior validation/error ordering.
fn sysinfo_with_hooks<V, S>(
    output: u64,
    mut is_writable: V,
    mut snapshot: S,
) -> i64
where
    V: FnMut(u64, u64) -> bool,
    S: FnMut() -> (u64, u64, u64, u64),
{
    if !is_writable(output, SYSINFO_SIZE as u64) {
        return ERRNO_EFAULT;
    }
    let (tsc_base, tsc_hz, total_pages, free_pages) = snapshot();
    // SAFETY: the complete 112-byte output range was accepted above.
    unsafe {
        kernel_user_sysinfo_write(
            output as *mut u8,
            tsc_base,
            tsc_hz,
            total_pages,
            free_pages,
        )
    }
}

/// Route Linux sysinfo(2) through the existing record writer.
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    sysinfo_with_hooks(
        frame.rdi,
        |address, length| {
            // SAFETY: the kernel range checker validates the complete user output.
            unsafe { kernel_user_range_writable(address, length) != 0 }
        },
        || {
            // SAFETY: these globals are kernel-owned. The allocator ABI is a
            // fixed 72-byte record; total_pages/free_pages are u64 fields at
            // offsets 24 and 32, as specified by PAGE_ALLOCATOR_INFO.
            unsafe {
                let tsc_base = core::ptr::read_volatile(tsc_base_pointer());
                let tsc_hz = core::ptr::read_volatile(tsc_hz_pointer());
                let (total_pages, free_pages) = pages();
                (tsc_base, tsc_hz, total_pages, free_pages)
            }
        },
    )
}

#[cfg(test)]
mod syscall_adapter_tests {
    use super::*;

    #[test]
    fn rejects_invalid_output_before_reading_kernel_state() {
        let mut snapshot_calls = 0;
        let result = sysinfo_with_hooks(
            0,
            |address, length| address != 0 && length == SYSINFO_SIZE as u64,
            || {
                snapshot_calls += 1;
                (1, 2, 3, 4)
            },
        );
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(snapshot_calls, 0);
    }

    #[test]
    fn writes_the_sysinfo_record_only_after_the_full_range_is_accepted() {
        let mut output = [0u8; SYSINFO_SIZE];
        let address = output.as_mut_ptr() as u64;
        let result = sysinfo_with_hooks(
            address,
            |candidate, length| candidate == address && length == SYSINFO_SIZE as u64,
            || (0, 0, 4096, 2048),
        );
        assert_eq!(result, 0);
        assert_eq!(
            u64::from_le_bytes(output[SYSINFO_TOTALRAM_OFFSET..SYSINFO_TOTALRAM_OFFSET + 8].try_into().unwrap()),
            4096
        );
        assert_eq!(
            u64::from_le_bytes(output[SYSINFO_FREERAM_OFFSET..SYSINFO_FREERAM_OFFSET + 8].try_into().unwrap()),
            2048
        );
    }
}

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
