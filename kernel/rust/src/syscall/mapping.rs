//! Anonymous private mappings in the current process's pre-mapped RW+NX arena.
//! Hints and the file descriptor are ignored. The arena does not yet enforce
//! read-only or PROT_NONE permissions, or reclaim pages at munmap time.

use super::plan::{page_round_up, PAGE_MASK};
use super::IrqFrame;

const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

/// Allocate a whole number of zeroed pages. Publish the cursor only on success.
///
/// # Safety
/// The caller owns the mapped, writable user arena [base, limit) for the
/// duration of the call. The register frame and cursor are separate kernel
/// objects outside that arena.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_mmap(
    frame: &IrqFrame,
    base: u64,
    limit: u64,
    next: &mut u64,
) -> i64 {
    let length = frame.rsi;
    let protection = frame.rdx;
    let flags = frame.r10;
    let offset = frame.r9;
    if length == 0
        || protection & !PROT_READ_WRITE != 0
        || flags != (MAP_PRIVATE | MAP_ANONYMOUS)
        || offset != 0
    {
        return EINVAL;
    }

    let start = if *next == 0 { base } else { *next };
    let Some(size) = page_round_up(length) else {
        return ENOMEM;
    };
    let Some(end) = start.checked_add(size) else {
        return ENOMEM;
    };
    if start < base || start & PAGE_MASK != 0 || end > limit {
        return ENOMEM;
    }

    // SAFETY: the checked interval is contained in the caller's user arena.
    unsafe { core::ptr::write_bytes(start as *mut u8, 0, size as usize) };
    *next = end;
    start as i64
}

/// As in the existing bump allocator, unmapping validates the range only.
#[no_mangle]
pub extern "sysv64" fn kernel_user_munmap(
    address: u64,
    length: u64,
    base: u64,
    limit: u64,
) -> i64 {
    if address & PAGE_MASK != 0 || address < base || length == 0 {
        return EINVAL;
    }
    match address.checked_add(length) {
        Some(end) if end <= limit => 0,
        _ => EINVAL,
    }
}
