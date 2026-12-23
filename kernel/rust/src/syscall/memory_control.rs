//! Locking and synchronization for the resident, anonymous user mappings.

pub(super) const PAGE_SIZE: u64 = 4096;
pub(super) const PAGE_MASK: u64 = PAGE_SIZE - 1;

const MCL_CURRENT: u32 = 1;
const MCL_FUTURE: u32 = 2;
const MCL_ONFAULT: u32 = 4;
const MLOCK_ONFAULT: u32 = 1;
const MS_ASYNC: u32 = 1;
const MS_INVALIDATE: u32 = 2;
const MS_SYNC: u32 = 4;

const ENOMEM: i64 = -12;
pub(super) const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

/// Return a page-aligned start and byte count, rejecting both forms of overflow.
pub(super) fn page_range(address: u64, length: u64) -> Option<(u64, u64)> {
    let start = address & !PAGE_MASK;
    if length == 0 {
        return Some((start, 0));
    }
    let end = address.checked_add(length)?.checked_add(PAGE_MASK)? & !PAGE_MASK;
    Some((start, end.checked_sub(start)?))
}

fn check_pages(address: u64, length: u64, overflow_error: i64) -> i64 {
    let Some((start, count)) = page_range(address, length) else {
        return overflow_error;
    };
    // SAFETY: the active process plan is stable while checking the complete span.
    if count != 0 && unsafe { kernel_user_range_readable(start, count) } == 0 {
        return ENOMEM;
    }
    0
}

pub(super) fn lock_pages(address: u64, length: u64, flags: u32) -> i64 {
    if flags & !MLOCK_ONFAULT != 0 {
        return EINVAL;
    }
    // The check gives each page its frame, and no page loses it again.
    check_pages(address, length, EINVAL)
}

pub(super) fn lock_all(flags: u32) -> i64 {
    if flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0
        || flags & (MCL_CURRENT | MCL_FUTURE) == 0
    {
        return EINVAL;
    }
    0
}

pub(super) fn msync(address: u64, length: u64, flags: u32) -> i64 {
    if address & PAGE_MASK != 0
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & (MS_ASYNC | MS_SYNC) == (MS_ASYNC | MS_SYNC)
    {
        return EINVAL;
    }
    // Private pages have no file to write back, so they need not be loaded.
    #[cfg(target_os = "none")]
    return match page_range(address, length) {
        Some((_, 0)) => 0,
        Some((start, count)) if crate::mm::user_memory::kernel::is_mapped(start, count) => {
            if flags & MS_SYNC == 0 {
                return 0; // The changes go to the disk soon anyway.
            }
            // SAFETY: the serialized system call runs on the process's root and
            // holds no reference to its memory.
            unsafe { crate::fs::ext4_user::synchronize() }
        }
        _ => ENOMEM,
    };
    #[cfg(not(target_os = "none"))]
    check_pages(address, length, ENOMEM)
}

/// The one advice that programs rely on: the pages must read as zeros.
#[cfg(target_os = "none")]
pub(super) const MADV_DONTNEED: u32 = 4;

/// Every other advice is only a hint; it is accepted and ignored.
pub(super) fn advise(address: u64) -> i64 {
    if address & PAGE_MASK != 0 { EINVAL } else { 0 }
}

pub(super) fn pkey_alloc(flags: u64, rights: u64) -> i64 {
    if flags != 0 || rights > 3 {
        return EINVAL;
    }
    // No user protection keys are available.
    ENOSPC
}
