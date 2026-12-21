//! The BSP's single directory walk. Validation selects RAM or disk for
//! the entire walk. getcwd and readlink can borrow the same supervisor page
//! because the syscall consumes each returned pointer before another read.

use super::ext4_directory::ext4_validate_fd_directory;
use super::ext4_growth::published_row;
use super::ext4_original::{
    ext4_original_canonical_entry, ext4_original_directory_block,
    ext4_original_directory_validate, ext4_original_symlink_target,
};
use super::ext4_rows::{
    canonical_entry, directory_uses_disk, ext4_namespace, kernel_symbol_pointer,
    node, r32, r64, NAMESPACE_BLOCK_SIZE,
};
use super::ext4_user::{snapshot_state, with_kernel_root, BouncePage, PAGE_BYTES};

struct Walk {
    row: u64,
    disk: bool,
    logical: u32,
}

static mut WALK: Walk = Walk { row: 0, disk: false, logical: 0 };
static mut DIRECTORY_BOUNCE: BouncePage = BouncePage([0; PAGE_BYTES]);

fn walk() -> *mut Walk {
    kernel_symbol_pointer!(WALK, *mut Walk)
}

fn page() -> u64 {
    kernel_symbol_pointer!(DIRECTORY_BOUNCE, *mut u8) as u64
}

fn namespace() -> u64 {
    kernel_symbol_pointer!(ext4_namespace, *const u8) as u64
}

/// # Safety
/// The BSP has exclusive use of the walk state. The directory is live.
unsafe fn stream(row: u64) -> bool {
    // SAFETY: both snapshot flags and the pinned row are stable during this call.
    unsafe {
        let (dirty, failed) = snapshot_state();
        directory_uses_disk(row, dirty, failed)
    }
}

/// # Safety
/// The caller owns the serialized snapshot and has the process root active.
/// A successful call starts a walk at a validated absolute cookie.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_validate_directory(cookie: u64, row: u64) -> u32 {
    let state = walk();
    // SAFETY: retire the previous walk even on invalid input or failed I/O.
    unsafe { (*state).row = 0 };
    // SAFETY: check the pinned slot before reading any of its fields.
    if !unsafe { published_row(row) } {
        return 1;
    }
    // SAFETY: row is live. Neither validator retains the caller's addresses.
    let disk = unsafe { stream(row) };
    let status = if disk {
        // SAFETY: the validator uses only the namespace and its kernel scratch.
        unsafe { with_kernel_root(|| ext4_original_directory_validate(namespace(), row, cookie)) }
    } else {
        // SAFETY: the pinned RAM backing is readable for the row's size.
        unsafe { ext4_validate_fd_directory(cookie, row as *const u8) }
    };
    if status == 0 {
        // SAFETY: publish a walk with an empty cache only after full validation.
        unsafe { state.write(Walk { row, disk, logical: u32::MAX }) };
    }
    status
}

/// # Safety
/// The caller uses a record boundary from the current validated walk.
/// A returned record must be consumed before the next bounce-page access.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_user_directory_record(row: u64, cookie: u64) -> u64 {
    // Preserve the original directory-record ABI for external callers.
    // Three saved registers also align the stack for the SysV body.
    core::arch::naked_asm!(
        "push r9", "push r10", "push r11",
        "call {body}",
        "pop r11", "pop r10", "pop r9", "ret",
        body = sym record,
    )
}

/// Get the link count and byte size before starting a getdents64 walk.
/// An unlinked but still open directory is EOF, even with a stale cookie.
///
/// # Safety
/// The caller owns the serialized namespace and descriptor table.
pub(crate) unsafe fn directory_metadata(row: u64) -> Option<(u32, u64)> {
    // SAFETY: only read the fields after proving membership in the live table.
    unsafe {
        if !published_row(row) || r32(row + node::KIND) != super::ext4_rows::KIND_DIRECTORY {
            return None;
        }
        Some((r32(row + node::NLINK), u64::from(r32(row + node::SIZE))))
    }
}

/// # Safety
/// Same as ext4_user_directory_record. Rust callers use the body directly
/// because the compiler already tracks the SysV caller-saved registers.
pub(crate) unsafe extern "sysv64" fn record(row: u64, cookie: u64) -> u64 {
    let state = walk();
    // SAFETY: the walk is single-owner. Only a successful validation installs
    // a nonzero row, which remains pinned until the caller ends this walk.
    if row == 0 || unsafe { (*state).row } != row || cookie & 3 != 0 {
        return 0;
    }
    // SAFETY: the pinned record has a complete size field.
    let size = u64::from(unsafe { r32(row + node::SIZE) });
    if size.saturating_sub(cookie) < 8 {
        return 0;
    }
    // SAFETY: validation established the materialized extent for a RAM walk.
    if !unsafe { (*state).disk } {
        // SAFETY: the complete row belongs to the current walk.
        let data = unsafe { r64(row + node::DATA) };
        return if data == 0 { 0 } else { data.checked_add(cookie).unwrap_or(0) };
    }
    let ns = namespace();
    // SAFETY: the mounted geometry is immutable throughout the walk.
    let block = unsafe { r32(ns + NAMESPACE_BLOCK_SIZE) };
    if !matches!(block, 1024 | 2048 | 4096) {
        return 0;
    }
    let within = cookie as u32 & (block - 1);
    if within > block - 8 {
        return 0;
    }
    let logical = (cookie as u32) >> block.trailing_zeros();
    // SAFETY: the BSP serializes access. Invalidate before the copy so even
    // a partial failure cannot leave a usable tag for an overwritten page.
    if unsafe { (*state).logical } != logical {
        // SAFETY: namespace and row are live, and the page is private and aligned.
        unsafe {
            (*state).logical = u32::MAX;
            // Recheck the requested boundary against the bytes just read.
            // A changed block can still be well formed while an old cookie
            // now lies inside a different record's padding.
            let status = with_kernel_root(|| {
                ext4_original_directory_block(ns, row, logical, page(), u64::from(within))
            });
            if status != 0 {
                return 0;
            }
            (*state).logical = logical;
        }
    }
    page() + u64::from(within)
}

/// # Safety
/// The caller pins the child and its parent and consumes the returned
/// record before another operation borrows the directory page.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_canonical_entry(row: u64) -> u64 {
    // SAFETY: validate the child before following its parent.
    if !unsafe { published_row(row) } {
        return 0;
    }
    // SAFETY: the checked child remains pinned throughout the operation.
    let parent = unsafe { r64(row + node::PARENT) };
    // SAFETY: reject a stale or invalid parent before choosing its backing.
    if !unsafe { published_row(parent) } {
        return 0;
    }
    // SAFETY: the BSP owns the parent, child and shared page. Never return
    // to getcwd on the kernel root, even if the record is missing.
    unsafe {
        if !stream(parent) {
            return canonical_entry(row);
        }
        (*walk()).logical = u32::MAX;
        with_kernel_root(|| ext4_original_canonical_entry(namespace(), row, page()))
    }
}

/// # Safety
/// The symlink row stays pinned. The caller consumes the target immediately,
/// before using the directory page again.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_symlink_target(row: u64) -> u64 {
    // SAFETY: verify membership before reading the data pointer.
    if !unsafe { published_row(row) } {
        return 0;
    }
    // SAFETY: materialized symlinks always own their target bytes.
    let data = unsafe { r64(row + node::DATA) };
    if data != 0 {
        return data;
    }
    // SAFETY: the private page is writable for the entire original target.
    let status = unsafe {
        (*walk()).logical = u32::MAX;
        with_kernel_root(|| ext4_original_symlink_target(namespace(), row, page()))
    };
    if status == 0 { page() } else { 0 }
}
