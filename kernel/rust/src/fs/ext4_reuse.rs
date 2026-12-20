//! Stable-row reuse selection for detached ext4 snapshot inodes.

use super::ext4_rows::{MAX_NODES, NODE_SIZE, NAMESPACE_COUNT, NAMESPACE_NODES, node};
use super::ext4_times::NAMESPACE_BYTES;

const DIRECTORY_FD_COUNT: u64 = 4;
const FILE_FD_BASE: u64 = 4;
const FILE_FD_COUNT: u64 = 4;
const FD_SIZE: u64 = 32;
const FD_IN_USE: u64 = 12;
const FD_DIRECTORY_NODE: u64 = 0;
const FD_FILE_NODE: u64 = 24;

#[cfg(not(test))]
extern "C" {
    static mut ext4_namespace: [u8; NAMESPACE_BYTES];
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_ext4_files: [u8; 8 * 32];
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA materializes a flat-image symbol address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as $pointer
    }};
}

#[cfg(not(target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness exports the matching fixed-size BSS fixture.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

unsafe fn read_u32(address: u64) -> Option<u32> {
    if address == 0 {
        return None;
    }
    // SAFETY: callers supply an address inside the fixed namespace or descriptor records.
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

unsafe fn read_u64(address: u64) -> Option<u64> {
    if address == 0 {
        return None;
    }
    // SAFETY: callers supply an address inside the fixed namespace or descriptor records.
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

unsafe fn read_row_u32(row: u64, offset: u64) -> Option<u32> {
    let address = row.checked_add(offset)?;
    // SAFETY: row is one of the bounded fixed namespace slots.
    unsafe { read_u32(address) }
}

unsafe fn read_row_u64(row: u64, offset: u64) -> Option<u64> {
    let address = row.checked_add(offset)?;
    // SAFETY: row is one of the bounded fixed namespace slots.
    unsafe { read_u64(address) }
}

unsafe fn row_pointer(nodes: u64, index: u32) -> Option<u64> {
    let offset = u64::from(index).checked_mul(NODE_SIZE)?;
    let pointer = nodes.checked_add(offset)?;
    pointer.checked_add(NODE_SIZE)?;
    Some(pointer)
}

/// Return the first stable row that can be reused without invalidating live pointers.
///
/// A reclaimed empty slot wins immediately. Otherwise only detached inodes that
/// are not held by the cwd or an ext4 descriptor are candidates. Directories
/// with detached directory descendants remain allocated because those children
/// still resolve their parent through the stable row pointer.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_reusable_row() -> u64 {
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let count = match unsafe { read_u32(namespace + NAMESPACE_COUNT) } {
        Some(value) if value <= MAX_NODES => value,
        _ => return 0,
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 0;
    };
    let cwd_pointer = kernel_symbol_pointer!(kernel_user_cwd_node, *const u64);
    // SAFETY: the cwd pointer is a fixed kernel BSS word.
    let cwd = unsafe { core::ptr::read_volatile(cwd_pointer) };
    let descriptors = kernel_symbol_pointer!(kernel_user_ext4_files, *const u8) as u64;

    let mut index = 0u32;
    while index < count {
        let Some(row) = (unsafe { row_pointer(nodes, index) }) else {
            return 0;
        };
        let inode = match unsafe { read_row_u32(row, node::INODE) } {
            Some(value) => value,
            None => return 0,
        };
        let links = match unsafe { read_row_u32(row, node::NLINK) } {
            Some(value) => value,
            None => return 0,
        };
        if inode == 0 {
            return row;
        }
        if inode < 11 || links != 0 || cwd == row {
            index += 1;
            continue;
        }

        let mut pinned = false;
        let mut slot = 0u64;
        while slot < DIRECTORY_FD_COUNT {
            let offset = match slot.checked_mul(FD_SIZE) {
                Some(value) => value,
                None => return 0,
            };
            let Some(descriptor) = descriptors.checked_add(offset) else {
                return 0;
            };
            // SAFETY: each directory record is within the fixed 256-byte descriptor table.
            let in_use = match unsafe { read_u32(descriptor + FD_IN_USE) } {
                Some(value) => value,
                None => return 0,
            };
            if in_use != 0 {
                // SAFETY: the directory-row pointer occupies the first qword in its record.
                if unsafe { read_u64(descriptor + FD_DIRECTORY_NODE) } == Some(row) {
                    pinned = true;
                    break;
                }
            }
            slot += 1;
        }
        if pinned {
            index += 1;
            continue;
        }

        slot = 0;
        while slot < FILE_FD_COUNT {
            let descriptor_index = match FILE_FD_BASE.checked_add(slot) {
                Some(value) => value,
                None => return 0,
            };
            let offset = match descriptor_index.checked_mul(FD_SIZE) {
                Some(value) => value,
                None => return 0,
            };
            let Some(descriptor) = descriptors.checked_add(offset) else {
                return 0;
            };
            // SAFETY: each regular-file record is within the fixed descriptor table.
            let in_use = match unsafe { read_u32(descriptor + FD_IN_USE) } {
                Some(value) => value,
                None => return 0,
            };
            if in_use != 0 {
                // SAFETY: the regular-file row pointer is at byte offset 24.
                if unsafe { read_u64(descriptor + FD_FILE_NODE) } == Some(row) {
                    pinned = true;
                    break;
                }
            }
            slot += 1;
        }
        if pinned {
            index += 1;
            continue;
        }

        // Directories with detached directory descendants still provide a
        // valid parent chain for ".." and getcwd, so retain them for now.
        // SAFETY: row is one of the checked fixed namespace node slots.
        let kind = match unsafe { read_u32(row + node::KIND) } {
            Some(value) => value,
            None => return 0,
        };
        if kind == 2 {
            let mut child_index = 0u32;
            while child_index < count {
                let Some(child) = (unsafe { row_pointer(nodes, child_index) }) else {
                    return 0;
                };
                if child != row {
                    // SAFETY: child is another complete fixed namespace row.
                    let child_kind = match unsafe { read_row_u32(child, node::KIND) } {
                        Some(value) => value,
                        None => return 0,
                    };
                    let parent = match unsafe { read_row_u64(child, node::PARENT) } {
                        Some(value) => value,
                        None => return 0,
                    };
                    if child_kind == 2 && parent == row {
                        pinned = true;
                        break;
                    }
                }
                child_index += 1;
            }
        }
        if !pinned {
            return row;
        }
        index += 1;
    }
    0
}
