//! Initial ext4 namespace block and inode callbacks.
//!
//! These adapters connect the Rust ext4 inode/extent reader to the existing
//! pinned namespace builder. The NVMe BAR0 value is passed explicitly through
//! the reader's RBX-preserving callback trampoline.

use super::ext4_extents::{self, InodeReader, ReadFn};

const INODE_PREFIX_BYTES: usize = 128;

fn namespace_copy_result(mapped: i64, read_status: Option<i32>) -> i32 {
    if mapped < 0 {
        -1
    } else if mapped == 0 {
        1
    } else if read_status == Some(0) {
        0
    } else {
        -1
    }
}

#[cfg(target_os = "none")]
use crate::pci_info::PciNvmeInfo;

#[cfg(target_os = "none")]
unsafe extern "C" {
    static nvme_info_record: PciNvmeInfo;
    static ext4_block_count: u64;
    static ext4_block_size: u32;

    static mut ext4_inode_reader: InodeReader;
    static mut ext4_gdt_block: [u8; 4096];
    static mut ext4_inode_block: [u8; 4096];
    static mut ext4_data_block: [u8; 4096];
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn ext4_cached_read_block(page: *mut u8, block: u64) -> i32;
    fn ext4_namespace_get_symbols(output: *mut NamespaceSymbols);
}

#[cfg(target_os = "none")]
#[repr(C)]
struct NamespaceSymbols {
    nvme_info_record: *const PciNvmeInfo,
    block_count: *const u64,
    block_size: *const u32,
    inode_reader: *mut InodeReader,
    gdt_block: *mut u8,
    inode_block: *mut u8,
    data_block: *mut u8,
    cached_read_block: ReadFn,
}

// Address data symbols with RIP-relative LEA instructions. Direct Rust
// references to external data symbols produce GOTPCREL relocations on this
// target, which are not valid in the relocatable flat kernel image.
#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".global ext4_namespace_get_symbols",
    "ext4_namespace_get_symbols:",
    "lea rax, [rip + {nvme_info_record}]",
    "mov [rdi + 0], rax",
    "lea rax, [rip + {block_count}]",
    "mov [rdi + 8], rax",
    "lea rax, [rip + {block_size}]",
    "mov [rdi + 16], rax",
    "lea rax, [rip + {inode_reader}]",
    "mov [rdi + 24], rax",
    "lea rax, [rip + {gdt_block}]",
    "mov [rdi + 32], rax",
    "lea rax, [rip + {inode_block}]",
    "mov [rdi + 40], rax",
    "lea rax, [rip + {data_block}]",
    "mov [rdi + 48], rax",
    "lea rax, [rip + {cached_read_block}]",
    "mov [rdi + 56], rax",
    "ret",
    nvme_info_record = sym nvme_info_record,
    block_count = sym ext4_block_count,
    block_size = sym ext4_block_size,
    inode_reader = sym ext4_inode_reader,
    gdt_block = sym ext4_gdt_block,
    inode_block = sym ext4_inode_block,
    data_block = sym ext4_data_block,
    cached_read_block = sym ext4_cached_read_block,
);

#[cfg(target_os = "none")]
#[inline]
fn namespace_symbols() -> NamespaceSymbols {
    let mut output = core::mem::MaybeUninit::<NamespaceSymbols>::uninit();
    // SAFETY: the assembly helper writes every pointer-sized field in the
    // repr(C) output object before returning.
    unsafe {
        ext4_namespace_get_symbols(output.as_mut_ptr());
        output.assume_init()
    }
}

#[cfg(target_os = "none")]
#[inline]
fn nvme_bar0() -> u64 {
    let symbols = namespace_symbols();
    // SAFETY: the PCI inventory is fixed after the BSP discovers the NVMe
    // controller; the first qword is PCI_NVME_INFO.bar0_physical.
    unsafe {
        core::ptr::read_volatile(symbols.nvme_info_record.cast::<u64>())
    }
}

/// Read an inode record and return its address in the inode scratch page, or
/// null.
///
/// # Safety
/// The inode-reader, descriptor scratch, inode scratch and NVMe state are
/// initialized and exclusively owned by the BSP for the duration of the read.
#[cfg(target_os = "none")]
#[inline(never)]
unsafe extern "sysv64" fn ext4_load_inode_with_bar0(
    inode: u32,
    bar0: u64,
) -> *mut u8 {
    let symbols = namespace_symbols();
    let reader = symbols.inode_reader;
    let descriptor_page = symbols.gdt_block;
    let inode_page = symbols.inode_block;

    // SAFETY: these are the three fixed, page-aligned kernel-owned ext4
    // scratch/state objects used by the original assembly adapter.
    let offset = unsafe {
        ext4_extents::read_inode_record(
            inode,
            &mut *reader,
            Some(symbols.cached_read_block),
            descriptor_page,
            inode_page,
            bar0,
        )
    };

    match offset {
        Some(offset) if offset < 4096 => {
            // SAFETY: read_inode_record returned an offset inside inode_page.
            unsafe { inode_page.add(offset) }
        }
        _ => core::ptr::null_mut(),
    }
}

/// Inode callback installed in EXT4_NAMESPACE.read_inode.
///
/// # Safety
/// Called only by the serialized namespace builder with a mounted inode number.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_read_inode(inode: u32) -> u64 {
    // SAFETY: forwards the namespace's pinned inode number and the BSP's
    // discovered BAR0 to the same inode-reader implementation used at boot.
    unsafe { ext4_load_inode_with_bar0(inode, nvme_bar0()) as u64 }
}

/// Resolve one logical block and return its physical block, hole or error.
///
/// # Safety
/// inode must point to a complete on-disk ext4 inode record pinned by the
/// namespace builder; the BSP owns the NVMe queue and extent scratch page.
#[cfg(target_os = "none")]
unsafe fn map_inode_block(inode: u64, logical: u32, bar0: u64) -> i64 {
    if inode == 0 {
        return ext4_extents::MAP_INVALID;
    }
    // SAFETY: namespace read_inode returns a pointer into the 4-KiB inode
    // scratch page after validating an inode record of at least 128 bytes.
    let inode_bytes = unsafe {
        core::slice::from_raw_parts(inode as *const u8, INODE_PREFIX_BYTES)
    };
    let symbols = namespace_symbols();
    // SAFETY: the extent reader uses its own page-aligned scratch and restores
    // RBX around each cached NVMe read callback.
    unsafe {
        ext4_extents::map_extent_block(
            inode_bytes,
            u64::from(logical),
            core::ptr::read_volatile(symbols.block_count),
            core::ptr::read_volatile(symbols.block_size),
            Some(symbols.cached_read_block),
            bar0,
        )
    }
}

/// Copy one mapped block into the pinned namespace builder's scratch page.
///
/// # Safety
/// inode is a live inode record and destination is a writable aligned block.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_copy_block(
    inode: u64,
    logical: u32,
    destination: u64,
) -> i32 {
    if destination == 0 {
        return -1;
    }
    let bar0 = nvme_bar0();
    // SAFETY: inode is supplied by the namespace read_inode callback.
    let mapped = unsafe { map_inode_block(inode, logical, bar0) };
    if mapped <= 0 {
        return namespace_copy_result(mapped, None);
    }

    let symbols = namespace_symbols();
    let block_size = unsafe { core::ptr::read_volatile(symbols.block_size) };
    if !(1024..=4096).contains(&block_size) || !block_size.is_power_of_two() {
        return -1;
    }

    let scratch = symbols.data_block;
    // SAFETY: ext4_data_block is a page-aligned kernel scratch page. call_read
    // sets and restores RBX to bar0 around the NVMe callback.
    let status = unsafe {
        ext4_extents::call_read(
            scratch,
            mapped as u64,
            symbols.cached_read_block,
            bar0,
        )
    };
    let result = namespace_copy_result(mapped, Some(status));
    if result != 0 {
        return result;
    }

    // SAFETY: the callback contract supplies a writable block-sized
    // destination and the scratch page contains a complete block.
    unsafe {
        core::ptr::copy_nonoverlapping(
            scratch,
            destination as *mut u8,
            block_size as usize,
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_copy_preserves_hole_mapping_and_io_failure_codes() {
        assert_eq!(namespace_copy_result(-1, None), -1);
        assert_eq!(namespace_copy_result(0, None), 1);
        assert_eq!(namespace_copy_result(42, Some(0)), 0);
        assert_eq!(namespace_copy_result(42, Some(1)), -1);
    }

    #[test]
    fn inode_reader_prefix_size_covers_the_ext4_extent_root() {
        assert_eq!(INODE_PREFIX_BYTES, 128);
        assert!(INODE_PREFIX_BYTES >= 0x28 + 60);
    }
}
