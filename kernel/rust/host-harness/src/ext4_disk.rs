//! A filesystem image in memory in place of the NVMe namespace.

use super::ext4_extents::InodeReader;

#[no_mangle]
pub static mut ext4_host_disk: u64 = 0;
#[no_mangle]
pub static mut ext4_host_disk_blocks: u64 = 0;
/// Writes left before the device fails, and the blocks written so far.
#[no_mangle]
pub static mut ext4_host_disk_budget: u64 = 0;
#[no_mangle]
pub static mut ext4_host_disk_writes: [u64; 64] = [0; 64];
#[no_mangle]
pub static mut ext4_host_disk_write_count: u64 = 0;
/// Root switches seen by the last look for the device.
#[no_mangle]
pub static mut ext4_host_disk_switches: [u32; 2] = [0; 2];

#[no_mangle]
pub static mut ext4_checksum_type: u8 = 0;
#[no_mangle]
pub static mut ext4_inode_reader: InodeReader = InodeReader {
    block_count: 0, gdt_start: 0, cached_gdt: 0, disk_block: 0, inode_count: 0,
    inodes_per_group: 0, block_size: 0, inode_size: 0, desc_size: 0, inode_offset: 0,
};
#[repr(C, align(4096))]
pub struct Descriptors([u8; 4096]);
#[no_mangle]
pub static mut ext4_gdt_block: Descriptors = Descriptors([0; 4096]);

/// The image bytes of one block, if the test supplied an image.
///
/// # Safety
/// Host tests own these records and run one call at a time.
unsafe fn block_bytes(block: u64) -> Option<(*mut u8, usize)> {
    // SAFETY: the test keeps an image of the published size alive.
    unsafe {
        let size = super::ext4_block_size as usize;
        (ext4_host_disk != 0 && block < ext4_host_disk_blocks)
            .then(|| ((ext4_host_disk as *mut u8).add(block as usize * size), size))
    }
}

#[no_mangle]
pub extern "sysv64" fn ext4_device_registers() -> u64 {
    // SAFETY: host tests run one call at a time.
    unsafe {
        let seen = &mut *core::ptr::addr_of_mut!(ext4_host_disk_switches);
        *seen = [seen[0].wrapping_add(1), super::ext4_roots::ext4_host_switch_count];
        ext4_host_disk
    }
}

/// # Safety
/// `page` is writable for one block.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_read(page: *mut u8, block: u64, _registers: u64) -> u32 {
    // SAFETY: the image and the page are separate.
    unsafe {
        let Some((source, size)) = block_bytes(block) else { return 1 };
        core::ptr::copy_nonoverlapping(source, page, size);
    }
    0
}

/// # Safety
/// `page` holds one block.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_write_verified(
    page: *const u8, block: u64, _registers: u64,
) -> u32 {
    // SAFETY: the image and the page are separate.
    unsafe {
        let Some((target, size)) = block_bytes(block) else { return 1 };
        if ext4_host_disk_budget == 0 {
            return 1;
        }
        ext4_host_disk_budget -= 1;
        let writes = &mut *core::ptr::addr_of_mut!(ext4_host_disk_writes);
        if let Some(slot) = writes.get_mut(ext4_host_disk_write_count as usize) {
            *slot = block;
        }
        ext4_host_disk_write_count += 1;
        core::ptr::copy_nonoverlapping(page, target, size);
    }
    0
}
