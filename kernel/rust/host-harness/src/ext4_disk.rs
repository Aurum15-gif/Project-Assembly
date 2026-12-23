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

/// What the device was told to do, so that a test can cut the power anywhere.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Logged {
    block: u64,
    /// 0 for a write that needs a flush, 1 for a durable one, 2 for the end of
    /// a flush, 3 when all writes so far have ended.
    kind: u64,
    data: [u8; 4096],
}
const MOST_LOGGED: usize = 16384;
#[no_mangle]
pub static mut ext4_host_disk_log: [Logged; MOST_LOGGED] =
    [Logged { block: 0, kind: 0, data: [0; 4096] }; MOST_LOGGED];
#[no_mangle]
pub static mut ext4_host_disk_logged: u64 = 0;
static mut FLUSHING: bool = false;
static mut WRITING: Writing = Writing::Ended;
static mut WRITE_FAILED: bool = false;

#[derive(Clone, Copy, PartialEq)]
enum Writing { Ended, Begun, Seen }

/// # Safety
/// `data` is null or holds one block.
unsafe fn log(block: u64, kind: u64, data: *const u8) {
    // SAFETY: host tests run one call at a time.
    unsafe {
        let log = core::ptr::addr_of_mut!(ext4_host_disk_log).cast::<Logged>();
        if (ext4_host_disk_logged as usize) < MOST_LOGGED {
            let entry = &mut *log.add(ext4_host_disk_logged as usize);
            (entry.block, entry.kind) = (block, kind);
            if !data.is_null() {
                core::ptr::copy_nonoverlapping(data, entry.data.as_mut_ptr(), super::ext4_block_size as usize);
            }
        }
        ext4_host_disk_logged += 1;
    }
}

#[repr(C, align(4096))]
struct WriterMemory([u8; super::ext4_writeback::MEMORY_BYTES]);
static mut WRITER_MEMORY: WriterMemory = WriterMemory([0; super::ext4_writeback::MEMORY_BYTES]);

/// Give the writer its memory, or take it away.
#[no_mangle]
pub extern "sysv64" fn ext4_host_prepare_writer(present: bool) {
    let memory = core::ptr::addr_of_mut!(WRITER_MEMORY) as u64;
    // SAFETY: nothing else uses the memory. A test that failed can have left a
    // flush behind.
    unsafe {
        FLUSHING = false;
        WRITING = Writing::Ended;
        WRITE_FAILED = false;
        super::ext4_writeback::give_memory(if present { memory } else { 0 });
    }
}

/// Look for deleted files whose last user is gone, as the kernel does now and
/// then.
#[no_mangle]
pub extern "sysv64" fn ext4_host_look_for_orphans() {
    // SAFETY: host tests run one call at a time.
    unsafe { super::ext4_writeback::look_for_orphans() };
}

/// Do one step of a save, as the kernel does while programs run. Returns
/// whether the save goes on.
#[no_mangle]
pub extern "sysv64" fn ext4_host_save_a_little() -> bool {
    // SAFETY: host tests run one call at a time.
    unsafe { super::ext4_user::save_a_little() };
    super::ext4_writeback::is_busy()
}

#[no_mangle]
pub extern "sysv64" fn ext4_device_flush_start(_registers: u64) -> u32 {
    // SAFETY: host tests run one call at a time.
    unsafe {
        assert!(!FLUSHING);
        assert!(WRITING == Writing::Ended, "the flush would not cover all writes");
        FLUSHING = true;
    }
    0
}

#[no_mangle]
pub extern "sysv64" fn ext4_device_flush_poll(_registers: u64) -> u32 {
    // SAFETY: as above.
    unsafe {
        FLUSHING = false;
        log(0, 2, core::ptr::null());
    }
    0
}

/// Writes end only when somebody has asked for them twice.
#[no_mangle]
pub extern "sysv64" fn ext4_device_written(registers: u64) -> u32 {
    // SAFETY: host tests run one call at a time.
    unsafe {
        if WRITING == Writing::Begun {
            WRITING = Writing::Seen;
            return 2;
        }
    }
    ext4_device_finish_writes(registers)
}

#[no_mangle]
pub extern "sysv64" fn ext4_device_finish_writes(_registers: u64) -> u32 {
    // SAFETY: as above.
    unsafe {
        if WRITING != Writing::Ended {
            WRITING = Writing::Ended;
            log(0, 3, core::ptr::null());
        }
        u32::from(WRITE_FAILED)
    }
}

/// # Safety
/// `page` holds one block.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_write_verified(page: *const u8, block: u64, registers: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { ext4_device_write(page, block, registers, 1) | ext4_device_finish_writes(registers) }
}

/// # Safety
/// `page` holds one block.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_write(
    page: *const u8, block: u64, registers: u64, durable: u32,
) -> u32 {
    // SAFETY: the image and the page are separate.
    unsafe {
        let Some((target, size)) = block_bytes(block) else { return 1 };
        if durable != 0 && ext4_device_finish_writes(registers) != 0 {
            return 1;
        }
        WRITING = Writing::Begun;
        if ext4_host_disk_budget == 0 {
            WRITE_FAILED = true;
            return 0;
        }
        ext4_host_disk_budget -= 1;
        let writes = &mut *core::ptr::addr_of_mut!(ext4_host_disk_writes);
        if let Some(slot) = writes.get_mut(ext4_host_disk_write_count as usize) {
            *slot = block;
        }
        ext4_host_disk_write_count += 1;
        log(block, u64::from(durable != 0), page);
        core::ptr::copy_nonoverlapping(page, target, size);
    }
    0
}

static mut INODE_PAGE: super::ext4_writeback::volume::Page = super::ext4_writeback::volume::Page::ZERO;

/// The namespace's own readers, for an image instead of the device.
#[no_mangle]
pub extern "sysv64" fn ext4_host_read_inode(number: u32) -> u64 {
    // SAFETY: host tests run one call at a time.
    let page = unsafe { &mut *core::ptr::addr_of_mut!(INODE_PAGE) };
    let volume = super::ext4_writeback::volume::Volume::open();
    let inode = volume.and_then(|volume| volume.load_inode(number, page));
    inode.map_or(0, |inode| page.0.as_ptr() as u64 + inode.offset as u64)
}

/// # Safety
/// As for the kernel's callback.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_host_copy_block(inode: u64, logical: u32, destination: u64) -> i32 {
    let Ok(volume) = super::ext4_writeback::volume::Volume::open() else { return -1 };
    // SAFETY: the caller passes a whole record and a page.
    let (record, page) = unsafe {
        (core::slice::from_raw_parts(inode as *const u8, 128), destination as *mut u8)
    };
    match volume.map_record(record, logical) {
        Ok(None) => 1,
        // SAFETY: as above.
        Ok(Some(block)) => if unsafe { ext4_device_read(page, block, 0) } == 0 { 0 } else { -1 },
        Err(_) => -1,
    }
}
