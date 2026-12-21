//! Queue-1 DMA pages, MMIO transport, and block callbacks. The BSP serializes
//! all accesses with the ext4 reader and synchronous writeback.

use super::*;
use crate::fs::ext4_extents::{read_cached_block, InodeReader, ReadFn};
use crate::pci_info::PciNvmeInfo;
use core::arch::{asm, naked_asm};

// The initial four commands use explicit CQ pointers. This cursor first
// participates after the superblock read has completed and been consumed.
static mut IO: Queue = Queue::after_superblock();

#[no_mangle]
pub static mut ext4_read_cache_tags: [u64; 4] = [0; 4];
#[repr(C, align(16))]
struct Cache([u8; 4 * 4096]);
static mut CACHE: Cache = Cache([0; 4 * 4096]);

extern "sysv64" {
    // The reset routine clears six contiguous DMA pages, including these.
    static mut nvme_io_sq: u8;
    static mut nvme_io_cq: u8;
    static mut ext4_inode_reader: InodeReader;
    static ext4_block_count: u64;
    static ext4_block_size: u32;
    static mut ext4_data_block: u8;
    static ext4_lba_shift: u32;
    static ext4_lbas_per_block: u32;
    static nvme_mapping_status: u32;
    static nvme_info_record: PciNvmeInfo;
}

macro_rules! address {
    ($symbol:path) => {{
        let ptr: u64;
        // SAFETY: LEA computes a flat-image symbol address without loading it.
        unsafe { asm!("lea {}, [rip + {}]", out(reg) ptr, sym $symbol,
                      options(nomem, nostack, preserves_flags)) };
        ptr
    }};
}

macro_rules! field {
    ($symbol:path, $ty:ty) => {{
        let addr = address!($symbol);
        // SAFETY: an aligned ext4 geometry field initialized by the BSP.
        unsafe { (addr as *const $ty).read() }
    }};
}

struct Device {
    bar: u64,
    cq: u64,
}

impl Transport for Device {
    fn invalidate(&mut self) {
        let tags = address!(ext4_read_cache_tags) as *mut [u64; 4];
        let reader = address!(ext4_inode_reader) as *mut InodeReader;
        // SAFETY: the serialized BSP writer owns both clean caches. Zero is
        // the invalid block tag, including for the GDT descriptor page.
        unsafe {
            tags.write([0; 4]);
            core::ptr::addr_of_mut!((*reader).cached_gdt).write(0);
        }
    }

    fn stage(&mut self, index: u32, command: Command) {
        let sq = address!(nvme_io_sq) as *mut Command;
        // SAFETY: the cursor has checked the slot and no command is live in it.
        unsafe { sq.add(index as usize).write_volatile(command) };
    }

    fn submit(&mut self, doorbell: u32, tail: u32) {
        // SAFETY: the validated BAR covers the stride-4 SQ doorbell. Publish
        // descriptor and data writes before notifying the controller.
        unsafe {
            asm!("mfence", options(nostack, preserves_flags));
            ((self.bar + u64::from(doorbell)) as *mut u32).write_volatile(tail);
        }
    }

    fn completion(&mut self, index: u32) -> u32 {
        let address = self.cq + u64::from(index) * 16 + 12;
        // SAFETY: aligned DW3 of the expected DMA completion entry.
        unsafe { (address as *const u32).read_volatile() }
    }

    fn pause(&mut self) { core::hint::spin_loop() }

    fn consume(&mut self, head: u32) {
        // SAFETY: queue 1 uses the CQ doorbell within the mapped second page.
        unsafe { ((self.bar + u64::from(IO_CQ)) as *mut u32).write_volatile(head) }
    }
}

/// # Safety
/// RBX is the mapped BAR, RSI the expected CQ entry, EDX the command ID,
/// ECX the SQ doorbell offset, and R8D the next tail.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn nvme_submit_and_poll() -> u32 {
    naked_asm!("mov rdi, rbx", "jmp {body}", body = sym initial)
}

extern "sysv64" fn initial(bar: u64, cq: u64, cid: u16, doorbell: u32, tail: u32) -> u32 {
    submit_initial(&mut Device { bar, cq }, doorbell, tail, cid, POLL_LIMIT)
}

fn issue(bar: u64, request: Request) -> u32 {
    let cursor = address!(IO) as *mut Queue;
    let mut io = Device { bar, cq: address!(nvme_io_cq) };
    // SAFETY: the BSP owns the queue throughout this non-reentrant call.
    unsafe { (&mut *cursor).transfer(&mut io, request, POLL_LIMIT) }
}

/// # Safety
/// RBX is the mapped BAR and the destination is one writable DMA page.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn nvme_io_read_lba(page: u64, lba: u64, nlb: u32) -> u32 {
    naked_asm!("mov rcx, rbx", "jmp {body}", body = sym read)
}

extern "sysv64" fn read(page: u64, lba: u64, nlb: u32, bar: u64) -> u32 {
    issue(bar, Request { op: Operation::Read, page, lba, nlb })
}

/// # Safety
/// RBX is the mapped BAR and the source is one readable DMA page.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn nvme_io_write_lba(page: u64, lba: u64, nlb: u32) -> u32 {
    naked_asm!("mov rcx, rbx", "jmp {body}", body = sym write)
}

extern "sysv64" fn write(page: u64, lba: u64, nlb: u32, bar: u64) -> u32 {
    issue(bar, Request { op: Operation::Write, page, lba, nlb })
}

/// Force Unit Access is required for writeback.
extern "sysv64" fn write_fua(page: u64, lba: u64, nlb: u32, bar: u64) -> u32 {
    issue(bar, Request { op: Operation::WriteFua, page, lba, nlb })
}

fn block_io(op: Operation, page: u64, block: u64, bar: u64) -> u32 {
    let Some((lba, nlb)) = block_range(
        block, field!(ext4_block_count, u64), field!(ext4_lba_shift, u32),
        field!(ext4_lbas_per_block, u32),
    ) else { return 1 };
    issue(bar, Request { op, page, lba, nlb })
}

/// # Safety
/// RBX is the mapped BAR and the destination is one writable DMA page.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_read_block(page: *mut u8, block: u64) -> i32 {
    naked_asm!("mov rdx, rbx", "jmp {body}", body = sym read_block)
}

extern "sysv64" fn read_block(page: u64, block: u64, bar: u64) -> u32 {
    block_io(Operation::Read, page, block, bar)
}

/// The mapped controller registers, or zero if the device is not mapped.
#[no_mangle]
pub extern "sysv64" fn ext4_device_registers() -> u64 {
    if field!(nvme_mapping_status, u32) != 1 {
        return 0;
    }
    field!(nvme_info_record, PciNvmeInfo).bar0_physical
}

/// # Safety
/// As for ext4_read_block, with the mapped BAR as an ordinary argument.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_read(page: *mut u8, block: u64, bar: u64) -> u32 {
    read_block(page as u64, block, bar)
}

/// Write one filesystem block durably and check that it reads back unchanged.
/// Writeback does this before it publishes references to the block.
///
/// # Safety
/// The BSP serializes the queue and supplies a live, aligned kernel-owned DMA
/// page; ext4_data_block is a separate aligned page reserved for readback.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_write_verified(page: *const u8, block: u64, bar: u64) -> u32 {
    let length = field!(ext4_block_size, u32) as usize;
    let page = page as u64;
    if page == 0 || page & 4095 != 0 || !matches!(length, 1024 | 2048 | 4096) {
        return 1;
    }
    let Some((lba, nlb)) = block_range(
        block, field!(ext4_block_count, u64), field!(ext4_lba_shift, u32),
        field!(ext4_lbas_per_block, u32),
    ) else { return 1 };
    if write_fua(page, lba, nlb, bar) != 0 {
        return 1;
    }

    let readback = address!(ext4_data_block) as *mut u8;
    // A transfer that moves no data must not leave a matching page behind.
    // SAFETY: the serialized writer owns this whole scratch page.
    unsafe { core::ptr::write_bytes(readback, 0, length) };
    if read_block(readback as u64, block, bar) != 0 {
        return 1;
    }
    // SAFETY: both distinct pages hold at least one block, and no transfer
    // into them is live any more.
    let (expected, actual) = unsafe {
        (core::slice::from_raw_parts(page as *const u8, length),
         core::slice::from_raw_parts(readback, length))
    };
    u32::from(!super::metadata_page_matches(expected, actual))
}

/// # Safety
/// RBX is the mapped BAR and the source is one readable DMA page.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_write_block(page: u64, block: u64) -> u32 {
    naked_asm!("mov rdx, rbx", "jmp {body}", body = sym write_block)
}

extern "sysv64" fn write_block(page: u64, block: u64, bar: u64) -> u32 {
    block_io(Operation::Write, page, block, bar)
}

/// # Safety
/// As for ext4_read_block. The destination is distinct from the cache.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_cached_read_block(page: *mut u8, block: u64) -> i32 {
    naked_asm!("mov rdx, rbx", "jmp {body}", body = sym cached)
}

unsafe extern "sysv64" fn cached(page: *mut u8, block: u64, bar: u64) -> u32 {
    if block == 0 || block >= field!(ext4_block_count, u64) {
        return 1;
    }
    let tags = address!(ext4_read_cache_tags) as *mut u64;
    let slots = address!(CACHE) as *mut u8;
    let size = field!(ext4_block_size, u32);
    let raw: ReadFn;
    // SAFETY: the callback has the reader's exact ABI. Its trampoline
    // reinstalls the incoming BAR in RBX only when a cache miss needs I/O.
    unsafe {
        asm!("lea {}, [rip + {}]", out(reg) raw, sym ext4_read_block,
            options(nomem, nostack, preserves_flags));
        u32::from(!read_cached_block(page, block, tags, slots, size, Some(raw), bar))
    }
}
