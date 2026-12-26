//! DMA pages, MMIO transport, startup, and block callbacks. The BSP serializes
//! all accesses with the ext4 reader and writeback.

use super::memory::{copy_of, Progress};
use super::*;
use crate::bus::partitions;
use crate::fs::ext4_extents::{read_cached_block, InodeReader};
use crate::fs::ext4_superblock;
use crate::pci_info::PciNvmeInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{fence, Ordering};

// Startup runs the first four commands itself. This cursor takes over after
// the superblock read has completed and been consumed.
static mut IO: Queue = Queue::after_superblock();

/// The most blocks that the read cache holds, 1 GiB of them.
pub const CACHE_BLOCKS: u64 = 1 << 18;

/// The pages that a cache of so many blocks needs: each block has a tag behind the last one.
pub const fn cache_pages(blocks: u64) -> u64 {
    blocks + (blocks * 8).div_ceil(4096)
}

/// The cache until there is memory for a larger one.
#[repr(C, align(16))]
struct Cache([u8; cache_pages(FIRST_BLOCKS) as usize * 4096]);
const FIRST_BLOCKS: u64 = 4;
static mut CACHE: Cache = Cache([0; cache_pages(FIRST_BLOCKS) as usize * 4096]);
/// Where the larger cache is and how many blocks it holds, or zeros.
static mut CACHE_MEMORY: (u64, u64) = (0, 0);

use crate::storage::{
    ext4_block_count, ext4_block_size, ext4_data_block, ext4_inode_reader, nvme_info_record,
    nvme_mapping_status,
};

macro_rules! field {
    ($symbol:path, $ty:ty) => {{
        let addr = address!($symbol);
        // SAFETY: an aligned ext4 geometry field initialized by the BSP.
        unsafe { (addr as *const $ty).read() }
    }};
}

/// The computer's own disk, for the programs of a system whose disk is in memory.
pub mod other_disk;

/// Forget every cached block. Zero is never the number of a cached block.
fn forget_blocks() {
    // SAFETY: the serialized BSP reader and writer owns the tags.
    unsafe { core::ptr::write_bytes(cache_tags(), 0, cache_memory().1 as usize) };
}

/// Where the read cache is and how many blocks it holds.
fn cache_memory() -> (u64, u64) {
    match field!(CACHE_MEMORY, (u64, u64)) {
        (0, _) => (address!(CACHE), FIRST_BLOCKS),
        memory => memory,
    }
}

/// The number of the block in each place of the read cache, or zero.
fn cache_tags() -> *mut u64 {
    let (blocks, count) = cache_memory();
    (blocks + count * 4096) as *mut u64
}

/// Keep the read cache in this memory from now on.
///
/// # Safety
/// Every page-table root maps `cache_pages(blocks)` pages at `alias`, and nothing else uses
/// them. No read is under way. `blocks` is a power of two.
pub unsafe fn give_cache_memory(alias: u64, blocks: u64) {
    if blocks > CACHE_BLOCKS {
        return;
    }
    // SAFETY: the BSP owns this record, and no read is under way.
    unsafe { (address!(CACHE_MEMORY) as *mut (u64, u64)).write((alias, blocks)) };
    forget_blocks();
}

/// The pages the controller transfers. Startup clears them during the reset.
#[repr(C, align(4096))]
struct Dma {
    admin_sq: [u8; 4096],
    admin_cq: [u8; 4096],
    io_sq: [u8; 4096],
    io_cq: [u8; 4096],
    /// Identify data, then the contents of the test write.
    identify: [u8; 4096],
    data: [u8; 4096],
}
impl Dma {
    const EMPTY: Self = Self {
        admin_sq: [0; 4096], admin_cq: [0; 4096], io_sq: [0; 4096], io_cq: [0; 4096],
        identify: [0; 4096], data: [0; 4096],
    };
}
static mut DMA: Dma = Dma::EMPTY;

/// Set while reads of blocks that the cache does not have fail, but begin.
static mut IMPATIENT: bool = false;
/// The block that made such a read fail last, or zero.
static mut MISSED: u64 = 0;
/// Whether its read began then, and was not on its way before.
static mut BEGAN: bool = false;

/// What the writes in flight put on the disk. Nothing else changes a page until
/// its write has ended.
#[repr(C, align(4096))]
struct WritePages([[u8; 4096]; WRITES]);
static mut WRITE_PAGES: WritePages = WritePages([[0; 4096]; WRITES]);

fn write_page(place: usize) -> u64 {
    address!(WRITE_PAGES) + place as u64 * 4096
}

/// Stands for the registers of a controller when the disk is in memory.
const IN_MEMORY: u64 = 1;

/// Where the loader has put the disk, and its bytes, or zeros.
static mut DISK: (u64, u64) = (0, 0);
static mut PROGRESS: Progress = Progress::START;

/// Use this memory as the disk, and leave the controller alone.
///
/// # Safety
/// Only the boot processor runs. The range belongs to nothing else from now on.
pub unsafe fn use_memory(start: u64, bytes: u64) {
    // SAFETY: the BSP owns this record.
    unsafe { (address!(DISK) as *mut (u64, u64)).write((start, bytes)) };
}

/// Where the disk in memory is, and its bytes, or zeros.
pub fn memory_in_use() -> (u64, u64) {
    field!(DISK, (u64, u64))
}

/// Where the kernel reaches memory that belongs to it or to a disk command.
fn reach(physical: u64) -> *mut u8 {
    extern "C" {
        static __kernel_header_start: u8;
        static __bss_end: u8;
    }
    if (address!(__kernel_header_start)..address!(__bss_end)).contains(&physical) {
        return physical as *mut u8;
    }
    let map = address!(crate::storage::direct_map_info_record, *const crate::mm::direct_map_resolver::DirectMapInfo);
    // SAFETY: the record is complete before the disk starts.
    (physical + unsafe { addr_of!((*map).virtual_base).read() }) as *mut u8
}

/// Do in memory what one command says, and return its number and status.
fn run_in_memory(command: Command) -> (u16, u32) {
    let (start, bytes) = memory_in_use();
    let [first, ..] = command;
    let status = match copy_of(&command, bytes) {
        Ok(Some(copy)) => {
            let (page, disk) = (reach(copy.page), reach(start + copy.offset));
            let (from, to) = if copy.is_write { (page, disk) } else { (disk, page) };
            // SAFETY: the driver gives a page of its own for each command, and the place lies
            // in the memory that only the disk has.
            unsafe { core::ptr::copy_nonoverlapping(from, to, copy.bytes as usize) };
            0
        }
        Ok(None) => 0,
        Err(status) => status,
    };
    ((first >> 16) as u16, status)
}

/// One queue pair of the controller at `bar`.
struct Device {
    bar: u64,
    sq: *mut Command,
    cq: *const [u32; 4],
    /// The doorbell of the completion queue.
    head: u32,
    /// Whether the read cache holds blocks of it.
    is_cached: bool,
}

impl Device {
    /// The admin queues in these resident pages.
    fn admin(bar: u64, pages: *mut Dma) -> Self {
        // SAFETY: these are only addresses.
        let (sq, cq) = unsafe { (addr_of_mut!((*pages).admin_sq), addr_of!((*pages).admin_cq)) };
        Self { bar, sq: sq.cast(), cq: cq.cast(), head: ADMIN_CQ, is_cached: false }
    }

    fn io(bar: u64) -> Self {
        Self { is_cached: true, ..Self::uncached_io(bar, addr_of_mut!(DMA)) }
    }

    fn uncached_io(bar: u64, pages: *mut Dma) -> Self {
        // SAFETY: these are only addresses.
        let (sq, cq) = unsafe { (addr_of_mut!((*pages).io_sq), addr_of!((*pages).io_cq)) };
        Self { bar, sq: sq.cast(), cq: cq.cast(), head: IO_CQ, is_cached: false }
    }

    fn register(&self, offset: u32) -> u64 {
        self.bar + u64::from(offset)
    }
}

impl Transport for Device {
    fn invalidate(&mut self, lba: u64, nlb: u32) {
        if !self.is_cached {
            return;
        }
        let (_, count) = cache_memory();
        // SAFETY: the serialized BSP writer owns the tags, and there are at
        // least `count` of them.
        let tags = unsafe { core::slice::from_raw_parts_mut(cache_tags(), count as usize) };
        super::forget_written(tags, field!(ext4_block_size, u32), lba, nlb);
        let reader = address!(ext4_inode_reader, *mut InodeReader);
        // SAFETY: the serialized BSP writer owns the reader. Zero also marks
        // its descriptor page as invalid.
        unsafe { core::ptr::addr_of_mut!((*reader).cached_gdt).write(0) };
    }

    fn stage(&mut self, index: u32, command: Command) {
        // SAFETY: the caller has checked the slot and no command is live in it.
        unsafe { self.sq.add(index as usize).write_volatile(command) };
    }

    fn submit(&mut self, doorbell: u32, tail: u32) {
        if self.bar == IN_MEMORY {
            let (sq, cq) = (self.sq, self.cq as *mut [u32; 4]);
            // SAFETY: the BSP owns the progress and both queues, and their places are below
            // their length.
            unsafe {
                (*address!(PROGRESS, *mut Progress)).catch_up(
                    tail,
                    |place| run_in_memory(sq.add(place as usize).read_volatile()),
                    |place, word| addr_of_mut!((*cq.add(place as usize))[3]).write_volatile(word),
                );
            }
            return;
        }
        // SAFETY: the validated BAR covers the stride-4 SQ doorbell. Publish
        // descriptor and data writes before notifying the controller.
        unsafe {
            asm!("mfence", options(nostack, preserves_flags));
            (self.register(doorbell) as *mut u32).write_volatile(tail);
        }
    }

    fn completion(&mut self, index: u32) -> u32 {
        // SAFETY: aligned DW3 of the expected DMA completion entry.
        let word = unsafe { addr_of!((*self.cq.add(index as usize))[3]).read_volatile() };
        // Read transferred data only after the completion that covers it.
        fence(Ordering::Acquire);
        word
    }

    fn pause(&mut self) { core::hint::spin_loop() }

    fn arrived(&mut self, block: u64) {
        let (_, count) = cache_memory();
        // SAFETY: the serialized BSP reader owns the tags, and the slot is one of
        // `count`.
        unsafe { cache_tags().add((block & (count - 1)) as usize).write(block) };
    }

    fn consume(&mut self, head: u32) {
        if self.bar == IN_MEMORY {
            return;
        }
        // SAFETY: both CQ doorbells are within the mapped second page.
        unsafe { (self.register(self.head) as *mut u32).write_volatile(head) }
    }
}

fn queue() -> &'static mut Queue {
    // SAFETY: the BSP owns the queue. Every caller finishes with this reference
    // before another one is taken.
    unsafe { &mut *(address!(IO, *mut Queue)) }
}

fn issue(bar: u64, mut request: Request) -> u32 {
    if let (Operation::Read, Some(place)) = (request.op, queue().write_of(request.lba, request.nlb)) {
        // All transfers are of the same whole blocks.
        let length = (request.nlb as usize + 1) * 512;
        // SAFETY: both are separate pages, and the caller owns the target.
        unsafe { core::ptr::copy_nonoverlapping(write_page(place) as *const u8, request.page as *mut u8, length) };
        return 0;
    }
    // Memory from the page allocator is used through the direct map. The kernel
    // itself is where its addresses say.
    request.page = crate::mm::user_memory::kernel::physical(request.page).unwrap_or(request.page);
    queue().transfer(&mut Device::io(bar), request, POLL_LIMIT)
}

/// Force Unit Access is required for writeback.
extern "sysv64" fn write_fua(page: u64, lba: u64, nlb: u32, bar: u64) -> u32 {
    issue(bar, Request { op: Operation::WriteFua, page, lba, nlb })
}

/// # Safety
/// `bar` is the mapped BAR and the destination is one writable DMA page.
unsafe extern "sysv64" fn read_block(page: *mut u8, block: u64, bar: u64) -> i32 {
    let Some((lba, nlb)) = block_range(
        block, field!(ext4_block_count, u64), field!(ext4_block_size, u32),
    ) else { return 1 };
    issue(bar, Request { op: Operation::Read, page: page as u64, lba, nlb }) as i32
}

/// The mapped controller registers, or zero if the device is not mapped. A disk in memory
/// has a value of its own.
#[no_mangle]
pub extern "sysv64" fn ext4_device_registers() -> u64 {
    if memory_in_use().1 != 0 {
        return IN_MEMORY;
    }
    if field!(nvme_mapping_status, u32) != 1 {
        return 0;
    }
    field!(nvme_info_record, PciNvmeInfo).bar0_physical
}

/// # Safety
/// As for read_block.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_read(page: *mut u8, block: u64, bar: u64) -> u32 {
    // SAFETY: the caller's contract.
    unsafe { read_block(page, block, bar) as u32 }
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
        block, field!(ext4_block_count, u64), field!(ext4_block_size, u32),
    ) else { return 1 };
    if ext4_device_finish_writes(bar) != 0 || write_fua(page, lba, nlb, bar) != 0 {
        return 1;
    }

    let readback = address!(ext4_data_block, *mut u8);
    // A transfer that moves no data must not leave a matching page behind.
    // SAFETY: the serialized writer owns this whole scratch page.
    unsafe { core::ptr::write_bytes(readback, 0, length) };
    // SAFETY: as above.
    if unsafe { read_block(readback, block, bar) } != 0 {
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

/// Begin to write one filesystem block, of which this makes a copy. After its
/// end it is only sure to survive a power cut if it is `durable`, or after the
/// next flush. A durable write begins after the end of all earlier ones. This
/// waits only for that, for a write of the same block, or if there are too many.
///
/// # Safety
/// The BSP serializes the queue and supplies a mapped page.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_device_write(page: *const u8, block: u64, bar: u64, durable: u32) -> u32 {
    let Some((lba, nlb)) = block_range(
        block, field!(ext4_block_count, u64), field!(ext4_block_size, u32),
    ) else { return 1 };
    let op = if durable != 0 { Operation::WriteFua } else { Operation::Write };
    let mut io = Device::io(bar);
    let Some(place) = queue().place(&mut io, lba, nlb, durable != 0, POLL_LIMIT) else { return 1 };
    let copy = write_page(place);
    // SAFETY: no write uses this page of the driver, and the caller's holds a
    // block. A program may change it meanwhile, which marks it again.
    unsafe { core::ptr::copy_nonoverlapping(page, copy as *mut u8, (nlb as usize + 1) * 512) };
    queue().start_write(&mut io, place, Request { op, page: copy, lba, nlb })
}

/// 0 when all writes have ended, 1 when one has failed, 2 while some go on.
#[no_mangle]
pub extern "sysv64" fn ext4_device_written(bar: u64) -> u32 {
    queue().written(&mut Device::io(bar)).map_or(2, |status| u32::from(status != 0))
}

/// Wait for the end of all writes. Returns zero if they have succeeded.
#[no_mangle]
pub extern "sysv64" fn ext4_device_finish_writes(bar: u64) -> u32 {
    queue().finish_writes(&mut Device::io(bar), POLL_LIMIT)
}

/// Make the device store all blocks that it was given, without waiting.
#[no_mangle]
pub extern "sysv64" fn ext4_device_flush_start(bar: u64) -> u32 {
    queue().start_flush(&mut Device::io(bar))
}

/// 0 when the last flush has ended, 1 when it failed, 2 while it goes on.
#[no_mangle]
pub extern "sysv64" fn ext4_device_flush_poll(bar: u64) -> u32 {
    queue().flushed(&mut Device::io(bar)).map_or(2, |status| u32::from(status != 0))
}

/// # Safety
/// As for read_block. The destination is distinct from the cache.
pub unsafe extern "sysv64" fn ext4_cached_read_block(page: *mut u8, block: u64, bar: u64) -> i32 {
    if block == 0 || block >= field!(ext4_block_count, u64) {
        return 1;
    }
    let tags = cache_tags();
    let (slots, count) = cache_memory();
    let size = field!(ext4_block_size, u32);
    let slot = block & (count - 1);
    // SAFETY: the slot is one of `count`.
    let has_it = || unsafe { tags.add(slot as usize).read() == block };
    if !has_it() {
        let mut io = Device::io(bar);
        queue().poll(&mut io);
        // SAFETY: the BSP owns these records.
        let impatient = unsafe { (address!(IMPATIENT, *const bool)).read() };
        let Some((lba, nlb)) = block_range(block, field!(ext4_block_count, u64), size) else { return 1 };
        // What is being written needs no transfer, and the ordinary way reports
        // errors.
        if !has_it() && impatient && queue().write_of(lba, nlb).is_none() && queue().unreadable != block {
            let mut began = false;
            if !queue().fills(slot, count) {
                // SAFETY: as above. The slot is empty until the block arrives.
                unsafe { tags.add(slot as usize).write(0) };
                let page = slots + slot * 4096;
                let page = crate::mm::user_memory::kernel::physical(page).unwrap_or(page);
                began = queue().start_read(&mut io, block, Request { op: Operation::Read, page, lba, nlb });
            }
            // SAFETY: as above.
            unsafe {
                (address!(MISSED, *mut u64)).write(block);
                (address!(BEGAN, *mut bool)).write(began);
            }
            return 1;
        }
        for _ in 0..POLL_LIMIT {
            if !queue().is_reading(block) {
                break;
            }
            core::hint::spin_loop();
            queue().poll(&mut io);
        }
        if queue().unreadable == block {
            queue().unreadable = 0;
        }
        if !has_it() && queue().fills(slot, count) {
            // The slot belongs to the device just now.
            // SAFETY: the caller's contract.
            return unsafe { read_block(page, block, bar) };
        }
    }
    // SAFETY: the caller's contract, and the cache has `count` slots and tags.
    let read = unsafe {
        read_cached_block(page, block, (tags, slots as *mut u8, count), size, Some(read_block), bar)
    };
    i32::from(!read)
}

/// Why an operation failed that must not wait for the disk.
#[derive(Clone, Copy)]
pub struct Missed {
    pub block: u64,
    /// Whether this attempt began the read, and none before.
    pub began: bool,
}

/// Do something that reads through the cache, but fail where that would have to
/// wait. The missing block is then on its way after `announce`, if there was
/// room.
pub fn without_waiting<T>(operation: impl FnOnce() -> T) -> (T, Option<Missed>) {
    // SAFETY: the BSP owns these records, and operations do not nest.
    unsafe {
        (address!(MISSED, *mut u64)).write(0);
        (address!(IMPATIENT, *mut bool)).write(true);
        let result = operation();
        (address!(IMPATIENT, *mut bool)).write(false);
        let block = (address!(MISSED, *const u64)).read();
        let began = (address!(BEGAN, *const bool)).read();
        (result, (block != 0).then_some(Missed { block, began }))
    }
}

/// Tell the device about the reads that have begun. The kernel's page root is
/// live.
pub fn announce() {
    queue().announce(&mut Device::io(ext4_device_registers()));
}

/// Whether this block is on its way to the cache.
pub fn is_reading(block: u64) -> bool {
    queue().is_reading(block)
}

/// Note everything that the device has done. The kernel's page root is live.
pub fn poll() {
    queue().poll(&mut Device::io(ext4_device_registers()));
}

/// Wait until the read of this block has ended, or `is_late`.
///
/// # Safety
/// The kernel's page root is live.
pub unsafe fn wait_for(missed: Missed, is_late: impl Fn() -> bool) {
    let mut io = Device::io(ext4_device_registers());
    loop {
        queue().poll(&mut io);
        if !queue().is_reading(missed.block) || is_late() {
            return;
        }
        core::hint::spin_loop();
    }
}

impl start::Registers for Device {
    fn read(&mut self, offset: u32) -> u32 {
        // SAFETY: an aligned register in the mapped first page.
        unsafe { (self.register(offset) as *const u32).read_volatile() }
    }

    fn write(&mut self, offset: u32, value: u32) {
        // SAFETY: as above.
        unsafe { (self.register(offset) as *mut u32).write_volatile(value) }
    }

    fn write_wide(&mut self, offset: u32, value: u64) {
        // SAFETY: as above, aligned to eight bytes.
        unsafe { (self.register(offset) as *mut u64).write_volatile(value) }
    }

    fn pause(&mut self) { core::hint::spin_loop() }
}

/// Let the device put everything that it holds in a safe place. It takes no
/// commands afterwards.
///
/// # Safety
/// The kernel's page root is live, and no transfer is under way.
pub unsafe fn shut_down() {
    let bar = ext4_device_registers();
    if bar == IN_MEMORY {
        return other_disk::shut_down();
    }
    if bar == 0 {
        return;
    }
    // A save that failed can have left some.
    ext4_device_finish_writes(bar);
    shut_down_controller(Device::admin(bar, addr_of_mut!(DMA)));
}

fn shut_down_controller(mut device: Device) {
    start::shut_down(&mut device);
    // The device must answer within seconds, and slow ones do.
    crate::firmware::power::kernel::wait(5000, || start::is_shut_down(&mut device));
}

/// Startup writes this to sector 1, which ext4 never uses, and reads it back.
const PATTERN: &[u8; 32] = b"PA-NVME-WRITE-LBA1-VERIFY-0001\r\n";
const SUPERBLOCK_SECTOR: u64 = 2;

/// Write a zero-terminated literal to the serial port.
macro_rules! say {
    ($text:literal) => {{
        // SAFETY: startup has initialized the port, and the text ends in zero.
        unsafe { arch_serial_write(concat!($text, "\0").as_ptr()) }
    }};
}

/// Write device text, which may end early with a zero.
fn say_bytes(bytes: &[u8]) {
    let mut text = [0u8; 65];
    for (target, byte) in text.iter_mut().zip(bytes.iter().take(64)) {
        *target = *byte;
    }
    // SAFETY: the last byte of the buffer is always zero.
    unsafe { arch_serial_write(text.as_ptr()) }
}

fn say_hex(value: u64) {
    // SAFETY: startup has initialized the port.
    unsafe { arch_serial_write_hex64(value) }
}

/// Run one of the first commands on I/O queue 1.
fn transfer(bar: u64, index: u32, cid: u16, request: Request) -> Option<()> {
    let command = queue().command(request, cid)?;
    start::first_pass(&mut Device::io(bar), IO_SQ, index, command, POLL_LIMIT).then_some(())
}

/// Reset the controller and create its queues in these resident pages. Returns the sector count.
fn start_controller(bar: u64, pages: *mut Dma) -> Option<u64> {
    // SAFETY: the published device record names the claimed controller.
    let command = unsafe {
        crate::bus::pci::pci_nvme_enable_dma(address!(nvme_info_record, *const PciNvmeInfo))
    };
    if command & 4 == 0 {
        return None; // not a bus master
    }
    let mut admin = Device::admin(bar, pages);
    if !start::disable(&mut admin, POLL_LIMIT) {
        return None;
    }
    // SAFETY: the stopped controller no longer accesses these pages, whose
    // addresses are also their physical addresses.
    let (admin_cq, io_sq, io_cq, identify) = unsafe {
        pages.write_bytes(0, 1);
        (addr_of!((*pages).admin_cq) as u64, addr_of!((*pages).io_sq) as u64,
         addr_of!((*pages).io_cq) as u64, addr_of_mut!((*pages).identify))
    };
    let admin_sq = admin.sq as u64;
    if !start::enable(&mut admin, admin_sq, admin_cq, POLL_LIMIT) {
        return None;
    }
    say!("Project Rust: NVMe controller enabled with a 16-entry admin queue pair\r\n");

    let mut run = |index, command| {
        start::first_pass(&mut admin, ADMIN_SQ, index, command, POLL_LIMIT).then_some(())
    };
    run(0, start::identify_controller(1, identify as u64))?;
    say!("Project Rust: NVMe Identify Controller completed; model: ");
    // SAFETY: the transfer into this page has completed.
    say_bytes(unsafe { &*identify }.get(24..64)?);
    say!("\r\n");
    run(1, start::identify_namespace(2, identify as u64))?;
    // SAFETY: as above.
    let sectors = start::namespace_sectors(unsafe { &*identify })?;
    run(2, start::create_completion_queue(3, io_cq))?;
    run(3, start::create_submission_queue(4, io_sq))?;
    say!("Project Rust: NVMe I/O queue pair 1 created\r\n");
    Some(sectors)
}

/// Check queue 1 with four transfers. Leaves the superblock in the data page, and returns how
/// many sectors the file system can have: those of its partition, or of a disk without any. A disk
/// without a superblock there belongs to something else, and nothing is written to it.
fn check_transfers(bar: u64, disk_sectors: u64) -> Option<u64> {
    // SAFETY: these are only the addresses of the resident pages.
    let (identify, data) = unsafe { (addr_of_mut!(DMA.identify), addr_of_mut!(DMA.data)) };
    let read = |lba, nlb| Request { op: Operation::Read, page: data as u64, lba, nlb };
    transfer(bar, 0, 4, read(0, 7))?;
    say!("Project Rust: NVMe read LBA 0 of namespace 1: ");
    // SAFETY: the transfer into this page has completed.
    say_bytes(unsafe { &*data }.get(..32)?);
    say!("\r\n");
    let mut sectors = disk_sectors;
    // SAFETY: as above.
    if let Some(partition) = partitions::find(unsafe { &*data }, disk_sectors) {
        say!("Project Rust: the disk has a partition for the system; first sector (hex): ");
        say_hex(partition.first);
        queue().first_sector = partition.first;
        sectors = partition.sectors;
    }

    // SAFETY: no transfer uses this page between two commands. A read that moves no data
    // must not look correct.
    unsafe { data.write_bytes(0, 1) };
    transfer(bar, 1, 5, read(SUPERBLOCK_SECTOR, 1))?;
    // SAFETY: the transfer into this page has completed.
    if unsafe { &*data }.first_chunk().and_then(ext4_superblock::block_size).is_none() {
        return Some(sectors);
    }

    // SAFETY: as above.
    unsafe {
        identify.write_bytes(0, 1);
        *(&mut *identify).first_chunk_mut()? = *PATTERN;
    }
    transfer(bar, 2, 6, Request { op: Operation::Write, page: identify as u64, lba: 1, nlb: 0 })?;
    // SAFETY: as above.
    unsafe { identify.write_bytes(0, 1) };
    transfer(bar, 3, 7, Request { op: Operation::Read, page: identify as u64, lba: 1, nlb: 0 })?;
    // SAFETY: the transfer into this page has completed.
    if unsafe { &*identify }.first_chunk() != Some(PATTERN) {
        return None;
    }
    say!("Project Rust: NVMe wrote LBA 1 and read it back identical\r\n");
    Some(sectors)
}

/// Check the filesystem with one small file: read it, then overwrite it.
fn check_filesystem(sectors: u64) {
    // SAFETY: the superblock read into this page has completed, and later
    // filesystem transfers use other pages.
    let page = unsafe { &*addr_of!(DMA.data) };
    let superblock = page.first_chunk::<{ ext4_superblock::BYTES }>();
    let Some((superblock, size)) = superblock.and_then(|bytes| {
        Some((bytes, ext4_superblock::block_size(bytes)?))
    }) else {
        say!("Project Rust: NVMe namespace 1 has no valid ext4 superblock\r\n");
        return;
    };
    say!("Project Rust: ext4 superblock valid on NVMe namespace 1; volume label: ");
    say_bytes(ext4_superblock::volume_name(superblock));
    say!("; block size (hex): ");
    say_hex(u64::from(size));

    let mut text = [0u8; 64];
    // SAFETY: the boot processor owns the started device, and both buffers
    // have the required sizes.
    let stage = unsafe { crate::fs::ext4_boot::ext4_boot_read(superblock, sectors, &mut text) };
    if stage != 0 {
        say!("Project Rust: ext4 /hello.txt read failed; stage (hex): ");
        say_hex(u64::from(stage));
        return;
    }
    say!("Project Rust: ext4 read /hello.txt: ");
    say_bytes(&text);
    say!("\r\n");
    // SAFETY: as above.
    if unsafe { crate::fs::ext4_boot::ext4_boot_rewrite(superblock, sectors, &mut text) } != 0 {
        say!("Project Rust: ext4 /hello.txt write/readback failed\r\n");
        return;
    }
    say!("Project Rust: ext4 rewrote /hello.txt and read back: ");
    say_bytes(&text);
    say!("\r\n");
}

fn check_disk(bar: u64, sectors: u64) {
    match check_transfers(bar, sectors) {
        Some(sectors) => check_filesystem(sectors),
        None => say!("Project Rust: NVMe transfers failed\r\n"),
    }
}

/// Start the claimed NVMe controller and check its ext4 filesystem. Failures
/// are reported on the serial port, and the mount then refuses to continue.
///
/// # Safety
/// Only the boot processor runs, on the kernel root that maps the controller
/// registers and identity-maps the kernel image.
pub unsafe extern "sysv64" fn kernel_storage_start() {
    let bar = ext4_device_registers();
    if bar == 0 {
        return;
    }
    if bar == IN_MEMORY {
        let bytes = memory_in_use().1;
        say!("Project Rust: the disk is in memory, and no other is used; bytes (hex): ");
        say_hex(bytes);
        return check_disk(bar, bytes / 512);
    }
    // SAFETY: aligned registers in the mapped first page.
    let (capabilities, version) = unsafe {
        ((bar as *const u64).read_volatile(), ((bar + 8) as *const u32).read_volatile())
    };
    say!("Project Rust: NVMe CAP (hex): ");
    say_hex(capabilities);
    say!("Project Rust: NVMe VS (hex): ");
    say_hex(u64::from(version));
    if !start::usable(capabilities, version) {
        return;
    }
    say!("Project Rust: NVMe controller registers readable; version 1.0 or newer\r\n");
    match start_controller(bar, addr_of_mut!(DMA)) {
        Some(sectors) => check_disk(bar, sectors),
        None => say!("Project Rust: NVMe admin bring-up failed\r\n"),
    }
}
