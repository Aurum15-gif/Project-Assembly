//! Block access and geometry of the mounted filesystem.

use super::{inode::Inode, intact, Refusal, Result};
use super::super::ext4_checksum;
use super::super::ext4_extents::{map_extent_block, read_inode_record, InodeReader, ReadFn, MAP_HOLE};

const CHECKSUM_CRC32C: u8 = 1;
pub(crate) const RO_COMPAT_METADATA_CSUM: u32 = 0x400;

#[cfg(target_os = "none")]
pub(super) use crate::bus::nvme::kernel::ext4_cached_read_block;
#[cfg(not(target_os = "none"))]
pub(super) use crate::host::ext4_cached_read_block;

use crate::storage::{ext4_checksum_type, ext4_gdt_block, ext4_inode_reader};
extern "sysv64" {
    /// The mapped controller registers, or zero without a usable device.
    fn ext4_device_registers() -> u64;
    fn ext4_device_read(page: *mut u8, block: u64, registers: u64) -> u32;
    /// Write one block durably and compare it with a fresh read.
    fn ext4_device_write_verified(page: *const u8, block: u64, registers: u64) -> u32;
    /// Begin to write a copy of one block. After its end, only a durable write
    /// is safe from a power cut before the next flush ends.
    fn ext4_device_write(page: *const u8, block: u64, registers: u64, durable: u32) -> u32;
    /// 0 when all writes have ended, 1 when one failed, 2 while some go on.
    fn ext4_device_written(registers: u64) -> u32;
    /// Wait for the end of all writes.
    fn ext4_device_finish_writes(registers: u64) -> u32;
    /// Make the device store every block it has taken so far, without waiting.
    /// No write may go on.
    fn ext4_device_flush_start(registers: u64) -> u32;
    /// 0 when the flush has ended, 1 when it failed, 2 while it goes on.
    fn ext4_device_flush_poll(registers: u64) -> u32;
}

/// One aligned transfer page.
#[repr(C, align(4096))]
pub(crate) struct Page(pub(crate) [u8; 4096]);

impl Page {
    pub(crate) const ZERO: Self = Self([0; 4096]);
}

pub(crate) struct Volume {
    registers: u64,
    pub(crate) block_count: u64,
    pub(crate) block_size: u32,
    pub(crate) inode_size: u32,
    pub(crate) inodes_per_group: u32,
    pub(crate) inode_count: u32,
    pub(crate) descriptor_size: u32,
    pub(crate) seed: u32,
}

/// The size of the filesystem and what is left, in blocks and inodes.
#[cfg(target_os = "none")]
pub(crate) struct Space {
    pub(crate) block_size: u32,
    pub(crate) blocks: u64,
    pub(crate) free: u64,
    /// Kept for the administrator.
    pub(crate) reserved: u64,
    pub(crate) inodes: u32,
    pub(crate) free_inodes: u32,
}

#[cfg(target_os = "none")]
static mut SUPERBLOCK: Page = Page::ZERO;

#[cfg(target_os = "none")]
impl Space {
    /// Read it from the disk, where every change arrives at once.
    pub(crate) fn now() -> Result<Self> {
        const START: usize = 1024;
        let volume = Volume::open()?;
        let page = address!(SUPERBLOCK, *mut Page);
        // SAFETY: only this function uses the page, and system calls run one at
        // a time.
        let page = unsafe { &mut *page };
        // Blocks of 1 KiB leave block zero to a boot loader.
        let (block, start) = if volume.block_size as usize == START { (1, 0) } else { (0, START) };
        // The device is mapped only in the kernel's address space.
        // SAFETY: the read touches only the static page and the device.
        unsafe { super::super::ext4_user::with_kernel_root(|| volume.read(block, page)) }?;
        let word = |offset: usize| {
            let bytes = page.0.get(start + offset..).and_then(|bytes| bytes.first_chunk());
            bytes.map(|bytes| u32::from_le_bytes(*bytes)).ok_or(Refusal::Damaged)
        };
        const WIDE_BLOCKS: u32 = 0x80;
        let wide = word(0x60)? & WIDE_BLOCKS != 0;
        let count = |low: usize, high: usize| -> Result<u64> {
            Ok(u64::from(word(low)?) | if wide { u64::from(word(high)?) << 32 } else { 0 })
        };
        Ok(Self {
            block_size: volume.block_size,
            blocks: volume.block_count,
            reserved: count(0x08, 0x154)?,
            free: count(0x0C, 0x158)?,
            inodes: word(0x00)?,
            free_inodes: word(0x10)?,
        })
    }
}

impl Volume {
    pub(crate) fn open() -> Result<Self> {
        // SAFETY: this only reads the published device record.
        let registers = unsafe { ext4_device_registers() };
        intact(registers != 0)?;
        let reader = address!(ext4_inode_reader, *const InodeReader);
        // SAFETY: the mount filled this resident record.
        let reader = unsafe { reader.read() };
        intact(matches!(reader.block_size, 1024 | 2048 | 4096))?;
        Ok(Self {
            registers,
            block_count: reader.block_count,
            block_size: reader.block_size,
            inode_size: reader.inode_size,
            inodes_per_group: reader.inodes_per_group,
            inode_count: reader.inode_count,
            descriptor_size: reader.desc_size,
            seed: ext4_checksum::filesystem_seed(),
        })
    }

    /// Whether metadata has the CRC32C checksums that this writer updates.
    pub(crate) fn checksummed(&self, features: u32) -> bool {
        let kind = address!(ext4_checksum_type, *const u8);
        // SAFETY: a resident byte set by the mount.
        features & RO_COMPAT_METADATA_CSUM != 0 && unsafe { kind.read() } == CHECKSUM_CRC32C
    }

    pub(crate) fn read(&self, block: u64, page: &mut Page) -> Result<()> {
        // SAFETY: the page is an exclusive, aligned transfer buffer.
        intact(unsafe { ext4_device_read(page.0.as_mut_ptr(), block, self.registers) } == 0)
    }

    /// As `read`, through the cache of blocks read before.
    pub(super) fn read_cached(&self, block: u64, page: &mut Page) -> Result<()> {
        if block == 0 {
            return self.read(block, page); // The cache does not have it.
        }
        // SAFETY: the page is an exclusive, aligned transfer buffer.
        intact(unsafe { ext4_cached_read_block(page.0.as_mut_ptr(), block, self.registers) } == 0)
    }

    /// Begin to write one page of memory, which need not be a reference: a
    /// program can change a shared page meanwhile. `written` tells the outcome.
    /// A durable write begins after the end of all earlier ones.
    ///
    /// # Safety
    /// The page is mapped, aligned and readable during the call.
    pub(super) unsafe fn put(&self, block: u64, page: *const u8, durable: bool) -> Result<()> {
        intact(self.allocatable(block) || block < 2)?;
        // SAFETY: the caller's contract.
        intact(unsafe { ext4_device_write(page, block, self.registers, u32::from(durable)) } == 0)
    }

    /// Whether all writes have ended.
    pub(super) fn written(&self) -> Result<bool> {
        // SAFETY: the serialized writer owns the device.
        match unsafe { ext4_device_written(self.registers) } {
            0 => Ok(true),
            2 => Ok(false),
            _ => Err(Refusal::Damaged),
        }
    }

    /// Wait for the end of all writes. Only the start of the system may.
    pub(super) fn finish_writes(&self) -> Result<()> {
        // SAFETY: as above.
        intact(unsafe { ext4_device_finish_writes(self.registers) } == 0)
    }

    pub(super) fn start_flush(&self) -> Result<()> {
        // SAFETY: the serialized writer owns the device.
        intact(unsafe { ext4_device_flush_start(self.registers) } == 0)
    }

    /// Whether the last flush has ended.
    pub(super) fn flushed(&self) -> Result<bool> {
        // SAFETY: as above.
        match unsafe { ext4_device_flush_poll(self.registers) } {
            0 => Ok(true),
            2 => Ok(false),
            _ => Err(Refusal::Damaged),
        }
    }

    pub(crate) fn write_verified(&self, block: u64, page: &Page) -> Result<()> {
        // SAFETY: the page is aligned and stays unchanged during the call.
        intact(unsafe { ext4_device_write_verified(page.0.as_ptr(), block, self.registers) } == 0)
    }

    /// A block that can hold extent metadata or data.
    pub(crate) fn allocatable(&self, block: u64) -> bool {
        block >= 2 && block < self.block_count
    }

    /// The physical block of `logical`, or `None` for a hole.
    pub(crate) fn map(&self, inode: &Inode, logical: u32) -> Result<Option<u64>> {
        self.map_record(&inode.bytes, logical)
    }

    /// As `map`, for a record of at least 128 bytes.
    pub(crate) fn map_record(&self, record: &[u8], logical: u32) -> Result<Option<u64>> {
        // SAFETY: the cached reader follows the callback contract.
        unsafe { self.map_with(ext4_cached_read_block, record, logical) }
    }

    /// As `map_record`, with blocks from this reader.
    ///
    /// # Safety
    /// The reader follows the callback contract with these registers.
    pub(super) unsafe fn map_with(&self, read: ReadFn, record: &[u8], logical: u32) -> Result<Option<u64>> {
        // SAFETY: the serialized caller owns the extent scratch page.
        let mapped = unsafe {
            map_extent_block(record, u64::from(logical), self.block_count, self.block_size,
                             Some(read), self.registers)
        };
        match mapped {
            MAP_HOLE => Ok(None),
            block => u64::try_from(block).map(Some).map_err(|_| Refusal::Damaged),
        }
    }

    /// Read an inode and leave its whole table block in `page`.
    pub(crate) fn load_inode(&self, number: u32, page: &mut Page) -> Result<Inode> {
        // SAFETY: the cached reader follows the callback contract.
        unsafe { self.load_inode_with(ext4_cached_read_block, number, page) }
    }

    /// As `load_inode`, with blocks from this reader.
    ///
    /// # Safety
    /// As for `map_with`.
    pub(super) unsafe fn load_inode_with(&self, read: ReadFn, number: u32, page: &mut Page) -> Result<Inode> {
        let reader = address!(ext4_inode_reader, *mut InodeReader);
        let descriptors = address!(ext4_gdt_block, *mut u8);
        // SAFETY: the serialized writer owns the reader and its descriptor
        // page. Both transfer pages are aligned and distinct.
        let (offset, block) = unsafe {
            let offset = read_inode_record(number, &mut *reader, Some(read), descriptors,
                                           page.0.as_mut_ptr(), self.registers);
            (offset, (*reader).disk_block)
        };
        let offset = offset.ok_or(Refusal::Damaged)?;
        let length = super::inode::BYTES.min(self.inode_size as usize);
        let record = page.0.get(offset..).and_then(|rest| rest.get(..length))
            .ok_or(Refusal::Damaged)?;
        let mut inode = Inode { bytes: [0; super::inode::BYTES], block, offset };
        inode.bytes.get_mut(..length).ok_or(Refusal::Damaged)?.copy_from_slice(record);
        Ok(inode)
    }
}
