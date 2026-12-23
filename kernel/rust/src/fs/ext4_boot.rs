//! First use of the ext4 volume during startup: check it with one small file,
//! then mount the snapshot that user mode reads.

use super::ext4_directory::{stream_lookup, DirectoryStream, LOOKUP_MAPPING, LOOKUP_TRANSFER};
use super::ext4_extents::InodeReader;
use super::ext4_rows::kernel_symbol_pointer;
use super::ext4_superblock::{Geometry, BYTES as SUPERBLOCK_BYTES, RO_HUGE_FILE};
use super::ext4_writeback::inode::Inode;
use super::ext4_writeback::volume::{Page, Volume};
use core::ptr::addr_of_mut;

const ROOT_INODE: u32 = 2;
const FORMAT: u16 = 0xF000;
const DIRECTORY: u16 = 0x4000;
const REGULAR: u16 = 0x8000;
const HUGE_FILE: u32 = 0x0004_0000;

const FILE_NAME: &[u8] = b"hello.txt";
/// The boot check overwrites the file with this text of the same length.
const NEW_TEXT: &[u8; 49] = b"Overwritten in place by the Project Assembly OS.\n";
/// Printed text and its terminating zero.
const TEXT_BYTES: usize = 64;

/// The step at which reading the file failed.
#[derive(Clone, Copy)]
#[repr(u32)]
enum Stage {
    Superblock = 0xE401,
    Descriptors = 0xE402,
    RootInode = 0xE403,
    Root = 0xE404,
    RootRead = 0xE405,
    Missing = 0xE406,
    FileInode = 0xE407,
    File = 0xE408,
    FileRead = 0xE409,
    Journal = 0xE40A,
}

/// The file found by the last successful read.
#[derive(Clone, Copy)]
struct Found {
    geometry: Geometry,
    inode: u32,
    block: u64,
    size: usize,
}

struct Work {
    /// The inode table block, then the directory block, last read.
    metadata: Page,
    /// The file's only block.
    data: Page,
}
// Only the boot processor touches this, before any user process runs.
static mut WORK: Work = Work { metadata: Page::ZERO, data: Page::ZERO };
/// The result of the last read, for the rewrite and the mount.
static mut FOUND: Option<Found> = None;

extern "sysv64" {
    static mut ext4_block_count: u64;
    static mut ext4_block_size: u32;
    static mut ext4_inode_count: u32;
    static mut ext4_dirent_has_filetype: u32;
    static mut ext4_checksum_type: u8;
    static mut ext4_inode_reader: InodeReader;
    static mut ext4_gdt_block: [u8; 4096];
    static mut ext4_root_mode: u32;
}

/// Publish the geometry for every later user of the filesystem.
fn publish(geometry: &Geometry) {
    let reader = geometry.reader;
    // SAFETY: resident, aligned records that only the boot processor uses.
    unsafe {
        kernel_symbol_pointer!(ext4_block_count, *mut u64).write(reader.block_count);
        kernel_symbol_pointer!(ext4_block_size, *mut u32).write(reader.block_size);
        kernel_symbol_pointer!(ext4_inode_count, *mut u32).write(reader.inode_count);
        kernel_symbol_pointer!(ext4_dirent_has_filetype, *mut u32)
            .write(u32::from(geometry.has_filetype));
        kernel_symbol_pointer!(ext4_checksum_type, *mut u8).write(geometry.checksum_type);
        kernel_symbol_pointer!(ext4_inode_reader, *mut InodeReader).write(reader);
    }
    super::ext4_checksum::set_filesystem_seed(geometry.checksum_seed);
}

fn set_root_mode(mode: u16) {
    // SAFETY: a resident, aligned word that only the boot processor uses.
    unsafe { kernel_symbol_pointer!(ext4_root_mode, *mut u32).write(u32::from(mode)) }
}

/// Directory callback: 0 read, 1 for a hole or a bad mapping, -1 for I/O.
unsafe extern "sysv64" fn read_directory_block(
    inode: *const u8, logical: u32, destination: *mut u8,
) -> i32 {
    let Ok(volume) = Volume::open() else { return -1 };
    // SAFETY: the lookup passes on its 128-byte inode and aligned page.
    let (record, page) = unsafe {
        (core::slice::from_raw_parts(inode, 128), &mut *destination.cast::<Page>())
    };
    match volume.map_record(record, logical) {
        Ok(Some(block)) => if volume.read(block, page).is_ok() { 0 } else { -1 },
        _ => 1,
    }
}

/// Whether the inode has `format` and a block count this kernel understands.
fn acceptable(inode: &Inode, format: u16, geometry: &Geometry) -> bool {
    inode.mode() & FORMAT == format
        && (inode.flags() & HUGE_FILE == 0 || geometry.ro_compat & RO_HUGE_FILE != 0)
}

/// Walk from the superblock to the file and leave its block in `work.data`.
fn find(superblock: &[u8; SUPERBLOCK_BYTES], sectors: u64, work: &mut Work)
    -> Result<Found, Stage> {
    set_root_mode(0);
    let geometry = Geometry::parse(superblock, sectors).ok_or(Stage::Superblock)?;
    publish(&geometry);
    let volume = Volume::open().map_err(|_| Stage::Descriptors)?;

    // SAFETY: only the boot processor runs, and it owns the device.
    unsafe { super::ext4_writeback::replay(&volume) }.map_err(|_| Stage::Journal)?;

    let table = geometry.reader.gdt_start;
    // SAFETY: the descriptor page is aligned and has no other user now.
    volume.read(table, unsafe { &mut *kernel_symbol_pointer!(ext4_gdt_block, *mut Page) })
        .map_err(|_| Stage::Descriptors)?;
    let reader = kernel_symbol_pointer!(ext4_inode_reader, *mut InodeReader);
    // SAFETY: the page above now holds this descriptor block.
    unsafe { addr_of_mut!((*reader).cached_gdt).write(table) };

    let root = volume.load_inode(ROOT_INODE, &mut work.metadata).map_err(|_| Stage::RootInode)?;
    if !acceptable(&root, DIRECTORY, &geometry) {
        return Err(Stage::Root);
    }
    let stream = DirectoryStream {
        block_size: geometry.reader.block_size,
        inode_count: geometry.reader.inode_count,
        has_filetype: u32::from(geometry.has_filetype),
        reserved: 0,
        read_block: Some(read_directory_block),
        scratch: work.metadata.0.as_mut_ptr(),
    };
    // SAFETY: the inode is a full record and the scratch page is not borrowed
    // during the lookup. The callback does not use its saved register.
    let inode = match unsafe { stream_lookup(&root.bytes, FILE_NAME, &stream, 0) } {
        LOOKUP_MAPPING => return Err(Stage::Root),
        LOOKUP_TRANSFER => return Err(Stage::RootRead),
        found => u32::try_from(found).ok().filter(|&inode| inode != 0).ok_or(Stage::Missing)?,
    };
    set_root_mode(root.mode());

    let file = volume.load_inode(inode, &mut work.metadata).map_err(|_| Stage::FileInode)?;
    if !acceptable(&file, REGULAR, &geometry) || file.size_high() != 0
        || file.size() > geometry.reader.block_size
    {
        return Err(Stage::File);
    }
    let block = volume.map(&file, 0).ok().flatten().ok_or(Stage::File)?;
    volume.read(block, &mut work.data).map_err(|_| Stage::FileRead)?;
    Ok(Found { geometry, inode, block, size: file.size() as usize })
}

/// The start of the file as text, without a final newline.
fn copy_text(found: &Found, data: &Page, text: &mut [u8; TEXT_BYTES]) {
    *text = [0; TEXT_BYTES];
    let bytes = data.0.get(..found.size.min(TEXT_BYTES - 1)).unwrap_or(&[]);
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    for (target, byte) in text.iter_mut().zip(bytes) {
        *target = *byte;
    }
}

/// Replace the file's text, then read it again from the superblock on.
fn rewrite(superblock: &[u8; SUPERBLOCK_BYTES], sectors: u64, found: &mut Option<Found>,
           work: &mut Work, text: &mut [u8; TEXT_BYTES]) -> Option<()> {
    let old = found.filter(|found| found.size == NEW_TEXT.len())?;
    *work.data.0.first_chunk_mut()? = *NEW_TEXT;
    Volume::open().ok()?.write_verified(old.block, &work.data).ok()?;
    work.data = Page::ZERO;
    *found = find(superblock, sectors, work).ok();
    copy_text(found.as_ref()?, &work.data, text);
    (work.data.0.first_chunk() == Some(NEW_TEXT)).then_some(())
}

/// Read `/hello.txt` and publish the filesystem geometry.
/// Returns zero, or the stage that failed.
///
/// # Safety
/// The boot processor owns the device. `superblock` is a readable copy of the
/// superblock, and `text` holds 64 writable bytes.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_boot_read(
    superblock: *const [u8; SUPERBLOCK_BYTES], sectors: u64, text: *mut [u8; TEXT_BYTES],
) -> u32 {
    // SAFETY: the caller's contract; nothing else borrows the work area.
    let (superblock, text, work) = unsafe { (&*superblock, &mut *text, &mut *addr_of_mut!(WORK)) };
    let result = find(superblock, sectors, work);
    // SAFETY: only the boot processor uses this record.
    unsafe { addr_of_mut!(FOUND).write(result.as_ref().ok().copied()) };
    match result {
        Ok(found) => {
            copy_text(&found, &work.data, text);
            0
        }
        Err(stage) => stage as u32,
    }
}

/// Overwrite the file found by `ext4_boot_read` in place and check that a
/// fresh read returns the new text. Returns zero for success.
///
/// # Safety
/// As for `ext4_boot_read`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_boot_rewrite(
    superblock: *const [u8; SUPERBLOCK_BYTES], sectors: u64, text: *mut [u8; TEXT_BYTES],
) -> u32 {
    // SAFETY: the caller's contract; nothing else borrows the work area.
    let (superblock, text, work) = unsafe { (&*superblock, &mut *text, &mut *addr_of_mut!(WORK)) };
    // SAFETY: only the boot processor uses this record.
    let found = unsafe { &mut *addr_of_mut!(FOUND) };
    u32::from(rewrite(superblock, sectors, found, work, text).is_none())
}

#[cfg(target_os = "none")]
mod mount {
    use super::*;
    use super::super::ext4_growth::CACHE_BYTES;
    use super::super::ext4_rows::{
        ext4_discover_regular_row, ext4_namespace, ext4_namespace_sparse, node, r32, r64,
        NAMESPACE_COUNT, NAMESPACE_NODES, NODE_SIZE,
    };
    use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};

    const NAMESPACE_USED: u64 = 12;
    const MOST_PAGES: u64 = CACHE_BYTES as u64 / 4096;
    const FEWEST_PAGES: u64 = 1024;
    const OWNER_DRIVER: u32 = 4;
    const KIND_REGULAR: u32 = 1;
    const KIND_DIRECTORY: u32 = 2;

    // Mount failures. The builder reports its own as 1 to 6.
    const NOT_DEFERRED: u32 = 5;
    const NO_ARENA: u32 = 7;
    const FILE_DIFFERS: u32 = 8;
    const NOT_RELEASED: u32 = 9;

    /// The fields of `EXT4_NAMESPACE` before its rows.
    #[repr(C)]
    struct Header {
        arena: u64,
        capacity: u32,
        used: u32,
        block_size: u32,
        inode_count: u32,
        has_filetype: u32,
        ro_compat: u32,
        read_inode: u64,
        copy_block: u64,
        count: u32,
        inode_size: u32,
    }
    const _: () = assert!(core::mem::size_of::<Header>() as u64 == NAMESPACE_NODES);

    extern "sysv64" {
        static mut page_allocator_info_record: u8;
        static mut kernel_elf64_direct_alias_context: u8;
        static mut ext4_snapshot_free_blocks: [u8; CACHE_BYTES / 1024];
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn page_allocator_allocate(info: u64, count: u64, alignment: u64, owner: u32, output: u64)
            -> u32;
        fn page_allocator_release(info: u64, physical: u64, count: u64, owner: u32) -> u32;
        fn page_access_owner_contains(allocator: u64, start: u64, end: u64, owner: u32) -> u32;
        fn page_allocator_mapping_resolve_direct_alias(physical: u64, count: u64, context: u64)
            -> u64;
        fn ext4_namespace_read_inode(inode: u32) -> u64;
        fn ext4_namespace_copy_block(inode: u64, logical: u32, destination: u64) -> i32;
        fn ext4_namespace_build_demand_metadata(namespace: u64) -> u32;
        fn ext4_namespace_find(namespace: u64, inode: u32) -> u64;
        fn ext4_materialize_row(row: u64) -> i64;
    }

    /// Run `body` with the paging lock held, or return `None` if it is taken.
    fn locked<T>(body: impl FnOnce() -> T) -> Option<T> {
        // SAFETY: interrupts are off here, and only the boot processor runs.
        unsafe {
            if paging_global_lock_try_acquire() == 0 {
                return None;
            }
            let result = body();
            paging_global_lock_release();
            Some(result)
        }
    }

    /// Return the arena to the allocator. The paging lock is held.
    fn release(physical: u64, pages: u64) -> bool {
        let allocator = kernel_symbol_pointer!(page_allocator_info_record, *mut u8) as u64;
        // SAFETY: the claim below made this extent ours; nothing uses it now.
        unsafe { page_allocator_release(allocator, physical, pages, OWNER_DRIVER) != 0 }
    }

    /// An arena: its physical address, checked alias and number of pages.
    type Claim = (u64, u64, u64);

    /// Claim an arena, halved until the machine has a free range that large.
    /// The paging lock covers only this; the device is not used meanwhile.
    fn claim() -> Result<Claim, u32> {
        let allocator = kernel_symbol_pointer!(page_allocator_info_record, *mut u8) as u64;
        let context = kernel_symbol_pointer!(kernel_elf64_direct_alias_context, *const u8) as u64;
        let mut physical = 0u64;
        // SAFETY: startup initialized both records, and the lock is held.
        unsafe {
            let mut pages = MOST_PAGES;
            while page_allocator_allocate(allocator, pages, 1, OWNER_DRIVER,
                                          addr_of_mut!(physical) as u64) == 0 {
                pages /= 2;
                if pages < FEWEST_PAGES {
                    return Err(NO_ARENA);
                }
            }
            let owned = physical != 0
                && physical.checked_add(pages * 4096).is_some_and(|end| {
                    page_access_owner_contains(allocator, physical, end, OWNER_DRIVER) == 0
                });
            let alias = if owned {
                page_allocator_mapping_resolve_direct_alias(physical, pages, context)
            } else {
                0
            };
            if alias == 0 {
                return Err(if release(physical, pages) { NO_ARENA } else { NOT_RELEASED });
            }
            Ok((physical, alias, pages))
        }
    }

    /// Fill the namespace, then check the deferred rows and the file.
    fn build(namespace: u64, arena: u64, pages: u64, found: &Found) -> Result<(), u32> {
        let reader = found.geometry.reader;
        let sparse = kernel_symbol_pointer!(ext4_namespace_sparse, *mut u8);
        // SAFETY: startup owns the namespace, which holds the header, all rows
        // and their times. The arena is live for the rest of this boot.
        unsafe {
            (namespace as *mut Header).write(Header {
                arena,
                capacity: (pages * 4096) as u32,
                used: 0,
                block_size: reader.block_size,
                inode_count: reader.inode_count,
                has_filetype: u32::from(found.geometry.has_filetype),
                ro_compat: found.geometry.ro_compat,
                read_inode: kernel_symbol_pointer!(ext4_namespace_read_inode, *const u8) as u64,
                copy_block: kernel_symbol_pointer!(ext4_namespace_copy_block, *const u8) as u64,
                count: 0,
                inode_size: reader.inode_size,
            });
            sparse.write(0);
            match ext4_namespace_build_demand_metadata(namespace) {
                // Directories resolve the metadata of their children on demand.
                0 => sparse.write(1),
                status => return Err(status),
            }

            let rows = namespace + NAMESPACE_NODES;
            let count = u64::from(r32(namespace + NAMESPACE_COUNT));
            let deferred = r32(namespace + NAMESPACE_USED) == 0
                && count != 0
                && r32(rows + node::KIND) == KIND_DIRECTORY
                && (0..count).all(|row| r64(rows + row * NODE_SIZE + node::DATA) == 0);
            if !deferred {
                return Err(NOT_DEFERRED);
            }
            // Nothing in the arena has been abandoned yet.
            kernel_symbol_pointer!(ext4_snapshot_free_blocks, *mut u8)
                .write_bytes(0, CACHE_BYTES / 1024);

            let mut row = ext4_namespace_find(namespace, found.inode);
            if row == 0 {
                row = ext4_discover_regular_row(namespace, rows, found.inode);
            }
            let same = row != 0
                && r32(row + node::KIND) == KIND_REGULAR
                && r32(row + node::SIZE) as usize == NEW_TEXT.len()
                && ext4_materialize_row(row) == 0
                && (r64(row + node::DATA) as *const [u8; NEW_TEXT.len()]).read() == *NEW_TEXT;
            if same { Ok(()) } else { Err(FILE_DIFFERS) }
        }
    }

    /// Mount the snapshot and return its number of rows. The arena stays
    /// claimed for the rest of this boot, whatever later images do.
    fn mount() -> Result<u32, u32> {
        // SAFETY: only the boot processor uses this record.
        let found = unsafe { addr_of_mut!(FOUND).read() }.ok_or(NO_ARENA)?;
        let namespace = kernel_symbol_pointer!(ext4_namespace, *mut u8) as u64;
        let (physical, arena, pages) = locked(claim).ok_or(NO_ARENA)??;
        let result = build(namespace, arena, pages, &found);
        // SAFETY: these fields lie in the header written by `build`.
        unsafe {
            let count = (namespace + NAMESPACE_COUNT) as *mut u32;
            let Err(status) = result else { return Ok(count.read()) };
            count.write(0);
            (namespace as *mut u64).write(0);
            Err(if locked(|| release(physical, pages)) == Some(true) { status } else { NOT_RELEASED })
        }
    }

    /// Mount the filesystem snapshot, or report the failure and halt.
    ///
    /// # Safety
    /// Only the boot processor runs, on the kernel root, with the allocator
    /// and the direct map initialized, after `kernel_storage_start`.
    #[no_mangle]
    pub unsafe extern "sysv64" fn kernel_storage_mount() {
        let flags: u64;
        // SAFETY: saves the interrupt flag, which is restored below.
        unsafe { core::arch::asm!("pushfq", "pop {}", "cli", out(reg) flags) };
        let result = mount();
        // SAFETY: restores the flags saved above.
        unsafe { core::arch::asm!("push {}", "popfq", in(reg) flags) };
        // SAFETY: the serial port is ready, and every text ends in a zero.
        unsafe {
            match result {
                Ok(count) => {
                    arch_serial_write(b"Project Assembly: ext4 namespace loaded, unique inodes (hex): \0".as_ptr());
                    arch_serial_write_hex64(u64::from(count));
                    arch_serial_write(b"Project Assembly: ext4 original directory backing deferred at mount; symlink backing also deferred\r\n\0".as_ptr());
                }
                Err(status) => {
                    arch_serial_write(b"Project Assembly: ext4 namespace rejected, status (hex): \0".as_ptr());
                    arch_serial_write_hex64(u64::from(status));
                    kernel_halt();
                }
            }
        }
    }
}
