//! Loads the kernel with the firmware's help and describes the machine to it.
//!
//! The kernel's unit tests compile this file too and run [`load`] against a
//! pretend firmware.

use crate::boot_info::*;
use crate::cpu::ap_trampoline_page as page;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{null, null_mut};

/// Firmware status: zero is success and the top bit marks an error.
type Status = usize;
type Handle = *mut c_void;

const SUCCESS: Status = 0;
const ALLOCATE_ANY_PAGES: u32 = 0;
const ALLOCATE_MAX_ADDRESS: u32 = 1;
/// The kernel's memory ends here, where the firmware has room. Every program has the kernel
/// at these addresses, and the ones up to 2 GiB have a meaning for Windows programs.
const KERNEL_END: u64 = 0x7E00_0000;
const LOADER_DATA: u32 = 2;
const FILE_MODE_READ: u64 = 1;
const PAGE: u64 = 4096;

/// How often to retry when the memory map changes just before the firmware
/// is told to stop.
const EXIT_ATTEMPTS: u32 = 3;

const KERNEL_PATH: &str = "\\EFI\\PROJECT\\KERNEL.BIN";
/// If it is there, the disk is this file, and the computer's own is left alone.
const DISK_PATH: &str = "\\EFI\\PROJECT\\DISK.IMG";
const NOT_FOUND: Status = 1 << (usize::BITS - 1) | 14;
/// The most that one read asks for. Some firmware fails on more.
const READ_LIMIT: u64 = 1 << 24;
const TRAMPOLINE_PATH: &str = "\\EFI\\PROJECT\\APTRAMP.BIN";

// The records below are laid out by the UEFI specification. Parts the loader
// does not use are plain numbers, and the end of a record may be left out.

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Guid(u32, u16, u16, [u8; 8]);

const LOADED_IMAGE: Guid = Guid(0x5B1B_31A1, 0x9562, 0x11D2, [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
const FILE_SYSTEM: Guid = Guid(0x964E_5B22, 0x6459, 0x11D2, [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B]);
const GRAPHICS: Guid = Guid(0x9042_A9DE, 0x23DC, 0x4A38, [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A]);
const ACPI_20: Guid = Guid(0xEB9D_2D30, 0x2D88, 0x11D3, [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D]);

#[repr(C)]
pub struct SystemTable {
    unused: [usize; 8],
    console: *mut Console,
    unused_errors: [usize; 3],
    services: *const BootServices,
    table_count: usize,
    tables: *const ConfigurationTable,
}

#[repr(C)]
struct Console {
    reset: usize,
    write: unsafe extern "efiapi" fn(*mut Console, *const u16) -> Status,
}

#[repr(C)]
struct ConfigurationTable {
    kind: Guid,
    address: u64,
}

#[repr(C)]
struct BootServices {
    unused: [usize; 5],
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    unused_free_pages: usize,
    get_memory_map: unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status,
    unused_events_and_protocols: [usize; 10],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    unused_images: [usize; 9],
    exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    unused_time: [usize; 2],
    set_watchdog_timer: unsafe extern "efiapi" fn(usize, u64, usize, *const u16) -> Status,
    unused_drivers: [usize; 7],
    locate_protocol: unsafe extern "efiapi" fn(*const Guid, *const c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
struct LoadedImage {
    unused: [usize; 3],
    device: Handle,
}

#[repr(C)]
struct FileSystem {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut FileSystem, *mut *mut File) -> Status,
}

#[repr(C)]
struct File {
    revision: u64,
    open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> Status,
    close: unsafe extern "efiapi" fn(*mut File) -> Status,
    unused_delete: usize,
    read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut u8) -> Status,
    unused_write: usize,
    get_position: unsafe extern "efiapi" fn(*mut File, *mut u64) -> Status,
    set_position: unsafe extern "efiapi" fn(*mut File, u64) -> Status,
}

#[repr(C)]
struct Graphics {
    unused: [usize; 3],
    mode: *const GraphicsMode,
}

#[repr(C)]
struct GraphicsMode {
    unused: [u32; 2],
    info: *const GraphicsInfo,
    info_bytes: usize,
    framebuffer: u64,
    framebuffer_bytes: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GraphicsInfo {
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    masks: [u32; 4],
    pixels_per_row: u32,
}

const _: () = {
    assert!(offset_of!(SystemTable, console) == 64);
    assert!(offset_of!(SystemTable, services) == 96);
    assert!(offset_of!(SystemTable, tables) == 112);
    assert!(size_of::<ConfigurationTable>() == 24);
    assert!(offset_of!(BootServices, allocate_pages) == 40);
    assert!(offset_of!(BootServices, get_memory_map) == 56);
    assert!(offset_of!(BootServices, allocate_pool) == 64);
    assert!(offset_of!(BootServices, handle_protocol) == 152);
    assert!(offset_of!(BootServices, exit_boot_services) == 232);
    assert!(offset_of!(BootServices, set_watchdog_timer) == 256);
    assert!(offset_of!(BootServices, locate_protocol) == 320);
    assert!(offset_of!(LoadedImage, device) == 24);
    assert!(offset_of!(File, close) == 16);
    assert!(offset_of!(File, read) == 32);
    assert!(offset_of!(File, set_position) == 56);
    assert!(offset_of!(Graphics, mode) == 24);
    assert!(offset_of!(GraphicsMode, info) == 8);
    assert!(offset_of!(GraphicsMode, framebuffer) == 24);
    assert!(offset_of!(GraphicsMode, framebuffer_bytes) == 32);
    assert!(size_of::<GraphicsInfo>() == 36);
    // Longer texts would be cut off.
    assert!(KERNEL_PATH.len() < WIDE && TRAMPOLINE_PATH.len() < WIDE && DISK_PATH.len() < WIDE);
};

/// Where the kernel starts, and the block to pass to it.
#[derive(Debug, PartialEq)]
pub struct Handoff {
    pub entry: u64,
    pub boot_info: *const BootInfo,
}

/// Why the kernel could not be started.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// The firmware still works, so this can be shown on the screen.
    Report(&'static str),
    /// The firmware may already have stopped and must not be called again.
    Silent,
}

const WIDE: usize = 64;

/// The zero-ended 16-bit text that the firmware expects.
fn wide(text: &str) -> [u16; WIDE] {
    let mut out = [0; WIDE];
    for (to, from) in out.iter_mut().take(WIDE - 1).zip(text.bytes()) {
        *to = u16::from(from);
    }
    out
}

/// Turn a firmware error into `message`. Warnings count as success.
fn check(status: Status, message: &'static str) -> Result<(), Failure> {
    if status >> (usize::BITS - 1) == 0 { Ok(()) } else { Err(Failure::Report(message)) }
}

/// Show `text` on the firmware's console, if there is one.
///
/// # Safety
/// `system` must be the firmware's table, and the firmware still running.
pub unsafe fn print(system: *const SystemTable, text: &str) {
    let text = wide(text);
    // SAFETY: the caller guarantees the table. The text ends in a zero.
    unsafe {
        let console = (*system).console;
        if !console.is_null() {
            ((*console).write)(console, text.as_ptr());
        }
    }
}

/// Whether the image that was read fits its own header.
fn is_kernel(header: &ImageHeader, file_bytes: u64) -> bool {
    header.magic == IMAGE_MAGIC
        && header.version == IMAGE_VERSION
        && header.header_bytes == IMAGE_HEADER_BYTES
        && (u64::from(IMAGE_HEADER_BYTES)..file_bytes).contains(&header.entry)
        && (file_bytes..=IMAGE_LIMIT).contains(&header.memory_bytes)
}

type TrampolineHeader = [u32; page::HEADER_SIZE as usize / 4];
type TrampolineMailbox = [u32; page::MAILBOX_SIZE as usize / 4];

/// Whether this is the start-up page the kernel expects, with a mailbox that
/// nobody has used: all zero except for one fixed flag.
fn is_trampoline(header: &TrampolineHeader, mailbox: &TrampolineMailbox) -> bool {
    let expected = [
        page::MAGIC,
        page::VERSION as u32 | (page::HEADER_SIZE as u32) << 16,
        page::IMAGE_SIZE as u32,
        page::MAILBOX_OFFSET as u32,
        page::MAILBOX_SIZE,
        page::MAILBOX_OFFSET as u32 + page::MAILBOX_SIZE,
        page::HEADER_FLAGS,
        0,
    ];
    *header == expected
        && mailbox.iter().enumerate().all(|(index, word)| {
            let flags = index as u64 * 4 == page::mailbox::FLAGS;
            *word == if flags { page::FLAG_NXE } else { 0 }
        })
}

/// Whether the kernel can draw here: 32 bits per pixel in either colour order,
/// with every row inside the framebuffer.
fn is_drawable(info: &GraphicsInfo, framebuffer: u64, framebuffer_bytes: u64) -> bool {
    let pixels = u64::from(info.pixels_per_row) * u64::from(info.height);
    framebuffer != 0
        && info.width != 0
        && info.height != 0
        && info.pixels_per_row >= info.width
        && info.format <= 1
        && pixels.checked_mul(4).is_some_and(|bytes| bytes <= framebuffer_bytes)
}

/// Ask the firmware for whole pages. `address` holds the highest address
/// allowed when `kind` is `ALLOCATE_MAX_ADDRESS`.
unsafe fn pages(
    services: &BootServices, kind: u32, bytes: u64, mut address: u64, message: &'static str,
) -> Result<u64, Failure> {
    // SAFETY: the caller guarantees working firmware; `address` is ours.
    check(unsafe { (services.allocate_pages)(kind, LOADER_DATA, (bytes / PAGE) as usize, &mut address) }, message)?;
    Ok(address)
}

/// Find the interface that a device or program offers.
unsafe fn protocol<T>(
    services: &BootServices, handle: Handle, kind: &Guid, message: &'static str,
) -> Result<*mut T, Failure> {
    let mut found = null_mut();
    // SAFETY: the caller guarantees working firmware and a valid handle.
    check(unsafe { (services.handle_protocol)(handle, kind, &mut found) }, message)?;
    if found.is_null() { Err(Failure::Report(message)) } else { Ok(found.cast()) }
}

unsafe fn open(root: *mut File, path: &str, message: &'static str) -> Result<*mut File, Failure> {
    let path = wide(path);
    let mut file = null_mut();
    // SAFETY: the caller guarantees an open folder. The path ends in a zero.
    check(unsafe { ((*root).open)(root, &mut file, path.as_ptr(), FILE_MODE_READ, 0) }, message)?;
    if file.is_null() { Err(Failure::Report(message)) } else { Ok(file) }
}

/// Read until the file ends or `capacity` bytes are in memory. The firmware
/// may return less than was asked for, so keep asking.
unsafe fn read(file: *mut File, address: u64, capacity: u64, message: &'static str) -> Result<u64, Failure> {
    let mut done = 0;
    while done < capacity {
        let wanted = (capacity - done).min(READ_LIMIT) as usize;
        let mut count = wanted;
        // SAFETY: the caller guarantees an open file and `capacity` writable
        // bytes at `address`, of which `wanted` are left.
        check(unsafe { ((*file).read)(file, &mut count, (address + done) as *mut u8) }, message)?;
        if count > wanted {
            return Err(Failure::Report(message));
        }
        if count == 0 {
            break;
        }
        done += count as u64;
    }
    Ok(done)
}

/// Load the kernel image and return its address and header.
unsafe fn load_kernel(services: &BootServices, root: *mut File) -> Result<(u64, ImageHeader), Failure> {
    // SAFETY: the caller guarantees working firmware and an open folder. The
    // new region has `IMAGE_LIMIT` bytes, so it also holds a header.
    unsafe {
        let file = open(root, KERNEL_PATH, "ERROR: Missing EFI\\PROJECT\\KERNEL.BIN.")?;
        let base = match pages(services, ALLOCATE_MAX_ADDRESS, IMAGE_LIMIT, KERNEL_END - 1, "") {
            Ok(base) => base,
            Err(_) => pages(services, ALLOCATE_ANY_PAGES, IMAGE_LIMIT, 0, "ERROR: Cannot allocate kernel memory.")?,
        };
        let bytes = read(file, base, IMAGE_LIMIT, "ERROR: Cannot read kernel image.")?;
        if bytes == IMAGE_LIMIT {
            return Err(Failure::Report("ERROR: KERNEL.BIN exceeds 8 MiB."));
        }
        if bytes == 0 {
            return Err(Failure::Report("ERROR: KERNEL.BIN is empty."));
        }
        let header = (base as *const ImageHeader).read();
        if !is_kernel(&header, bytes) {
            return Err(Failure::Report("ERROR: KERNEL.BIN header is invalid."));
        }
        ((*file).close)(file);
        Ok((base, header))
    }
}

/// Load the page on which the other processors start. It has to lie below
/// 1 MiB. The kernel, not the loader, starts them.
unsafe fn load_trampoline(services: &BootServices, root: *mut File) -> Result<u64, Failure> {
    const NO_PAGE: &str = "ERROR: Cannot allocate SIPI page below 1 MiB.";
    const INVALID: &str = "ERROR: Invalid AP trampoline image.";
    // SAFETY: the caller guarantees working firmware and an open folder. The
    // new page holds the whole image, with its header and mailbox.
    unsafe {
        let file = open(root, TRAMPOLINE_PATH, "ERROR: Missing EFI\\PROJECT\\APTRAMP.BIN.")?;
        let base = pages(services, ALLOCATE_MAX_ADDRESS, page::IMAGE_SIZE, 0xF_FFFF, NO_PAGE)?;
        if !is_trampoline_page(base) {
            return Err(Failure::Report(NO_PAGE));
        }
        let mut extra = 0u8;
        if read(file, base, page::IMAGE_SIZE, INVALID)? != page::IMAGE_SIZE
            || read(file, &raw mut extra as u64, 1, INVALID)? != 0
            || !is_trampoline(
                &((base + page::HEADER_OFFSET) as *const TrampolineHeader).read(),
                &((base + page::MAILBOX_OFFSET) as *const TrampolineMailbox).read(),
            )
        {
            return Err(Failure::Report(INVALID));
        }
        ((*file).close)(file);
        Ok(base)
    }
}

/// Load the disk image, if there is one, and return its address and bytes, or zeros.
unsafe fn load_disk(system: &SystemTable, root: *mut File) -> Result<(u64, u64), Failure> {
    const UNREADABLE: &str = "ERROR: Cannot read EFI\\PROJECT\\DISK.IMG.";
    /// This position is the end of the file.
    const END: u64 = u64::MAX;
    let path = wide(DISK_PATH);
    let mut file = null_mut();
    // SAFETY: the caller guarantees working firmware and an open folder. The new region has
    // room for the whole file.
    unsafe {
        let status = ((*root).open)(root, &mut file, path.as_ptr(), FILE_MODE_READ, 0);
        if status == NOT_FOUND {
            return Ok((0, 0));
        }
        check(status, UNREADABLE)?;
        if file.is_null() {
            return Err(Failure::Report(UNREADABLE));
        }
        let mut bytes = 0;
        check(((*file).set_position)(file, END), UNREADABLE)?;
        check(((*file).get_position)(file, &mut bytes), UNREADABLE)?;
        check(((*file).set_position)(file, 0), UNREADABLE)?;
        if bytes == 0 || bytes % PAGE != 0 {
            return Err(Failure::Report("ERROR: DISK.IMG has a wrong size."));
        }
        print(system, "Loading the disk into memory. This can take minutes.\r\n");
        let base = pages(&*system.services, ALLOCATE_ANY_PAGES, bytes, 0, "ERROR: Not enough memory for DISK.IMG.")?;
        if read(file, base, bytes, UNREADABLE)? != bytes {
            return Err(Failure::Report(UNREADABLE));
        }
        ((*file).close)(file);
        Ok((base, bytes))
    }
}

/// Describe the screen that the firmware set up.
unsafe fn find_screen(services: &BootServices, boot: &mut BootInfo) -> Result<(), Failure> {
    const NO_SCREEN: &str = "ERROR: No supported GOP framebuffer.";
    let mut graphics: *mut Graphics = null_mut();
    // SAFETY: the caller guarantees working firmware, whose records stay
    // valid. Each pointer is checked before it is followed.
    unsafe {
        check((services.locate_protocol)(&GRAPHICS, null(), (&raw mut graphics).cast()), NO_SCREEN)?;
        let mode = graphics.as_ref().and_then(|graphics| graphics.mode.as_ref());
        let Some(mode) = mode.filter(|mode| mode.info_bytes >= size_of::<GraphicsInfo>()) else {
            return Err(Failure::Report(NO_SCREEN));
        };
        let Some(info) = mode.info.as_ref() else { return Err(Failure::Report(NO_SCREEN)) };
        if !is_drawable(info, mode.framebuffer, mode.framebuffer_bytes as u64) {
            return Err(Failure::Report(NO_SCREEN));
        }
        boot.framebuffer = mode.framebuffer;
        boot.framebuffer_bytes = mode.framebuffer_bytes as u64;
        boot.width = info.width;
        boot.height = info.height;
        boot.pixels_per_row = info.pixels_per_row;
        boot.pixel_format = info.format;
    }
    boot.flags |= BOOT_FLAG_FRAMEBUFFER;
    Ok(())
}

/// The firmware's ACPI 2.0 pointer, or 0 if it has none.
unsafe fn find_acpi(system: &SystemTable) -> u64 {
    if system.tables.is_null() {
        return 0;
    }
    (0..system.table_count)
        // SAFETY: the firmware's list has `table_count` entries.
        .map(|index| unsafe { &*system.tables.add(index) })
        .find(|table| table.kind == ACPI_20)
        .map_or(0, |table| table.address)
}

/// Save the memory map and stop the firmware. The map must be current when
/// the firmware stops, so nothing else may be called in between.
unsafe fn stop_firmware(services: &BootServices, image: Handle, boot: *mut BootInfo) -> Result<(), Failure> {
    let mut map = null_mut();
    // SAFETY: the caller guarantees working firmware and a writable block. The
    // map buffer has `MEMORY_MAP_CAPACITY` bytes.
    unsafe {
        check(
            (services.allocate_pool)(LOADER_DATA, MEMORY_MAP_CAPACITY as usize, &mut map),
            "ERROR: Cannot allocate memory map.",
        )?;
        for _ in 0..EXIT_ATTEMPTS {
            let mut bytes = MEMORY_MAP_CAPACITY as usize;
            let (mut key, mut stride, mut version) = (0, 0, 0);
            check(
                (services.get_memory_map)(&mut bytes, map, &mut key, &mut stride, &mut version),
                "ERROR: Cannot retrieve memory map.",
            )?;
            (*boot).map = map as u64;
            (*boot).bytes = bytes as u64;
            (*boot).stride = stride as u64;
            (*boot).descriptor_version = version;
            if (services.exit_boot_services)(image, key) == SUCCESS {
                return Ok(());
            }
        }
    }
    Err(Failure::Silent)
}

/// Load everything the kernel needs, then stop the firmware.
///
/// # Safety
/// `image` and `system` must be what the firmware passed to this program. On
/// success or [`Failure::Silent`], the firmware must not be called again.
pub unsafe fn load(image: Handle, system: *const SystemTable) -> Result<Handoff, Failure> {
    // SAFETY: the firmware's records stay valid until it stops, and each
    // interface comes from the firmware itself.
    unsafe {
        print(system, "Project Rust\r\nLoading kernel...\r\n");
        let system = &*system;
        let services = &*system.services;

        // The kernel lies on the disk that this program came from.
        let program: *mut LoadedImage =
            protocol(services, image, &LOADED_IMAGE, "ERROR: Cannot identify boot device.")?;
        let disk: *mut FileSystem = protocol(
            services, (*program).device, &FILE_SYSTEM, "ERROR: Boot device has no supported filesystem.",
        )?;
        let mut root = null_mut();
        check(((*disk).open_volume)(disk, &mut root), "ERROR: Cannot open boot volume.")?;
        if root.is_null() {
            return Err(Failure::Report("ERROR: Cannot open boot volume."));
        }

        let (kernel, header) = load_kernel(services, root)?;
        let trampoline = load_trampoline(services, root)?;
        // The firmware's watchdog would otherwise reset the computer during a long read, or
        // the running kernel.
        (services.set_watchdog_timer)(0, 0, 0, null());
        let (disk, disk_bytes) = load_disk(system, root)?;
        let rsdp = find_acpi(system);
        let mut boot = BootInfo {
            magic: BOOT_MAGIC,
            version: BOOT_VERSION,
            size: size_of::<BootInfo>() as u32,
            flags: BOOT_FLAG_TRAMPOLINE | if rsdp == 0 { 0 } else { BOOT_FLAG_ACPI },
            rsdp,
            kernel,
            kernel_bytes: header.memory_bytes,
            trampoline,
            trampoline_bytes: page::IMAGE_SIZE,
            disk,
            disk_bytes,
            ..BootInfo::default()
        };
        find_screen(services, &mut boot)?;
        let block = pages(services, ALLOCATE_ANY_PAGES, PAGE, 0, "ERROR: Cannot allocate boot info.")? as *mut BootInfo;
        block.cast::<u8>().write_bytes(0, PAGE as usize);
        block.write(boot);
        ((*root).close)(root);

        stop_firmware(services, image, block)?;
        Ok(Handoff { entry: kernel + header.entry, boot_info: block })
    }
}

#[cfg(test)]
#[path = "loader_tests.rs"]
mod tests;
