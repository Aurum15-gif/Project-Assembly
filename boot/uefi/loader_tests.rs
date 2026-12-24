//! Runs the loader against a pretend firmware.

use super::*;
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

const SCREEN: GraphicsInfo =
    GraphicsInfo { version: 0, width: 800, height: 600, format: 1, masks: [0; 4], pixels_per_row: 832 };
const SCREEN_BYTES: usize = 832 * 600 * 4;
const FAILED: Status = 1 << 63 | 9;

/// What the pretend firmware does, and what the loader did to it.
struct Firmware {
    kernel: Vec<u8>,
    trampoline: Vec<u8>,
    /// Empty if there is no such file.
    disk: Vec<u8>,
    /// The most bytes that one read returns.
    chunk: usize,
    /// Claim to have read more than was asked for.
    overlong_read: bool,
    /// The call that fails, by name.
    broken: &'static str,
    screen: GraphicsInfo,
    screen_bytes: usize,
    acpi: bool,
    /// Where the low page lies, or 0 for a real page below 1 MiB.
    low_page: u64,
    /// How often the memory map changes before the firmware stops.
    map_changes: usize,
    is_low_memory_full: bool,
    /// Keep the loader's memory alive.
    memory: Vec<Vec<Page>>,
    positions: [usize; 3],
    calls: Vec<&'static str>,
    printed: String,
    key: usize,
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page([u8; 4096]);

thread_local!(static FIRMWARE: RefCell<Firmware> = RefCell::new(Firmware::new()));

fn with<T>(name: &'static str, run: impl FnOnce(&mut Firmware) -> T) -> Result<T, Status> {
    FIRMWARE.with_borrow_mut(|firmware| {
        firmware.calls.push(name);
        if firmware.broken == name { Err(FAILED) } else { Ok(run(firmware)) }
    })
}

fn status(result: Result<Status, Status>) -> Status {
    result.unwrap_or_else(|error| error)
}

extern "C" {
    fn mmap(address: *mut u8, bytes: usize, access: i32, flags: i32, file: i32, offset: i64) -> *mut u8;
}

/// A real page below 1 MiB. Tests run in parallel, so each gets its own.
fn low_page() -> u64 {
    static NEXT: AtomicUsize = AtomicUsize::new(0x8_0000);
    let address = NEXT.fetch_add(4096, Ordering::Relaxed);
    assert!(address <= 0xF_F000);
    // Readable and writable; private, anonymous, and at exactly this address.
    // SAFETY: the flags refuse to replace memory that is already in use.
    let page = unsafe { mmap(address as *mut u8, 4096, 3, 0x10_0022, -1, 0) };
    assert_eq!(page as usize, address);
    address as u64
}

unsafe extern "efiapi" fn write(_: *mut Console, text: *const u16) -> Status {
    // SAFETY: the loader passes a zero-ended text.
    let text = (0..).map(|index| unsafe { *text.add(index) }).take_while(|&unit| unit != 0);
    let text = String::from_utf16(&text.collect::<Vec<_>>()).unwrap();
    status(with("print", |firmware| {
        firmware.printed += &text;
        SUCCESS
    }))
}

unsafe extern "efiapi" fn allocate_pages(kind: u32, memory: u32, count: usize, address: *mut u64) -> Status {
    assert_eq!(memory, LOADER_DATA);
    let name = match (kind, count) {
        (ALLOCATE_MAX_ADDRESS, 2048) => "low kernel pages",
        (ALLOCATE_ANY_PAGES, 2048) => "kernel pages",
        (ALLOCATE_ANY_PAGES, 1) => "boot info page",
        (ALLOCATE_ANY_PAGES, 5) => "disk pages",
        (ALLOCATE_MAX_ADDRESS, 1) => "low page",
        other => panic!("unexpected allocation {other:?}"),
    };
    status(with(name, |firmware| {
        // SAFETY: the loader passes its own variable.
        let address = unsafe { &mut *address };
        *address = if name == "low page" {
            assert_eq!(*address, 0xF_FFFF);
            if firmware.low_page == 0 { low_page() } else { firmware.low_page }
        } else {
            assert!(name != "low kernel pages" || *address == 0x7DFF_FFFF);
            if name == "low kernel pages" && firmware.is_low_memory_full {
                return FAILED;
            }
            // Not zeroed, like real memory.
            firmware.memory.push(vec![Page([0xA5; 4096]); count]);
            firmware.memory.last().unwrap().as_ptr() as u64
        };
        SUCCESS
    }))
}

unsafe extern "efiapi" fn allocate_pool(memory: u32, bytes: usize, address: *mut *mut u8) -> Status {
    assert_eq!((memory, bytes), (LOADER_DATA, 1 << 20));
    status(with("map buffer", |firmware| {
        firmware.memory.push(vec![Page([0; 4096]); 256]);
        // SAFETY: the loader passes its own variable.
        unsafe { *address = firmware.memory.last_mut().unwrap().as_mut_ptr().cast() };
        SUCCESS
    }))
}

unsafe extern "efiapi" fn get_memory_map(
    bytes: *mut usize, map: *mut u8, key: *mut usize, stride: *mut usize, version: *mut u32,
) -> Status {
    status(with("memory map", |firmware| {
        firmware.key += 1;
        // SAFETY: the loader passes its own variables and buffer.
        unsafe {
            assert_eq!(*bytes, 1 << 20);
            map.write(firmware.key as u8);
            (*bytes, *key, *stride, *version) = (48 * firmware.key, firmware.key, 48, 1);
        }
        SUCCESS
    }))
}

unsafe extern "efiapi" fn exit_boot_services(image: Handle, key: usize) -> Status {
    assert_eq!(image as usize, 0x11);
    status(with("exit", |firmware| {
        assert_eq!(key, firmware.key, "the loader used an old memory map");
        if firmware.map_changes == 0 {
            return SUCCESS;
        }
        firmware.map_changes -= 1;
        FAILED
    }))
}

unsafe extern "efiapi" fn set_watchdog_timer(seconds: usize, _: u64, _: usize, _: *const u16) -> Status {
    assert_eq!(seconds, 0);
    status(with("watchdog", |_| SUCCESS))
}

unsafe extern "efiapi" fn open_volume(_: *mut FileSystem, root: *mut *mut File) -> Status {
    // SAFETY: the loader passes its own variable.
    status(with("volume", |_| unsafe {
        *root = file(0);
        SUCCESS
    }))
}

unsafe extern "efiapi" fn open_file(root: *mut File, out: *mut *mut File, path: *const u16, mode: u64, _: u64) -> Status {
    // SAFETY: the loader passes a zero-ended path and its own variable.
    unsafe {
        assert_eq!(((*root).revision, mode), (0, FILE_MODE_READ));
        let path: Vec<u16> = (0..).map(|index| *path.add(index)).take_while(|&unit| unit != 0).collect();
        let (name, number) = match String::from_utf16(&path).unwrap().as_str() {
            "\\EFI\\PROJECT\\KERNEL.BIN" => ("open kernel", 1),
            "\\EFI\\PROJECT\\APTRAMP.BIN" => ("open trampoline", 2),
            "\\EFI\\PROJECT\\DISK.IMG" => ("open disk", 3),
            other => panic!("unexpected file {other}"),
        };
        if number == 3 && FIRMWARE.with_borrow(|firmware| firmware.disk.is_empty()) {
            return NOT_FOUND;
        }
        status(with(name, |_| {
            *out = file(number);
            SUCCESS
        }))
    }
}

unsafe extern "efiapi" fn close(which: *mut File) -> Status {
    // SAFETY: the loader passes a file that it was given.
    let name = ["close volume", "close kernel", "close trampoline", "close disk"][unsafe { (*which).revision } as usize];
    status(with(name, |_| SUCCESS))
}

unsafe extern "efiapi" fn read_file(which: *mut File, count: *mut usize, to: *mut u8) -> Status {
    // SAFETY: the loader passes a file that it was given.
    let number = unsafe { (*which).revision } as usize;
    status(with(["", "read kernel", "read trampoline", "read disk"][number], |firmware| {
        let data = [&firmware.kernel, &firmware.trampoline, &firmware.disk][number - 1];
        let position = &mut firmware.positions[number - 1];
        // SAFETY: the loader passes its own count and that many bytes of room.
        unsafe {
            assert!(*count <= 1 << 24);
            let part = (*count).min(firmware.chunk).min(data.len() - *position);
            to.copy_from_nonoverlapping(data.as_ptr().add(*position), part);
            *position += part;
            *count = if firmware.overlong_read { *count + 1 } else { part };
        }
        SUCCESS
    }))
}

/// Only the loader's search for the end of the disk uses these.
unsafe extern "efiapi" fn get_position(which: *mut File, position: *mut u64) -> Status {
    status(with("get position", |firmware| {
        // SAFETY: the loader passes a file that it was given, and its own variable.
        unsafe {
            assert_eq!((*which).revision, 3);
            *position = firmware.positions[2] as u64;
        }
        SUCCESS
    }))
}

unsafe extern "efiapi" fn set_position(which: *mut File, position: u64) -> Status {
    status(with("set position", |firmware| {
        // SAFETY: as above.
        assert_eq!(unsafe { (*which).revision }, 3);
        firmware.positions[2] = if position == u64::MAX { firmware.disk.len() } else { position as usize };
        SUCCESS
    }))
}

fn file(number: u64) -> *mut File {
    Box::leak(Box::new(File {
        revision: number, open: open_file, close, unused_delete: 0, read: read_file, unused_write: 0,
        get_position, set_position,
    }))
}

unsafe extern "efiapi" fn handle_protocol(handle: Handle, kind: *const Guid, out: *mut *mut c_void) -> Status {
    // SAFETY: the loader passes a complete identifier and its own variable.
    unsafe {
        if *kind == LOADED_IMAGE {
            assert_eq!(handle as usize, 0x11);
            return status(with("program", |_| {
                *out = Box::leak(Box::new(LoadedImage { unused: [0; 3], device: 0x22 as Handle })) as *mut _ as _;
                SUCCESS
            }));
        }
        assert!(*kind == FILE_SYSTEM && handle as usize == 0x22);
        status(with("file system", |_| {
            *out = Box::leak(Box::new(FileSystem { revision: 0, open_volume })) as *mut _ as _;
            SUCCESS
        }))
    }
}

unsafe extern "efiapi" fn locate_protocol(kind: *const Guid, _: *const c_void, out: *mut *mut c_void) -> Status {
    status(with("screen", |firmware| {
        let info = Box::leak(Box::new(firmware.screen));
        let mode = Box::leak(Box::new(GraphicsMode {
            unused: [0; 2],
            info,
            info_bytes: size_of::<GraphicsInfo>(),
            framebuffer: 0xC000_0000,
            framebuffer_bytes: firmware.screen_bytes,
        }));
        // SAFETY: the loader passes a complete identifier and its own variable.
        unsafe {
            assert!(*kind == GRAPHICS);
            *out = Box::leak(Box::new(Graphics { unused: [0; 3], mode })) as *mut _ as _;
        }
        SUCCESS
    }))
}

fn kernel_file(bytes: usize) -> Vec<u8> {
    let mut file: Vec<u8> = (0..bytes).map(|index| (index % 251) as u8).collect();
    file[..8].copy_from_slice(b"PRSKERN1");
    file[8..12].copy_from_slice(&1u32.to_le_bytes());
    file[12..16].copy_from_slice(&32u32.to_le_bytes());
    file[16..24].copy_from_slice(&4096u64.to_le_bytes());
    file[24..32].copy_from_slice(&0x20_0000u64.to_le_bytes());
    file
}

fn trampoline_file() -> Vec<u8> {
    let mut file = vec![0; 4096];
    file[16..20].copy_from_slice(b"ATRP");
    for (offset, value) in [(20, 1u16), (22, 32)] {
        file[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [(24, 4096u32), (28, 64), (32, 80), (36, 144), (88, 1)] {
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    file
}

impl Firmware {
    fn new() -> Self {
        Firmware {
            kernel: kernel_file(10_000),
            trampoline: trampoline_file(),
            disk: Vec::new(),
            chunk: usize::MAX,
            overlong_read: false,
            broken: "",
            screen: SCREEN,
            screen_bytes: SCREEN_BYTES,
            acpi: true,
            low_page: 0,
            map_changes: 0,
            is_low_memory_full: false,
            memory: Vec::new(),
            positions: [0; 3],
            calls: Vec::new(),
            printed: String::new(),
            key: 0,
        }
    }
}

/// Run the loader on a firmware that `change` prepared.
fn run(change: impl FnOnce(&mut Firmware)) -> (Result<Handoff, Failure>, Firmware) {
    let mut firmware = Firmware::new();
    change(&mut firmware);
    let tables = [
        ConfigurationTable { kind: GRAPHICS, address: 1 },
        ConfigurationTable { kind: ACPI_20, address: 0xE_0000 },
    ];
    let services = BootServices {
        unused: [0; 5],
        allocate_pages,
        unused_free_pages: 0,
        get_memory_map,
        allocate_pool,
        unused_events_and_protocols: [0; 10],
        handle_protocol,
        unused_images: [0; 9],
        exit_boot_services,
        unused_time: [0; 2],
        set_watchdog_timer,
        unused_drivers: [0; 7],
        locate_protocol,
    };
    let mut console = Console { reset: 0, write };
    let system = SystemTable {
        unused: [0; 8],
        console: &mut console,
        unused_errors: [0; 3],
        services: &services,
        table_count: if firmware.acpi { 2 } else { 1 },
        tables: tables.as_ptr(),
    };
    FIRMWARE.set(firmware);
    // SAFETY: the pretend firmware's records are complete and still live.
    let result = unsafe { load(0x11 as Handle, &system) };
    (result, FIRMWARE.replace(Firmware::new()))
}

#[test]
fn describes_the_machine_and_hands_over() {
    let (result, firmware) = run(|_| ());
    let handoff = result.unwrap();
    // SAFETY: the block lies in memory that `firmware` keeps alive.
    let boot = unsafe { *handoff.boot_info };
    assert!(boot.is_valid());
    assert_eq!(boot.flags, 7);
    assert_eq!(boot.rsdp, 0xE_0000);
    assert_eq!((boot.framebuffer, boot.framebuffer_bytes), (0xC000_0000, SCREEN_BYTES as u64));
    assert_eq!((boot.width, boot.height, boot.pixels_per_row, boot.pixel_format), (800, 600, 832, 1));
    assert_eq!((boot.bytes, boot.stride, boot.descriptor_version), (48, 48, 1));
    assert_eq!((boot.processor, boot.conventional_bytes), ([0; 8], 0));
    assert_eq!(boot.kernel_bytes, 0x20_0000);
    assert_eq!((boot.disk, boot.disk_bytes), (0, 0));
    assert_eq!(handoff.entry, boot.kernel + 4096);
    // SAFETY: both images lie in memory that the loader was given.
    unsafe {
        assert_eq!(core::slice::from_raw_parts(boot.kernel as *const u8, 10_000), firmware.kernel);
        assert_eq!(core::slice::from_raw_parts(boot.trampoline as *const u8, 4096), firmware.trampoline);
    }
    assert_eq!(firmware.printed, "Project Rust\r\nLoading kernel...\r\n");
    // The files are closed and the watchdog is off before the firmware stops.
    assert!(firmware.calls.contains(&"watchdog"));
    let end = ["close volume", "map buffer", "memory map", "exit"];
    assert!(firmware.calls.ends_with(&end), "{:?}", firmware.calls);
    assert!(firmware.calls.contains(&"close kernel") && firmware.calls.contains(&"close trampoline"));
}

#[test]
fn short_reads_are_joined() {
    let (result, firmware) = run(|firmware| firmware.chunk = 7);
    // SAFETY: both images lie in memory that the loader was given.
    unsafe {
        let boot = *result.unwrap().boot_info;
        assert_eq!(core::slice::from_raw_parts(boot.kernel as *const u8, 10_000), firmware.kernel);
        assert_eq!(core::slice::from_raw_parts(boot.trampoline as *const u8, 4096), firmware.trampoline);
    }
}

fn disk_file() -> Vec<u8> {
    (0..5 * 4096u32).map(|index| (index % 253) as u8).collect()
}

#[test]
fn a_disk_next_to_the_kernel_is_read_into_memory() {
    for chunk in [usize::MAX, 1000] {
        let (result, firmware) = run(|firmware| (firmware.disk, firmware.chunk) = (disk_file(), chunk));
        // SAFETY: the block and the disk lie in memory that `firmware` keeps alive.
        unsafe {
            let boot = *result.unwrap().boot_info;
            assert!(boot.is_valid());
            assert_eq!(core::slice::from_raw_parts(boot.disk as *const u8, boot.disk_bytes as usize), disk_file());
        }
        let place = |name| firmware.calls.iter().position(|call| *call == name).unwrap();
        assert!(place("watchdog") < place("read disk") && place("read disk") < place("close disk"));
    }
}

#[test]
fn a_disk_that_cannot_be_read_stops_the_start() {
    const UNREADABLE: &str = "ERROR: Cannot read EFI\\PROJECT\\DISK.IMG.";
    for (broken, message) in [
        ("open disk", UNREADABLE),
        ("set position", UNREADABLE),
        ("get position", UNREADABLE),
        ("disk pages", "ERROR: Not enough memory for DISK.IMG."),
        ("read disk", UNREADABLE),
    ] {
        let (result, _) = run(|firmware| (firmware.disk, firmware.broken) = (disk_file(), broken));
        assert_eq!(result, Err(Failure::Report(message)), "{broken}");
    }
    let (result, _) = run(|firmware| firmware.disk = vec![0; 4097]);
    assert_eq!(result, Err(Failure::Report("ERROR: DISK.IMG has a wrong size.")));
}

#[test]
fn a_changed_memory_map_is_read_again_with_nothing_in_between() {
    let (result, firmware) = run(|firmware| firmware.map_changes = 2);
    // SAFETY: the block and the map lie in memory that `firmware` keeps alive.
    unsafe {
        let boot = *result.unwrap().boot_info;
        assert_eq!((boot.bytes, *(boot.map as *const u8)), (3 * 48, 3));
    }
    assert!(firmware.calls.ends_with(&["map buffer", "memory map", "exit", "memory map", "exit", "memory map", "exit"]));
}

#[test]
fn the_firmware_is_left_alone_after_it_refuses_to_stop() {
    let (result, firmware) = run(|firmware| firmware.map_changes = 9);
    assert_eq!(result, Err(Failure::Silent));
    assert_eq!(firmware.calls.iter().filter(|call| **call == "exit").count(), 3);
    assert_eq!(firmware.calls.last(), Some(&"exit"));
}

#[test]
fn the_kernel_goes_elsewhere_if_its_usual_place_is_full() {
    let (result, firmware) = run(|_| ());
    assert!(result.is_ok() && !firmware.calls.contains(&"kernel pages"));
    let (result, firmware) = run(|firmware| firmware.is_low_memory_full = true);
    assert!(result.is_ok() && firmware.calls.contains(&"kernel pages"));
}

#[test]
fn each_firmware_error_is_reported() {
    for (broken, message) in [
        ("program", "ERROR: Cannot identify boot device."),
        ("file system", "ERROR: Boot device has no supported filesystem."),
        ("volume", "ERROR: Cannot open boot volume."),
        ("open kernel", "ERROR: Missing EFI\\PROJECT\\KERNEL.BIN."),
        ("kernel pages", "ERROR: Cannot allocate kernel memory."),
        ("read kernel", "ERROR: Cannot read kernel image."),
        ("open trampoline", "ERROR: Missing EFI\\PROJECT\\APTRAMP.BIN."),
        ("low page", "ERROR: Cannot allocate SIPI page below 1 MiB."),
        ("read trampoline", "ERROR: Invalid AP trampoline image."),
        ("screen", "ERROR: No supported GOP framebuffer."),
        ("boot info page", "ERROR: Cannot allocate boot info."),
        ("map buffer", "ERROR: Cannot allocate memory map."),
        ("memory map", "ERROR: Cannot retrieve memory map."),
    ] {
        let (result, firmware) = run(|firmware| {
            firmware.broken = broken;
            firmware.is_low_memory_full = true;
        });
        assert_eq!(result, Err(Failure::Report(message)));
        assert_eq!(firmware.calls.last(), Some(&broken), "nothing may follow the failed call");
        assert!(message.len() < WIDE);
    }
}

#[test]
fn a_bad_kernel_file_is_refused() {
    let refused = |message, change: &dyn Fn(&mut Vec<u8>)| {
        let (result, _) = run(|firmware| change(&mut firmware.kernel));
        assert_eq!(result, Err(Failure::Report(message)));
    };
    refused("ERROR: KERNEL.BIN is empty.", &|file| file.clear());
    refused("ERROR: KERNEL.BIN exceeds 8 MiB.", &|file| *file = kernel_file(8 << 20));
    let invalid = "ERROR: KERNEL.BIN header is invalid.";
    for (offset, value) in [(0, 0), (8, 2), (12, 40)] {
        refused(invalid, &|file| file[offset] = value);
    }
    // The entry point must lie after the header and inside the file.
    for entry in [31u64, 10_000, u64::MAX] {
        refused(invalid, &|file| file[16..24].copy_from_slice(&entry.to_le_bytes()));
    }
    // The memory must hold the whole file and stay within the limit.
    for memory in [9_999u64, (8 << 20) + 1] {
        refused(invalid, &|file| file[24..32].copy_from_slice(&memory.to_le_bytes()));
    }
    let (result, _) = run(|firmware| firmware.overlong_read = true);
    assert_eq!(result, Err(Failure::Report("ERROR: Cannot read kernel image.")));
}

#[test]
fn a_bad_start_up_page_is_refused() {
    let invalid = Err(Failure::Report("ERROR: Invalid AP trampoline image."));
    let mut offsets: Vec<usize> = (16..48).chain(64..144).step_by(4).collect();
    offsets.push(22);
    for offset in offsets {
        let (result, _) = run_with_shared_page(|file| file[offset] ^= 0x80);
        assert_eq!(result, invalid, "offset {offset}");
    }
    assert_eq!(run_with_shared_page(|file| file.truncate(4095)).0, invalid);
    assert_eq!(run_with_shared_page(|file| file.push(0)).0, invalid);
}

fn run_with_shared_page(change: impl FnOnce(&mut Vec<u8>)) -> (Result<Handoff, Failure>, Firmware) {
    thread_local!(static SHARED: u64 = low_page());
    run(|firmware| {
        firmware.low_page = SHARED.with(|page| *page);
        change(&mut firmware.trampoline);
    })
}

#[test]
fn the_start_up_page_must_lie_where_processors_can_start() {
    for address in [0, 0x800, 0x8_0800, 0x10_0000] {
        assert!(!is_trampoline_page(address));
    }
    for address in [0x1000, 0xF_F000] {
        assert!(is_trampoline_page(address));
    }
    let (result, _) = run(|firmware| firmware.low_page = 0x10_0000);
    assert_eq!(result, Err(Failure::Report("ERROR: Cannot allocate SIPI page below 1 MiB.")));
}

#[test]
fn only_a_complete_32_bit_screen_is_accepted() {
    let accepted = |info: GraphicsInfo, bytes: usize| {
        run(|firmware| (firmware.screen, firmware.screen_bytes) = (info, bytes)).0.is_ok()
    };
    assert!(accepted(GraphicsInfo { format: 0, ..SCREEN }, SCREEN_BYTES));
    for (info, bytes) in [
        (GraphicsInfo { format: 2, ..SCREEN }, SCREEN_BYTES),
        (GraphicsInfo { width: 0, ..SCREEN }, SCREEN_BYTES),
        (GraphicsInfo { height: 0, ..SCREEN }, SCREEN_BYTES),
        (GraphicsInfo { pixels_per_row: 799, ..SCREEN }, SCREEN_BYTES),
        (GraphicsInfo { pixels_per_row: u32::MAX, height: u32::MAX, ..SCREEN }, SCREEN_BYTES),
        (SCREEN, SCREEN_BYTES - 1),
    ] {
        assert!(!accepted(info, bytes));
    }
    assert!(!is_drawable(&SCREEN, 0, SCREEN_BYTES as u64));
}

#[test]
fn a_machine_without_acpi_tables_still_starts() {
    let (result, _firmware) = run(|firmware| firmware.acpi = false);
    // SAFETY: the block lies in memory that `_firmware` keeps alive.
    let boot = unsafe { *result.unwrap().boot_info };
    assert_eq!((boot.rsdp, boot.flags), (0, 5));
}
