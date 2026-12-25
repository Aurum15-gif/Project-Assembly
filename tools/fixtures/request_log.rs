//! Loaded before a program's libraries (`LD_PRELOAD`), this prints which libraries,
//! device files and mappings a program does not get, and each kind of request to a device
//! that fails, also where NVIDIA's driver says so only in the request itself. At the end it
//! prints how many requests that driver got.
use std::ffi::{c_int, c_ulong, c_void, CStr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Mutex;

extern "C" {
    fn dlsym(library: *mut c_void, name: *const i8) -> *mut c_void;
    fn __errno_location() -> *mut c_int;
}

/// What `dlsym` calls the libraries after this one.
const NEXT: *mut c_void = -1isize as *mut c_void;
const MOST_LINES: usize = 24;

static SEEN: Mutex<[[u32; 4]; MOST_LINES]> = Mutex::new([[0; 4]; MOST_LINES]);

static REQUESTS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count() {
    eprintln!("  NVIDIA's driver got {} requests", REQUESTS.load(Relaxed));
}

/// The dynamic linker runs this when the program ends.
#[used]
#[link_section = ".fini_array"]
static AT_THE_END: extern "C" fn() = count;

/// The number of the object, class or command that a request names, and what came of it.
/// Each is the place of a word in the request (NVOS21, NVOS64, NVOS54, NVOS33 and others).
fn places(number: u32, size: u32) -> Option<(usize, usize)> {
    match (number, size) {
        (0x2B, 32) => Some((3, 7)),
        (0x2B, 48) => Some((3, 10)),
        (0x2A, 32) => Some((2, 7)),
        (0x4E, 56) => Some((2, 10)),
        (0x27, 56) => Some((3, 10)),
        (0x4A, 184) => Some((2, 5)),
        (0x57, 64) => Some((3, 14)),
        _ => None,
    }
}

/// # Safety
/// As the C library's `ioctl`.
#[no_mangle]
pub unsafe extern "C" fn ioctl(file: c_int, request: c_ulong, argument: *mut c_void) -> c_int {
    type Ioctl = unsafe extern "C" fn(c_int, c_ulong, ...) -> c_int;
    let real: Ioctl = std::mem::transmute(dlsym(NEXT, c"ioctl".as_ptr()));
    let result = real(file, request, argument);
    let error = if result < 0 { *__errno_location() } else { 0 };
    let (number, size) = (request as u32 & 0xFF, request as u32 >> 16 & 0x3FFF);
    let is_nvidia = request as u32 >> 8 & 0xFF == u32::from(b'F');
    REQUESTS.fetch_add(is_nvidia.into(), Relaxed);
    let is_for_monitors = request as u32 >> 8 & 0xFF == u32::from(b'm');
    let (what, status) = match places(number, size) {
        // Such a request says where the real one is, and first its number.
        _ if is_for_monitors && error != 0 => ((argument as *const u32).read_unaligned(), 0),
        Some((what, status)) if result >= 0 && is_nvidia => {
            let words = argument as *const u32;
            (words.add(what).read_unaligned(), words.add(status).read_unaligned())
        }
        _ => (0, 0),
    };
    if error != 0 || status != 0 {
        let line = [request as u32, what, status, error as u32];
        let mut seen = SEEN.lock().unwrap();
        let place = seen.iter().position(|old| *old == line || *old == [0; 4]);
        if let Some(old) = place.map(|place| &mut seen[place]).filter(|old| **old != line) {
            *old = line;
            eprintln!("  request {number:02x} ({size} bytes), {what:08x}: status {status:x}, error {error}");
        }
        *__errno_location() = error;
    }
    result
}

unsafe fn log_open(name: *const i8, path: *const i8, flags: c_int, mode: u32) -> c_int {
    type Open = unsafe extern "C" fn(*const i8, c_int, ...) -> c_int;
    let real: Open = std::mem::transmute(dlsym(NEXT, name));
    let result = real(path, flags, mode);
    if result < 0 {
        let error = *__errno_location();
        let text = CStr::from_ptr(path).to_string_lossy();
        if text.starts_with("/dev/") || text.starts_with("/proc/driver/") {
            eprintln!("  no file {text}: error {error}");
        }
        *__errno_location() = error;
    }
    result
}

/// # Safety
/// As the C library's `open`, whose mode is there only if a file is made. It is passed on.
#[no_mangle]
pub unsafe extern "C" fn open(path: *const i8, flags: c_int, mode: u32) -> c_int {
    log_open(c"open".as_ptr(), path, flags, mode)
}

/// # Safety
/// As `open`.
#[no_mangle]
pub unsafe extern "C" fn open64(path: *const i8, flags: c_int, mode: u32) -> c_int {
    log_open(c"open64".as_ptr(), path, flags, mode)
}

/// # Safety
/// As the C library's `mmap`.
#[no_mangle]
pub unsafe extern "C" fn mmap(place: *mut c_void, size: usize, access: c_int, flags: c_int, file: c_int, offset: i64) -> *mut c_void {
    type Map = unsafe extern "C" fn(*mut c_void, usize, c_int, c_int, c_int, i64) -> *mut c_void;
    let real: Map = std::mem::transmute(dlsym(NEXT, c"mmap".as_ptr()));
    let result = real(place, size, access, flags, file, offset);
    if result as isize == -1 {
        let error = *__errno_location();
        eprintln!("  no mapping of {size:#x} bytes of file {file}: error {error}");
        *__errno_location() = error;
    }
    result
}

/// # Safety
/// As the C library's `dlopen`.
#[no_mangle]
pub unsafe extern "C" fn dlopen(name: *const i8, flags: c_int) -> *mut c_void {
    type Load = unsafe extern "C" fn(*const i8, c_int) -> *mut c_void;
    let real: Load = std::mem::transmute(dlsym(NEXT, c"dlopen".as_ptr()));
    let library = real(name, flags);
    if library.is_null() && !name.is_null() {
        eprintln!("  no library {}", CStr::from_ptr(name).to_string_lossy());
    }
    library
}
