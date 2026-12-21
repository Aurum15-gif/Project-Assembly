//! Anonymous private mappings in the current process's pre-mapped RW+NX arena.
//! Hints and the file descriptor are ignored. The arena does not yet enforce
//! read-only or PROT_NONE permissions, or reclaim pages at munmap time.

use super::plan::{page_round_up, PAGE_MASK};
use super::{nr, IrqFrame};

const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE: u64 = 0x02;
const MAP_ANONYMOUS: u64 = 0x20;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

#[cfg(target_os = "none")]
extern "sysv64" {
    static mut kernel_user_mmap_base: u64;
    static mut kernel_user_mmap_limit: u64;
    static mut kernel_user_mmap_next: u64;
}

#[cfg(not(target_os = "none"))]
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_mmap_base: u64 = 0;
#[cfg(not(target_os = "none"))]
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_mmap_limit: u64 = 0;
#[cfg(not(target_os = "none"))]
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_mmap_next: u64 = 0;

#[cfg(target_os = "none")]
macro_rules! mmap_state_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms the address of the BSS state without
        // introducing a GOT relocation into the flat kernel image.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut u64
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn mmap_base_pointer() -> *mut u64 { mmap_state_pointer!(kernel_user_mmap_base) }
#[cfg(not(target_os = "none"))]
#[inline]
fn mmap_base_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_mmap_base) }

#[cfg(target_os = "none")]
#[inline]
fn mmap_limit_pointer() -> *mut u64 { mmap_state_pointer!(kernel_user_mmap_limit) }
#[cfg(not(target_os = "none"))]
#[inline]
fn mmap_limit_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_mmap_limit) }

#[cfg(target_os = "none")]
#[inline]
fn mmap_next_pointer() -> *mut u64 { mmap_state_pointer!(kernel_user_mmap_next) }
#[cfg(not(target_os = "none"))]
#[inline]
fn mmap_next_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_mmap_next) }

fn mapping_dispatch_with_state(
    frame: &IrqFrame,
    base: u64,
    limit: u64,
    next: &mut u64,
) -> i64 {
    match frame.rax {
        nr::MMAP => {
            // SAFETY: the active process owns this mapped writable arena;
            // the allocator validates bounds before zeroing the selected range.
            unsafe { kernel_user_mmap(frame, base, limit, next) }
        }
        nr::MUNMAP => kernel_user_munmap(frame.rdi, frame.rsi, base, limit),
        _ => EINVAL,
    }
}

/// Rust entry for mmap/munmap using the current process's published mapping arena.
#[no_mangle]
pub extern "sysv64" fn kernel_user_mapping_dispatch(frame: &IrqFrame) -> i64 {
    // SAFETY: the BSP publishes these kernel-owned bounds before user mode.
    let (base, limit) = unsafe {
        (
            core::ptr::read_volatile(mmap_base_pointer()),
            core::ptr::read_volatile(mmap_limit_pointer()),
        )
    };
    // SAFETY: the syscall path is serialized and this cursor belongs to the
    // single current process.
    let next = unsafe { &mut *mmap_next_pointer() };
    mapping_dispatch_with_state(frame, base, limit, next)
}

/// Allocate a whole number of zeroed pages. Publish the cursor only on success.
///
/// # Safety
/// The caller owns the mapped, writable user arena [base, limit) for the
/// duration of the call. The register frame and cursor are separate kernel
/// objects outside that arena.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_mmap(
    frame: &IrqFrame,
    base: u64,
    limit: u64,
    next: &mut u64,
) -> i64 {
    let length = frame.rsi;
    let protection = frame.rdx;
    let flags = frame.r10;
    let offset = frame.r9;
    if length == 0
        || protection & !PROT_READ_WRITE != 0
        || flags != (MAP_PRIVATE | MAP_ANONYMOUS)
        || offset != 0
    {
        return EINVAL;
    }

    let start = if *next == 0 { base } else { *next };
    let Some(size) = page_round_up(length) else {
        return ENOMEM;
    };
    let Some(end) = start.checked_add(size) else {
        return ENOMEM;
    };
    if start < base || start & PAGE_MASK != 0 || end > limit {
        return ENOMEM;
    }

    // SAFETY: the checked interval is contained in the caller's user arena.
    unsafe { core::ptr::write_bytes(start as *mut u8, 0, size as usize) };
    *next = end;
    start as i64
}

/// As in the existing bump allocator, unmapping validates the range only.
#[no_mangle]
pub extern "sysv64" fn kernel_user_munmap(
    address: u64,
    length: u64,
    base: u64,
    limit: u64,
) -> i64 {
    if address & PAGE_MASK != 0 || address < base || length == 0 {
        return EINVAL;
    }
    match address.checked_add(length) {
        Some(end) if end <= limit => 0,
        _ => EINVAL,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Arena([u8; 8192]);

    #[test]
    fn mmap_dispatch_zeroes_rounded_pages_and_advances_cursor() {
        let mut arena = Arena([0xa5; 8192]);
        let base = arena.0.as_mut_ptr() as u64;
        let limit = base + arena.0.len() as u64;
        let mut next = 0;
        let mut frame = IrqFrame::default();
        frame.rax = nr::MMAP;
        frame.rsi = 1;
        frame.rdx = PROT_READ_WRITE;
        frame.r10 = MAP_PRIVATE | MAP_ANONYMOUS;

        assert_eq!(mapping_dispatch_with_state(&frame, base, limit, &mut next), base as i64);
        assert_eq!(next, base + 4096);
        assert!(arena.0[..4096].iter().all(|byte| *byte == 0));
        assert!(arena.0[4096..].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn munmap_dispatch_checks_page_alignment_and_arena_bounds() {
        let base = 0x1000_0000;
        let limit = base + 0x4000;
        let mut next = 0;
        let mut frame = IrqFrame::default();
        frame.rax = nr::MUNMAP;
        frame.rdi = base;
        frame.rsi = 0x1000;
        assert_eq!(mapping_dispatch_with_state(&frame, base, limit, &mut next), 0);

        frame.rdi = base + 1;
        assert_eq!(mapping_dispatch_with_state(&frame, base, limit, &mut next), EINVAL);
        frame.rdi = limit;
        assert_eq!(mapping_dispatch_with_state(&frame, base, limit, &mut next), EINVAL);
    }
}

