//! Linux brk(2). A program starts with a mapped heap reserve; beyond it, pages
//! are mapped as the break grows and unmapped as it shrinks.

use core::ptr;
#[cfg(any(test, target_os = "none"))]
use crate::mm::user_memory::{Access, AddressSpace, Memory, PAGE, USER_END};

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_current_break: u64 = 0;

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_heap_base: u64;
    static mut kernel_user_heap_limit: u64;
}

#[cfg(all(not(test), target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA materializes a flat-image symbol without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *const u64
    }};
}

#[cfg(all(not(test), target_os = "none"))]
#[inline]
fn heap_base_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_user_heap_base)
}

#[cfg(all(not(test), target_os = "none"))]
#[inline]
fn heap_limit_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_user_heap_limit)
}

#[cfg(all(not(test), not(target_os = "none")))]
#[inline]
fn heap_base_pointer() -> *const u64 {
    ptr::addr_of!(kernel_user_heap_base)
}

#[cfg(all(not(test), not(target_os = "none")))]
#[inline]
fn heap_limit_pointer() -> *const u64 {
    ptr::addr_of!(kernel_user_heap_limit)
}

#[cfg(all(not(test), target_os = "none"))]
#[inline]
fn current_break_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_user_current_break) as *mut u64
}

#[cfg(all(not(test), not(target_os = "none")))]
#[inline]
fn current_break_pointer() -> *mut u64 {
    ptr::addr_of_mut!(kernel_user_current_break)
}

#[cfg(test)]
#[inline]
fn current_break_pointer() -> *mut u64 {
    ptr::addr_of_mut!(kernel_user_current_break)
}

/// Move the break and return the old heap bytes that the caller must clear, or
/// `None` if the break has to stay. The mapped heap always ends at the last
/// page of the break or at the end of the reserve, whichever is higher.
#[cfg(any(test, target_os = "none"))]
fn resize<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, current: u64, requested: u64, base: u64, reserve: u64,
) -> Option<core::ops::Range<u64>> {
    if !(base..=USER_END).contains(&current) || !(base..=USER_END).contains(&requested) {
        return None;
    }
    let mapped_end = |end: u64| reserve.max((end + PAGE - 1) & !(PAGE - 1));
    let (before, after) = (mapped_end(current), mapped_end(requested));
    let clear = current..requested.min(before).max(current);
    // The process may have unmapped part of its heap or made it read-only.
    if !space.accessible(clear.start, clear.end - clear.start, true) {
        return None;
    }
    if after > before {
        const DATA: Access = Access { read: true, write: true, execute: false };
        if !space.is_free(before, after) || space.map_zero(before, after, DATA).is_err() {
            return None;
        }
    } else {
        space.unmap(after, before);
    }
    Some(clear)
}

/// Return the resulting break, leaving it unchanged on an invalid request.
/// Shrinking does not clear memory until a later growth exposes it again.
///
/// # Safety
/// The caller must supply a writable, exclusively accessible mapped reserve
/// [base, limit) from the active process layout.
#[cfg(not(target_os = "none"))]
unsafe fn update_break(current: u64, requested: u64, base: u64, limit: u64) -> u64 {
    if requested < base || requested > limit || current < base || current > limit {
        return current;
    }
    if requested > current {
        let length = requested - current;
        // SAFETY: Both endpoints lie within the trusted heap bounds and
        // the upper endpoint is excluded from the write.
        unsafe { ptr::write_bytes(current as *mut u8, 0, length as usize) };
    }
    requested
}


/// Preserve the former four-argument leaf-helper ABI for native regression
/// tests. Kernel syscall dispatch uses `kernel_user_brk_syscall` instead.
///
/// # Safety
/// The caller must supply a writable, exclusively accessible mapped reserve
/// [base, limit), and a current break within that reserve.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_brk(
    current: u64,
    requested: u64,
    base: u64,
    limit: u64,
) -> u64 {
    // SAFETY: the host test caller supplies the documented mapped interval.
    unsafe { update_break(current, requested, base, limit) }
}

/// Linux brk(2), including lazy initialization from the validated ELF plan.
///
/// The current break is kept in per-process Rust state, reset before the next
/// executable starts, and returned unchanged for requests that cannot be met.
#[cfg(not(test))]
pub extern "sysv64" fn kernel_user_brk_syscall(requested: u64) -> i64 {
    let current_pointer = current_break_pointer();
    // SAFETY: syscall entry serializes access to the current process state.
    let mut current = unsafe { ptr::read_volatile(current_pointer) };
    if current == 0 {
        current = super::plan_query::kernel_user_initial_break();
    }
    // SAFETY: the heap reserve is published by the process loader before CPL3 entry.
    let (base, limit) = unsafe {
        (
            ptr::read_volatile(heap_base_pointer()),
            ptr::read_volatile(heap_limit_pointer()),
        )
    };
    #[cfg(target_os = "none")]
    let result = match crate::mm::user_memory::kernel::with_current(|space| {
        resize(space, current, requested, base, limit)
    }) {
        Some(clear) => {
            // SAFETY: `resize` found this range writable by the process.
            unsafe {
                ptr::write_bytes(clear.start as *mut u8, 0, (clear.end - clear.start) as usize);
            }
            requested
        }
        None => current,
    };
    #[cfg(not(target_os = "none"))]
    // SAFETY: bounds and exclusivity are established by the active process layout.
    let result = unsafe { update_break(current, requested, base, limit) };
    // SAFETY: syscall entry owns this single-process state word.
    unsafe { ptr::write_volatile(current_pointer, result) };
    result as i64
}

/// Where the kernel has the start of the running process's heap.
#[cfg(target_os = "none")]
pub(super) fn heap_base_address() -> u64 {
    heap_base_pointer() as u64
}

/// Start a new program's empty heap.
#[cfg(target_os = "none")]
pub(super) fn start_program(base: u64) {
    // SAFETY: the running system call owns its process's state.
    unsafe { ptr::write_volatile(current_break_pointer(), base) };
}

/// Forget the prior process's heap break before another executable is entered.
pub(crate) fn reset() {
    // SAFETY: process reset runs with exclusive ownership of syscall state.
    unsafe { ptr::write_volatile(current_break_pointer(), 0) };
}

/// Host-only adapter that exercises the production syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_brk_host(requested: u64) -> i64 {
    let mut frame = super::IrqFrame::default();
    frame.rax = super::nr::BRK;
    frame.rdi = requested;
    if super::dispatch::kernel_user_dispatch(&mut frame) == 1 {
        frame.rax as i64
    } else {
        -38 // ENOSYS: the dispatcher did not complete this syscall.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::user_memory::tests::{pool, space, RW};

    const BASE: u64 = 0x50_0000;
    const RESERVE: u64 = BASE + 2 * PAGE;

    #[test]
    fn the_heap_grows_past_its_reserve_and_gives_pages_back() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(BASE, RESERVE, RW).unwrap();
        assert!(space.accessible(BASE, RESERVE - BASE, true));
        let free = space.pool.free_count();
        // Inside the reserve nothing is mapped.
        assert_eq!(resize(&mut space, BASE, BASE + 9, BASE, RESERVE), Some(BASE..BASE + 9));
        assert_eq!(space.pool.free_count(), free);
        // New pages are zero already, so only the old ones need clearing.
        let top = RESERVE + 2 * PAGE + 1;
        assert_eq!(resize(&mut space, BASE + 9, top, BASE, RESERVE), Some(BASE + 9..RESERVE));
        assert!(space.accessible(BASE, 5 * PAGE, true) && !space.accessible(BASE, 5 * PAGE + 1, true));
        // The rest of the last page may hold old data.
        assert_eq!(resize(&mut space, top, top + 5, BASE, RESERVE), Some(top..top + 5));
        let lower = RESERVE + 1;
        assert_eq!(resize(&mut space, top + 5, lower, BASE, RESERVE), Some(top + 5..top + 5));
        assert!(space.accessible(BASE, 3 * PAGE, true) && !space.accessible(BASE, 3 * PAGE + 1, true));
        assert!(resize(&mut space, lower, BASE, BASE, RESERVE).is_some());
        assert!(space.accessible(BASE, 2 * PAGE, true));
        assert_eq!(space.pool.free_count(), free);
    }

    #[test]
    fn the_heap_stops_at_other_mappings_and_the_end_of_memory() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(BASE, RESERVE, RW).unwrap();
        space.map_zero(RESERVE + PAGE, RESERVE + 2 * PAGE, RW).unwrap();
        for requested in [BASE - 1, RESERVE + PAGE + 1, USER_END, USER_END + 1, u64::MAX] {
            assert_eq!(resize(&mut space, BASE, requested, BASE, RESERVE), None, "{requested:#x}");
        }
        assert!(space.is_free(RESERVE, RESERVE + PAGE));
        assert!(resize(&mut space, BASE, RESERVE + PAGE, BASE, RESERVE).is_some());
        // More than the pool holds.
        space.unmap(RESERVE + PAGE, RESERVE + 2 * PAGE);
        assert_eq!(resize(&mut space, RESERVE + PAGE, BASE + 200 * PAGE, BASE, RESERVE), None);
        // A heap page the process has unmapped is not touched.
        space.unmap(BASE, BASE + PAGE);
        assert_eq!(resize(&mut space, BASE, BASE + 1, BASE, RESERVE), None);
    }

    #[test]
    fn growth_zeroes_only_the_newly_exposed_bytes() {
        let mut bytes = *b"abcdefghijklmnop";
        let base = bytes.as_mut_ptr() as u64;
        // SAFETY: the array is writable and the requested interval is inside it.
        let result = unsafe { update_break(base + 4, base + 9, base, base + 16) };
        assert_eq!(result, base + 9);
        assert_eq!(&bytes, b"abcd\0\0\0\0\0jklmnop");
    }

    #[test]
    fn shrinking_preserves_bytes_until_a_later_growth_reexposes_them() {
        let mut bytes = *b"abcdefghijklmnop";
        let base = bytes.as_mut_ptr() as u64;
        // SAFETY: both transitions stay inside this writable array.
        let grown = unsafe { update_break(base + 4, base + 9, base, base + 16) };
        let shrunk = unsafe { update_break(grown, base + 2, base, base + 16) };
        assert_eq!(shrunk, base + 2);
        assert_eq!(&bytes, b"abcd\0\0\0\0\0jklmnop");
        let regrown = unsafe { update_break(shrunk, base + 7, base, base + 16) };
        assert_eq!(regrown, base + 7);
        assert_eq!(&bytes, b"ab\0\0\0\0\0\0\0jklmnop");
    }

    #[test]
    fn invalid_requests_and_invalid_current_breaks_leave_the_break_unchanged() {
        let mut bytes = *b"abcdefgh";
        let base = bytes.as_mut_ptr() as u64;
        let current = base + 4;
        // SAFETY: all rejected calls leave the bytes untouched.
        assert_eq!(unsafe { update_break(current, base - 1, base, base + 8) }, current);
        assert_eq!(unsafe { update_break(current, base + 9, base, base + 8) }, current);
        assert_eq!(unsafe { update_break(base - 1, base + 5, base, base + 8) }, base - 1);
        assert_eq!(unsafe { update_break(base + 9, base + 5, base, base + 8) }, base + 9);
        assert_eq!(&bytes, b"abcdefgh");
    }
}
