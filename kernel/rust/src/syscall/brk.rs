//! Linux brk(2) within the running process's pre-mapped heap reserve.

use super::nr;

#[cfg(target_os = "none")]
extern "sysv64" {
    static mut kernel_user_heap_base: u64;
    static mut kernel_user_heap_limit: u64;
    fn kernel_user_initial_break() -> u64;
}

#[cfg(not(target_os = "none"))]
static mut kernel_user_heap_base: u64 = 0;
#[cfg(not(target_os = "none"))]
static mut kernel_user_heap_limit: u64 = 0;

#[allow(non_upper_case_globals)]
#[no_mangle]
static mut kernel_user_current_break: u64 = 0;

#[cfg(target_os = "none")]
macro_rules! brk_state_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains the kernel BSS address without
        // introducing a GOT relocation into the flat image.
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
fn heap_base_pointer() -> *mut u64 { brk_state_pointer!(kernel_user_heap_base) }
#[cfg(not(target_os = "none"))]
#[inline]
fn heap_base_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_heap_base) }

#[cfg(target_os = "none")]
#[inline]
fn heap_limit_pointer() -> *mut u64 { brk_state_pointer!(kernel_user_heap_limit) }
#[cfg(not(target_os = "none"))]
#[inline]
fn heap_limit_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_heap_limit) }

#[cfg(target_os = "none")]
#[inline]
fn current_break_pointer() -> *mut u64 { brk_state_pointer!(kernel_user_current_break) }
#[cfg(not(target_os = "none"))]
#[inline]
fn current_break_pointer() -> *mut u64 { core::ptr::addr_of_mut!(kernel_user_current_break) }

/// Force the first brk query to consult the new executable's load plan.
pub(super) fn reset() {
    // SAFETY: process replacement has exclusive access to the saved break.
    unsafe { core::ptr::write_volatile(current_break_pointer(), 0) };
}

fn brk_dispatch_with_state(
    current_state: u64,
    requested: u64,
    base: u64,
    limit: u64,
    initial_break: impl FnOnce() -> u64,
) -> u64 {
    let current = if current_state == 0 {
        initial_break()
    } else {
        current_state
    };
    // SAFETY: the caller supplies the published process heap bounds; the
    // helper checks the interval before zeroing newly exposed memory.
    unsafe { kernel_user_brk(current, requested, base, limit) }
}

/// Rust syscall entry for brk(2), including lazy initialization of the first break.
#[no_mangle]
pub extern "sysv64" fn kernel_user_brk_dispatch(requested: u64) -> u64 {
    // SAFETY: BSP startup publishes the heap bounds and initial ELF plan
    // before this process enters user mode.
    let (base, limit, current) = unsafe {
        (
            core::ptr::read_volatile(heap_base_pointer()),
            core::ptr::read_volatile(heap_limit_pointer()),
            core::ptr::read_volatile(current_break_pointer()),
        )
    };
    let initial_break = || {
        #[cfg(target_os = "none")]
        {
            // SAFETY: the initial process layout is validated before user entry.
            unsafe { kernel_user_initial_break() }
        }
        #[cfg(not(target_os = "none"))]
        {
            base
        }
    };
    let next = brk_dispatch_with_state(current, requested, base, limit, initial_break);
    // SAFETY: the syscall entry serializes updates to the current task's break.
    unsafe { core::ptr::write_volatile(current_break_pointer(), next) };
    next
}

/// Return the resulting break, leaving it unchanged on an invalid request.
/// Shrinking does not clear memory until a later growth exposes it again.
///
/// # Safety
/// The dispatcher must supply a writable, exclusively accessible mapped
/// reserve [base, limit) from the active process layout.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_brk(
    current: u64,
    requested: u64,
    base: u64,
    limit: u64,
) -> u64 {
    if requested < base || requested > limit || current < base || current > limit {
        return current;
    }
    if requested > current {
        let length = requested - current;
        // SAFETY: Both endpoints lie within the trusted heap bounds and
        // the upper endpoint is excluded from the write.
        unsafe { core::ptr::write_bytes(current as *mut u8, 0, length as usize) };
    }
    requested
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_query_lazily_initializes_the_break_only_once() {
        let base = 0x1000;
        let mut calls = 0;
        let first = brk_dispatch_with_state(0, 0, base, base + 0x100, || {
            calls += 1;
            base + 0x20
        });
        assert_eq!(first, base + 0x20);
        let second = brk_dispatch_with_state(first, 0, base, base + 0x100, || {
            calls += 1;
            base
        });
        assert_eq!(second, first);
        assert_eq!(calls, 1);
    }

    #[test]
    fn valid_growth_zeroes_newly_exposed_bytes_and_shrink_preserves_hidden_bytes() {
        let mut heap = [0xa5u8; 64];
        let base = heap.as_mut_ptr() as u64;
        let limit = base + heap.len() as u64;
        let mut current = base + 8;

        current = brk_dispatch_with_state(current, base + 24, base, limit, || base);
        assert_eq!(current, base + 24);
        assert!(heap[8..24].iter().all(|byte| *byte == 0));

        heap[8..24].fill(0x5a);
        current = brk_dispatch_with_state(current, base + 12, base, limit, || base);
        assert_eq!(current, base + 12);
        assert!(heap[8..24].iter().all(|byte| *byte == 0x5a));
    }

    #[test]
    fn invalid_growth_keeps_the_previous_break_and_does_not_write() {
        let mut heap = [0xa5u8; 32];
        let base = heap.as_mut_ptr() as u64;
        let limit = base + heap.len() as u64;
        let current = base + 8;
        let result = brk_dispatch_with_state(current, limit + 1, base, limit, || base);
        assert_eq!(result, current);
        assert!(heap.iter().all(|byte| *byte == 0xa5));
    }
}

