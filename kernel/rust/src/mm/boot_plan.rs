//! List the machine's memory and devices, and plan the kernel's page tables.
//!
//! Everything here only reads the hardware and firmware tables. No memory is
//! handed out and no page table is changed.

use core::ffi::CStr;

/// `MEMORY_MAP_FLAG_PARTIAL` (include/memory_info.inc).
const PARTIAL: u32 = 1 << 1;

/// The report on the memory list, and whether the kernel may use the list.
/// `flags` is `None` if the firmware's memory map is invalid.
fn memory_list(flags: Option<u32>) -> (&'static CStr, bool) {
    match flags {
        None => (c"Project Assembly: physical memory inventory unavailable\r\n", false),
        Some(flags) if flags & PARTIAL != 0 => {
            (c"Project Assembly: physical memory inventory partial or truncated\r\n", false)
        }
        Some(_) => (c"Project Assembly: physical memory inventory complete\r\n", true),
    }
}

#[cfg(target_os = "none")]
mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_memory_list_is_used() {
        assert!(memory_list(Some(1)).1);
        assert!(!memory_list(Some(1 | PARTIAL)).1);
        assert!(!memory_list(None).1);
        assert_ne!(memory_list(None).0, memory_list(Some(PARTIAL)).0);
    }
}
