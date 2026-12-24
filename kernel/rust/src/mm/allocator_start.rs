//! Start the page allocator, reserve the other processors' memory from it, then
//! start the registry of pages that the kernel may access.

use crate::cpu::processors_reserve::{check_reservation, reserve};
use crate::mm::allocator_claim::{page_allocator_claim, page_allocator_runtime_smoke};
use crate::mm::allocator_init::page_allocator_init;
use crate::mm::page_access::page_access_init;
use crate::mm::paging_smp_lock::{paging_global_lock_release, paging_global_lock_try_acquire};
use crate::mm::records::PagingInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::ffi::CStr;
use core::ptr::addr_of;

/// Capacities of the resident arrays.
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;
const MAX_ACCESSES: u32 = 256;
const OWNER_DRIVER: u32 = 4;

use crate::storage::{
    memory_usable_info_record, page_access_info_record, page_access_ranges,
    page_allocator_free_ranges, page_allocator_info_record, page_allocator_owners,
    paging_info_record,
};

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn print_value(text: &'static CStr, value: u64) {
    print(text);
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

/// Start the page allocator and the access registry, and reserve memory for
/// the other processors. Returns 0 if pages cannot be handed out. Halts if
/// the other processors' memory cannot be reserved.
///
/// # Safety
/// Only the boot processor runs, once per boot, after the memory list and the
/// plan for the page tables are complete.
pub unsafe extern "sysv64" fn kernel_page_allocator_start() -> u32 {
    let usable = address!(memory_usable_info_record);
    let allocator = address!(page_allocator_info_record);
    let free = address!(page_allocator_free_ranges);
    let owners = address!(page_allocator_owners);
    // SAFETY: the records are resident, and the arrays have these capacities.
    if unsafe { page_allocator_init(usable, allocator, free, MAX_FREE_RANGES, owners, MAX_OWNERS) } == 0 {
        print(c"Project Rust: physical page allocator metadata unavailable\r\n");
        return 0;
    }
    print(c"Project Rust: physical page allocator metadata initialized\r\n");
    let (disk, bytes) = crate::bus::nvme::kernel::memory_in_use();
    // SAFETY: the allocator is ready, nobody has memory from it yet, and interrupts are off.
    let is_kept = bytes == 0 || unsafe {
        paging_global_lock_try_acquire() == 1 && {
            let claimed = page_allocator_claim(allocator, disk, bytes / 4096, OWNER_DRIVER);
            paging_global_lock_release();
            claimed == 1
        }
    };
    if !is_kept {
        print(c"Project Rust: the disk in memory cannot be kept\r\n");
        return 0;
    }

    let paging = address!(paging_info_record, *const PagingInfo);
    // SAFETY: the record is resident and complete.
    let address_bits = unsafe { addr_of!((*paging).virtual_address_bits).read() };
    // SAFETY: the allocator is ready. The check gives back all that it takes.
    let status = unsafe { page_allocator_runtime_smoke(allocator) };
    if status == 0 {
        print(c"Project Rust: physical page allocator allocate/release runtime smoke passed\r\n");
    } else {
        print_value(c"Project Rust: physical page allocator runtime smoke failed; stage (hex): ", status.into());
    }
    // SAFETY: forwarded caller contract. The access registry must start after
    // both, because it records how often the allocator has changed.
    unsafe {
        check_reservation(status == 0, address_bits);
        reserve(address_bits);
    }

    let access = address!(page_access_info_record);
    let ranges = address!(page_access_ranges);
    // SAFETY: the records are resident, and the array has this capacity.
    let ready = unsafe { page_access_init(access, ranges, MAX_ACCESSES, allocator, address_bits) } != 0;
    print(if ready {
        c"Project Rust: verified page-access registry initialized; no mappings yet\r\n"
    } else {
        c"Project Rust: verified page-access registry unavailable\r\n"
    });
    ready.into()
}
