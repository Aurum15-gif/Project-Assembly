//! Start the page allocator, reserve the other processors' memory from it, then
//! start the registry of pages that the kernel may access.

use crate::cpu::processors_reserve::{check_reservation, reserve};
use crate::mm::allocator_claim::page_allocator_runtime_smoke;
use crate::mm::allocator_init::page_allocator_init;
use crate::mm::page_access::page_access_init;
use crate::mm::records::PagingInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::addr_of;

/// Capacities of the resident arrays (include/page_allocator.inc and
/// include/page_access.inc).
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;
const MAX_ACCESSES: u32 = 256;

extern "sysv64" {
    static memory_usable_info_record: u8;
    static page_allocator_info_record: u8;
    static page_allocator_free_ranges: u8;
    static page_allocator_owners: u8;
    static page_access_info_record: u8;
    static page_access_ranges: u8;
    static paging_info_record: u8;
}

/// The address of a kernel symbol, without a load from the GOT.
macro_rules! address {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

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
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_page_allocator_start() -> u32 {
    let usable = address!(memory_usable_info_record);
    let allocator = address!(page_allocator_info_record);
    let free = address!(page_allocator_free_ranges);
    let owners = address!(page_allocator_owners);
    // SAFETY: the records are resident, and the arrays have these capacities.
    if unsafe { page_allocator_init(usable, allocator, free, MAX_FREE_RANGES, owners, MAX_OWNERS) } == 0 {
        print(c"Project Assembly: physical page allocator metadata unavailable\r\n");
        return 0;
    }
    print(c"Project Assembly: physical page allocator metadata initialized\r\n");

    let paging = address!(paging_info_record) as *const PagingInfo;
    // SAFETY: the record is resident and complete.
    let address_bits = unsafe { addr_of!((*paging).virtual_address_bits).read() };
    // SAFETY: the allocator is ready. The check gives back all that it takes.
    let status = unsafe { page_allocator_runtime_smoke(allocator) };
    if status == 0 {
        print(c"Project Assembly: physical page allocator allocate/release runtime smoke passed\r\n");
    } else {
        print_value(c"Project Assembly: physical page allocator runtime smoke failed; stage (hex): ", status.into());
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
        c"Project Assembly: verified page-access registry initialized; no mappings yet\r\n"
    } else {
        c"Project Assembly: verified page-access registry unavailable\r\n"
    });
    ready.into()
}
