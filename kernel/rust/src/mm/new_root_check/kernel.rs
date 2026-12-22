//! Boot-processor driver for the new page tables.

use super::*;
use crate::mm::allocator_mapping::{
    page_allocator_inactive_mapping_smoke, page_allocator_inactive_root_smoke, AllocatorRootSmokeContext,
    MappingSmokeContext,
};
use crate::mm::records::{PagingInfo, PagingSpaceContext};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::mem::zeroed;
use core::ptr::{addr_of, addr_of_mut};

const CONTEXT_VALID: u32 = 1;
/// `PAGING_SPACE_MAX_MAPPINGS` (include/paging.inc).
const MAX_MAPPINGS: u32 = 256;
/// Where the check maps its pages, 1 GiB from the start.
const CHECK_ADDRESS: u64 = 0x4000_0000;

extern "sysv64" {
    static paging_info_record: u8;
    static paging_uefi_resolver_context: u8;
    static paging_global_mutation_lock: u8;
    static memory_map_info_record: u8;
    static page_allocator_info_record: u8;
    static page_access_info_record: u8;
    static cache_policy_info_record: u8;
    static mmio_registry_info_record: u8;
    static paging_root_set_info_record: u8;
    static inactive_root_smoke_target_info: u8;
    static inactive_root_smoke_descriptor: u8;
    static inactive_root_smoke_space_info: u8;
    static inactive_root_smoke_space_context: u8;
    static inactive_root_smoke_mappings: u8;
    static page_allocator_root_smoke_context: u8;
    fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
    fn paging_validate_uefi_table_owner(table: u64, owner: u32, map: u64) -> u32;
    fn paging_space_init(info: u64, rows: u64, capacity: u32, context: u64) -> u32;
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

/// The records of the checks. They are aligned like the kernel's own.
#[repr(C, align(16))]
struct Aligned<T>(T);

struct Records {
    /// A second description of the page tables in use.
    target: Aligned<PagingInfo>,
    context: Aligned<PagingSpaceContext>,
    mapping: Aligned<PagingSpaceMapping>,
    info: Aligned<PagingSpaceInfo>,
    pages: Aligned<MappingSmokeContext>,
}

// SAFETY: the records hold only integers.
static mut RECORDS: Records = unsafe { zeroed() };

/// Ask to edit the page tables in use, which must be refused.
fn check_active_tables_are_refused(records: *mut Records) {
    let active = address!(paging_info_record);
    let owner_check = address!(paging_validate_uefi_table_owner);
    let memory_map = address!(memory_map_info_record);
    let resolver = address!(paging_resolve_uefi_identity);
    let resolver_context = address!(paging_uefi_resolver_context);
    let lock = address!(paging_global_mutation_lock);
    // SAFETY: only this function uses these records, and only this processor
    // runs. The request is refused before it changes any page table.
    let (status, info, mapping, active_root) = unsafe {
        let paging = (active as *const PagingInfo).read();
        addr_of_mut!((*records).target.0).write(paging);
        addr_of_mut!((*records).context.0).write(PagingSpaceContext {
            target_paging_info: addr_of!((*records).target) as u64,
            active_paging_info: active,
            table_resolver: resolver,
            resolver_cookie: resolver_context,
            table_owner_validator: owner_check,
            table_owner_cookie: memory_map,
            target_validator: owner_check,
            target_cookie: memory_map,
            serialization_lock: lock,
            flags: CONTEXT_VALID,
            reserved: 0,
        });
        addr_of_mut!((*records).mapping.0).write(UNTOUCHED);
        let status = paging_space_init(
            addr_of_mut!((*records).info) as u64,
            addr_of_mut!((*records).mapping) as u64,
            1,
            addr_of!((*records).context) as u64,
        );
        let info = addr_of!((*records).info.0).read();
        (status, info, addr_of!((*records).mapping.0).read(), paging.root_physical)
    };
    if was_refused(status, &info, &mapping, active_root) {
        print(c"Project Assembly: inactive address-space initialization rejected the active CR3 root without touching mapping storage\r\n");
    } else {
        print_value(c"Project Assembly: active-root rejection smoke failed; stage (hex): ", status.into());
    }
}

/// Create the new page tables, without any mapping yet.
fn create_tables() -> bool {
    let context = AllocatorRootSmokeContext {
        allocator_info: address!(page_allocator_info_record),
        page_access_info: address!(page_access_info_record),
        active_paging_info: address!(paging_info_record),
        resolver_cookie: address!(paging_uefi_resolver_context),
        cache_policy_info: address!(cache_policy_info_record),
        root_set: address!(paging_root_set_info_record),
        target_paging_info: address!(inactive_root_smoke_target_info),
        root_descriptor: address!(inactive_root_smoke_descriptor),
        space_info: address!(inactive_root_smoke_space_info),
        space_context: address!(inactive_root_smoke_space_context),
        mapping_storage: address!(inactive_root_smoke_mappings),
        mapping_capacity: MAX_MAPPINGS,
        flags: CONTEXT_VALID,
        reserved: 0,
    };
    let record = address!(page_allocator_root_smoke_context);
    // SAFETY: the context and every record in it are resident. Later steps
    // read the context again.
    let status = unsafe {
        (record as *mut AllocatorRootSmokeContext).write(context);
        page_allocator_inactive_root_smoke(record)
    };
    if status == 0 {
        print(c"Project Assembly: allocator-owned empty inactive root registered with an empty mapping ledger; not activation-ready\r\n");
    } else {
        print_value(c"Project Assembly: allocator-owned inactive-root bootstrap failed; stage (hex): ", status.into());
    }
    status == 0
}

/// Map a few pages in the new tables, check them, and unmap them again.
fn check_mapping(records: *mut Records) -> bool {
    let context = MappingSmokeContext {
        root_context: address!(page_allocator_root_smoke_context),
        mmio_registry: address!(mmio_registry_info_record),
        virtual_address: CHECK_ADDRESS,
        flags: CONTEXT_VALID,
        reserved: 0,
    };
    // SAFETY: only this function uses the context, and the new tables that
    // its records describe are not in use.
    let status = unsafe {
        addr_of_mut!((*records).pages.0).write(context);
        page_allocator_inactive_mapping_smoke(addr_of!((*records).pages) as u64)
    };
    if status != 0 {
        print_value(c"Project Assembly: inactive-root user mapping smoke failed; stage (hex): ", status.into());
        return false;
    }
    print(c"Project Assembly: inactive-root two-range mapping smoke completed with verified allocator ownership; not activation-ready\r\n");
    print(c"Project Assembly: four allocator-owned pages mapped as two disjoint 2-page inactive-root ledger ranges with a one-page hole; not activation-ready\r\n");
    print(c"Project Assembly: first disjoint mapping range fully unmapped while second survived; both ranges then removed; shared tables reclaimed; data pages and inactive root retained\r\n");
    print(c"Project Assembly: private inactive root verified user RX and RW+NX page permissions; root remains inactive\r\n");
    true
}

/// Create the kernel's new page tables and check them. Returns 0 if they
/// cannot be used.
///
/// # Safety
/// Only the boot processor runs, once per boot, with the page allocator and
/// the page-access registry ready.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_new_root_create() -> u32 {
    let records = addr_of_mut!(RECORDS);
    check_active_tables_are_refused(records);
    (create_tables() && check_mapping(records)).into()
}
