//! Boot-processor driver for the device register mappings.

use super::*;
use crate::boot_map::BootMapInstallInfo;
use crate::cpu::apic::ApicInfo;
use crate::mm::allocator_mapping::{page_allocator_mapping_refresh_access, PageAccessInfo};
use crate::mm::direct_map_install::{PageAllocatorInfo, TableAllocCookie};
use crate::mm::records::{PagingCommitContext, PagingEditContext, PagingEditPlan, PagingSpaceInfo};
use crate::mm::space_ops::MapRequest;
use crate::pci_info::PciXhciInfo;
use crate::paging_flags::{
    PAGING_MAP_FLAG_NX, PAGING_MAP_FLAG_PCD, PAGING_MAP_FLAG_PWT, PAGING_MAP_FLAG_WRITE,
};
use crate::serial::hardware::arch_serial_write;
use core::arch::asm;
use core::ffi::CStr;
use core::mem::zeroed;
use core::ptr::addr_of;

const PAGE: u64 = 4096;
/// The controller registers, then the doorbells.
const NVME_PAGES: u64 = 2;
const XAPIC: u32 = 1;
/// "LAPI", "NVME" and "XHCI" as the page-table ledger spells them.
const OWNER_LAPIC: u32 = 0x4C41_5049;
const OWNER_NVME: u32 = 0x454D_564E;
const OWNER_XHCI: u32 = 0x4943_4858;
const OWNER_PAGE_TABLE: u32 = 2;
const CONTEXT_VALID: u32 = 1;
const LEDGER_FLAGS: u32 = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX;
const UNCACHED: u32 = PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;

/// Alias-guard operations.
const GUARD_BEGIN: u64 = 1;
const GUARD_END: u64 = 2;
const GUARD_REFRESH: u64 = 5;

/// What the caller does next.
const DONE: u32 = 0;
const BUILD_FAILED: u32 = 1;
const REGISTRY_FAILED: u32 = 2;

/// The transaction's records. The page-table code keeps no pointer to them
/// after a transaction ends.
#[repr(C, align(16))]
struct Records {
    edit: PagingEditContext,
    commit: PagingCommitContext,
    plan: PagingEditPlan,
    request: MapRequest,
}

// SAFETY: the records hold only integers.
static mut RECORDS: Records = unsafe { zeroed() };

extern "sysv64" {
    static apic_info_record: u8;
    static nvme_info_record: u64;
    static xhci_info_record: PciXhciInfo;
    static xhci_claim_status: u32;
    static mut xhci_mapping_status: u32;
    static xhci_mmio_handle: u8;
    static lapic_claim_status: u32;
    static lapic_mapping_policy_status: u32;
    static nvme_claim_status: u32;
    static mut lapic_mapping_status: u32;
    static mut nvme_mapping_status: u32;
    static lapic_mmio_handle: u8;
    static nvme_mmio_handle: u8;
    static mmio_registry_info_record: u8;
    static cache_policy_info_record: u8;
    static paging_info_record: u8;
    static paging_uefi_resolver_context: u8;
    static paging_alias_guard_context_record: u8;
    static paging_global_mutation_lock: u64;
    static address_space_mapping_owner_context_record: u8;
    static inactive_root_smoke_target_info: u8;
    static inactive_root_smoke_space_info: u8;
    static inactive_root_smoke_space_context: u8;
    static page_allocator_info_record: u8;
    static page_allocator_root_smoke_context: u8;
    static page_allocator_inactive_mapping_data_base: u64;
    static page_access_info_record: u8;
    static direct_map_alias_context: u8;
    static direct_map_table_cookie: u8;
    static direct_map_table_alloc_context: u8;
    static boot_map_install_info_record: u8;
    fn paging_resolve_uefi_identity();
    fn lapic_mapping_target_validate();
    fn nvme_mapping_target_validate();
    fn page_allocator_validate_table_owner_claim();
    fn page_allocator_mapping_resolve_writable_alias();
    fn paging_alias_guard_callback(operation: u64, base: u64, length: u64, cache: u64, context: u64) -> u32;
    fn paging_plan_map_4k(edit: u64, virtual_address: u64, physical: u64, flags: u32, plan: *mut PagingEditPlan) -> u32;
    fn paging_commit_map_4k_guarded(commit: u64, plan: u64, allocate: u64) -> u32;
    fn paging_space_register_verified(info: u64, context: u64, request: u64) -> u32;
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

/// Read one field of a kernel record.
macro_rules! field {
    ($symbol:path, $record:ty, $field:ident) => {{
        let record = address!($symbol) as *const $record;
        // SAFETY: the symbol names a resident record of this layout, and only
        // the boot processor runs.
        unsafe { addr_of!((*record).$field).read_volatile() }
    }};
}

macro_rules! word {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident word of this width.
        unsafe { word.read_volatile() }
    }};
}

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn publish(status: u64, mapped: bool) {
    // SAFETY: the callers pass a resident status word.
    unsafe { (status as *mut u32).write_volatile(mapped.into()) };
}

/// Rebuild the page-access registry, and check that it lists exactly the
/// allocator's current pages.
fn refresh_registry() -> bool {
    let root = address!(page_allocator_root_smoke_context);
    let alias = address!(direct_map_alias_context);
    let data = word!(page_allocator_inactive_mapping_data_base, u64);
    let tables = address!(direct_map_table_cookie);
    // SAFETY: the records are resident and complete, and nothing else changes
    // the allocator or the page tables now.
    let status = unsafe { page_allocator_mapping_refresh_access(root, alias, data, tables, 0, DATA_PAGES.into()) };
    status == 1
        && registry_rows(field!(direct_map_table_cookie, TableAllocCookie, table_count))
            == Some(field!(page_access_info_record, PageAccessInfo, mapping_count))
        && field!(page_allocator_info_record, PageAllocatorInfo, generation)
            == field!(page_access_info_record, PageAccessInfo, allocator_generation)
}

/// One register page, at the same virtual and physical address.
struct Page<'a> {
    address: u64,
    owner: u32,
    validator: u64,
    handle: u64,
    records: &'a mut Records,
    /// Set once a transaction has refreshed the page-access registry.
    refreshed: &'a mut bool,
}

impl Page<'_> {
    fn guard(&self, operation: u64) -> bool {
        let cache = address!(cache_policy_info_record);
        let context = address!(paging_alias_guard_context_record);
        // SAFETY: the guard context and the cache policy are resident, and
        // every operation names the same page.
        unsafe { paging_alias_guard_callback(operation, self.address, PAGE, cache, context) == 1 }
    }
}

impl Steps for Page<'_> {
    fn begin(&mut self) -> bool {
        self.records.edit = PagingEditContext {
            paging_info: address!(inactive_root_smoke_target_info),
            table_resolver: address!(paging_resolve_uefi_identity),
            resolver_cookie: address!(paging_uefi_resolver_context),
            target_validator: self.validator,
            target_cookie: address!(address_space_mapping_owner_context_record),
            target_owner_id: self.owner,
            flags: CONTEXT_VALID,
            reserved: 0,
        };
        self.records.commit = PagingCommitContext {
            edit_context: addr_of!(self.records.edit) as u64,
            active_paging_info: address!(paging_info_record),
            table_owner_validator: address!(page_allocator_validate_table_owner_claim),
            table_owner_cookie: address!(page_allocator_info_record),
            writable_alias_resolver: address!(page_allocator_mapping_resolve_writable_alias),
            writable_cookie: address!(direct_map_alias_context),
            serialization_lock: address!(paging_global_mutation_lock),
            flags: CONTEXT_VALID,
            table_owner_id: OWNER_PAGE_TABLE,
            reserved: 0,
            mmio_registry: address!(mmio_registry_info_record),
            mmio_handle: self.handle,
            cache_policy: address!(cache_policy_info_record),
            reserved2: 0,
        };
        self.guard(GUARD_BEGIN)
    }

    fn plan(&mut self) -> bool {
        let edit = addr_of!(self.records.edit) as u64;
        // SAFETY: the edit context is complete and the plan is writable.
        let status = unsafe {
            paging_plan_map_4k(edit, self.address, self.address, LEDGER_FLAGS | UNCACHED, &mut self.records.plan)
        };
        let plan = &self.records.plan;
        let room = Room {
            mappings: field!(inactive_root_smoke_space_info, PagingSpaceInfo, mapping_count),
            mapping_capacity: field!(inactive_root_smoke_space_info, PagingSpaceInfo, mapping_capacity),
            generation: field!(inactive_root_smoke_space_info, PagingSpaceInfo, generation),
            tables: field!(direct_map_table_cookie, TableAllocCookie, table_count),
            table_capacity: field!(direct_map_table_cookie, TableAllocCookie, table_capacity),
            registry_capacity: field!(page_access_info_record, PageAccessInfo, mapping_capacity),
        };
        status == 0 && missing_tables(plan.plan_flags, plan.missing_level).is_some_and(|tables| room.fits(tables))
    }

    fn commit(&mut self) -> bool {
        let commit = addr_of!(self.records.commit) as u64;
        let plan = addr_of!(self.records.plan) as u64;
        let allocate = address!(direct_map_table_alloc_context);
        // SAFETY: the guard holds the lock for exactly this page, and the
        // contexts and the allocation journal are complete.
        unsafe { paging_commit_map_4k_guarded(commit, plan, allocate) == 0 }
    }

    fn refresh_registry(&mut self) -> bool {
        // Claiming a missing table advanced the allocator's generation.
        let current = refresh_registry();
        *self.refreshed |= current;
        current
    }

    fn refresh_manifest(&mut self) -> bool {
        self.guard(GUARD_REFRESH)
    }

    fn record(&mut self) -> bool {
        // The ledger has no cache bits. The commit checked the MMIO handle
        // and the uncached policy.
        self.records.request = MapRequest {
            virtual_base: self.address,
            physical_base: self.address,
            page_count: 1,
            owner_id: self.owner,
            map_flags: LEDGER_FLAGS,
        };
        let request = addr_of!(self.records.request) as u64;
        let info = address!(inactive_root_smoke_space_info);
        let context = address!(inactive_root_smoke_space_context);
        // SAFETY: the guard still holds the lock, and the records are complete.
        unsafe { paging_space_register_verified(info, context, request) == 0 }
    }

    fn end(&mut self) -> bool {
        self.guard(GUARD_END)
    }
}

/// Whether the page is mapped. Halts if the records can no longer be trusted.
fn map(page: &mut Page) -> bool {
    match map_page(page) {
        Outcome::Mapped => true,
        Outcome::Unavailable => false,
        Outcome::Fatal => {
            print(c"Project Assembly: fatal BSP xAPIC mapping/manifest/guard failure; halting with mutation lock retained\r\n");
            loop {
                // SAFETY: stops this processor for good.
                unsafe { asm!("cli", "hlt") };
            }
        }
    }
}

/// Map the claimed device registers, then make sure the page-access registry
/// is current. Returns zero, or which failure the caller must report.
///
/// # Safety
/// Only the boot processor runs, with interrupts off, once per boot, after
/// the new page tables were built with status `build`.
pub unsafe fn kernel_device_registers_map(build: u32) -> u32 {
    let mut refreshed = false;
    let records = address!(RECORDS) as *mut Records;
    // SAFETY: this once-only function is the record's only user.
    let records = unsafe { &mut *records };
    if build == 0
        && word!(lapic_claim_status, u32) == 1
        && word!(lapic_mapping_policy_status, u32) == 1
        && field!(apic_info_record, ApicInfo, mode) == XAPIC
    {
        let mapped = map(&mut Page {
            address: field!(apic_info_record, ApicInfo, base),
            owner: OWNER_LAPIC,
            validator: address!(lapic_mapping_target_validate),
            handle: address!(lapic_mmio_handle),
            records: &mut *records,
            refreshed: &mut refreshed,
        });
        publish(address!(lapic_mapping_status), mapped);
        print(if mapped {
            c"Project Assembly: BSP xAPIC page mapped RW/NX/UC in inactive kernel root, manifest refreshed, lifecycle ledger registered\r\n"
        } else {
            c"Project Assembly: BSP xAPIC mapping unavailable; startup continues without LAPIC register access or timer delivery\r\n"
        });
    }
    if build == 0 && word!(nvme_claim_status, u32) == 1 {
        let base = word!(nvme_info_record, u64);
        let mapped = (0..NVME_PAGES).all(|index| {
            map(&mut Page {
                address: base.wrapping_add(index * PAGE),
                owner: OWNER_NVME,
                validator: address!(nvme_mapping_target_validate),
                handle: address!(nvme_mmio_handle),
                records: &mut *records,
                refreshed: &mut refreshed,
            })
        });
        publish(address!(nvme_mapping_status), mapped);
        print(if mapped {
            c"Project Assembly: NVMe BAR0 register and doorbell pages mapped UC in the private kernel root\r\n"
        } else {
            c"Project Assembly: NVMe BAR0 register page mapping unavailable\r\n"
        });
    }

    if build == 0 && word!(xhci_claim_status, u32) == 1 {
        // SAFETY: the record is resident and complete.
        let info = unsafe { (address!(xhci_info_record) as *const PciXhciInfo).read() };
        let mapped = (0..info.bytes / PAGE).all(|index| {
            map(&mut Page {
                address: info.base.wrapping_add(index * PAGE),
                owner: OWNER_XHCI,
                validator: address!(nvme_mapping_target_validate),
                handle: address!(xhci_mmio_handle),
                records: &mut *records,
                refreshed: &mut refreshed,
            })
        });
        publish(address!(xhci_mapping_status), mapped);
        if !mapped {
            print(c"Project Assembly: USB controller register mapping unavailable\r\n");
        }
    }

    // Without a mapping the registry is still stale, because building the
    // page tables advanced the allocator's generation even if it failed.
    if !refreshed && !refresh_registry() {
        REGISTRY_FAILED
    } else if build != 0 {
        BUILD_FAILED
    } else if field!(page_allocator_info_record, PageAllocatorInfo, generation)
        < field!(boot_map_install_info_record, BootMapInstallInfo, allocator_generation)
    {
        REGISTRY_FAILED
    } else {
        DONE
    }
}
