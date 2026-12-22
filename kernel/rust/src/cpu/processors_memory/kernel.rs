//! Boot-processor driver that maps the other processors' memory.

use super::*;
use crate::cpu::ap_records::{Request, ResourceRecord};
use crate::cpu::ap_resources_initialize::ap_trampoline_resources_initialize;
use crate::cpu::apic::ApicInfo;
use crate::mm::allocator_mapping::{page_allocator_mapping_refresh_access, PageAccessInfo};
use crate::mm::direct_map_estimate::OWNER_RAM;
use crate::mm::direct_map_install::PageAllocatorInfo;
use crate::mm::guard_registry::{paging_guard_check_range, ERROR_GUARD_RESERVED};
use crate::mm::records::{
    PagingEditContext, PagingInfo, PagingResult, PagingRootSetInfo, PagingSpaceContext, PagingSpaceInfo,
    PagingSpaceMapping, PagingSpaceUnmapContext, PAGING_SPACE_UNMAP_CONTEXT_VALID,
};
use crate::mm::walk::{paging_walk_virtual, ERROR_NOT_PRESENT};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::asm;
use core::ffi::CStr;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// `AP_TRAMPOLINE_RESOURCE_*` (include/ap_trampoline.inc).
const STATE_READY: u32 = 2;
const STATUS_INVALID: u32 = 1;
const STATUS_LOCK: u32 = 3;
const STATUS_GENERATION: u32 = 7;
const CONTEXT_VALID: u32 = 1;
/// The data pages that the allocator check kept.
const DATA_PAGES: u64 = 4;
const BOOT_STACK_BYTES: u64 = 16384;

/// `AP_TRAMPOLINE_MAP_TRANSACTION`.
#[allow(dead_code)]
#[repr(C)]
struct Transaction {
    state: u32,
    flags: u32,
    last_error: u32,
    rollback_error: u32,
    resource_record: u64,
    space_info: u64,
    space_context: u64,
    stack_virtual_base: u64,
    cpu_local_virtual_base: u64,
    stack_page_count: u64,
    cpu_local_page_count: u64,
    stack_mapped_count: u64,
    cpu_local_mapped_count: u64,
    stack_ledgered_count: u64,
    cpu_local_ledgered_count: u64,
    pending_virtual_address: u64,
    pending_physical_address: u64,
    generation: u64,
    pending_kind: u32,
    reserved: u32,
}

/// `AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT`.
#[allow(dead_code)]
#[repr(C)]
struct Adapter {
    map_page: u64,
    verify_page: u64,
    cookie: u64,
    unmap_context: u64,
    flags: u32,
    reserved: u32,
}

/// `AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT`.
#[allow(dead_code)]
#[repr(C)]
struct InitContext {
    active_paging_info: u64,
    cpu_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    cache_policy_info: u64,
    page_access_info: u64,
    stack_alias: u64,
    cpu_local_alias: u64,
    flags: u32,
    reserved: u32,
    bsp_stack_base: u64,
    bsp_stack_bytes: u64,
}

const _: () = {
    assert!(size_of::<Transaction>() == 136);
    assert!(size_of::<Adapter>() == 40);
    assert!(size_of::<InitContext>() == 88);
    // The mapping code rejects records that are not aligned like this.
    assert!(offset_of!(Work, transaction) % 16 == 0);
    assert!(offset_of!(Work, init) % 16 == 0);
};

/// The records that the mapping code works on.
#[repr(C, align(16))]
struct Work {
    active: PagingInfo,
    transaction: Transaction,
    adapter: Adapter,
    init: InitContext,
    unmap: PagingSpaceUnmapContext,
}

// SAFETY: the records hold only integers.
static mut WORK: Work = unsafe { zeroed() };

extern "sysv64" {
    static apic_info_record: u8;
    static cpu_info_record: u8;
    static cache_policy_info_record: u8;
    static page_allocator_info_record: u8;
    static page_allocator_root_smoke_context: u8;
    static page_allocator_inactive_mapping_data_base: u64;
    static page_access_info_record: u8;
    static paging_root_set_info_record: u8;
    static paging_uefi_resolver_context: u8;
    static paging_global_mutation_lock: AtomicU64;
    static inactive_root_smoke_target_info: u8;
    static inactive_root_smoke_space_info: u8;
    static mut inactive_root_smoke_space_context: u8;
    static direct_map_alias_context: u8;
    static direct_map_table_cookie: u8;
    static direct_map_info_record: u8;
    static mut direct_map_edit_context: u8;
    static kernel_stack_bottom: u8;
    static kernel_stack_top: u8;
    static mut apic_init_target_id: u32;
    static ap_startup_resource_slot_count: u32;
    static mut ap_startup_resource_records: u8;
    static mut ap_startup_resource_requests: u8;
    static mut ap_startup_resource_record: u8;
    static mut ap_startup_resource_request: u8;
    static ap_trampoline_resources_init_debug_stage: u32;
    static ap_trampoline_resources_init_debug_effective_flags: u32;
    static ap_trampoline_resources_init_debug_page_size: u64;
    static ap_trampoline_resources_init_debug_leaf_entry: u64;
    static ap_trampoline_resources_init_debug_owner_check: u32;
    static ap_trampoline_resources_init_debug_zero_expected: u32;
    static ap_trampoline_resources_init_debug_zero_actual: u32;
    static ap_trampoline_resources_init_debug_zero_index: u32;
    static ap_trampoline_resources_init_debug_row_index: u32;
    static ap_trampoline_resources_init_debug_row_virtual: u64;
    static ap_trampoline_resources_init_debug_row_physical: u64;
    static ap_trampoline_resources_init_debug_row_pages: u64;
    static ap_trampoline_resources_init_debug_row_owner: u32;
    static ap_trampoline_resources_init_debug_row_flags: u32;
    static ap_trampoline_resources_init_debug_row_address: u64;
    static ap_trampoline_resources_init_debug_ranges_pointer: u64;
    fn ap_startup_map_page();
    fn ap_startup_verify_page();
    fn paging_resolve_uefi_identity();
    fn direct_map_install_target_validate();
    fn page_allocator_validate_table_owner();
    fn page_allocator_mapping_resolve_writable_alias();
    fn page_allocator_mapping_table_release();
    fn ap_trampoline_resources_map(
        transaction: u64, record: u64, request: u64, space_info: u64, space_context: u64, adapter: u64,
    ) -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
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
    ($record:expr, $field:ident) => {{
        let record = $record;
        // SAFETY: the caller passes a resident record of this layout, and
        // only the boot processor runs.
        unsafe { addr_of!((*record).$field).read_volatile() }
    }};
}

/// Change one field of a kernel record.
macro_rules! set {
    ($record:expr, $field:ident, $value:expr) => {{
        let (record, value) = ($record, $value);
        // SAFETY: as for `field`, and nothing borrows the record.
        unsafe { addr_of_mut!((*record).$field).write_volatile(value) }
    }};
}

/// Read a kernel word, widened for printing.
macro_rules! word {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident word of this width. It need
        // not be aligned.
        u64::from(unsafe { word.read_unaligned() })
    }};
}

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn print_values(text: &'static CStr, values: &[u64]) {
    print(text);
    for value in values {
        // SAFETY: the serial port is ready.
        unsafe { arch_serial_write_hex64(*value) };
    }
}

fn load<T: Copy>(address: u64) -> T {
    // SAFETY: the callers pass a resident, aligned record of this type.
    unsafe { (address as *const T).read_volatile() }
}

fn store<T: Copy>(address: u64, value: T) {
    // SAFETY: as for `load`, and nothing borrows the record.
    unsafe { (address as *mut T).write_volatile(value) };
}

/// The address of one element of a kernel array.
fn element<T>(base: u64, index: u32) -> u64 {
    (base as *const T).wrapping_add(index as usize) as u64
}

fn work() -> *mut Work {
    address!(WORK) as *mut Work
}

fn space() -> *mut PagingSpaceContext {
    address!(inactive_root_smoke_space_context) as *mut PagingSpaceContext
}

/// Look for any present use of a page: the page tables, the guard pages and
/// the list of mappings.
fn inspect(page: u64) -> Use {
    let target = address!(inactive_root_smoke_target_info) as *mut PagingInfo;
    let resolver = address!(paging_resolve_uefi_identity);
    let cookie = address!(paging_uefi_resolver_context);
    let mut result = PagingResult::default();
    // SAFETY: the target tables are resident and only this processor runs.
    match unsafe { paging_walk_virtual(target, page, resolver, cookie, &mut result) } {
        0 => return Use::Taken,
        ERROR_NOT_PRESENT => {}
        _ => return Use::Unknown,
    }
    match paging_guard_check_range(field!(target, root_physical), page, PAGE) {
        0 => {}
        ERROR_GUARD_RESERVED => return Use::Taken,
        _ => return Use::Unknown,
    }
    let info = address!(inactive_root_smoke_space_info) as *const PagingSpaceInfo;
    let rows = field!(info, mappings_pointer);
    let ranges = (0..field!(info, mapping_count)).map(|index| {
        let row: PagingSpaceMapping = load(element::<PagingSpaceMapping>(rows, index));
        (row.virtual_base, row.page_count)
    });
    ranges_use(ranges, page)
}

/// Complete one processor's request with its place in the new page tables.
fn place(slot: u32, resource: &ResourceRecord, request: &mut Request) -> Option<()> {
    if resource.state != STATE_READY || resource.allocator_info != address!(page_allocator_info_record) {
        return None;
    }
    let target = address!(inactive_root_smoke_target_info) as *const PagingInfo;
    request.stack_top = stack_top(slot)?;
    request.root_physical = field!(target, root_physical);
    request.root_generation = field!(address!(paging_root_set_info_record) as *const PagingRootSetInfo, generation);
    request.virtual_address_bits = field!(target, virtual_address_bits);
    // So far the record's address supplied only its offset in the page.
    request.cpu_local = choose_local_page(inspect)?.checked_add(request.cpu_local % PAGE)?;
    request.apic_info = address!(apic_info_record);
    Some(())
}

/// Map one processor's pages. On failure, returns the status to report.
fn map(slot: u32) -> Result<(), u32> {
    let record = address!(ap_startup_resource_record);
    let shared = address!(ap_startup_resource_request);
    let resource: ResourceRecord = load(record);
    let mut request: Request = load(shared);
    let placed = place(slot, &resource, &mut request);
    store(shared, request);
    placed.ok_or(STATUS_INVALID)?;

    // Each processor is an independent transaction.
    let work = work();
    let unmap = PagingSpaceUnmapContext {
        space_context: space() as u64,
        writable_alias_resolver: address!(page_allocator_mapping_resolve_writable_alias),
        writable_cookie: address!(direct_map_alias_context),
        release_table_page: address!(page_allocator_mapping_table_release),
        release_cookie: address!(direct_map_table_cookie),
        flags: PAGING_SPACE_UNMAP_CONTEXT_VALID,
        ..Default::default()
    };
    set!(work, unmap, unmap);
    let adapter = Adapter {
        map_page: address!(ap_startup_map_page),
        verify_page: address!(ap_startup_verify_page),
        cookie: record,
        unmap_context: work.cast::<u8>().wrapping_add(offset_of!(Work, unmap)) as u64,
        flags: CONTEXT_VALID,
        reserved: 0,
    };
    set!(work, adapter, adapter);
    // SAFETY: `work` is this driver's own resident record.
    let (transaction, adapter) = unsafe { (addr_of_mut!((*work).transaction), addr_of!((*work).adapter)) };
    let info = address!(inactive_root_smoke_space_info);
    // SAFETY: every record is complete, resident and used only here.
    let status = unsafe {
        ap_trampoline_resources_map(transaction as u64, record, shared, info, space() as u64, adapter as u64)
    };
    if status != 0 {
        return Err(status);
    }

    // Initialization checks the stack that was really mapped.
    let base = field!(transaction, stack_virtual_base);
    let top = base.checked_add(field!(record as *const ResourceRecord, stack_bytes)).ok_or(STATUS_INVALID)?;
    set!(shared as *mut Request, stack_top, top);

    // Mapping may have added page tables, so the page-access registry must
    // be rebuilt before initialization adds to it.
    let root = address!(page_allocator_root_smoke_context);
    let alias = address!(direct_map_alias_context);
    let data = word!(page_allocator_inactive_mapping_data_base, u64);
    let tables = address!(direct_map_table_cookie);
    // SAFETY: the records are complete, and nothing else changes them now.
    if unsafe { page_allocator_mapping_refresh_access(root, alias, data, tables, 0, DATA_PAGES) } != 1 {
        return Err(STATUS_GENERATION);
    }
    Ok(())
}

/// Check and clear one processor's mapped pages. They are written through
/// the firmware's identity map, which is still active.
fn initialize() -> u32 {
    let record = address!(ap_startup_resource_record);
    let request = address!(ap_startup_resource_request);
    let resource: ResourceRecord = load(record);
    let work = work();
    // SAFETY: `work` is this driver's own resident record.
    let (transaction, context, active) = unsafe {
        (addr_of!((*work).transaction), addr_of!((*work).init), addr_of!((*work).active))
    };
    let init = InitContext {
        active_paging_info: active as u64,
        cpu_info: address!(cpu_info_record),
        table_resolver: address!(paging_resolve_uefi_identity),
        resolver_cookie: address!(paging_uefi_resolver_context),
        cache_policy_info: address!(cache_policy_info_record),
        page_access_info: address!(page_access_info_record),
        stack_alias: resource.stack_base,
        cpu_local_alias: resource.cpu_local_base,
        flags: CONTEXT_VALID,
        reserved: 0,
        bsp_stack_base: address!(kernel_stack_bottom),
        bsp_stack_bytes: BOOT_STACK_BYTES,
    };
    set!(work, init, init);
    // SAFETY: interrupts are off during start-up.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return STATUS_LOCK;
    }
    // SAFETY: the lock is held, and every record is complete and resident.
    let status = unsafe {
        let status = ap_trampoline_resources_initialize(record, request, transaction as u64, context as u64);
        paging_global_lock_release();
        status
    };
    let word = address!(paging_global_mutation_lock) as *const AtomicU64;
    // SAFETY: the symbol names the resident lock word.
    if unsafe { &*word }.load(SeqCst) != 0 { STATUS_LOCK } else { status }
}

fn report_failure(status: u32) {
    // SAFETY: `work` is this driver's own resident record.
    let transaction = unsafe { addr_of!((*work()).transaction) };
    print_values(
        c"Project Assembly: AP startup resource mapping or initialization failed; stage (hex): ",
        &[status.into()],
    );
    print_values(
        c"Project Assembly: AP map transaction state/stack/local progress (hex): ",
        &[
            field!(transaction, state).into(),
            field!(transaction, stack_mapped_count),
            field!(transaction, cpu_local_mapped_count),
        ],
    );
}

fn print_row(text: &'static CStr, row: &PagingSpaceMapping) {
    print_values(
        text,
        &[row.virtual_base, row.physical_base, row.page_count, row.owner_id.into(), row.map_flags.into()],
    );
}

/// `PAGE_ACCESS_RANGE`, shown with the same fields as a mapping.
fn access_row(rows: u64, index: u32) -> PagingSpaceMapping {
    let [virtual_base, physical_base, page_count, owner_and_flags]: [u64; 4] = load(element::<[u64; 4]>(rows, index));
    PagingSpaceMapping {
        virtual_base,
        physical_base,
        page_count,
        owner_id: owner_and_flags as u32,
        map_flags: (owner_and_flags >> 32) as u32,
        ..Default::default()
    }
}

/// Print everything that initialization recorded about its failure.
fn report_initialization() {
    // SAFETY: `work` is this driver's own resident record.
    let init = unsafe { addr_of!((*work()).init) };
    let resource: ResourceRecord = load(address!(ap_startup_resource_record));
    let active = field!(space(), active_paging_info) as *const PagingInfo;
    print_values(
        c"Project Assembly: AP resource initialization stage (hex): ",
        &[word!(ap_trampoline_resources_init_debug_stage, u32)],
    );
    print_values(
        c"Project Assembly: AP init active-info/stack base/top/input base/bytes (hex): ",
        &[
            active as u64,
            address!(kernel_stack_bottom),
            address!(kernel_stack_top),
            field!(init, bsp_stack_base),
            field!(init, bsp_stack_bytes),
        ],
    );
    print_values(
        c"Project Assembly: AP init alias effective-flags/page-size/leaf-entry/active-flags/efer (hex): ",
        &[
            word!(ap_trampoline_resources_init_debug_effective_flags, u32),
            word!(ap_trampoline_resources_init_debug_page_size, u64),
            word!(ap_trampoline_resources_init_debug_leaf_entry, u64),
        ],
    );
    let access = address!(page_access_info_record) as *const PageAccessInfo;
    let rows = field!(access, mappings_pointer);
    print_values(
        c"Project Assembly: AP init registry count/capacity/generation/row VA/PA/pages/owner/flags/aliases/physical bases (hex): ",
        &[
            field!(access, mapping_count).into(),
            field!(access, mapping_capacity).into(),
            field!(access, allocator_generation),
        ],
    );
    print_row(c"", &access_row(rows, 0));
    print_values(
        c"",
        &[
            field!(init, stack_alias),
            field!(init, cpu_local_alias),
            resource.stack_base,
            resource.cpu_local_base,
        ],
    );
    print_values(
        c"Project Assembly: AP access registry last_error (hex): ",
        &[
            field!(access, last_error).into(),
            word!(ap_trampoline_resources_init_debug_owner_check, u32),
            word!(ap_trampoline_resources_init_debug_zero_expected, u32),
            word!(ap_trampoline_resources_init_debug_zero_actual, u32),
            word!(ap_trampoline_resources_init_debug_zero_index, u32),
        ],
    );
    print_row(c"Project Assembly: AP registry row 1 VA/PA/pages/owner/flags (hex): ", &access_row(rows, 1));
    print(c"Project Assembly: AP allocator owner rows overlapping CPU-local physical extent (hex): ");
    let allocator = resource.allocator_info as *const PageAllocatorInfo;
    let owners = field!(allocator, owners_pointer);
    for index in 0..field!(allocator, owner_count) {
        let [base, pages, owner_and_flags]: [u64; 3] = load(element::<[u64; 3]>(owners, index));
        if ranges_use([(base, pages)].into_iter(), resource.cpu_local_base) == Use::Taken {
            print_values(c"", &[base, pages, u64::from(owner_and_flags as u32), owner_and_flags >> 32]);
        }
    }
    print_values(
        c"Project Assembly: AP init current row index/VA/PA/pages/owner/flags (hex): ",
        &[
            word!(ap_trampoline_resources_init_debug_row_index, u32),
            word!(ap_trampoline_resources_init_debug_row_virtual, u64),
            word!(ap_trampoline_resources_init_debug_row_physical, u64),
            word!(ap_trampoline_resources_init_debug_row_pages, u64),
            word!(ap_trampoline_resources_init_debug_row_owner, u32),
            word!(ap_trampoline_resources_init_debug_row_flags, u32),
            word!(ap_trampoline_resources_init_debug_row_address, u64),
            word!(ap_trampoline_resources_init_debug_ranges_pointer, u64),
            field!(active, flags).into(),
            field!(active, efer),
        ],
    );
}

fn halt() -> ! {
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

/// Map and clear one processor's memory, or stop the start-up.
fn prepare(slot: u32) {
    // The mapping code works on one shared record and request.
    let record = address!(ap_startup_resource_record);
    let request = address!(ap_startup_resource_request);
    let kept_record = element::<ResourceRecord>(address!(ap_startup_resource_records), slot);
    let kept_request = element::<Request>(address!(ap_startup_resource_requests), slot);
    let resource: ResourceRecord = load(kept_record);
    store(record, resource);
    store::<Request>(request, load(kept_request));
    store(address!(apic_init_target_id), resource.apic_id);
    // SAFETY: a transaction holds only integers.
    set!(work(), transaction, unsafe { zeroed::<Transaction>() });

    if let Err(status) = map(slot) {
        report_failure(status);
        halt();
    }
    let status = initialize();
    if status != 0 {
        report_failure(status);
        report_initialization();
        halt();
    }
    let resource: ResourceRecord = load(record);
    print_values(
        c"Project Assembly: AP startup resources mapped and initialized for APIC ID: ",
        &[resource.apic_id.into()],
    );
    print_values(
        c"Project Assembly: AP startup resource pages (stack, CPU-local): \r\n",
        &[resource.stack_page_count, resource.cpu_local_page_count],
    );
    // Keep the virtual addresses for the launch.
    store(kept_record, resource);
    store::<Request>(kept_request, load(request));
}

/// Map and clear the memory of every processor that will be started. Halts
/// on any failure.
///
/// # Safety
/// Only the boot processor runs, with interrupts off, once per boot, after
/// the new page tables were built and before they are sealed.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_processors_memory_map() {
    if field!(address!(apic_info_record) as *const ApicInfo, candidates) == 0 {
        print(c"Project Assembly: no enabled AP candidate; AP resource mapping and initialization skipped\r\n");
    } else {
        for slot in 0..load::<u32>(address!(ap_startup_resource_slot_count)) {
            prepare(slot);
        }
    }

    // The mapping above borrowed the direct map's edit context and a
    // stricter owner check. Put back what the seal expects.
    let edit = address!(direct_map_edit_context) as *mut PagingEditContext;
    set!(edit, target_validator, address!(direct_map_install_target_validate));
    set!(edit, target_cookie, address!(direct_map_info_record));
    set!(edit, target_owner_id, OWNER_RAM);
    print(c"Project Assembly: AP startup resource mapping and initialization gate complete\r\n");
    set!(space(), table_owner_validator, address!(page_allocator_validate_table_owner));
    set!(space(), table_owner_cookie, address!(page_allocator_info_record));
}
