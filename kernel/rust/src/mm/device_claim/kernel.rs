//! Boot-processor driver for the device claims.

use super::*;
use crate::cpu::apic::ApicInfo;
use crate::mm::alias_guard::Context as GuardContext;
use crate::mm::root_set_init::InitContext as RootContext;
use crate::mm::smp_init::Context as ProcessorContext;
use crate::pci_info::PciXhciInfo;
use crate::paging_flags::{
    PAGING_MAP_FLAG_NX, PAGING_MAP_FLAG_PCD, PAGING_MAP_FLAG_PWT, PAGING_MAP_FLAG_WRITE,
};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::addr_of;

const PAGE: u64 = 4096;
/// The controller registers and the doorbells.
const NVME_BYTES: u64 = 2 * PAGE;
const XAPIC: u32 = 1;
/// "LAPI", "NVME" and "XHCI" as the registry spells its owners.
const OWNER_LAPIC: u64 = 0x4C41_5049;
const OWNER_NVME: u64 = 0x454D_564E;
const OWNER_XHCI: u64 = 0x4943_4858;
/// `MMIO_RESOURCE_KIND_*`.
const KIND_LAPIC: u32 = 3;
const KIND_OTHER: u32 = 6;
const REGISTRY_READY: u32 = 1;
const REGISTRY_ENTRIES: u32 = 64;
const MAX_PROCESSORS: u32 = 64;
const CONTEXT_VALID: u32 = 1;
const MAX_TABLES: u32 = 262_144;
const MAP_FLAGS: u32 = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;

/// Alias-guard operations.
const GUARD_BEGIN: u64 = 1;
const GUARD_END: u64 = 2;
const GUARD_CHECK_ALL: u64 = 3;

extern "sysv64" {
    static cpu_info_record: u8;
    static madt_info_record: u8;
    static memory_map_info_record: u8;
    static cache_policy_info_record: u8;
    static apic_info_record: u8;
    static mut apic_probe_status: u32;
    static nvme_info_record: u64;
    static xhci_info_record: PciXhciInfo;
    static xhci_mmio_handle: u8;
    static mut xhci_claim_status: u32;
    static paging_info_record: u8;
    static paging_uefi_resolver_context: u8;
    static mut paging_alias_guard_context_record: u8;
    static paging_root_set_info_record: u8;
    static paging_root_descriptors: u8;
    static paging_smp_info_record: u8;
    static paging_smp_cpu_records: u8;
    static paging_smp_init_failure_stage: u32;
    static mmio_registry_info_record: u32;
    static mmio_registry_entries: u8;
    static lapic_mmio_handle: u8;
    static nvme_mmio_handle: u8;
    static mut lapic_claim_status: u32;
    static mut lapic_mapping_policy_status: u32;
    static mut nvme_claim_status: u32;
    fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
    fn paging_validate_uefi_table_owner(table: u64, owner: u32, map: u64) -> u32;
    fn paging_root_set_init_active(context: u64) -> u32;
    fn paging_alias_guard_callback(operation: u64, base: u64, length: u64, cache: u64, context: u64) -> u32;
    fn paging_smp_init(context: u64) -> u32;
    fn apic_probe_bsp(cpu: u64, madt: u64, out: u64) -> u32;
    fn lapic_validate_resource_ownership(madt: u64, map: u64) -> u64;
    fn mmio_registry_init(registry: u64, entries: u64, capacity: u32) -> u32;
    fn mmio_registry_claim(registry: u64, base: u64, length: u64, owner: u64, kind: u32, out: u64) -> u32;
    fn mmio_registry_authorize_mapping(
        registry: u64, handle: u64, base: u64, length: u64, flags: u32, cache: u64,
    ) -> u32;
    fn cache_policy_range_is_uc(info: u64, base: u64, length: u64) -> u32;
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

macro_rules! word {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident word of this width.
        unsafe { word.read_volatile() }
    }};
}

/// Change one kernel status word.
macro_rules! publish {
    ($symbol:path, $value:expr) => {{
        let (word, value): (_, u32) = (address!($symbol) as *mut u32, $value);
        // SAFETY: the symbol names a resident word that nothing borrows.
        unsafe { word.write_volatile(value) }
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

fn guard(operation: u64, base: u64, length: u64) -> u32 {
    let cache = address!(cache_policy_info_record);
    let context = address!(paging_alias_guard_context_record);
    // SAFETY: both records are resident and complete.
    unsafe { paging_alias_guard_callback(operation, base, length, cache, context) }
}

/// Record the firmware's page tables, and check that every one of them has
/// a known owner.
fn record_page_tables() -> bool {
    let context = RootContext {
        root_set: address!(paging_root_set_info_record),
        roots_pointer: address!(paging_root_descriptors),
        paging_info: address!(paging_info_record),
        table_resolver: address!(paging_resolve_uefi_identity),
        resolver_cookie: address!(paging_uefi_resolver_context),
        table_owner_validator: address!(paging_validate_uefi_table_owner),
        owner_cookie: address!(memory_map_info_record),
        flags: CONTEXT_VALID,
        reserved: 0,
    };
    print(c"Project Assembly: initial page-table root inventory initialization starting\r\n");
    // SAFETY: the context is complete, and its records are resident.
    if unsafe { paging_root_set_init_active(addr_of!(context) as u64) } != 0 {
        return false;
    }

    let guard_context = GuardContext {
        root_set: address!(paging_root_set_info_record),
        visit_limit: MAX_TABLES,
        flags: CONTEXT_VALID,
        ..Default::default()
    };
    let record = address!(paging_alias_guard_context_record) as *mut GuardContext;
    // SAFETY: the record is resident, and nothing borrows it.
    unsafe { record.write_volatile(guard_context) };
    print(c"Project Assembly: validating inherited page-table root inventory\r\n");
    // An empty range claims nothing, but every table is still checked.
    guard(GUARD_CHECK_ALL, 0, 0) == 1
}

/// Record the processors. Only this one is online.
fn record_processors() -> bool {
    let context = ProcessorContext {
        madt: address!(madt_info_record),
        info: address!(paging_smp_info_record),
        cpus: address!(paging_smp_cpu_records),
        capacity: MAX_PROCESSORS,
        flags: CONTEXT_VALID,
        roots: address!(paging_root_set_info_record),
        reserved: 0,
    };
    // SAFETY: the context is complete, and its records are resident.
    let status = unsafe { paging_smp_init(addr_of!(context) as u64) };
    if status != 0 {
        print_value(c"Project Assembly: paging_smp_init status (hex): ", status.into());
        let stage = word!(paging_smp_init_failure_stage, u32);
        print_value(c"Project Assembly: paging_smp_init failure stage (hex): ", stage.into());
    }
    status == 0
}

/// Check this processor's interrupt controller and that no other device or
/// memory uses its register page. This reads only processor registers.
fn check_interrupt_controller() -> bool {
    let cpu = address!(cpu_info_record);
    let madt = address!(madt_info_record);
    let apic = address!(apic_info_record);
    // SAFETY: the records are resident, and `apic` is written only here.
    let status = unsafe { apic_probe_bsp(cpu, madt, apic) };
    publish!(apic_probe_status, status);
    if status != 0 {
        print(c"Project Assembly: BSP APIC preflight unavailable; all application processors remain offline\r\n");
        return false;
    }
    print(c"Project Assembly: BSP Local APIC mode and MADT identity verified; AP startup remains offline\r\n");
    let map = address!(memory_map_info_record);
    // SAFETY: both records are resident and complete.
    let owned = unsafe { lapic_validate_resource_ownership(madt, map) } as u32 != 0;
    print(if owned {
        c"Project Assembly: BSP Local APIC MMIO ownership preflight passed; page is not claimed or mapped\r\n"
    } else {
        c"Project Assembly: BSP Local APIC MMIO ownership preflight unavailable; LAPIC access remains disabled\r\n"
    });
    owned
}

/// One range of device registers.
struct Registers {
    base: u64,
    length: u64,
    owner: u64,
    kind: u32,
    handle: u64,
    /// The first two steps' statuses, for the report.
    guard_status: u32,
    claim_status: u32,
}

impl Steps for Registers {
    fn begin(&mut self) -> bool {
        self.guard_status = guard(GUARD_BEGIN, self.base, self.length);
        self.guard_status == 1
    }

    fn claim(&mut self) -> bool {
        let registry = address!(mmio_registry_info_record);
        // SAFETY: the registry is ready, and the handle is resident.
        self.claim_status = unsafe {
            mmio_registry_claim(registry, self.base, self.length, self.owner, self.kind, self.handle)
        };
        self.claim_status == 0
    }

    fn authorize(&mut self) -> bool {
        let registry = address!(mmio_registry_info_record);
        let cache = address!(cache_policy_info_record);
        // SAFETY: the handle was just issued, and the records are resident.
        unsafe { mmio_registry_authorize_mapping(registry, self.handle, self.base, self.length, MAP_FLAGS, cache) == 0 }
    }

    fn is_uncached(&mut self) -> bool {
        let cache = address!(cache_policy_info_record);
        // SAFETY: the record is resident and complete.
        unsafe { cache_policy_range_is_uc(cache, self.base, self.length) == 0 }
    }

    fn end(&mut self) -> bool {
        guard(GUARD_END, self.base, self.length) == 1
    }
}

/// Claim the registers, or stop if the lock is stuck. `None` if they are
/// unavailable, otherwise whether they may be mapped.
fn claim_or_halt(registers: &mut Registers) -> Option<bool> {
    match claim(registers) {
        Claim::Claimed { mappable } => Some(mappable),
        Claim::Unavailable => None,
        Claim::Fatal => {
            print(c"Project Assembly: fatal BSP Local APIC alias-guard END failure; halting with mutation lock retained\r\n");
            loop {
                // SAFETY: stops this processor for good.
                unsafe { asm!("cli", "hlt") };
            }
        }
    }
}

fn claim_interrupt_controller() {
    let apic = address!(apic_info_record) as *const ApicInfo;
    // SAFETY: the record is resident, and only this processor runs.
    let (mode, base) = unsafe { (addr_of!((*apic).mode).read(), addr_of!((*apic).base).read()) };
    if mode != XAPIC {
        // The newer mode has no register page.
        print(c"Project Assembly: x2APIC mode selected; legacy Local APIC MMIO page is not claimed or mapped\r\n");
        return;
    }
    let mut registers = Registers {
        base,
        length: PAGE,
        owner: OWNER_LAPIC,
        kind: KIND_LAPIC,
        handle: address!(lapic_mmio_handle),
        guard_status: 0,
        claim_status: 0,
    };
    let Some(mappable) = claim_or_halt(&mut registers) else {
        print(c"Project Assembly: BSP Local APIC MMIO claim unavailable; register mapping and access remain disabled\r\n");
        return;
    };
    publish!(lapic_claim_status, 1);
    publish!(lapic_mapping_policy_status, mappable.into());
    print(c"Project Assembly: BSP Local APIC MMIO page exclusively claimed under the global alias guard; mapping remains disabled\r\n");
    print(if mappable {
        c"Project Assembly: BSP Local APIC future RW/NX UC mapping policy authorized; no page-table entry installed\r\n"
    } else {
        c"Project Assembly: BSP Local APIC mapping policy proof unavailable; page remains claimed but unmapped\r\n"
    });
}

fn claim_nvme() {
    let base = word!(nvme_info_record, u64);
    if word!(mmio_registry_info_record, u32) & REGISTRY_READY == 0 || base == 0 {
        print(c"Project Assembly: NVMe BAR0 claim skipped (no controller or no MMIO registry)\r\n");
        return;
    }
    let mut registers = Registers {
        base,
        length: NVME_BYTES,
        owner: OWNER_NVME,
        kind: KIND_OTHER,
        handle: address!(nvme_mmio_handle),
        guard_status: 0,
        claim_status: 0,
    };
    if base % PAGE == 0 && claim_or_halt(&mut registers) == Some(true) {
        publish!(nvme_claim_status, 1);
        print(c"Project Assembly: NVMe BAR0 register pages claimed as exclusive UC MMIO; not mapped\r\n");
    } else {
        let statuses = u64::from(registers.claim_status) << 32 | u64::from(registers.guard_status);
        print_value(c"Project Assembly: NVMe BAR0 claim unavailable; registry/guard status (hex): ", statuses);
    }
}

fn claim_xhci() {
    // SAFETY: the record is resident and complete.
    let info = unsafe { (address!(xhci_info_record) as *const PciXhciInfo).read() };
    if word!(mmio_registry_info_record, u32) & REGISTRY_READY == 0 || info.base == 0 {
        return;
    }
    let mut registers = Registers {
        base: info.base,
        length: info.bytes,
        owner: OWNER_XHCI,
        kind: KIND_OTHER,
        handle: address!(xhci_mmio_handle),
        guard_status: 0,
        claim_status: 0,
    };
    if claim_or_halt(&mut registers) == Some(true) {
        publish!(xhci_claim_status, 1);
    } else {
        let statuses = u64::from(registers.claim_status) << 32 | u64::from(registers.guard_status);
        print_value(c"Project Assembly: USB controller claim unavailable; registry/guard status (hex): ", statuses);
    }
}

/// Set up the records that every claim needs, then claim the interrupt
/// controller's registers.
fn prepare() {
    if !record_page_tables() {
        print(c"Project Assembly: page-table root inventory unavailable; MMIO stays disabled\r\n");
        return;
    }
    if !record_processors() {
        print(c"Project Assembly: SMP paging coordinator unavailable; allocator mutations and MMIO mappings remain disabled\r\n");
        return;
    }
    let owned = check_interrupt_controller();
    let registry = address!(mmio_registry_info_record);
    let entries = address!(mmio_registry_entries);
    // SAFETY: the registry and its entries are resident and unused so far.
    if unsafe { mmio_registry_init(registry, entries, REGISTRY_ENTRIES) } != 0 {
        print(c"Project Assembly: MMIO ownership registry initialization failed\r\n");
        return;
    }
    print(c"Project Assembly: complete inherited page-table root inventory sealed\r\n");
    print(c"Project Assembly: empty MMIO ownership registry initialized\r\n");
    if owned {
        claim_interrupt_controller();
    } else {
        print(c"Project Assembly: BSP Local APIC MMIO claim skipped because ownership preflight did not pass\r\n");
    }
}

/// Record the page tables and processors, then claim the device registers
/// that the kernel uses. Halts only if the page-table lock is stuck.
///
/// # Safety
/// Only the boot processor runs, with interrupts off, once per boot, after
/// the memory map, cache policy, processor table and PCI scan are complete.
pub unsafe fn kernel_device_registers_claim() {
    prepare();
    claim_nvme();
    claim_xhci();
}
