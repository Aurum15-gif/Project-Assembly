//! Boot-processor driver for the memory list, the device list and the plans.

use super::*;
use crate::acpi_info::AcpiInfo;
use crate::boot_map::{
    boot_map_descriptor_diag_base, boot_map_descriptor_diag_flags, boot_map_descriptor_diag_length,
    boot_map_descriptor_diag_overlap_count, boot_map_descriptor_diag_requested_type,
    boot_map_descriptor_diag_type, boot_map_plan_build, boot_map_plan_failure_stage,
    boot_map_plan_helper_status, boot_map_plan_pages_diag, boot_map_plan_ranges_diag,
    boot_map_plan_tables_diag, BootMapContext,
};
use crate::bus::pci::{pci_enumerate, pci_find_graphics, pci_find_nvme, pci_find_xhci};
use crate::cache_policy::{cache_policy_capture, enable_write_combining};
use crate::firmware::acpi::acpi_discover;
use crate::boot_info::BootInfo;
use crate::firmware::inventory::{free_disk, memory_map_inventory};
use crate::firmware::madt::madt_parse;
use crate::firmware::usable::memory_map_plan_usable;
use crate::memory_info::MemoryMapInfo;
use crate::mm::device_claim::kernel_device_registers_claim;
use crate::mm::records::MemoryUsableInfo;
use crate::mm::direct_map_resolver::DirectMapInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::ptr::addr_of;

/// Capacities of the resident arrays.
const MAX_RANGES: u32 = 512;
const MAX_RESERVATIONS: u32 = 5;
const MAX_USABLE_RANGES: u32 = 1024;
const MAX_CACHE_RANGES: u32 = 32;
const MAX_BOOT_RANGES: u32 = MAX_RANGES + 8;
const BOOT_CONTEXT_VALID: u32 = 1;
/// `1 << ACPI_FLAG_ROOT_VALID`.
const ROOT_VALID: u32 = 1 << 1;
/// The boot-map planner stopped at the screen's memory.
const STAGE_FRAMEBUFFER: u32 = 8;

use crate::mm::direct_map_build::kernel::direct_map_plan_build;
use crate::mm::direct_map_cache::kernel::{
    DIRECT_MAP_CACHE_FAILURE_STAGE, DIRECT_MAP_CACHE_INNER_ERROR, direct_map_validate_cache,
};
use crate::storage::{
    acpi_info_record, boot_map_context_record, boot_map_plan_info_record, boot_map_ranges,
    cache_mtrr_ranges, cache_policy_info_record, cpu_info_record, direct_map_info_record,
    direct_map_ranges, madt_info_record, memory_map_info_record, memory_map_ranges,
    memory_reservations, memory_usable_info_record, memory_usable_ranges, nvme_info_record,
    paging_info_record, graphics_info_record, pci_info_record, xhci_info_record,
};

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

fn print_value(text: &'static CStr, value: u64) {
    print(text);
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

/// List every memory range, then the ranges that the kernel may hand out.
fn list_memory(boot: *const BootInfo) -> bool {
    let info = address!(memory_map_info_record, *mut MemoryMapInfo);
    let ranges = address!(memory_map_ranges, *mut _);
    let reservations = address!(memory_reservations, *mut _);
    // SAFETY: the records are resident, and the arrays have these capacities.
    let flags = unsafe {
        let listed = memory_map_inventory(boot, info, ranges, MAX_RANGES, reservations, MAX_RESERVATIONS);
        (listed != 0).then(|| addr_of!((*info).flags).read())
    };
    let (report, complete) = memory_list(flags);
    print(report);
    if !complete {
        return false;
    }
    // SAFETY: the boot block is valid.
    let (disk, disk_bytes) = unsafe { (addr_of!((*boot).disk).read(), addr_of!((*boot).disk_bytes).read()) };
    if disk_bytes != 0 {
        // SAFETY: only this processor runs, and the array has this capacity.
        let is_free = unsafe {
            let rows = core::slice::from_raw_parts_mut(ranges, MAX_RANGES as usize);
            free_disk(&mut *info, rows, disk, disk_bytes)
        };
        if !is_free {
            print(c"Project Rust: the disk in memory cannot be used\r\n");
            return false;
        }
        // SAFETY: the page allocator leaves the range alone, see its start.
        unsafe { crate::bus::nvme::kernel::use_memory(disk, disk_bytes) };
    }

    let usable = address!(memory_usable_info_record, *mut _);
    let output = address!(memory_usable_ranges, *mut _);
    // SAFETY: as above, and the list is complete.
    let planned = unsafe { memory_map_plan_usable(info, usable, output, MAX_USABLE_RANGES) } != 0;
    print(if planned {
        c"Project Rust: physical memory candidate plan complete\r\n"
    } else {
        c"Project Rust: physical memory candidate plan unavailable\r\n"
    });
    planned
}

/// Plan the kernel's mapping of all usable memory, and check that the
/// processor caches every planned range normally.
fn plan_direct_map() -> bool {
    let usable = address!(memory_usable_info_record);
    let paging = address!(paging_info_record);
    let map = address!(direct_map_info_record);
    let rows = address!(direct_map_ranges);
    let info = map as *const DirectMapInfo;
    // SAFETY: the record was just completed.
    let count = unsafe { addr_of!((*(usable as *const MemoryUsableInfo)).output_count).read() };
    print_value(c"Project Rust: direct-map planning input range count (hex): ", count.into());
    // SAFETY: the records are resident, and the array has this capacity.
    if unsafe { direct_map_plan_build(paging, usable, map, rows, MAX_USABLE_RANGES) } != 0 {
        print(c"Project Rust: allocator-RAM direct-map layout unavailable\r\n");
        // SAFETY: the planner always leaves its error in the record.
        unsafe { arch_serial_write_hex64(addr_of!((*info).last_error).read().into()) };
        return false;
    }
    print(c"Project Rust: allocator-RAM direct-map layout planned; not installed\r\n");

    print(c"Project Rust: direct-map cache-policy verification starting\r\n");
    let cpu = address!(cpu_info_record);
    let cache = address!(cache_policy_info_record);
    let cache_ranges = address!(cache_mtrr_ranges);
    // SAFETY: as above. This is the only capture on this processor, and the
    // kernel's own page tables, which use the changed entry, do not exist yet.
    let status = unsafe {
        enable_write_combining();
        cache_policy_capture(cpu, paging, cache, cache_ranges, MAX_CACHE_RANGES)
    };
    if status != 0 {
        print_value(c"Project Rust: PAT/MTRR snapshot capture failed; error code (hex): ", status.into());
        return false;
    }
    // SAFETY: both records are resident and complete.
    if unsafe { direct_map_validate_cache(map, cache) } != 0 {
        // SAFETY: the validator leaves its error in the record.
        let error = unsafe { addr_of!((*info).last_error).read() };
        let stage = word!(DIRECT_MAP_CACHE_FAILURE_STAGE, u32);
        let inner = word!(DIRECT_MAP_CACHE_INNER_ERROR, u32);
        print_value(c"Project Rust: effective WB range validation failed; error code (hex): ", error.into());
        print_value(c"Project Rust: cache validation failure stage (hex): ", stage.into());
        print_value(c"Project Rust: nested cache/address validation error (hex): ", inner.into());
        return false;
    }
    print(c"Project Rust: direct-map effective WB policy verified; mapping not installed\r\n");
    true
}

/// Find the firmware tables, the processors, and the PCI and NVMe devices.
fn list_devices(boot: *const BootInfo) {
    print(c"Project Rust: ACPI discovery starting\r\n");
    let acpi = address!(acpi_info_record, *mut AcpiInfo);
    // SAFETY: both records are resident, and every table is checked against
    // the firmware's memory map before it is read.
    let (flags, madt) = unsafe {
        acpi_discover((*boot).rsdp, acpi, (*boot).map, (*boot).bytes, (*boot).stride);
        (addr_of!((*acpi).flags).read(), addr_of!((*acpi).madt_address).read())
    };
    if flags & ROOT_VALID != 0 {
        print(c"Project Rust: ACPI root tables validated\r\n");
    }
    let processors = address!(madt_info_record, *mut _);
    print(if madt == 0 {
        c"Project Rust: MADT not present\r\n"
    // SAFETY: the table's address was checked, and the record is resident.
    } else if unsafe { madt_parse(madt as *const u8, processors) } == 0 {
        c"Project Rust: MADT topology parsed\r\n"
    } else {
        c"Project Rust: MADT parse failed validation\r\n"
    });

    let pci = address!(pci_info_record, *mut _);
    // SAFETY: the record is resident, and the scan only reads.
    unsafe { pci_enumerate(pci) };
    print(c"Project Rust: PCI configuration scan complete\r\n");
    let nvme = address!(nvme_info_record, *mut _);
    // SAFETY: both records are resident.
    if unsafe { pci_find_nvme(pci, nvme) } as u32 != 0 {
        print(c"Project Rust: NVMe controller found with a 64-bit memory BAR0\r\n");
        let base = word!(nvme_info_record, u64);
        print_value(c"Project Rust: NVMe BAR0 physical address (hex): ", base);
    } else {
        print(c"Project Rust: no NVMe controller with a 64-bit memory BAR0 was found\r\n");
    }
    // SAFETY: both records are resident. No driver uses the controller yet.
    if unsafe { pci_find_xhci(pci, address!(xhci_info_record, *mut _)) } {
        print(c"Project Rust: USB controller found\r\n");
    }
    // SAFETY: as above. This also stops what the firmware did with the card, which
    // the boot screen is not drawn with.
    if unsafe { pci_find_graphics(pci, address!(graphics_info_record, *mut _)) } {
        print(c"Project Rust: virtio graphics card found\r\n");
    }
}

/// Plan the mapping of everything that must stay reachable when the kernel
/// switches page tables: its image, the boot records, the firmware tables and
/// the screen.
fn plan_boot_map(boot: *const BootInfo) {
    let context = BootMapContext {
        boot_info: boot as u64,
        memory_map_info: address!(memory_map_info_record),
        cache_policy_info: address!(cache_policy_info_record),
        target_paging_info: address!(paging_info_record),
        plan_info: address!(boot_map_plan_info_record),
        ranges_pointer: address!(boot_map_ranges),
        ranges_capacity: MAX_BOOT_RANGES,
        flags: BOOT_CONTEXT_VALID,
        ..Default::default()
    };
    let record = address!(boot_map_context_record);
    // SAFETY: the context is resident, and later steps fill in the rest.
    let status = unsafe {
        (record as *mut BootMapContext).write(context);
        boot_map_plan_build(record)
    };
    if status == 0 {
        print(c"Project Rust: kernel/boot/ACPI/framebuffer identity-map plan complete; not installed\r\n");
        return;
    }
    let stage = word!(boot_map_plan_failure_stage, u32);
    print_value(c"Project Rust: boot-map plan status (hex): ", status.into());
    print_value(c"Project Rust: boot-map plan failure stage (hex): ", stage.into());
    print_value(c"Project Rust: boot-map helper status (hex): ", word!(boot_map_plan_helper_status, u32).into());
    print_value(c"Project Rust: boot-map planned pages (hex): ", word!(boot_map_plan_pages_diag, u64));
    print_value(c"Project Rust: boot-map normalized ranges (hex): ", word!(boot_map_plan_ranges_diag, u32).into());
    print_value(c"Project Rust: boot-map estimated table pages (hex): ", word!(boot_map_plan_tables_diag, u64));
    if stage == STAGE_FRAMEBUFFER {
        // SAFETY: the boot record stays resident and unchanged.
        let (base, bytes) = unsafe { ((*boot).framebuffer, (*boot).framebuffer_bytes) };
        print_value(c"Project Rust: GOP framebuffer base (hex): ", base);
        print_value(c"Project Rust: GOP framebuffer size (hex): ", bytes);
        print_value(c"Project Rust: requested descriptor type (hex): ", word!(boot_map_descriptor_diag_requested_type, u32).into());
        print_value(c"Project Rust: overlapping descriptor count (hex): ", word!(boot_map_descriptor_diag_overlap_count, u32).into());
        print_value(c"Project Rust: overlapping descriptor type (hex): ", word!(boot_map_descriptor_diag_type, u32).into());
        print_value(c"Project Rust: overlapping descriptor base (hex): ", word!(boot_map_descriptor_diag_base, u64));
        print_value(c"Project Rust: overlapping descriptor length (hex): ", word!(boot_map_descriptor_diag_length, u64));
        print_value(c"Project Rust: overlapping descriptor flags (hex): ", word!(boot_map_descriptor_diag_flags, u32).into());
    }
    print(c"Project Rust: boot-continuity identity-map plan unavailable\r\n");
}

/// List the memory and devices, claim the device registers, and plan the
/// kernel's page tables. Returns 0 if no memory may be handed out.
///
/// # Safety
/// Only the boot processor runs, once per boot, on the firmware's page
/// tables, with `boot` already checked and the processor and paging records
/// complete.
pub unsafe extern "sysv64" fn kernel_memory_and_devices_plan(boot: *const BootInfo) -> u32 {
    if !list_memory(boot) {
        return 0;
    }
    // The processor list must be complete before the claims use it.
    if plan_direct_map() {
        list_devices(boot);
        // SAFETY: forwarded caller contract; every list is now complete.
        unsafe { kernel_device_registers_claim() };
        plan_boot_map(boot);
    }
    1
}
