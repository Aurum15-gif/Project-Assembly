//! Boot-processor driver for the reservations.

use super::*;
use crate::cpu::ap_records::Request;
use crate::cpu::ap_resources_runtime_smoke::ap_trampoline_resources_runtime_smoke;
use crate::cpu::apic::ApicInfo;
use crate::madt_info::MadtInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::asm;
use core::ffi::CStr;
use core::mem::zeroed;
use core::ptr::{addr_of, addr_of_mut};

const STATUS_INVALID: u32 = 1;
const STATUS_LOCK: u32 = 3;
/// The check of the reservation code did not run.
const STATUS_SKIPPED: u32 = 0x100;
/// `PAGING_SMP_MAX_CPUS` without the running processor.
const MAX_OTHERS: u32 = 63;
const STACK_BYTES: u64 = STACK_PAGES * 4096;
/// `AP_TRAMPOLINE_CPU_LOCAL_size`.
const LOCAL_BYTES: u64 = 336;
/// Stands in for the private page's address until it is mapped. Only its
/// offset within the page, which must be a multiple of 16, is used.
const LOCAL_PLACEHOLDER: u64 = 0xFFFF_C000_0001_0120;

extern "sysv64" {
    static apic_info_record: u8;
    static page_allocator_info_record: u8;
    static page_access_info_record: u8;
    static page_access_ranges: u8;
    static paging_global_mutation_lock: u64;
    static mut apic_init_target_id: u32;
    static mut ap_startup_resource_record: u8;
    static mut ap_startup_resource_request: u8;
    static mut ap_startup_resource_records: u8;
    static mut ap_startup_resource_requests: u8;
    static mut ap_startup_resource_slot_count: u32;
    fn ap_trampoline_resources_allocate(record: u64, request: u64) -> u64;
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

fn print_hex(value: u64) {
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

/// The records that the check works on.
#[repr(C, align(16))]
struct Aligned<T>(T);

// SAFETY: both records hold only integers.
static mut CHECK_RECORD: Aligned<ResourceRecord> = unsafe { zeroed() };
// SAFETY: as above.
static mut CHECK_REQUEST: Aligned<Request> = unsafe { zeroed() };

/// Reserve and release one processor's memory, to check the reservation code.
///
/// # Safety
/// As for [`reserve`].
pub(crate) unsafe fn check_reservation(allocator_works: bool, address_bits: u32) {
    let status = if allocator_works {
        let record = addr_of_mut!(CHECK_RECORD) as u64;
        let request = addr_of_mut!(CHECK_REQUEST) as u64;
        let allocator = address!(page_allocator_info_record);
        let access = address!(page_access_info_record);
        let ranges = address!(page_access_ranges);
        // SAFETY: every record is resident, and only this check uses its two.
        unsafe { ap_trampoline_resources_runtime_smoke(allocator, record, request, access, ranges, address_bits) }
    } else {
        STATUS_SKIPPED
    };
    if status == 0 {
        print(c"Project Assembly: AP stack/CPU-local physical resource reservation runtime smoke passed\r\n");
        print(c"Project Assembly: AP resource zeroing rejected without a verified writable-WB access alias\r\n");
    } else {
        print_value(
            c"Project Assembly: AP physical resource reservation runtime smoke failed; stage (hex): ",
            status.into(),
        );
    }
}

/// Reserve memory for every other enabled processor, or halt.
///
/// # Safety
/// Only the boot processor runs, with the page allocator ready and the
/// processor list complete.
pub(crate) unsafe fn reserve(address_bits: u32) {
    let apic = address!(apic_info_record) as *const ApicInfo;
    // SAFETY: the record is resident and complete.
    let expected = unsafe { addr_of!((*apic).candidates).read() };
    let count = if expected == 0 {
        print(c"Project Assembly: no enabled AP candidate; AP startup resources skipped\r\n");
        0
    } else {
        // SAFETY: forwarded caller contract.
        match unsafe { reserve_all(expected, address_bits) } {
            Ok(()) => expected,
            Err(status) => fail(status),
        }
    };
    publish!(ap_startup_resource_slot_count, count);
    print_value(c"Project Assembly: AP startup resource reservations completed for enabled AP count: ", count.into());
    print(c"Project Assembly: AP startup resource reservation gate complete\r\n");
}

/// # Safety
/// As for [`reserve`].
unsafe fn reserve_all(expected: u32, address_bits: u32) -> Result<(), u32> {
    let apic = address!(apic_info_record) as *const ApicInfo;
    // SAFETY: the record is resident, and the processor list that it names
    // is either absent or resident.
    let (own, list) = unsafe {
        (addr_of!((*apic).bsp).read(), (addr_of!((*apic).madt).read() as *const MadtInfo).as_ref())
    };
    let list = list.ok_or(STATUS_INVALID)?;
    let record = address!(ap_startup_resource_record) as *mut ResourceRecord;
    let request = address!(ap_startup_resource_request) as *mut Request;
    let records = address!(ap_startup_resource_records) as *mut ResourceRecord;
    let requests = address!(ap_startup_resource_requests) as *mut Request;

    let mut slot = 0;
    let rows = list.processors.iter().take(list.processor_count as usize);
    for id in rows.filter_map(|row| other_processor(row, own)) {
        if slot >= MAX_OTHERS {
            return Err(STATUS_INVALID);
        }
        // SAFETY: forwarded caller contract; the arrays hold `MAX_OTHERS`
        // records and only this processor uses them.
        unsafe {
            reserve_one(id, slot, address_bits)?;
            records.add(slot as usize).write(record.read());
            requests.add(slot as usize).write(request.read());
        }
        slot += 1;
    }
    if slot != expected {
        return Err(STATUS_INVALID);
    }
    // Later steps start with the first processor.
    // SAFETY: at least one slot was just written.
    let first = unsafe {
        let first = records.read();
        record.write(first);
        request.write(requests.read());
        first.apic_id
    };
    publish!(apic_init_target_id, first);
    Ok(())
}

/// Reserve memory for processor `id`, and check the result.
///
/// # Safety
/// As for [`reserve`].
unsafe fn reserve_one(id: u32, slot: u32, address_bits: u32) -> Result<(), u32> {
    let record = address!(ap_startup_resource_record) as *mut ResourceRecord;
    let request = address!(ap_startup_resource_request) as *mut Request;
    let allocator = address!(page_allocator_info_record) as *const PageAllocatorInfo;
    let generation = u64::from(slot) + 1;
    publish!(apic_init_target_id, id);
    // SAFETY: the records are resident, and nothing borrows them.
    let owners_before = unsafe {
        record.write(ResourceRecord {
            flags: RECORD_VALID,
            apic_id: id,
            launch_generation: generation,
            allocator_info: allocator as u64,
            stack_bytes: STACK_BYTES,
            cpu_local_bytes: LOCAL_BYTES,
            ..Default::default()
        });
        request.write(Request {
            cpu_local: LOCAL_PLACEHOLDER,
            launch_generation: generation,
            virtual_address_bits: address_bits,
            ..Default::default()
        });
        addr_of!((*allocator).owner_count).read()
    };

    // SAFETY: the lock is released right after the one call that needs it.
    let status = unsafe {
        if paging_global_lock_try_acquire() == 0 {
            return Err(STATUS_LOCK);
        }
        let status = ap_trampoline_resources_allocate(record as u64, request as u64) as u32;
        paging_global_lock_release();
        status
    };
    if word!(paging_global_mutation_lock, u64) != 0 {
        return Err(STATUS_INVALID);
    }
    if status != 0 {
        return Err(status);
    }

    // SAFETY: the records are resident. The two rows are read only if the
    // allocator counts them, so they are within its resident array.
    let (record, complete) = unsafe {
        let (record, allocator) = (record.read(), allocator.read());
        let counted = owners_before.checked_add(2) == Some(allocator.owner_count);
        let complete = counted && {
            let rows = allocator.owners_pointer as *const Owner;
            let added = rows.add(owners_before as usize).cast::<[Owner; 2]>().read();
            is_complete(&record, id, &allocator, owners_before, &added)
        };
        (record, complete)
    };
    if !complete {
        return Err(STATUS_INVALID);
    }
    print_value(c"Project Assembly: AP startup resources reserved for APIC ID: ", id.into());
    print(c"Project Assembly: AP startup resource pages (stack, CPU-local): \r\n");
    print_hex(record.stack_page_count);
    print_hex(record.cpu_local_page_count);
    Ok(())
}

/// Report the failed reservation, and halt.
fn fail(status: u32) -> ! {
    print_value(c"Project Assembly: AP startup resource reservation failed; stage (hex): ", status.into());
    let record = address!(ap_startup_resource_record) as *const ResourceRecord;
    let allocator = address!(page_allocator_info_record) as *const PageAllocatorInfo;
    // SAFETY: both records are resident.
    let (record, allocator) = unsafe { (record.read(), allocator.read()) };
    print(c"AP resource state/error/stack-bytes/local-bytes/stack-pages/local-pages/allocator-error/free-pages/free-ranges: ");
    for value in [
        record.state.into(),
        record.last_error.into(),
        record.stack_bytes,
        record.cpu_local_bytes,
        record.stack_page_count,
        record.cpu_local_page_count,
        allocator.last_error.into(),
        allocator.free_pages,
        allocator.free_range_count.into(),
    ] {
        print_hex(value);
    }
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}
