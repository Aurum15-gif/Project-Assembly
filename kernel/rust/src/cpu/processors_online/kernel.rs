//! Boot-processor driver that brings the launched processors online.

use super::*;
use crate::cpu::ap_entry::ApCpuLocal;
use crate::cpu::ap_records::{Request, ResourceRecord};
use crate::cpu::apic::ApicInfo;
use crate::mm::records::PagingRootSetInfo;
use crate::mm::smp_lookup::{paging_smp_find_cpu, Info};
use crate::mm::smp_membership::Cpu;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::asm;
use core::ffi::CStr;
use core::hint::spin_loop;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering::{Relaxed, SeqCst}};

const VECTOR_TLB: u32 = 0xF1;
const SCOPE_GLOBAL: u32 = 3;
const SHOOTDOWN_PENDING: u32 = 1 << 2;
const SHOOTDOWN_BUDGET: u32 = 10_000_000;
const STATUS_BUSY: u32 = 3;
const STATUS_ROOT: u32 = 7;
const STATUS_ACK: u32 = 12;
const SELF_IPI_SPINS: u32 = 0x0100_0000;
const ADMISSION_SPINS: u32 = 0x0400_0000;
const DISPATCH_WAKEUPS: u32 = 1000;
/// The start-up stage that an admission failure reports.
const ADMISSION_STAGE: u64 = 9;

extern "sysv64" {
    static apic_info_record: u8;
    static paging_smp_info_record: u8;
    static ap_startup_resource_slot_count: u32;
    static ap_startup_resource_requests: u8;
    static mut ap_startup_resource_request: u8;
    static ap_startup_resource_records: u8;
    static paging_global_mutation_lock: AtomicU64;
    static paging_smp_ipi_last_error: AtomicU32;
    static paging_smp_ipi_smoke_count: AtomicU64;
    static paging_smp_ipi_smoke_armed: AtomicU8;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn paging_smp_set_ipi_sender(info: u64, sender: u64, cookie: u64) -> u32;
    fn paging_smp_tlb_shootdown(info: u64, root: u64, epoch: u64, address: u64, scope: u32, budget: u32) -> u32;
    fn apic_send_tlb_ipi();
    fn apic_send_fixed_ipi(info: u64, destination: u32, vector: u32) -> u32;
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

macro_rules! atomic {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident, aligned word of this width.
        unsafe { &*word }
    }};
}

/// Read one field that other processors may write.
macro_rules! field {
    ($record:expr, $field:ident) => {{
        let record = $record;
        // SAFETY: the caller passes a resident record of this layout.
        unsafe { addr_of!((*record).$field).read_volatile() }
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

fn halt() -> ! {
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

fn interrupts_on() {
    // SAFETY: every vector and its stack is installed.
    unsafe { asm!("sti") };
}

fn interrupts_off() {
    // SAFETY: masking interrupts is always valid in the kernel.
    unsafe { asm!("cli") };
}

fn lock() -> bool {
    // SAFETY: interrupts are off on this path.
    unsafe { paging_global_lock_try_acquire() != 0 }
}

/// Release the page-table lock and report whether it is really free.
fn unlock() -> bool {
    // SAFETY: this processor owns the lock.
    unsafe { paging_global_lock_release() };
    atomic!(paging_global_mutation_lock, AtomicU64).load(SeqCst) == 0
}

fn apic() -> *const ApicInfo {
    address!(apic_info_record) as *const ApicInfo
}

fn inventory() -> *const Info {
    address!(paging_smp_info_record) as *const Info
}

fn online_count() -> u32 {
    field!(inventory(), online_count)
}

/// How many processors were launched. Start-up fills at most 64 slots.
fn launched() -> u32 {
    let count = address!(ap_startup_resource_slot_count) as *const u32;
    // SAFETY: the symbol names a resident, aligned word.
    unsafe { count.read_volatile() }
}

/// The APIC ID that start-up reserved for a launched processor.
fn reserved_id(slot: u32) -> u32 {
    let records = address!(ap_startup_resource_records) as *const ResourceRecord;
    field!(records.wrapping_add(slot as usize), apic_id)
}

/// The per-processor record of a launched processor.
fn local(slot: u32) -> Option<*mut ApCpuLocal> {
    let requests = address!(ap_startup_resource_requests) as *const Request;
    let record = field!(requests.wrapping_add(slot as usize), cpu_local) as *mut ApCpuLocal;
    (!record.is_null()).then_some(record)
}

/// Install the shootdown sender, then deliver its vector to this processor
/// through the APIC. The handler checks the APIC ID, disarms and sends EOI.
fn self_interrupt_works() -> bool {
    let error = atomic!(paging_smp_ipi_last_error, AtomicU32);
    let count = atomic!(paging_smp_ipi_smoke_count, AtomicU64);
    let armed = atomic!(paging_smp_ipi_smoke_armed, AtomicU8);
    let sender = address!(apic_send_tlb_ipi);
    if !lock() {
        return false;
    }
    error.store(0, Relaxed);
    // SAFETY: the inventory, sender and APIC record are permanent.
    let status = unsafe { paging_smp_set_ipi_sender(inventory() as u64, sender, apic() as u64) };
    if !unlock() || status != 0 || !lock() {
        return false;
    }
    count.store(0, Relaxed);
    error.store(0, Relaxed);
    armed.store(1, SeqCst);
    let this = field!(apic(), bsp);
    // SAFETY: the APIC is mapped and its record validated.
    let status = unsafe { apic_send_fixed_ipi(apic() as u64, this, VECTOR_TLB) };
    if !unlock() || status != 0 {
        return false;
    }
    interrupts_on();
    let mut delivered = false;
    for _ in 0..SELF_IPI_SPINS {
        if count.load(SeqCst) == 1 {
            delivered = true;
            break;
        }
        spin_loop();
    }
    interrupts_off();
    delivered && armed.load(SeqCst) == 0 && error.load(SeqCst) == 0
}

/// Ask one processor to come online, and check the count and its identity.
fn admit(slot: u32) -> bool {
    let Some(record) = local(slot) else { return false };
    // SAFETY: the resident record's owner polls this flag word.
    unsafe {
        addr_of_mut!((*record).scheduler_flags).write_volatile(FLAG_OFFLINE | FLAG_ADMIT_REQUEST);
    }
    fence(SeqCst);
    for _ in 0..ADMISSION_SPINS {
        match admission(field!(record, scheduler_state), field!(record, scheduler_flags)) {
            Progress::Failed => return false,
            Progress::Waiting => spin_loop(),
            Progress::Done => {
                let id = field!(record, apic_id);
                // This processor, every earlier one, and the new one.
                if online_count() != slot.wrapping_add(2) || id != reserved_id(slot) {
                    return false;
                }
                print_value(
                    c"Project Assembly: AP admitted online with interrupts enabled for APIC ID: ",
                    id.into(),
                );
                return true;
            }
        }
    }
    false
}

/// Flush every processor's TLB with the lock held. This also drops what the
/// processors cached while they started on the earlier page tables.
fn shoot_down_locked() -> Result<(), u32> {
    let roots = field!(inventory(), root_set) as *const PagingRootSetInfo;
    if roots.is_null() {
        return Err(STATUS_ROOT);
    }
    let root: u64;
    // SAFETY: reading CR3 has no side effects.
    unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
    let epoch = field!(roots, generation);
    // SAFETY: the lock is held and the inventory is permanent.
    let status = unsafe {
        paging_smp_tlb_shootdown(inventory() as u64, root & !0xFFF, epoch, 0, SCOPE_GLOBAL, SHOOTDOWN_BUDGET)
    };
    if status != 0 {
        return Err(status);
    }
    for slot in 0..launched() {
        let id = reserved_id(slot);
        // SAFETY: the inventory is valid, and the lock is held.
        let cpu = unsafe { paging_smp_find_cpu(inventory() as u64, id) } as *const Cpu;
        if cpu.is_null()
            || !acknowledged(
                field!(cpu, flags),
                field!(cpu, request),
                field!(cpu, acknowledgement),
                field!(cpu, last_error),
                field!(inventory(), next_shootdown_generation),
            )
        {
            return Err(STATUS_ACK);
        }
        print_value(
            c"Project Assembly: remote global TLB invalidation completed and AP acknowledged generation for APIC ID: ",
            id.into(),
        );
    }
    let flags = address!(paging_smp_info_record) as *const AtomicU32;
    // SAFETY: the flags are the inventory's first word.
    if unsafe { &*flags }.load(SeqCst) & SHOOTDOWN_PENDING != 0 {
        return Err(STATUS_ACK);
    }
    Ok(())
}

fn shoot_down() -> Result<(), u32> {
    if !lock() {
        return Err(STATUS_BUSY);
    }
    let result = shoot_down_locked();
    unlock();
    result
}

/// Let one processor switch threads, and wait for its own timer to do so.
fn dispatches(record: *mut ApCpuLocal) -> bool {
    // A timer tick that lost its record reports to the one named here.
    let request = address!(ap_startup_resource_request) as *mut Request;
    // SAFETY: every processor has started, so only that report reads it.
    unsafe { addr_of_mut!((*request).cpu_local).write_volatile(record as u64) };
    // SAFETY: the resident record's owner polls this word.
    unsafe { addr_of_mut!((*record).scheduler_dispatch_enabled).write_volatile(1) };
    fence(SeqCst);
    for _ in 0..DISPATCH_WAKEUPS {
        let seen = Dispatch {
            error: field!(record, scheduler_error),
            ticks: field!(record, scheduler_tick_count),
            a_runs: field!(record, scheduler_thread_a_runs),
            b_runs: field!(record, scheduler_thread_b_runs),
            switches: field!(record, scheduler_switch_count),
        };
        match seen.progress() {
            Progress::Failed => return false,
            Progress::Waiting => {
                // SAFETY: this processor's timer runs and ends the wait.
                unsafe { asm!("sti", "hlt", "cli") };
            }
            Progress::Done => {
                let id = field!(record, apic_id).into();
                print_value(c"Project Assembly: AP-local APIC timer ticks observed for APIC ID: ", id);
                print_value(c"Project Assembly: AP-local APIC timer tick count: ", seen.ticks);
                print_value(c"Project Assembly: AP-local scheduler ran both threads for APIC ID: ", id);
                print_value(c"Project Assembly: AP-local scheduler thread A run count: ", seen.a_runs);
                print_value(c"Project Assembly: AP-local scheduler thread B run count: ", seen.b_runs);
                print_value(c"Project Assembly: AP-local scheduler switch count: ", seen.switches);
                return true;
            }
        }
    }
    false
}

fn timer_failed(record: Option<*mut ApCpuLocal>) -> ! {
    print(c"Project Assembly: AP-local APIC timer delivery failed\r\n");
    if let Some(record) = record {
        print_value(c"AP-local timer scheduler error: ", field!(record, scheduler_error).into());
        print_value(c"AP-local timer ticks: ", field!(record, scheduler_tick_count));
        print_value(c"APIC mode: ", field!(apic(), mode).into());
    }
    halt()
}

/// Bring every launched processor online, or report the failure and halt.
/// Returns with interrupts off, before this processor's scheduler starts.
///
/// # Safety
/// Only the boot processor calls this, once per boot, with interrupts off,
/// after every launched processor has reported its idle thread running.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_processors_online() {
    if !self_interrupt_works() {
        print(c"Project Assembly: BSP TLB IPI transport or self-delivery failed\r\n");
        halt();
    }
    print(c"Project Assembly: BSP TLB IPI vector delivered, validated, and EOI completed\r\n");

    let none = field!(apic(), candidates) == 0;
    let admitted = if none { online_count() == 1 } else { (0..launched()).all(admit) };
    if !admitted {
        print_value(c"Project Assembly: AP online admission failed; stage (hex): ", ADMISSION_STAGE);
        halt();
    }
    if none {
        print(c"Project Assembly: no enabled AP candidate; online admission skipped\r\n");
        print(c"Project Assembly: no enabled AP candidate; remote TLB invalidation skipped\r\n");
    } else if let Err(status) = shoot_down() {
        print_value(c"Project Assembly: remote TLB invalidation failed; status (hex): ", status.into());
        halt();
    }

    let count = launched();
    if online_count() != count.wrapping_add(1) {
        timer_failed(count.checked_sub(1).and_then(local));
    }
    if count == 0 {
        print(c"Project Assembly: no admitted AP; AP-local timer delivery skipped\r\n");
        print(c"Project Assembly: no admitted AP; AP-local thread dispatch skipped\r\n");
    }
    for slot in 0..count {
        let record = local(slot);
        if !record.is_some_and(dispatches) {
            timer_failed(record);
        }
    }
}
