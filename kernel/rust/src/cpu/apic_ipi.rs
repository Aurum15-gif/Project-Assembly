//! Local APIC interrupt transport: the TLB-shootdown IPI, its EOI, and the
//! INIT/SIPI startup sequences.
//!
//! * `apic_send_fixed_ipi(RDI=APIC_INFO*, ESI=destination, EDX=vector)`
//!   sends only `PAGING_SMP_VECTOR_TLB`, with IF=0 and the owned mutation lock.
//! * `apic_send_tlb_ipi(EDI=destination, ESI=vector, RDX=request generation,
//!   RCX=PAGING_SMP_CPU*, R8=APIC_INFO*) -> EAX=1|0` is the shootdown
//!   callback: it checks the online CPU record, then sends the fixed IPI.
//! * `apic_tlb_ipi_eoi(RDI=APIC_INFO*)` acknowledges the TLB vector.
//! * `apic_send_init_sequence(RDI=APIC_INFO*, RSI=APIC_IPI_SEQUENCE*)` sends
//!   INIT assert and deassert, each followed by a 10 ms PIT delay.
//! * `apic_send_startup_sequence(RDI=APIC_INFO*, RSI=APIC_IPI_SEQUENCE*,
//!   RDX=AP_TRAMPOLINE_REQUEST*)` checks the READY mailbox against the request
//!   and sends the SIPI twice, 200 µs apart.
//!
//! The startup senders recompute the sequence with
//! `apic_prepare_startup_sequence` and refuse a caller copy that differs.
//! Every send waits for the ICR to go idle before writing and again after,
//! with a bounded poll. All entry points keep every register except RAX.

use super::apic::Sequence;
use super::bsp_descriptors::PROGRAM_IPI_VECTOR;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_UNSUPPORTED: u32 = 2;
pub const STATUS_STATE: u32 = 3;
pub const STATUS_LOCK: u32 = 8;
pub const STATUS_TIMEOUT: u32 = 9;

pub const MODE_XAPIC: u32 = 1;
pub const MODE_X2APIC: u32 = 2;
pub const VECTOR_TLB: u32 = 0xF1;

pub const MSR_X2APIC_ICR: u32 = 0x830;
pub const MSR_X2APIC_EOI: u32 = 0x80B;
pub const XAPIC_ICR_LOW: u64 = 0x300;
pub const XAPIC_ICR_HIGH: u64 = 0x310;
pub const XAPIC_EOI: u64 = 0x0B0;
const ICR_DELIVERY_STATUS: u32 = 1 << 12;
const ICR_FIXED_ASSERT_EDGE: u32 = 0x4000;
const ICR_POLL_BUDGET: u32 = 0x0010_0000;
const ICR_INIT_ASSERT: u32 = 0xC500;
const ICR_INIT_DEASSERT: u32 = 0x8500;
const ICR_STARTUP_BASE: u32 = 0x600;
pub const INIT_DELAY_PIT_TICKS: u16 = super::pit::TEN_MS;
pub const SIPI_DELAY_PIT_TICKS: u16 = 239;

const INFO_SIZE: u64 = 48;
mod info {
    pub const FLAGS: u64 = 0;
    pub const MODE: u64 = 4;
    pub const LOCAL_APIC_BASE: u64 = 8;
    pub const BSP_APIC_ID: u64 = 16;
    pub const RESERVED1: u64 = 40;
}
const INFO_FLAG_MASK: u32 = 0x1F;
const INFO_FLAGS_REQUIRED: u32 = 0x17;
const INFO_FLAG_X2APIC: u32 = 1 << 3;

const SEQUENCE_SIZE: u64 = 24;

const REQUEST_SIZE: u64 = 128;
mod request {
    pub const IMAGE_VIRTUAL: u64 = 0;
    pub const IMAGE_PHYSICAL: u64 = 8;
    pub const APIC_INFO: u64 = 16;
    pub const SEQUENCE: u64 = 24;
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const STACK_TOP: u64 = 40;
    pub const ENTRY: u64 = 48;
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const ROOT_GENERATION: u64 = 72;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}
const IMAGE_SIZE: u64 = 4096;
const MAILBOX_OFFSET: u64 = 64;
const MAILBOX_READY: u32 = 1;
const MAILBOX_FLAG_NXE: u32 = 1;

const SMP_CPU_SIZE: u64 = 128;
const SMP_CPU_APIC_ID: u64 = 0;
const SMP_CPU_FLAGS: u64 = 4;
const SMP_CPU_REQUEST_GENERATION: u64 = 24;
const SMP_CPU_FLAG_MASK: u32 = 0x0F;
/// VALID | PRESENT | ONLINE.
const SMP_CPU_FLAGS_REQUIRED: u32 = 0x0B;

/// The `AP_TRAMPOLINE_MAILBOX` fields the SIPI sender compares.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub state: u32,
    pub error: u32,
    pub apic_id: u32,
    pub mode: u32,
    pub cr3_low: u32,
    pub virtual_address_bits: u32,
    pub flags: u32,
    pub reserved: u32,
    pub stack_top: u64,
    pub entry: u64,
    pub cpu_local: u64,
    pub launch_generation: u64,
    pub root_generation: u64,
    pub local_apic_base: u64,
}
const _: () = assert!(core::mem::size_of::<Mailbox>() == 80);

/// The processor and kernel services the transport depends on.
pub trait Platform {
    /// Address of the published `apic_info_record`.
    fn record_address(&mut self) -> u64;
    fn interrupts_enabled(&mut self) -> bool;
    fn lock_owned(&mut self) -> bool;
    /// `paging_smp_info_record.online_count`.
    fn online_count(&mut self) -> u32;
    /// The BSP xAPIC page is mapped.
    fn lapic_mapped(&mut self) -> bool;
    fn rdmsr(&mut self, msr: u32) -> u64;
    fn wrmsr(&mut self, msr: u32, value: u64);
    fn mmio_read(&mut self, address: u64) -> u32;
    fn mmio_write(&mut self, address: u64, value: u32);
    fn pause(&mut self);
    fn inb(&mut self, port: u16) -> u8;
    fn outb(&mut self, port: u16, value: u8);
    /// `apic_prepare_startup_sequence`.
    fn prepare(&mut self, record: u64, destination: u32, out: &mut Sequence) -> u32;
    /// Read the identity-mapped trampoline mailbox.
    fn mailbox(&mut self, address: u64) -> Mailbox;
}

// SAFETY (all helpers): callers pass addresses inside live records.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

fn check(condition: bool, status: u32) -> Result<(), u32> {
    if condition {
        Ok(())
    } else {
        Err(status)
    }
}

fn status(result: Result<(), u32>) -> u32 {
    match result {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

fn overlaps(a: u64, a_end: u64, b: u64, b_end: u64) -> bool {
    a < b_end && b < a_end
}

/// Where the ICR lives for the record's mode.
#[derive(Clone, Copy)]
enum Icr {
    X2apic,
    Xapic(u64),
}

fn icr_idle(platform: &mut impl Platform, icr: Icr) -> Result<(), u32> {
    if matches!(icr, Icr::X2apic) {
        return Ok(());
    }
    for _ in 0..ICR_POLL_BUDGET {
        let low = match icr {
            Icr::X2apic => platform.rdmsr(MSR_X2APIC_ICR) as u32,
            Icr::Xapic(base) => platform.mmio_read(base + XAPIC_ICR_LOW),
        };
        if low & ICR_DELIVERY_STATUS == 0 {
            return Ok(());
        }
        platform.pause();
    }
    Err(STATUS_TIMEOUT)
}

/// Wait for an idle ICR, write `high:low`, and wait for delivery.
fn send(platform: &mut impl Platform, icr: Icr, high: u32, low: u32) -> Result<(), u32> {
    hand_over(platform, icr, high, low)?;
    icr_idle(platform, icr)
}

/// Wait for an idle ICR and write `high:low`.
fn hand_over(platform: &mut impl Platform, icr: Icr, high: u32, low: u32) -> Result<(), u32> {
    icr_idle(platform, icr)?;
    match icr {
        Icr::X2apic => platform.wrmsr(MSR_X2APIC_ICR, (u64::from(high) << 32) | u64::from(low)),
        Icr::Xapic(base) => {
            platform.mmio_write(base + XAPIC_ICR_HIGH, high);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            platform.mmio_write(base + XAPIC_ICR_LOW, low);
        }
    }
    Ok(())
}

/// One-shot PIT channel 2 delay of `ticks`, restoring the gate and speaker
/// bits of port 0x61 afterwards.
fn pit_delay(platform: &mut impl Platform, ticks: u16) -> Result<(), u32> {
    let (saved, fired) = super::pit::one_shot(platform, ticks, super::pit::POLL_LIMIT);
    let current = platform.inb(0x61);
    platform.outb(0x61, (current & 0xFC) | (saved & 0x03));
    if fired { Ok(()) } else { Err(STATUS_TIMEOUT) }
}

/// The APIC record must be the published one with only known flags.
unsafe fn record_flags(record: u64, platform: &mut impl Platform) -> Result<u32, u32> {
    check(record != 0 && record & 7 == 0 && record == platform.record_address(), STATUS_INVALID)?;
    check(!platform.interrupts_enabled(), STATUS_LOCK)?;
    // SAFETY: the published APIC record.
    unsafe {
        check(r64(record + info::RESERVED1) == 0, STATUS_INVALID)?;
        let flags = r32(record + info::FLAGS);
        check(flags & !INFO_FLAG_MASK == 0, STATUS_STATE)?;
        Ok(flags)
    }
}

/// The ICR to use for the published record's mode, after the mapping checks.
unsafe fn local_icr(record: u64, platform: &mut impl Platform) -> Result<Icr, u32> {
    // SAFETY: the published APIC record.
    let (mode, base) = unsafe { (r32(record + info::MODE), r64(record + info::LOCAL_APIC_BASE)) };
    if mode != MODE_XAPIC {
        return Ok(Icr::X2apic);
    }
    check(platform.lapic_mapped(), STATUS_STATE)?;
    check(base != 0 && base & 0xFFF == 0, STATUS_STATE)?;
    Ok(Icr::Xapic(base))
}

/// `apic_send_fixed_ipi`. See the module documentation.
///
/// # Safety
/// `record` is null or the published APIC record.
pub unsafe fn send_fixed_ipi(record: u64, destination: u32, vector: u32, platform: &mut impl Platform) -> u32 {
    // SAFETY: forwarded caller contract.
    status(unsafe { fixed_checked(record, destination, vector, platform) })
}

unsafe fn fixed_checked(record: u64, destination: u32, vector: u32, platform: &mut impl Platform) -> Result<(), u32> {
    check(record != 0 && record & 7 == 0 && record == platform.record_address(), STATUS_INVALID)?;
    check(!platform.interrupts_enabled(), STATUS_LOCK)?;
    check(vector == VECTOR_TLB, STATUS_INVALID)?;
    // SAFETY: the published APIC record.
    let (flags, mode) = unsafe {
        check(r64(record + info::RESERVED1) == 0, STATUS_INVALID)?;
        (r32(record + info::FLAGS), r32(record + info::MODE))
    };
    check(flags & !INFO_FLAG_MASK == 0 && flags & INFO_FLAGS_REQUIRED == INFO_FLAGS_REQUIRED, STATUS_STATE)?;
    check(platform.lock_owned(), STATUS_LOCK)?;
    let low = vector | ICR_FIXED_ASSERT_EDGE;
    match mode {
        MODE_X2APIC => {
            check(flags & INFO_FLAG_X2APIC != 0, STATUS_STATE)?;
            send(platform, Icr::X2apic, destination, low)
        }
        MODE_XAPIC => {
            check(platform.lapic_mapped() && flags & INFO_FLAG_X2APIC == 0, STATUS_STATE)?;
            check(destination <= 0xFF, STATUS_UNSUPPORTED)?;
            // SAFETY: the published APIC record.
            let Icr::Xapic(base) = (unsafe { local_icr(record, platform) })? else {
                return Err(STATUS_STATE);
            };
            send(platform, Icr::Xapic(base), destination << 24, low)
        }
        _ => Err(STATUS_INVALID),
    }
}

/// Interrupt a processor that runs programs, or sleeps until it can. Returns false if the
/// APIC does not take it.
///
/// # Safety
/// `record` is the published APIC record, the xAPIC's registers are mapped, and IF is clear.
pub unsafe fn send_program_ipi(record: u64, destination: u32, platform: &mut impl Platform) -> bool {
    // SAFETY: forwarded caller contract.
    let Ok(icr) = (unsafe { local_icr(record, platform) }) else { return false };
    let high = if matches!(icr, Icr::X2apic) { destination } else { destination << 24 };
    // Its arrival is not awaited: each look at the registers costs a virtual machine an exit.
    hand_over(platform, icr, high, PROGRAM_IPI_VECTOR as u32 | ICR_FIXED_ASSERT_EDGE).is_ok()
}

/// `apic_send_tlb_ipi`. See the module documentation.
///
/// # Safety
/// A nonzero, 128-byte-aligned `cpu` is a live `PAGING_SMP_CPU`; `record` is
/// null or the published APIC record.
pub unsafe fn send_tlb_ipi(
    destination: u32, vector: u32, generation: u64, cpu: u64, record: u64, platform: &mut impl Platform,
) -> bool {
    if cpu == 0 || cpu & (SMP_CPU_SIZE - 1) != 0 || record == 0 || record & 7 != 0 {
        return false;
    }
    if record != platform.record_address() || generation == 0 || vector != VECTOR_TLB {
        return false;
    }
    // SAFETY: the caller's live CPU record.
    let (apic_id, request, flags) =
        unsafe { (r32(cpu + SMP_CPU_APIC_ID), r64(cpu + SMP_CPU_REQUEST_GENERATION), r32(cpu + SMP_CPU_FLAGS)) };
    if apic_id != destination || request != generation || flags & !SMP_CPU_FLAG_MASK != 0 {
        return false;
    }
    if flags & SMP_CPU_FLAGS_REQUIRED != SMP_CPU_FLAGS_REQUIRED {
        return false;
    }
    // SAFETY: the published APIC record.
    unsafe { send_fixed_ipi(record, destination, vector, platform) == STATUS_OK }
}

/// `apic_tlb_ipi_eoi`. Ignores anything but the published record.
///
/// # Safety
/// `record` is null or the published APIC record.
pub unsafe fn tlb_ipi_eoi(record: u64, platform: &mut impl Platform) {
    if record == 0 || record != platform.record_address() {
        return;
    }
    // SAFETY: the published APIC record.
    let (mode, base) = unsafe { (r32(record + info::MODE), r64(record + info::LOCAL_APIC_BASE)) };
    match mode {
        MODE_X2APIC => platform.wrmsr(MSR_X2APIC_EOI, 0),
        MODE_XAPIC if base != 0 => platform.mmio_write(base + XAPIC_EOI, 0),
        _ => {}
    }
}

/// The caller's sequence must equal a freshly prepared one, field by field
/// (all six with `with_startup`, otherwise all but the SIPI vector base).
fn same_sequence(fresh: &Sequence, caller: &Sequence, with_startup: bool) -> bool {
    fresh.mode == caller.mode
        && fresh.destination_id == caller.destination_id
        && fresh.destination_high == caller.destination_high
        && fresh.init_assert_low == caller.init_assert_low
        && fresh.init_deassert_low == caller.init_deassert_low
        && (!with_startup || fresh.startup_low_base == caller.startup_low_base)
}

unsafe fn read_sequence(sequence: u64) -> Sequence {
    // SAFETY: a live, 8-byte-aligned sequence record.
    unsafe { core::ptr::read_volatile(sequence as *const Sequence) }
}

/// `apic_send_init_sequence`. `frame` is the sender's own stack frame,
/// which the sequence may not alias.
///
/// # Safety
/// A nonzero, 8-byte-aligned `sequence` is live; `record` is null or the
/// published APIC record. Runs at CPL0 on the BSP.
pub unsafe fn send_init_sequence(record: u64, sequence: u64, frame: (u64, u64), platform: &mut impl Platform) -> u32 {
    if record == 0 || sequence == 0 || record & 7 != 0 || sequence & 7 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    status(unsafe { init_checked(record, sequence, frame, platform) })
}

unsafe fn init_checked(record: u64, sequence: u64, frame: (u64, u64), platform: &mut impl Platform) -> Result<(), u32> {
    check(record == platform.record_address(), STATUS_INVALID)?;
    let record_end = record.checked_add(INFO_SIZE).ok_or(STATUS_INVALID)?;
    let sequence_end = sequence.checked_add(SEQUENCE_SIZE).ok_or(STATUS_INVALID)?;
    check(!overlaps(record, record_end, sequence, sequence_end), STATUS_INVALID)?;
    check(!overlaps(sequence, sequence_end, frame.0, frame.1), STATUS_INVALID)?;
    // SAFETY: the published APIC record and the caller's live sequence.
    unsafe {
        let flags = record_flags(record, platform)?;
        let caller = read_sequence(sequence);
        let destination = caller.destination_id;
        check(destination != r32(record + info::BSP_APIC_ID), STATUS_INVALID)?;
        let mut fresh = Sequence::default();
        check(platform.prepare(record, destination, &mut fresh) == 0, STATUS_INVALID)?;
        check(same_sequence(&fresh, &caller, true), STATUS_INVALID)?;
        let mode = r32(record + info::MODE);
        check(caller.mode == mode, STATUS_STATE)?;
        check(caller.init_assert_low == ICR_INIT_ASSERT, STATUS_INVALID)?;
        check(caller.init_deassert_low == ICR_INIT_DEASSERT, STATUS_INVALID)?;
        check(caller.startup_low_base == ICR_STARTUP_BASE, STATUS_INVALID)?;
        match mode {
            MODE_X2APIC => {
                check(flags & INFO_FLAG_X2APIC != 0, STATUS_STATE)?;
                check(caller.destination_high == destination, STATUS_INVALID)?;
            }
            MODE_XAPIC => {
                check(flags & INFO_FLAG_X2APIC == 0, STATUS_STATE)?;
                check(destination <= 0xFF, STATUS_UNSUPPORTED)?;
                check(caller.destination_high == destination << 24, STATUS_INVALID)?;
            }
            _ => return Err(STATUS_INVALID),
        }
        check(flags & INFO_FLAGS_REQUIRED == INFO_FLAGS_REQUIRED, STATUS_STATE)?;
        check(platform.lock_owned(), STATUS_LOCK)?;
        check(platform.online_count() == 1, STATUS_STATE)?;
        let icr = local_icr(record, platform)?;
        let high = if mode == MODE_XAPIC { caller.destination_high } else { destination };
        send(platform, icr, high, caller.init_assert_low)?;
        pit_delay(platform, INIT_DELAY_PIT_TICKS)?;
        send(platform, icr, high, caller.init_deassert_low)?;
        pit_delay(platform, INIT_DELAY_PIT_TICKS)
    }
}

/// `apic_send_startup_sequence`. `frame` is the sender's own stack frame,
/// which neither the sequence nor the request may alias.
///
/// # Safety
/// Nonzero `sequence` (8-byte aligned) and `request` (16-byte aligned) are
/// live; `record` is null or the published APIC record; the trampoline page
/// is identity mapped. Runs at CPL0 on the BSP.
pub unsafe fn send_startup_sequence(
    record: u64, sequence: u64, request: u64, frame: (u64, u64), platform: &mut impl Platform,
) -> u32 {
    if [record, sequence, request].contains(&0) || record & 7 != 0 || sequence & 7 != 0 || request & 15 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    status(unsafe { sipi_checked(record, sequence, request, frame, platform) })
}

unsafe fn sipi_checked(
    record: u64, sequence: u64, request: u64, frame: (u64, u64), platform: &mut impl Platform,
) -> Result<(), u32> {
    check(record == platform.record_address(), STATUS_INVALID)?;
    let record_end = record.checked_add(INFO_SIZE).ok_or(STATUS_INVALID)?;
    let sequence_end = sequence.checked_add(SEQUENCE_SIZE).ok_or(STATUS_INVALID)?;
    let request_end = request.checked_add(REQUEST_SIZE).ok_or(STATUS_INVALID)?;
    check(!overlaps(record, record_end, sequence, sequence_end), STATUS_INVALID)?;
    check(!overlaps(record, record_end, request, request_end), STATUS_INVALID)?;
    check(!overlaps(sequence, sequence_end, request, request_end), STATUS_INVALID)?;
    check(!overlaps(sequence, sequence_end, frame.0, frame.1), STATUS_INVALID)?;
    check(!overlaps(request, request_end, frame.0, frame.1), STATUS_INVALID)?;
    // SAFETY: the published APIC record and the caller's live records.
    unsafe {
        let flags = record_flags(record, platform)?;
        check(flags & INFO_FLAGS_REQUIRED == INFO_FLAGS_REQUIRED, STATUS_STATE)?;
        let mode = r32(record + info::MODE);
        match mode {
            MODE_XAPIC => {}
            MODE_X2APIC => check(flags & INFO_FLAG_X2APIC != 0, STATUS_STATE)?,
            _ => return Err(STATUS_UNSUPPORTED),
        }
        check(r64(request + request::APIC_INFO) == record, STATUS_INVALID)?;
        check(r64(request + request::SEQUENCE) == sequence, STATUS_INVALID)?;
        check(r32(request + request::FLAGS) == 0, STATUS_INVALID)?;
        check(r64(request + request::RESERVED) == 0 && r64(request + request::RESERVED2) == 0, STATUS_INVALID)?;
        let launch = r64(request + request::LAUNCH_GENERATION);
        let root_generation = r64(request + request::ROOT_GENERATION);
        check(launch != 0 && root_generation != 0, STATUS_INVALID)?;
        let root = r64(request + request::ROOT_PHYSICAL);
        check(root != 0 && root & 0xFFF == 0, STATUS_INVALID)?;
        check(root <= 0xFFFF_F000, STATUS_UNSUPPORTED)?;
        let image = r64(request + request::IMAGE_PHYSICAL);
        check((0x1000..=0xF_F000).contains(&image) && image & (IMAGE_SIZE - 1) == 0, STATUS_INVALID)?;
        let caller = read_sequence(sequence);
        check(caller.startup_low_base == (image >> 12) as u32 | ICR_STARTUP_BASE, STATUS_INVALID)?;
        check(r64(request + request::IMAGE_VIRTUAL) == image, STATUS_INVALID)?;

        let mailbox = platform.mailbox(image + MAILBOX_OFFSET);
        check(mailbox.state == MAILBOX_READY && mailbox.error == 0, STATUS_STATE)?;
        let destination = caller.destination_id;
        let published = mailbox.apic_id == destination
            && mailbox.mode == mode
            && mailbox.cr3_low == root as u32
            && mailbox.launch_generation == launch
            && mailbox.root_generation == root_generation
            && mailbox.local_apic_base == r64(record + info::LOCAL_APIC_BASE)
            && mailbox.stack_top == r64(request + request::STACK_TOP)
            && mailbox.entry == r64(request + request::ENTRY)
            && mailbox.cpu_local == r64(request + request::CPU_LOCAL)
            && mailbox.flags == MAILBOX_FLAG_NXE
            && mailbox.reserved == 0;
        check(published, STATUS_INVALID)?;

        let mut fresh = Sequence::default();
        check(platform.prepare(record, destination, &mut fresh) == 0, STATUS_INVALID)?;
        check(same_sequence(&fresh, &caller, false), STATUS_INVALID)?;
        check(platform.lock_owned(), STATUS_LOCK)?;
        check(platform.online_count() == 1, STATUS_STATE)?;
        let icr = local_icr(record, platform)?;
        let high = if mode == MODE_XAPIC { caller.destination_high } else { destination };
        send(platform, icr, high, caller.startup_low_base)?;
        pit_delay(platform, SIPI_DELAY_PIT_TICKS)?;
        send(platform, icr, high, caller.startup_low_base)
    }
}

#[cfg(target_os = "none")]
pub(crate) mod kernel {
    use super::{
        send_fixed_ipi, send_init_sequence, send_startup_sequence, send_tlb_ipi, tlb_ipi_eoi, Mailbox, Platform,
        Sequence,
    };
    use core::arch::naked_asm;

    use crate::storage::{apic_info_record, lapic_mapping_status, paging_smp_info_record};

    use crate::cpu::apic::apic_prepare_startup_sequence;
    use crate::mm::paging_smp_lock::paging_global_lock_is_owned;

    const SMP_INFO_ONLINE_COUNT: u64 = 12;

    pub(in crate::cpu) struct Kernel;

    impl Platform for Kernel {
        fn record_address(&mut self) -> u64 {
            address!(apic_info_record)
        }
        fn interrupts_enabled(&mut self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
            flags & 0x200 != 0
        }
        fn lock_owned(&mut self) -> bool {
            // SAFETY: read-only lock query.
            unsafe { paging_global_lock_is_owned() != 0 }
        }
        fn online_count(&mut self) -> u32 {
            let address = address!(paging_smp_info_record) + SMP_INFO_ONLINE_COUNT;
            // SAFETY: a field of the published SMP paging record.
            unsafe { core::ptr::read_volatile(address as *const u32) }
        }
        fn lapic_mapped(&mut self) -> bool {
            let address = address!(lapic_mapping_status);
            // SAFETY: a published 4-byte status word.
            unsafe { core::ptr::read_volatile(address as *const u32) == 1 }
        }
        fn rdmsr(&mut self, msr: u32) -> u64 {
            let (low, high): (u32, u32);
            // SAFETY: x2APIC MSRs, used only in x2APIC mode.
            unsafe {
                core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high,
                    options(nomem, nostack, preserves_flags));
            }
            u64::from(low) | (u64::from(high) << 32)
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            // SAFETY: x2APIC MSRs, used only in x2APIC mode.
            unsafe {
                core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32,
                    in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
            }
        }
        fn mmio_read(&mut self, address: u64) -> u32 {
            // SAFETY: the mapped, uncached xAPIC page.
            unsafe { core::ptr::read_volatile(address as *const u32) }
        }
        fn mmio_write(&mut self, address: u64, value: u32) {
            // SAFETY: the mapped, uncached xAPIC page.
            unsafe { core::ptr::write_volatile(address as *mut u32, value) }
        }
        fn pause(&mut self) {
            core::hint::spin_loop();
        }
        fn inb(&mut self, port: u16) -> u8 {
            let value: u8;
            // SAFETY: BSP-owned PIC or PIT port during early startup.
            unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags)) };
            value
        }
        fn outb(&mut self, port: u16, value: u8) {
            // SAFETY: BSP-owned PIC or PIT port during early startup.
            unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags)) };
        }
        fn prepare(&mut self, record: u64, destination: u32, out: &mut Sequence) -> u32 {
            // SAFETY: the published APIC record and a local output.
            unsafe { apic_prepare_startup_sequence(record as *const _, destination, out) }
        }
        fn mailbox(&mut self, address: u64) -> Mailbox {
            // SAFETY: the identity-mapped, 64-byte-aligned trampoline mailbox.
            unsafe { core::ptr::read_volatile(address as *const Mailbox) }
        }
    }

    fn stack_pointer() -> u64 {
        let sp: u64;
        // SAFETY: reads RSP.
        unsafe { core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
        sp
    }

    extern "sysv64" fn fixed_body(record: u64, destination: u32, vector: u32) -> u32 {
        // SAFETY: the record is null or the published one; checked inside.
        unsafe { send_fixed_ipi(record, destination, vector, &mut Kernel) }
    }

    extern "sysv64" fn tlb_body(destination: u32, vector: u32, generation: u64, cpu: u64, record: u64) -> u32 {
        // SAFETY: the shootdown sender passes a live CPU record.
        u32::from(unsafe { send_tlb_ipi(destination, vector, generation, cpu, record, &mut Kernel) })
    }

    extern "sysv64" fn eoi_body(record: u64) {
        // SAFETY: the record is null or the published one; checked inside.
        unsafe { tlb_ipi_eoi(record, &mut Kernel) }
    }

    extern "sysv64" fn init_body(record: u64, sequence: u64, frame_top: u64) -> u32 {
        let frame = (stack_pointer(), frame_top);
        // SAFETY: the BSP startup path passes live records.
        unsafe { send_init_sequence(record, sequence, frame, &mut Kernel) }
    }

    extern "sysv64" fn startup_body(record: u64, sequence: u64, request: u64, frame_top: u64) -> u32 {
        let frame = (stack_pointer(), frame_top);
        // SAFETY: the BSP startup path passes live records.
        unsafe { send_startup_sequence(record, sequence, request, frame, &mut Kernel) }
    }

    /// Keep every caller register except RAX.
    /// `$frame` names the argument register that receives the caller's stack
    /// pointer at the call (the top of this sender's frame).
    macro_rules! preserving_shim {
        ($body:ident) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
        ($body:ident, $frame:literal) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                concat!("lea ", $frame, ", [rsp + 80]"),
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
    }

    /// `apic_send_fixed_ipi(RDI=APIC_INFO*, ESI=destination, EDX=vector)`.
    ///
    /// # Safety
    /// Each record is null or a live record of its kind.
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn apic_send_fixed_ipi(record: u64, destination: u32, vector: u32) -> u32 {
        preserving_shim!(fixed_body)
    }

    /// `apic_send_tlb_ipi(EDI, ESI, RDX, RCX=PAGING_SMP_CPU*, R8=APIC_INFO*)`.
    ///
    /// # Safety
    /// Each record is null or a live record of its kind.
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn apic_send_tlb_ipi(destination: u32, vector: u32, generation: u64, cpu: u64, record: u64) -> u32 {
        preserving_shim!(tlb_body)
    }

    /// See `super::send_program_ipi`.
    ///
    /// # Safety
    /// On the kernel's page tables with IF clear, after the local APIC was found.
    pub(crate) unsafe fn send_program_ipi(destination: u32) -> bool {
        // SAFETY: the published record.
        unsafe { super::send_program_ipi(address!(apic_info_record), destination, &mut Kernel) }
    }

    /// `apic_tlb_ipi_eoi(RDI=APIC_INFO*)`.
    ///
    /// # Safety
    /// Each record is null or a live record of its kind.
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn apic_tlb_ipi_eoi(record: u64) {
        preserving_shim!(eoi_body)
    }

    /// `apic_send_init_sequence(RDI=APIC_INFO*, RSI=APIC_IPI_SEQUENCE*)`.
    ///
    /// # Safety
    /// Each record is null or a live record of its kind.
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn apic_send_init_sequence(record: u64, sequence: u64) -> u32 {
        preserving_shim!(init_body, "rdx")
    }

    /// `apic_send_startup_sequence(RDI=APIC_INFO*, RSI=APIC_IPI_SEQUENCE*,
    /// RDX=AP_TRAMPOLINE_REQUEST*)`.
    ///
    /// # Safety
    /// Each record is null or a live record of its kind.
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn apic_send_startup_sequence(record: u64, sequence: u64, request: u64) -> u32 {
        preserving_shim!(startup_body, "rcx")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::vec::Vec;

    const BASE: u64 = 0xFEE0_0000;
    const IMAGE: u64 = 0x8000;

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    enum Op {
        Msr(u32, u64),
        Mmio(u64, u32),
        Out(u16, u8),
    }

    struct Fake {
        record: u64,
        interrupts: bool,
        owned: bool,
        online: u32,
        mapped: bool,
        busy_reads: u32,
        pit_never_fires: bool,
        prepared: Sequence,
        mailbox: Mailbox,
        ops: Vec<Op>,
        msrs: BTreeMap<u32, u64>,
        port61: u8,
        inputs: VecDeque<u8>,
    }

    impl Fake {
        fn new(record: u64) -> Self {
            Fake {
                record,
                interrupts: false,
                owned: true,
                online: 1,
                mapped: true,
                busy_reads: 0,
                pit_never_fires: false,
                prepared: Sequence::default(),
                mailbox: Mailbox::default(),
                ops: Vec::new(),
                msrs: BTreeMap::new(),
                port61: 0x0E,
                inputs: VecDeque::new(),
            }
        }
        fn icr_writes(&self) -> Vec<(u32, u32)> {
            let mut writes = Vec::new();
            let mut high = 0;
            for op in &self.ops {
                match *op {
                    Op::Msr(MSR_X2APIC_ICR, value) => writes.push(((value >> 32) as u32, value as u32)),
                    Op::Mmio(address, value) if address == BASE + XAPIC_ICR_HIGH => high = value,
                    Op::Mmio(address, value) if address == BASE + XAPIC_ICR_LOW => writes.push((high, value)),
                    _ => {}
                }
            }
            writes
        }
    }

    impl Platform for Fake {
        fn record_address(&mut self) -> u64 {
            self.record
        }
        fn interrupts_enabled(&mut self) -> bool {
            self.interrupts
        }
        fn lock_owned(&mut self) -> bool {
            self.owned
        }
        fn online_count(&mut self) -> u32 {
            self.online
        }
        fn lapic_mapped(&mut self) -> bool {
            self.mapped
        }
        fn rdmsr(&mut self, msr: u32) -> u64 {
            if self.busy_reads > 0 {
                self.busy_reads -= 1;
                return u64::from(ICR_DELIVERY_STATUS);
            }
            *self.msrs.get(&msr).unwrap_or(&0)
        }
        fn wrmsr(&mut self, msr: u32, value: u64) {
            self.ops.push(Op::Msr(msr, value));
        }
        fn mmio_read(&mut self, _: u64) -> u32 {
            if self.busy_reads > 0 {
                self.busy_reads -= 1;
                return ICR_DELIVERY_STATUS;
            }
            0
        }
        fn mmio_write(&mut self, address: u64, value: u32) {
            self.ops.push(Op::Mmio(address, value));
        }
        fn pause(&mut self) {}
        fn inb(&mut self, port: u16) -> u8 {
            assert_eq!(port, 0x61);
            if let Some(value) = self.inputs.pop_front() {
                return value;
            }
            if self.pit_never_fires { self.port61 & !0x20 } else { self.port61 | 0x20 }
        }
        fn outb(&mut self, port: u16, value: u8) {
            self.ops.push(Op::Out(port, value));
            if port == 0x61 {
                self.port61 = value;
            }
        }
        fn prepare(&mut self, _: u64, _: u32, out: &mut Sequence) -> u32 {
            *out = self.prepared;
            0
        }
        fn mailbox(&mut self, address: u64) -> Mailbox {
            assert_eq!(address, IMAGE + MAILBOX_OFFSET);
            self.mailbox
        }
    }

    #[repr(C, align(16))]
    struct World {
        info: [u64; 6],
        sequence: [u32; 6],
        _pad: [u32; 2],
        request: [u64; 16],
    }

    impl World {
        fn new(mode: u32) -> Box<Self> {
            let mut w = Box::new(World { info: [0; 6], sequence: [0; 6], _pad: [0; 2], request: [0; 16] });
            let x2 = if mode == MODE_X2APIC { INFO_FLAG_X2APIC } else { 0 };
            w.info[0] = u64::from(INFO_FLAGS_REQUIRED | x2) | (u64::from(mode) << 32);
            w.info[1] = BASE;
            w.info[2] = 0; // BSP APIC ID 0
            let high = if mode == MODE_XAPIC { 2 << 24 } else { 2 };
            w.sequence = [mode, 2, high, ICR_INIT_ASSERT, ICR_INIT_DEASSERT, ICR_STARTUP_BASE];
            let (info, sequence) = (w.info.as_ptr() as u64, w.sequence.as_ptr() as u64);
            let q = &mut w.request;
            q[0] = IMAGE;
            q[1] = IMAGE;
            q[2] = info;
            q[3] = sequence;
            q[4] = 0x0020_0000;
            q[5] = 0xFFFF_9000_0001_0000;
            q[6] = 0xFFFF_FFFF_8000_1000;
            q[7] = 0xFFFF_9100_0000_0000;
            q[8] = 5;
            q[9] = 6;
            w
        }
        fn info(&self) -> u64 {
            self.info.as_ptr() as u64
        }
        fn sequence(&self) -> u64 {
            self.sequence.as_ptr() as u64
        }
        fn fake(&self) -> Fake {
            let mut fake = Fake::new(self.info());
            let s = self.sequence;
            fake.prepared = Sequence {
                mode: s[0],
                destination_id: s[1],
                destination_high: s[2],
                init_assert_low: s[3],
                init_deassert_low: s[4],
                startup_low_base: s[5],
            };
            fake
        }
        fn ready_for_sipi(&mut self, fake: &mut Fake) {
            self.sequence[5] = ICR_STARTUP_BASE | (IMAGE >> 12) as u32;
            fake.prepared.startup_low_base = ICR_STARTUP_BASE;
            let q = &self.request;
            fake.mailbox = Mailbox {
                state: MAILBOX_READY,
                apic_id: 2,
                mode: (self.info[0] >> 32) as u32,
                cr3_low: q[4] as u32,
                flags: MAILBOX_FLAG_NXE,
                stack_top: q[5],
                entry: q[6],
                cpu_local: q[7],
                launch_generation: q[8],
                root_generation: q[9],
                local_apic_base: BASE,
                ..Mailbox::default()
            };
        }
        fn sipi(&self, fake: &mut Fake) -> u32 {
            // SAFETY: live test records.
            unsafe { send_startup_sequence(self.info(), self.sequence(), self.request.as_ptr() as u64, (0, 0), fake) }
        }
        fn init(&self, fake: &mut Fake) -> u32 {
            // SAFETY: live test records.
            unsafe { send_init_sequence(self.info(), self.sequence(), (0, 0), fake) }
        }
    }

    #[test]
    fn fixed_ipi_x2apic_and_xapic() {
        let world = World::new(MODE_X2APIC);
        let mut fake = world.fake();
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut fake) }, STATUS_OK);
        assert_eq!(fake.icr_writes(), [(7, VECTOR_TLB | ICR_FIXED_ASSERT_EDGE)]);

        let world = World::new(MODE_XAPIC);
        let mut fake = world.fake();
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut fake) }, STATUS_OK);
        assert_eq!(fake.icr_writes(), [(7 << 24, VECTOR_TLB | ICR_FIXED_ASSERT_EDGE)]);
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 0x100, VECTOR_TLB, &mut fake) }, STATUS_UNSUPPORTED);
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, 0x20, &mut fake) }, STATUS_INVALID);
        fake.owned = false;
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut fake) }, STATUS_LOCK);
        let mut other = world.fake();
        other.record += 8;
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut other) }, STATUS_INVALID);
    }

    #[test]
    fn busy_icr_times_out_after_the_budget() {
        let world = World::new(MODE_X2APIC);
        let mut fake = world.fake();
        fake.busy_reads = ICR_POLL_BUDGET;
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut fake) }, STATUS_TIMEOUT);
        assert!(fake.icr_writes().is_empty());
        let mut fake = world.fake();
        fake.busy_reads = ICR_POLL_BUDGET - 1;
        // SAFETY: live test record.
        assert_eq!(unsafe { send_fixed_ipi(world.info(), 7, VECTOR_TLB, &mut fake) }, STATUS_OK);
    }

    #[test]
    fn tlb_callback_checks_the_online_cpu_record() {
        let world = World::new(MODE_X2APIC);
        #[repr(C, align(128))]
        struct Cpu([u64; 16]);
        let mut cpu = Box::new(Cpu([0; 16]));
        cpu.0[0] = 7 | (0x0B << 32);
        cpu.0[3] = 99;
        let address = cpu.0.as_ptr() as u64;
        let mut fake = world.fake();
        // SAFETY: live test records.
        assert!(unsafe { send_tlb_ipi(7, VECTOR_TLB, 99, address, world.info(), &mut fake) });
        // SAFETY: live test records.
        assert!(!unsafe { send_tlb_ipi(7, VECTOR_TLB, 98, address, world.info(), &mut fake) });
        cpu.0[0] = 7 | (0x03 << 32);
        // SAFETY: live test records.
        assert!(!unsafe { send_tlb_ipi(7, VECTOR_TLB, 99, address, world.info(), &mut fake) });
        assert_eq!(fake.icr_writes().len(), 1);
    }

    #[test]
    fn eoi_targets_the_mode_register() {
        let world = World::new(MODE_X2APIC);
        let mut fake = world.fake();
        // SAFETY: live test record.
        unsafe { tlb_ipi_eoi(world.info(), &mut fake) };
        assert_eq!(fake.ops, [Op::Msr(MSR_X2APIC_EOI, 0)]);
        let world = World::new(MODE_XAPIC);
        let mut fake = world.fake();
        // SAFETY: live test record.
        unsafe { tlb_ipi_eoi(world.info(), &mut fake) };
        // SAFETY: ignored without access.
        unsafe { tlb_ipi_eoi(0, &mut fake) };
        assert_eq!(fake.ops, [Op::Mmio(BASE + XAPIC_EOI, 0)]);
    }

    #[test]
    fn init_sends_assert_then_deassert_with_pit_delays() {
        let world = World::new(MODE_XAPIC);
        let mut fake = world.fake();
        assert_eq!(world.init(&mut fake), STATUS_OK);
        assert_eq!(fake.icr_writes(), [(2 << 24, ICR_INIT_ASSERT), (2 << 24, ICR_INIT_DEASSERT)]);
        let [low, high] = INIT_DELAY_PIT_TICKS.to_le_bytes();
        let pit: Vec<Op> = fake.ops.iter().copied().filter(|op| matches!(op, Op::Out(0x42 | 0x43, _))).collect();
        assert_eq!(pit, [Op::Out(0x43, 0xB0), Op::Out(0x42, low), Op::Out(0x42, high)].repeat(2));
        // The speaker bits of port 0x61 are restored.
        assert_eq!(fake.port61 & 0x03, 0x0E & 0x03);
    }

    #[test]
    fn init_rejections() {
        let cases: [(fn(&mut World, &mut Fake), u32); 8] = [
            (|_, f| f.interrupts = true, STATUS_LOCK),
            (|_, f| f.owned = false, STATUS_LOCK),
            (|_, f| f.online = 2, STATUS_STATE),
            (|_, f| f.mapped = false, STATUS_STATE),
            (|_, f| f.prepared.destination_high = 3 << 24, STATUS_INVALID),
            (|w, _| w.sequence[1] = 0, STATUS_INVALID),
            (|w, f| { w.sequence[3] = 0xC400; f.prepared.init_assert_low = 0xC400 }, STATUS_INVALID),
            (|_, f| f.pit_never_fires = true, STATUS_TIMEOUT),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new(MODE_XAPIC);
            let mut fake = world.fake();
            edit(&mut world, &mut fake);
            assert_eq!(world.init(&mut fake), *status, "case {index}");
        }
        // The sequence may not alias the sender's frame.
        let world = World::new(MODE_X2APIC);
        let mut fake = world.fake();
        let frame = (world.sequence() - 8, world.sequence() + 8);
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { send_init_sequence(world.info(), world.sequence(), frame, &mut fake) }, STATUS_INVALID);
        assert_eq!(world.init(&mut fake), STATUS_OK);
        assert_eq!(fake.icr_writes(), [(2, ICR_INIT_ASSERT), (2, ICR_INIT_DEASSERT)]);
    }

    #[test]
    fn startup_checks_mailbox_and_sends_sipi_twice() {
        let mut world = World::new(MODE_X2APIC);
        let mut fake = world.fake();
        world.ready_for_sipi(&mut fake);
        assert_eq!(world.sipi(&mut fake), STATUS_OK);
        let vector = ICR_STARTUP_BASE | (IMAGE >> 12) as u32;
        assert_eq!(fake.icr_writes(), [(2, vector), (2, vector)]);

        let cases: [(fn(&mut World, &mut Fake), u32); 8] = [
            (|_, f| f.mailbox.state = 2, STATUS_STATE),
            (|_, f| f.mailbox.entry += 1, STATUS_INVALID),
            (|_, f| f.mailbox.cr3_low += 0x1000, STATUS_INVALID),
            (|w, _| w.sequence[5] = ICR_STARTUP_BASE | 9, STATUS_INVALID),
            (|w, _| w.request[0] = IMAGE + 0x1000, STATUS_INVALID),
            (|w, _| w.request[4] = 0x1_0000_0000, STATUS_UNSUPPORTED),
            (|w, _| w.request[3] += 8, STATUS_INVALID),
            (|_, f| f.online = 2, STATUS_STATE),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new(MODE_X2APIC);
            let mut fake = world.fake();
            world.ready_for_sipi(&mut fake);
            edit(&mut world, &mut fake);
            assert_eq!(world.sipi(&mut fake), *status, "case {index}");
            assert!(fake.icr_writes().is_empty(), "case {index}");
        }
    }
}
