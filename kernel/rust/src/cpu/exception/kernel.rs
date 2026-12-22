//! Kernel exception adapter. The linker keeps the dispatch and reporting
//! code and the diagnostic storage in the transition verifier's ranges.

use super::*;
use crate::cpu::cpuid::paging_smp_current_apic_id;
use crate::mm::smp_lookup::paging_smp_find_cpu;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};

extern "sysv64" {
    static kernel_breakpoint_count: AtomicU64;
    static paging_smp_ipi_smoke_armed: AtomicU8;
    static paging_smp_ipi_smoke_count: AtomicU64;
    static paging_smp_ipi_last_error: AtomicU32;
    static apic_info_record: u8;
    static paging_smp_info_record: u8;
    static address_space_build_stage: u32;
    fn paging_smp_handle_tlb_ipi(cpu: u64) -> u32;
    fn apic_tlb_ipi_eoi(info: u64);
    fn kernel_user_exit_handler(frame: u64) -> u32;
}

#[no_mangle]
#[link_section = ".bss.fault_armed"]
pub static double_fault_test_armed: AtomicU8 = AtomicU8::new(0);

#[link_section = ".bss.fault_record"]
static LAST: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];

// No GOT references during a CR3 transition.
macro_rules! address {
    ($name:path) => {{
        let ptr: u64;
        // SAFETY: LEA computes the address of a permanent kernel symbol.
        unsafe { asm!("lea {}, [rip + {}]", out(reg) ptr, sym $name, options(nostack, nomem, preserves_flags)) };
        ptr
    }};
}

macro_rules! atomic {
    ($name:path, $ty:ty) => {{
        let ptr = address!($name);
        // SAFETY: the symbol is an aligned atomic with this width.
        unsafe { &*(ptr as *const $ty) }
    }};
}

struct Kernel {
    frame: u64,
}

impl Events for Kernel {
    #[inline(always)]
    fn user_call(&mut self) -> u32 {
        // SAFETY: the handler validates the interrupted state before editing
        // the live frame. No Rust reference to the frame spans this call.
        unsafe { kernel_user_exit_handler(self.frame) }
    }
    #[inline(always)]
    fn breakpoint(&mut self) {
        atomic!(kernel_breakpoint_count, AtomicU64).fetch_add(1, Relaxed);
    }
    #[inline(always)]
    fn take_test_nmi(&mut self) -> bool {
        atomic!(double_fault_test_armed, AtomicU8).compare_exchange(1, 0, Relaxed, Relaxed).is_ok()
    }
    #[inline(always)]
    fn smoke_armed(&self) -> bool {
        atomic!(paging_smp_ipi_smoke_armed, AtomicU8).load(Relaxed) == 1
    }
    #[inline(always)]
    fn apic_id(&self) -> u32 { paging_smp_current_apic_id() }
    #[inline(always)]
    fn bsp_id(&self) -> u32 {
        let apic = address!(apic_info_record);
        // SAFETY: APIC_INFO.bsp_apic_id is fixed at byte 16 before self-IPI.
        unsafe { ((apic + 16) as *const u32).read() }
    }
    #[inline(always)]
    fn complete_smoke(&mut self) {
        atomic!(paging_smp_ipi_smoke_armed, AtomicU8).store(0, Relaxed);
        atomic!(paging_smp_ipi_smoke_count, AtomicU64).fetch_add(1, Relaxed);
    }
    #[inline(always)]
    fn find_cpu(&self, id: u32) -> u64 {
        let info = address!(paging_smp_info_record);
        // SAFETY: the live SMP inventory is pinned before IPIs are enabled.
        unsafe { paging_smp_find_cpu(info, id) }
    }
    #[inline(always)]
    fn handle_mailbox(&mut self, cpu: u64) -> u32 {
        // SAFETY: a non-null row for the receiving CPU, with IF clear.
        unsafe { paging_smp_handle_tlb_ipi(cpu) }
    }
    #[inline(always)]
    fn record_status(&mut self, status: u32) {
        atomic!(paging_smp_ipi_last_error, AtomicU32).store(status, Relaxed);
    }
    #[inline(always)]
    fn end_interrupt(&mut self) {
        let apic = address!(apic_info_record);
        // SAFETY: the live local APIC owns this delivered TLB vector.
        unsafe { apic_tlb_ipi_eoi(apic) }
    }
}

macro_rules! message {
    ($name:path) => {{
        let ptr = address!($name);
        // SAFETY: resident NUL-terminated strings in the verified rodata.
        unsafe { arch_serial_write(ptr as *const u8) }
    }};
}

macro_rules! detail {
    ($label:path, $value:expr) => {{
        message!($label);
        // SAFETY: optional bounded COM1 output in kernel mode.
        unsafe { arch_serial_write_hex64($value) }
    }};
}

#[inline(always)]
fn fatal(frame: &IrqFrame) -> ! {
    let cr2: u64;
    // SAFETY: raw CR2 is readable at CPL0, including for non-page faults.
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nostack, preserves_flags)) };
    let values = snapshot(frame, cr2);
    let record = atomic!(LAST, [AtomicU64; 10]);
    for (slot, value) in record.iter().zip(values.iter()) {
        slot.store(*value, Relaxed);
    }
    match marker(frame.vector) {
        Some(Marker::Nmi) => message!(nmi_exception_message),
        Some(Marker::MachineCheck) => message!(mce_exception_message),
        Some(Marker::DoubleFault) => message!(double_fault_exception_message),
        None => {}
    }
    message!(exception_halt_message);
    let stage = address!(address_space_build_stage) as *const u32;
    loop {
        // Print this CPU's frame even if another CPU also records a fault.
        detail!(VECTOR, frame.vector);
        detail!(ERROR, frame.error);
        detail!(RIP, frame.rip);
        detail!(exception_cs_diagnostic, frame.cs);
        detail!(CR2, cr2);
        detail!(RBP, frame.rbp);
        detail!(RSP, frame.rsp);
        detail!(RSI, frame.rsi);
        detail!(RAX, frame.rax);
        // SAFETY: a resident BSP diagnostic word.
        let build_stage = unsafe { stage.read_volatile() };
        detail!(STAGE, u64::from(build_stage));
        // SAFETY: a fatal fault never resumes. IF is still clear.
        unsafe { asm!("hlt", options(nostack)) };
    }
}

/// Interrupt entry calls this with the normalized stack frame in RDI.
///
/// # Safety
/// The entry stub provides exclusive access to the full live frame and
/// restores its saved registers only when this routine returns.
#[no_mangle]
#[inline(never)]
#[link_section = ".exception_dispatch"]
pub unsafe extern "sysv64" fn kernel_exception_dispatch(frame: u64) {
    // SAFETY: the common entry and the timer fallback both run at CPL0.
    unsafe { asm!("cli", options(nostack)) };
    let ptr = frame as *const IrqFrame;
    // SAFETY: the vector and CS are part of every normalized frame.
    let (vector, from_user) = unsafe { ((*ptr).vector, (*ptr).cs & 3 == 3) };
    if !resume(vector, from_user, &mut Kernel { frame }) {
        // SAFETY: no handler retains a reference to the interrupted stack.
        fatal(unsafe { &*ptr });
    }
}

#[no_mangle]
#[link_section = ".exception_halt_message"]
pub static exception_halt_message: [u8; 55] = *b"Project Assembly: fatal CPU exception; system halted\r\n\0";
#[link_section = ".exception_labels"]
static VECTOR: [u8; 43] = *b"Project Assembly: exception vector (hex): \0";
#[link_section = ".exception_labels"]
static ERROR: [u8; 42] = *b"Project Assembly: exception error (hex): \0";
#[link_section = ".exception_labels"]
static RIP: [u8; 40] = *b"Project Assembly: exception RIP (hex): \0";
#[no_mangle]
#[link_section = ".exception_cs_diagnostic"]
pub static exception_cs_diagnostic: [u8; 39] = *b"Project Assembly: exception CS (hex): \0";
#[link_section = ".exception_labels"]
static CR2: [u8; 40] = *b"Project Assembly: exception CR2 (hex): \0";
#[link_section = ".exception_labels"]
static STAGE: [u8; 52] = *b"Project Assembly: address-space build stage (hex): \0";
#[link_section = ".exception_labels"]
static RBP: [u8; 42] = *b"Project Assembly: fault-frame RBP (hex): \0";
#[link_section = ".exception_labels"]
static RSP: [u8; 48] = *b"Project Assembly: fault-frame saved RSP (hex): \0";
#[link_section = ".exception_labels"]
static RSI: [u8; 42] = *b"Project Assembly: fault-frame RSI (hex): \0";
#[link_section = ".exception_labels"]
static RAX: [u8; 42] = *b"Project Assembly: fault-frame RAX (hex): \0";
#[no_mangle]
#[link_section = ".nmi_exception_message"]
pub static nmi_exception_message: [u8; 44] = *b"Project Assembly: NMI vector 2 dispatched\r\n\0";
#[no_mangle]
#[link_section = ".mce_exception_message"]
pub static mce_exception_message: [u8; 55] = *b"Project Assembly: machine-check vector 18 dispatched\r\n\0";
#[no_mangle]
#[link_section = ".double_fault_exception_message"]
pub static double_fault_exception_message: [u8; 53] = *b"Project Assembly: double-fault vector 8 dispatched\r\n\0";
