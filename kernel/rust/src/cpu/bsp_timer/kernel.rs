//! Hardware adapter for the timer gate and its registered callback.

use super::*;
use crate::cpu::apic_ipi::{kernel::Kernel, tlb_ipi_eoi, Platform};
use crate::cpu::apic_local::info;
use crate::scheduler::IrqFrame;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

extern "sysv64" {
    static kernel_scheduler_enabled: u8;
    fn kernel_scheduler_tick(frame: u64);
    fn kernel_scheduler_ap_timer_tick(frame: u64);
}

#[no_mangle]
pub static kernel_irq_smoke_count: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static kernel_irq_smoke_frame_error: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static kernel_apic_timer_ticks: AtomicU64 = AtomicU64::new(0);

macro_rules! address {
    ($symbol:path) => {{
        let ptr: u64;
        // SAFETY: compute a permanent kernel address without a GOT.
        unsafe { asm!("lea {}, [rip + {}]", out(reg) ptr, sym $symbol,
                      options(nomem, nostack, preserves_flags)) };
        ptr
    }};
}

macro_rules! counter {
    ($name:path) => {{
        let ptr = address!($name);
        // SAFETY: each named counter is a resident aligned atomic word.
        unsafe { &*(ptr as *const AtomicU64) }
    }};
}

impl Timer for Kernel {
    fn msr(&mut self, index: u32, value: u32) { self.wrmsr(index, u64::from(value)) }
    fn mmio(&mut self, address: u64, value: u32) { self.mmio_write(address, value) }
    fn reset_ticks(&mut self) { counter!(kernel_apic_timer_ticks).store(0, Relaxed); }
    fn set_interrupts(&mut self, enabled: bool) {
        // SAFETY: the BSP has activated the root, installed the callback,
        // masked both PICs and armed the local timer before enabling IF.
        unsafe {
            if enabled { asm!("sti", options(nostack)) } else { asm!("cli", options(nostack)) }
        }
    }
}

/// Run the timer measurement with IF clear on entry and return.
///
/// # Safety
/// BSP only, after root activation and successful timer callback registration.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_measure_bsp_timer(probe: u32) -> u32 {
    let record = Kernel.record_address();
    let mapped = Kernel.lapic_mapped();
    // SAFETY: fixed fields in the resident APIC_INFO published by probe.
    let (mode, base) = unsafe {
        (((record + info::MODE) as *const u32).read_volatile(),
         ((record + info::LOCAL_APIC_BASE) as *const u64).read_volatile())
    };
    u32::from(!measure(&mut Kernel, probe, mode, base, mapped, pit::POLL_LIMIT))
}

struct Handler(u64);

impl Callback for Handler {
    fn error(&mut self, code: u64) { counter!(kernel_irq_smoke_frame_error).store(code, Relaxed); }
    fn smoke(&mut self) {
        let count = counter!(kernel_irq_smoke_count);
        count.store(count.load(Relaxed).wrapping_add(1), Relaxed);
    }
    fn tick(&mut self) {
        // The BSP is the sole writer with IF clear. Avoid a locked RMW.
        let ticks = counter!(kernel_apic_timer_ticks);
        ticks.store(ticks.load(Relaxed).wrapping_add(1), Relaxed);
    }
    fn eoi(&mut self) {
        let record = Kernel.record_address();
        // SAFETY: the local APIC uses the same EOI register for all vectors.
        unsafe { tlb_ipi_eoi(record, &mut Kernel) }
    }
    fn scheduling(&self) -> bool {
        let ptr = address!(kernel_scheduler_enabled);
        // SAFETY: the BSP publishes this flag before starting dispatch.
        unsafe { (ptr as *const u8).read_volatile() != 0 }
    }
    fn schedule_bsp(&mut self) {
        // SAFETY: vector 32 on the BSP with scheduling enabled.
        unsafe { kernel_scheduler_tick(self.0) }
    }
    fn schedule_ap(&mut self) {
        // SAFETY: the vector-33 handler owns the AP tick and its EOI.
        unsafe { kernel_scheduler_ap_timer_tick(self.0) }
    }
}

/// # Safety
/// The registered callback receives a live normalized frame with IF clear.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_irq_smoke_handler(frame: u64) {
    let ptr = frame as *const IrqFrame;
    // SAFETY: read only the three fields needed before the scheduler may
    // take ownership of the frame. No reference spans the callback.
    let (vector, error, flags) = unsafe { ((*ptr).vector, (*ptr).error, (*ptr).rflags) };
    interrupt(vector, error, flags, &mut Handler(frame));
}
