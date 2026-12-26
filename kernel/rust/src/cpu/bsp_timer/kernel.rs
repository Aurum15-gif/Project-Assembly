//! Hardware adapter for the timer gate and its registered callback.

use super::*;
use crate::cpu::apic_ipi::{kernel::Kernel, tlb_ipi_eoi, Platform};
use crate::cpu::apic_local::info;
use crate::scheduler::IrqFrame;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::scheduler::kernel::{
    kernel_scheduler_ap_timer_tick, KERNEL_SCHEDULER_ENABLED, kernel_scheduler_tick,
};

pub static KERNEL_IRQ_SMOKE_COUNT: AtomicU64 = AtomicU64::new(0);
pub static KERNEL_IRQ_SMOKE_FRAME_ERROR: AtomicU64 = AtomicU64::new(0);
pub static KERNEL_APIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);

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
    fn reset_ticks(&mut self) { counter!(KERNEL_APIC_TIMER_TICKS).store(0, Relaxed); }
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
pub unsafe extern "sysv64" fn kernel_measure_bsp_timer(probe: u32) -> u32 {
    let (mode, base, mapped) = local_apic();
    u32::from(!measure(&mut Kernel, probe, mode, base, mapped, pit::POLL_LIMIT))
}

impl TurnTimer for Kernel {
    fn count_after_millisecond(&mut self, mode: u32, base: u64) -> u32 {
        const CURRENT: u32 = 0x390;
        let (_, frequency, _) = crate::syscall::clock_entry::clock_snapshot();
        if frequency == 0 {
            return u32::MAX; // Without a clock no turn can be measured.
        }
        // SAFETY: RDTSC only reads the processor's counter.
        let time = || unsafe { core::arch::x86_64::_rdtsc() };
        let start = time();
        while time().wrapping_sub(start) < frequency / 1000 {
            core::hint::spin_loop();
        }
        if mode == MODE_X2APIC {
            self.rdmsr(0x800 + CURRENT / 16) as u32
        } else {
            self.mmio_read(base + u64::from(CURRENT))
        }
    }
}

/// The mode and address of the local APIC, and whether it is mapped.
fn local_apic() -> (u32, u64, bool) {
    let record = Kernel.record_address();
    let mapped = Kernel.lapic_mapped();
    // SAFETY: fixed fields in the resident APIC_INFO published by probe.
    unsafe {
        (((record + info::MODE) as *const u32).read_volatile(),
         ((record + info::LOCAL_APIC_BASE) as *const u64).read_volatile(), mapped)
    }
}

fn probe_status() -> u32 {
    use crate::storage::apic_probe_status;
    // SAFETY: a resident word, set before any program runs.
    unsafe { (address!(apic_probe_status, *const u32)).read_volatile() }
}

/// Let the timer end the turns of user programs. Returns false without one.
///
/// # Safety
/// On the kernel root with IF clear.
pub(crate) unsafe fn start_user_turns() -> bool {
    let (mode, base, mapped) = local_apic();
    start_turns(&mut Kernel, probe_status(), mode, base, mapped)
}

/// # Safety
/// As for [`start_user_turns`]. A last tick may still be waiting.
pub(crate) unsafe fn stop_user_turns() {
    let (mode, base, mapped) = local_apic();
    stop_turns(&mut Kernel, probe_status(), mode, base, mapped);
}

/// Whether the local APIC is used through registers in memory.
pub(crate) fn needs_registers() -> bool {
    local_apic().0 != MODE_X2APIC
}

/// Acknowledge a tick that interrupted a user program. The registers of an
/// xAPIC are mapped only in the kernel's own page tables.
///
/// # Safety
/// With IF clear, on the stack for interrupts from user mode.
pub(in crate::cpu) unsafe fn acknowledge_user_tick() {
    use crate::elf64::process_map::ProcessState;
    use crate::elf64::process_map::kernel::kernel_elf64_process_state;
    let record = Kernel.record_address();
    if !needs_registers() {
        // SAFETY: the published record.
        return unsafe { tlb_ipi_eoi(record, &mut Kernel) };
    }
    let state = address!(kernel_elf64_process_state, *const ProcessState);
    // SAFETY: a program was running, so the loader has filled in the kernel's
    // root, which maps this code, its stack and its data at the same
    // addresses. The program's root is put back unchanged.
    unsafe {
        let root = core::ptr::addr_of!((*state).kernel_root_physical).read_volatile();
        let own: u64;
        asm!("mov {}, cr3", out(reg) own, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        tlb_ipi_eoi(record, &mut Kernel);
        asm!("mov cr3, {}", in(reg) own, options(nostack, preserves_flags));
    }
}

/// Acknowledge an interrupt on the kernel's own page tables.
///
/// # Safety
/// With IF clear, in the handler of an interrupt from the local APIC.
pub(in crate::cpu) unsafe fn acknowledge() {
    let record = Kernel.record_address();
    // SAFETY: the published record; the register is the same for all vectors.
    unsafe { tlb_ipi_eoi(record, &mut Kernel) }
}

/// Stop the ticks of this processor while it sleeps, or let them go on.
///
/// # Safety
/// After `start_user_turns` on this processor, on the kernel's page tables with IF clear.
pub(crate) unsafe fn rest_user_turns(rests: bool) {
    let (mode, base, mapped) = local_apic();
    if usable(probe_status(), mode, base, mapped) {
        program(&mut Kernel, mode, base, &[(0x320, if rests { 0x30020 } else { 0x20020 })]);
    }
}

struct Handler(u64);

impl Callback for Handler {
    fn error(&mut self, code: u64) { counter!(KERNEL_IRQ_SMOKE_FRAME_ERROR).store(code, Relaxed); }
    fn smoke(&mut self) {
        let count = counter!(KERNEL_IRQ_SMOKE_COUNT);
        count.store(count.load(Relaxed).wrapping_add(1), Relaxed);
    }
    fn tick(&mut self) {
        // The BSP is the sole writer with IF clear. Avoid a locked RMW.
        let ticks = counter!(KERNEL_APIC_TIMER_TICKS);
        ticks.store(ticks.load(Relaxed).wrapping_add(1), Relaxed);
    }
    fn eoi(&mut self) {
        let record = Kernel.record_address();
        // SAFETY: the local APIC uses the same EOI register for all vectors.
        unsafe { tlb_ipi_eoi(record, &mut Kernel) }
    }
    fn scheduling(&self) -> bool {
        let ptr = address!(KERNEL_SCHEDULER_ENABLED);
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
pub unsafe extern "sysv64" fn kernel_irq_smoke_handler(frame: u64) {
    let ptr = frame as *const IrqFrame;
    // SAFETY: read only the three fields needed before the scheduler may
    // take ownership of the frame. No reference spans the callback.
    let (vector, error, flags) = unsafe { ((*ptr).vector, (*ptr).error, (*ptr).rflags) };
    interrupt(vector, error, flags, &mut Handler(frame));
}
