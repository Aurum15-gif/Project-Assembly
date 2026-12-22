//! Periodic vector 32 remains active as the BSP scheduler clock after the
//! one-second PIT gate. AP vector 33 owns its own accounting and EOI. Before
//! that the same timer ends the turns of user programs.

use super::apic_local::{MODE_X2APIC, MODE_XAPIC};
use super::pit::{self, Ports};
use super::timer_irq::{AP_TIMER_VECTOR, BSP_TIMER_VECTOR};

#[cfg(target_os = "none")]
pub(crate) mod kernel;
#[cfg(test)]
mod tests;

const IF: u64 = 1 << 9;
const INTERVALS: usize = 100;

trait Timer: Ports {
    fn msr(&mut self, index: u32, value: u32);
    fn mmio(&mut self, address: u64, value: u32);
    fn reset_ticks(&mut self);
    fn set_interrupts(&mut self, enabled: bool);
}

/// Only the BSP after root activation may program the published controller.
/// The same six registers have byte offsets in xAPIC and MSR indices in
/// x2APIC. Program the initial count with the vector masked.
fn measure(
    timer: &mut impl Timer, probe: u32, mode: u32, base: u64, mapped: bool, budget: u32,
) -> bool {
    if !usable(probe, mode, base, mapped) {
        return false;
    }
    timer.write(0x21, 0xff);
    timer.write(0xa1, 0xff);
    program(timer, mode, base, &[
        (0x080, 0), (0x0f0, 0x1ff), (0x320, 0x10020),
        (0x3e0, 3), (0x380, 100_000), (0x320, 0x20020),
    ]);
    timer.reset_ticks();
    timer.set_interrupts(true);
    let complete = (0..INTERVALS).all(|_| pit::one_shot(timer, pit::TEN_MS, budget).1);
    timer.set_interrupts(false);
    complete
}

fn usable(probe: u32, mode: u32, base: u64, mapped: bool) -> bool {
    probe == 0 && (mode == MODE_X2APIC
        || (mode == MODE_XAPIC && mapped && base != 0 && base & 0xfff == 0))
}

fn program(timer: &mut impl Timer, mode: u32, base: u64, registers: &[(u32, u32)]) {
    for &(offset, value) in registers {
        if mode == MODE_X2APIC {
            timer.msr(0x800 + offset / 16, value);
        } else {
            timer.mmio(base + u64::from(offset), value);
        }
    }
}

trait TurnTimer: Timer {
    /// Let one millisecond pass and return the timer's current count.
    fn count_after_millisecond(&mut self, mode: u32, base: u64) -> u32;
}

/// Interrupt user programs about every ten milliseconds. The old interrupt
/// controllers are masked in any case, because programs run with interrupts
/// on. Returns false if there is no timer.
fn start_turns(
    timer: &mut impl TurnTimer, probe: u32, mode: u32, base: u64, mapped: bool,
) -> bool {
    timer.write(0x21, 0xff);
    timer.write(0xa1, 0xff);
    if !usable(probe, mode, base, mapped) {
        return false;
    }
    program(timer, mode, base, &[
        (0x080, 0), (0x0f0, 0x1ff), (0x320, 0x10020), (0x3e0, 3), (0x380, u32::MAX),
    ]);
    let passed = u32::MAX - timer.count_after_millisecond(mode, base);
    if passed == 0 {
        return false;
    }
    program(timer, mode, base, &[(0x380, passed.saturating_mul(10)), (0x320, 0x20020)]);
    true
}

/// Mask the timer and stop its count.
fn stop_turns(timer: &mut impl Timer, probe: u32, mode: u32, base: u64, mapped: bool) {
    if usable(probe, mode, base, mapped) {
        program(timer, mode, base, &[(0x320, 0x10020), (0x380, 0)]);
    }
}

trait Callback {
    fn error(&mut self, code: u64);
    fn smoke(&mut self);
    fn tick(&mut self);
    fn eoi(&mut self);
    fn scheduling(&self) -> bool;
    fn schedule_bsp(&mut self);
    fn schedule_ap(&mut self);
}

#[inline(always)]
fn interrupt(vector: u64, error: u64, flags: u64, callback: &mut impl Callback) {
    if vector != BSP_TIMER_VECTOR && vector != AP_TIMER_VECTOR {
        callback.error(1);
    } else if error != 0 {
        callback.error(2);
    } else if vector == AP_TIMER_VECTOR {
        if flags & IF == 0 {
            callback.error(3);
        } else {
            callback.schedule_ap();
        }
    } else if flags & IF == 0 {
        callback.smoke();
    } else {
        callback.tick();
        callback.eoi();
        if callback.scheduling() {
            callback.schedule_bsp();
        }
    }
}
