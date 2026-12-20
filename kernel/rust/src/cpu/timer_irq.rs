//! The BSP timer-vector callback slot.
//!
//! * `arch_register_timer_irq_handler(RDI=handler) -> EAX=0|1` registers the
//!   single callback before external interrupts are enabled: the handler
//!   must be nonzero, IF clear and the slot still empty (one-shot).
//! * `kernel_timer_irq_dispatch(RDI=IRQ_FRAME*)` is called by the vector 32
//!   and 33 entry stubs. It passes the normalized frame to the registered
//!   callback, which owns device-specific EOI policy; any other vector, or a
//!   timer interrupt before registration, goes to the fatal exception path.

use core::sync::atomic::{AtomicU64, Ordering};

/// `IRQ_FRAME.vector`.
pub const FRAME_VECTOR: u64 = 120;
pub const BSP_TIMER_VECTOR: u64 = 32;
pub const AP_TIMER_VECTOR: u64 = 33;
const INTERRUPT_FLAG: u64 = 1 << 9;

/// The registered callback, or zero.
static SLOT: AtomicU64 = AtomicU64::new(0);

/// Register `handler` given the caller's RFLAGS; returns 0 or 1.
pub fn register(slot: &AtomicU64, handler: u64, rflags: u64) -> u32 {
    if handler == 0 || rflags & INTERRUPT_FLAG != 0 {
        return 1;
    }
    match slot.compare_exchange(0, handler, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => 0,
        Err(_) => 1,
    }
}

/// The callback for a frame with `vector`, or `None` when the interrupt is
/// fatal.
pub fn route(slot: &AtomicU64, vector: u64) -> Option<u64> {
    if vector != BSP_TIMER_VECTOR && vector != AP_TIMER_VECTOR {
        return None;
    }
    match slot.load(Ordering::Acquire) {
        0 => None,
        handler => Some(handler),
    }
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn kernel_exception_dispatch(frame: u64);
    }

    fn slot() -> &'static AtomicU64 {
        let address: *const AtomicU64;
        // SAFETY: LEA keeps the slot address PC-relative for the flat image.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym SLOT,
                options(nomem, nostack, preserves_flags));
            &*address
        }
    }

    /// See the module documentation.
    #[no_mangle]
    pub extern "sysv64" fn arch_register_timer_irq_handler(handler: u64) -> u32 {
        let rflags: u64;
        // SAFETY: reads RFLAGS only.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags)) };
        register(slot(), handler, rflags)
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// `frame` is the entry stub's normalized interrupt frame.
    #[no_mangle]
    pub unsafe extern "sysv64" fn kernel_timer_irq_dispatch(frame: u64) {
        // SAFETY: the stub's live frame.
        let vector = unsafe { core::ptr::read_volatile((frame + FRAME_VECTOR) as *const u64) };
        match route(slot(), vector) {
            Some(handler) => {
                let callback: unsafe extern "sysv64" fn(u64) =
                    // SAFETY: a trusted kernel text address registered with IF=0.
                    unsafe { core::mem::transmute(handler as usize) };
                // SAFETY: the callback receives the same frame pointer.
                unsafe { callback(frame) }
            }
            // SAFETY: the fatal path takes the same frame.
            None => unsafe { kernel_exception_dispatch(frame) },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_is_one_shot_with_interrupts_disabled() {
        let slot = AtomicU64::new(0);
        assert_eq!(register(&slot, 0, 0x2), 1, "null handler");
        assert_eq!(register(&slot, 0x1000, 0x202), 1, "IF set");
        assert_eq!(slot.load(Ordering::Relaxed), 0);
        assert_eq!(register(&slot, 0x1000, 0x2), 0);
        assert_eq!(register(&slot, 0x2000, 0x2), 1, "occupied");
        assert_eq!(slot.load(Ordering::Relaxed), 0x1000);
    }

    #[test]
    fn only_timer_vectors_with_a_callback_are_routed() {
        let slot = AtomicU64::new(0);
        assert_eq!(route(&slot, 32), None, "no callback yet");
        slot.store(0x1000, Ordering::Relaxed);
        assert_eq!(route(&slot, 32), Some(0x1000));
        assert_eq!(route(&slot, 33), Some(0x1000));
        for vector in [0, 14, 31, 34, 0x80, 255] {
            assert_eq!(route(&slot, vector), None);
        }
    }
}
