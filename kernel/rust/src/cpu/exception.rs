//! Routing for the common long-mode exception frame. Interrupt gates have
//! cleared IF. The entry stub saves every GPR and restores the original frame
//! on a resumable event, including the user handler's validated edits.

use super::bsp_descriptors::{BREAKPOINT_VECTOR, TLB_IPI_VECTOR, USER_SYSCALL_VECTOR};
use crate::scheduler::IrqFrame;

#[cfg(target_os = "none")]
pub(crate) mod kernel;

const NOT_FOUND: u32 = 6;
const WRONG_OWNER: u32 = 13;

trait Events {
    fn user_call(&mut self) -> u32;
    fn breakpoint(&mut self);
    fn take_test_nmi(&mut self) -> bool;
    fn smoke_armed(&self) -> bool;
    fn apic_id(&self) -> u32;
    fn bsp_id(&self) -> u32;
    fn complete_smoke(&mut self);
    fn find_cpu(&self, id: u32) -> u64;
    fn handle_mailbox(&mut self, cpu: u64) -> u32;
    fn record_status(&mut self, status: u32);
    fn end_interrupt(&mut self);
}

/// The isolated self-IPI proves real BSP delivery before AP admission. It
/// never consumes a mailbox. Live shootdowns publish their status before
/// issuing exactly one mode-specific EOI, including on a lookup failure.
#[inline(always)]
fn shootdown(events: &mut impl Events) {
    let smoke = events.smoke_armed();
    let id = events.apic_id();
    let status = if smoke {
        if id == events.bsp_id() {
            events.complete_smoke();
            0
        } else {
            WRONG_OWNER
        }
    } else {
        let cpu = events.find_cpu(id);
        if cpu == 0 { NOT_FOUND } else { events.handle_mailbox(cpu) }
    };
    events.record_status(status);
    events.end_interrupt();
}

/// The user handler also takes the faults of a program, and refuses those that
/// say something about the kernel or the machine.
#[inline(always)]
fn resume(vector: u64, from_user: bool, events: &mut impl Events) -> bool {
    if vector == TLB_IPI_VECTOR as u64 {
        shootdown(events);
        true
    } else if vector == USER_SYSCALL_VECTOR as u64 {
        events.user_call() == 0
    } else if vector == BREAKPOINT_VECTOR as u64 && !from_user {
        events.breakpoint();
        true
    } else if vector == 2 {
        events.take_test_nmi()
    } else {
        from_user && events.user_call() == 0
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Marker {
    Nmi,
    DoubleFault,
    MachineCheck,
}

#[inline(always)]
fn marker(vector: u64) -> Option<Marker> {
    match vector {
        2 => Some(Marker::Nmi),
        8 => Some(Marker::DoubleFault),
        18 => Some(Marker::MachineCheck),
        _ => None,
    }
}

/// Preserve the ten debugger slots in their original order. CR2 is a raw
/// register sample and identifies a faulting address only for a page fault.
#[inline(always)]
fn snapshot(frame: &IrqFrame, cr2: u64) -> [u64; 10] {
    [frame.vector, frame.error, frame.rip, frame.cs, frame.rflags, cr2,
        frame.rbp, frame.rsp, frame.rsi, frame.rax]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Mock {
        nmi: bool,
        armed: bool,
        id: u32,
        row: u64,
        user_status: u32,
        calls: Vec<(&'static str, u64)>,
    }

    impl Events for Mock {
        fn user_call(&mut self) -> u32 {
            self.calls.push(("user", 0));
            self.user_status
        }
        fn breakpoint(&mut self) { self.calls.push(("breakpoint", 0)); }
        fn take_test_nmi(&mut self) -> bool { core::mem::take(&mut self.nmi) }
        fn smoke_armed(&self) -> bool { self.armed }
        fn apic_id(&self) -> u32 { self.id }
        fn bsp_id(&self) -> u32 { 7 }
        fn complete_smoke(&mut self) {
            self.armed = false;
            self.calls.push(("smoke", 1));
        }
        fn find_cpu(&self, id: u32) -> u64 {
            assert_eq!(id, self.id);
            assert!(!self.armed);
            self.row
        }
        fn handle_mailbox(&mut self, cpu: u64) -> u32 {
            self.calls.push(("mailbox", cpu));
            17
        }
        fn record_status(&mut self, status: u32) { self.calls.push(("status", status as u64)); }
        fn end_interrupt(&mut self) { self.calls.push(("eoi", 0)); }
    }

    #[test]
    fn only_the_bsp_can_consume_the_armed_self_ipi() {
        let mut m = Mock { id: 9, armed: true, row: 123, ..Default::default() };
        assert!(resume(0xf1, false, &mut m));
        assert!(m.armed);
        assert_eq!(m.calls, [("status", 13), ("eoi", 0)]);
        m.id = 7;
        m.calls.clear();
        assert!(resume(0xf1, false, &mut m));
        assert!(!m.armed);
        assert_eq!(m.calls, [("smoke", 1), ("status", 0), ("eoi", 0)]);
    }

    #[test]
    fn live_ipi_completes_after_mailbox_status_even_on_error() {
        let mut m = Mock { id: 9, row: 0, ..Default::default() };
        assert!(resume(0xf1, false, &mut m));
        assert_eq!(m.calls, [("status", 6), ("eoi", 0)]);
        m.row = 0x1234;
        m.calls.clear();
        assert!(resume(0xf1, false, &mut m));
        assert_eq!(m.calls, [("mailbox", 0x1234), ("status", 17), ("eoi", 0)]);
    }

    #[test]
    fn user_validation_controls_return_and_only_nmi_consumes_the_wakeup() {
        let mut m = Mock { nmi: true, ..Default::default() };
        assert!(resume(0x80, false, &mut m));
        m.user_status = 1;
        assert!(!resume(0x80, false, &mut m));
        assert!(resume(3, false, &mut m));
        assert_eq!(m.calls, [("user", 0), ("user", 0), ("breakpoint", 0)]);
        for n in 0..=255 {
            if !matches!(n, 2 | 3 | 0x80 | 0xf1) {
                assert!(!resume(n, false, &mut m));
            }
        }
        assert!(!resume(0x103, false, &mut m));
        assert!(resume(2, false, &mut m));
        assert!(!resume(2, false, &mut m));
    }

    #[test]
    fn only_a_fault_in_user_mode_reaches_the_user_handler() {
        let mut m = Mock::default();
        assert!(!resume(14, false, &mut m));
        assert!(m.calls.is_empty());
        assert!(resume(14, true, &mut m));
        assert_eq!(m.calls, [("user", 0)]);
        // So does its breakpoint.
        assert!(resume(3, true, &mut m));
        assert_eq!(m.calls, [("user", 0), ("user", 0)]);
        // The handler refuses it.
        m.user_status = 1;
        assert!(!resume(14, true, &mut m));
        // An NMI says nothing about the program it interrupted.
        m.user_status = 0;
        assert!(!resume(2, true, &mut m));
    }

    #[test]
    fn captures_interrupted_registers_and_uses_vector_specific_markers() {
        let frame = IrqFrame {
            vector: 14, error: 12, rip: 0x40001b, cs: 35, rflags: 0x202,
            rbp: 91, rsp: 92, rsi: 93, rax: 94, ss: 27, ..Default::default()
        };
        assert_eq!(snapshot(&frame, 0xdead), [14, 12, 0x40001b, 35, 0x202, 0xdead, 91, 92, 93, 94]);
        assert_eq!(marker(2), Some(Marker::Nmi));
        assert_eq!(marker(8), Some(Marker::DoubleFault));
        assert_eq!(marker(18), Some(Marker::MachineCheck));
        assert_eq!(marker(14), None);
    }
}
