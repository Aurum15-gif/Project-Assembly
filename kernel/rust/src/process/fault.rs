//! Processor exceptions a program causes, and the signals they turn into.

use crate::irq_frame::IrqFrame;
use crate::mm::user_memory::USER_END;

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
pub const SIGSEGV: u32 = 11;

const DIVIDE: u64 = 0;
const DEBUG: u64 = 1;
const BOUND: u64 = 5;
const INVALID_OPCODE: u64 = 6;
const NO_SEGMENT: u64 = 11;
const STACK: u64 = 12;
const PROTECTION: u64 = 13;
const PAGE_FAULT: u64 = 14;
pub const X87: u64 = 16;
const ALIGNMENT: u64 = 17;
pub const SIMD: u64 = 19;

/// What happened, as `siginfo_t` and the saved context of a handler tell it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub signal: u32,
    /// `si_code` and `si_addr`.
    pub code: i32,
    pub address: u64,
    pub trap: u64,
    pub error: u64,
    /// The address a page fault was about, or zero.
    pub page_address: u64,
}

/// The signal for this exception vector. The others are about the machine or
/// the kernel, whatever was running, and stay fatal.
pub fn signal(vector: u64) -> Option<u32> {
    Some(match vector {
        DIVIDE | X87 | SIMD => SIGFPE,
        DEBUG => SIGTRAP,
        INVALID_OPCODE => SIGILL,
        NO_SEGMENT | STACK | ALIGNMENT => SIGBUS,
        BOUND | PROTECTION | PAGE_FAULT => SIGSEGV,
        _ => return None,
    })
}

impl Fault {
    /// Describe the exception in this user-mode frame. `cr2` counts only for
    /// a page fault, and `math` has the unmasked floating-point exceptions.
    pub fn new(frame: &IrqFrame, cr2: u64, math: u32) -> Option<Self> {
        const PRESENT: u64 = 1;
        const USER: u64 = 4;
        const RESERVED_BIT: u64 = 8;
        const SI_KERNEL: i32 = 0x80;
        let signal = signal(frame.vector)?;
        let page_fault = frame.vector == PAGE_FAULT;
        // Broken page tables, or an access by the processor itself to its
        // tables: neither is the program's doing.
        if page_fault && frame.error & (USER | RESERVED_BIT) != USER {
            return None;
        }
        let (code, address) = match frame.vector {
            DIVIDE => (1, frame.rip),
            DEBUG | INVALID_OPCODE => (2, frame.rip),
            X87 | SIMD => (math_code(math), frame.rip),
            ALIGNMENT => (1, 0),
            // Not mapped, or mapped without this right.
            PAGE_FAULT if frame.error & PRESENT != 0 && cr2 < USER_END => (2, cr2),
            PAGE_FAULT => (1, cr2),
            _ => (SI_KERNEL, 0),
        };
        Some(Self {
            signal, code, address, trap: frame.vector, error: frame.error,
            page_address: if page_fault { cr2 } else { 0 },
        })
    }
}

/// `si_code` of `SIGFPE`. The x87 and SSE status words use the same bits.
fn math_code(raised: u32) -> i32 {
    // Bit and code: invalid, divide by zero, overflow, underflow or
    // denormal, inexact.
    const CODES: [(u32, i32); 5] = [(0x01, 7), (0x04, 3), (0x08, 4), (0x12, 5), (0x20, 6)];
    CODES.iter().find(|(bits, _)| raised & bits != 0).map_or(0, |(_, code)| *code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fault(vector: u64, error: u64, cr2: u64, math: u32) -> Option<Fault> {
        Fault::new(&IrqFrame { vector, error, rip: 0x40_1000, ..IrqFrame::default() }, cr2, math)
    }

    #[test]
    fn page_faults_tell_a_missing_page_from_a_missing_right() {
        let missing = fault(14, 6, 0x10, 0).unwrap();
        assert_eq!((missing.signal, missing.code, missing.address), (SIGSEGV, 1, 0x10));
        assert_eq!((missing.trap, missing.error, missing.page_address), (14, 6, 0x10));
        assert_eq!(fault(14, 7, 0x5000, 0).unwrap().code, 2);
        // Whether the kernel has a page there is not the program's business.
        assert_eq!(fault(14, 5, USER_END, 0).unwrap().code, 1);
    }

    #[test]
    fn faults_of_the_kernel_or_the_machine_are_not_signals() {
        assert_eq!(fault(14, 2, 0x10, 0), None); // Not a user access.
        assert_eq!(fault(14, 0xd, 0x10, 0), None); // A reserved bit was set.
        for vector in [2, 3, 7, 8, 10, 18, 0x80, 255] {
            assert_eq!(fault(vector, 0, 0, 0), None);
        }
    }

    #[test]
    fn other_exceptions_use_the_linux_signals_and_codes() {
        let at = 0x40_1000;
        for (vector, signal, code, address) in [
            (0, SIGFPE, 1, at), (1, SIGTRAP, 2, at), (6, SIGILL, 2, at), (12, SIGBUS, 0x80, 0),
            (13, SIGSEGV, 0x80, 0), (17, SIGBUS, 1, 0),
        ] {
            let fault = fault(vector, 0, 0xdead, 0).unwrap();
            assert_eq!((fault.signal, fault.code, fault.address), (signal, code, address));
            assert_eq!(fault.page_address, 0);
        }
    }

    #[test]
    fn floating_point_faults_name_their_cause() {
        for (raised, code) in [(1, 7), (4, 3), (8, 4), (0x10, 5), (2, 5), (0x20, 6), (0, 0)] {
            assert_eq!(fault(19, 0, 0, raised).unwrap().code, code);
        }
        assert_eq!(fault(16, 0, 0, 0x24).unwrap().code, 3);
    }
}
