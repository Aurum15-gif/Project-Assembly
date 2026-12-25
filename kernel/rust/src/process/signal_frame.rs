//! What a signal handler finds on its stack: the `rt_sigframe` of Linux.

use super::fault::Fault;
use super::Sender;
use crate::cpu::user_descriptors::{USER32_CS_SELECTOR, USER_CS_SELECTOR};
use crate::irq_frame::IrqFrame;
use crate::mm::user_memory::USER_END;
use crate::syscall::seccomp;

/// The flags a program may set for itself: AC, OF, DF, SF, ZF, AF, PF and CF.
pub const USER_FLAGS: u64 = 0x4_0cd5;
pub const DIRECTION: u64 = 0x400;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignalFrame {
    return_address: u64,
    flags: u64,
    link: u64,
    /// The alternate stack: address, flags and size.
    pub stack: [u64; 3],
    r8_to_r15: [u64; 8],
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rax: u64,
    rcx: u64,
    rsp: u64,
    rip: u64,
    rflags: u64,
    /// CS in the low, SS in the high 16 bits.
    segments: u64,
    error: u64,
    trap: u64,
    old_mask: u64,
    fault_address: u64,
    /// The address of the floating-point state, or zero for the usual one.
    pub floating_point: u64,
    reserved: [u64; 8],
    /// The signals that are blocked again after the handler.
    pub mask: u64,
    info: [u32; 32],
}

pub const FRAME_SIZE: u64 = 440;
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SignalFrame>() as u64 == FRAME_SIZE);
    assert!(offset_of!(SignalFrame, r8_to_r15) == 48);
    assert!(offset_of!(SignalFrame, floating_point) == 232);
    assert!(offset_of!(SignalFrame, mask) == 304);
    assert!(offset_of!(SignalFrame, info) == 312);
};

/// `siginfo_t` for this signal.
pub fn information(signal: u32, sender: Sender) -> [u32; 32] {
    let mut info = [0; 32];
    let words = [signal, 0, sender.code as u32, 0, sender.pid, sender.uid, sender.status as u32, (sender.status >> 32) as u32];
    for (slot, word) in info.iter_mut().zip(words) {
        *slot = word;
    }
    info
}

/// Where a handler's stack starts if it may use memory below `top`: the
/// addresses of the floating-point state of `size` bytes and of the frame.
pub fn places(top: u64, size: u64) -> Option<(u64, u64)> {
    let state = top.checked_sub(size)? & !63;
    // On entry the stack pointer is 8 bytes below a multiple of 16, as after a call.
    let frame = (state.checked_sub(FRAME_SIZE)? & !15).checked_sub(8)?;
    Some((state, frame))
}

impl SignalFrame {
    pub fn new(
        signal: u32, sender: Sender, frame: &IrqFrame, restorer: u64, mask: u64, stack: [u64; 3],
        floating_point: u64,
    ) -> Self {
        // Extended state, and SS is restored.
        const FLAGS: u64 = 7;
        Self {
            return_address: restorer, flags: FLAGS, link: 0, stack,
            r8_to_r15: [
                frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15,
            ],
            rdi: frame.rdi, rsi: frame.rsi, rbp: frame.rbp, rbx: frame.rbx, rdx: frame.rdx,
            rax: frame.rax, rcx: frame.rcx, rsp: frame.rsp, rip: frame.rip, rflags: frame.rflags,
            segments: frame.cs & 0xffff | frame.ss << 48,
            error: 0, trap: 0, old_mask: mask, fault_address: 0, floating_point, reserved: [0; 8],
            mask, info: information(signal, sender),
        }
    }

    /// Tell the handler what the program did to cause the signal.
    pub fn describe(&mut self, fault: &Fault) {
        (self.error, self.trap, self.fault_address) = (fault.error, fault.trap, fault.page_address);
        // `si_addr` is where other signals name their sender.
        let [_, _, _, _, low, high, ..] = &mut self.info;
        (*low, *high) = (fault.address as u32, (fault.address >> 32) as u32);
        if let Some([detail, number]) = fault.call {
            let [_, error, _, _, _, _, call, architecture, ..] = &mut self.info;
            (*error, *call, *architecture) = (detail, number, seccomp::ARCHITECTURE);
        }
    }

    /// Let the process continue in its handler, with this frame at `address`.
    pub fn enter(frame: &mut IrqFrame, address: u64, handler: u64, signal: u32) {
        const CONTEXT: u64 = 8;
        const INFO: u64 = 312;
        frame.rdi = u64::from(signal);
        frame.rsi = address.wrapping_add(INFO);
        frame.rdx = address.wrapping_add(CONTEXT);
        frame.rax = 0;
        frame.rip = handler;
        frame.rsp = address;
        frame.cs = USER_CS_SELECTOR.into();
        frame.rflags &= !DIRECTION;
    }

    /// Let the process continue where the handler interrupted it, or return
    /// false if the program made that impossible.
    pub fn restore(&self, frame: &mut IrqFrame) -> bool {
        if self.rip >= USER_END {
            return false;
        }
        [
            frame.r8, frame.r9, frame.r10, frame.r11, frame.r12, frame.r13, frame.r14, frame.r15,
        ] = self.r8_to_r15;
        (frame.rdi, frame.rsi, frame.rbp, frame.rbx) = (self.rdi, self.rsi, self.rbp, self.rbx);
        (frame.rdx, frame.rax, frame.rcx) = (self.rdx, self.rax, self.rcx);
        (frame.rsp, frame.rip) = (self.rsp, self.rip);
        // A 64-bit program may contain 32-bit code.
        let is_narrow = self.segments as u16 == USER32_CS_SELECTOR;
        frame.cs = if is_narrow { USER32_CS_SELECTOR } else { USER_CS_SELECTOR }.into();
        frame.rflags = frame.rflags & !USER_FLAGS | self.rflags & USER_FLAGS;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender { code: -6, pid: 7, uid: 1000, status: 0, is_timer: false };

    #[test]
    fn a_handler_returns_to_the_interrupted_registers() {
        let before = IrqFrame {
            r8: 8, r9: 9, r10: 10, r11: 11, r12: 12, r13: 13, r14: 14, r15: 15, rdi: 1, rsi: 2,
            rbp: 3, rbx: 4, rdx: 5, rax: 6, rcx: 7, rsp: 0x7000, rip: 0x4000, rflags: 0x602,
            cs: 0x23, ss: 0x2b, vector: 0x80, error: 0,
        };
        let saved = SignalFrame::new(10, SENDER, &before, 0x5000, 1, [0, 2, 0], 0);
        assert_eq!(saved.segments, 0x2b << 48 | 0x23);
        let mut frame = before;
        SignalFrame::enter(&mut frame, 0x6000, 0x4444, 10);
        assert_eq!((frame.rdi, frame.rsi, frame.rdx), (10, 0x6000 + 312, 0x6008));
        assert_eq!((frame.rip, frame.rsp, frame.rflags), (0x4444, 0x6000, 0x202));
        assert_eq!(frame.cs, 0x33);
        frame.r15 = 0;
        frame.rflags = 0x246;
        assert!(saved.restore(&mut frame));
        assert_eq!(frame, before);
    }

    #[test]
    fn a_program_cannot_leave_user_memory_or_change_system_flags() {
        let mut frame = IrqFrame { rflags: 0x202, ..IrqFrame::default() };
        let mut saved = SignalFrame::new(1, SENDER, &frame, 0, 0, [0; 3], 0);
        saved.rip = USER_END;
        assert!(!saved.restore(&mut frame));
        saved.rip = 1;
        saved.rflags = u64::MAX;
        assert!(saved.restore(&mut frame));
        // Neither trap flag, I/O privilege, nested task nor virtual mode.
        assert_eq!(frame.rflags, 0x202 | USER_FLAGS);
        assert_eq!(frame.rflags & 0x2_7100, 0);
    }

    #[test]
    fn the_stack_is_aligned_as_after_a_call() {
        for top in 0x7000_0000..0x7000_0080u64 {
            let (state, frame) = places(top, 836).unwrap();
            assert_eq!((state % 64, frame % 16), (0, 8));
            assert!(state + 836 <= top && frame + FRAME_SIZE <= state);
        }
        assert_eq!(places(900, 836), None);
    }

    #[test]
    fn a_fault_is_described_in_the_information_and_the_context() {
        let fault = Fault {
            signal: 11, code: 2, address: 0x7f12_3456_7000, trap: 14, error: 7,
            page_address: 0x7f12_3456_7000,
            call: None,
        };
        let sender = Sender { code: fault.code, ..Sender::KERNEL };
        let mut saved = SignalFrame::new(11, sender, &IrqFrame::default(), 0, 0, [0; 3], 0);
        saved.describe(&fault);
        assert_eq!(saved.info.get(..7), Some(&[11, 0, 2, 0, 0x3456_7000, 0x7f12, 0][..]));
        assert_eq!((saved.error, saved.trap, saved.fault_address), (7, 14, 0x7f12_3456_7000));
    }

    #[test]
    fn the_information_names_the_sender() {
        let info = information(17, SENDER);
        assert_eq!(info.get(..7), Some(&[17, 0, -6i32 as u32, 0, 7, 1000, 0][..]));
    }
}
