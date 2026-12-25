//! What a signal handler of a 32-bit program finds on its stack: the `sigframe` and the
//! `rt_sigframe` of Linux for the 80386.

use super::fault::Fault;
use super::segments::Segments;
use super::signal_frame::{information, DIRECTION, USER_FLAGS};
use super::Sender;
use crate::cpu::user_descriptors::{USER32_CS_SELECTOR, USER_DS_SELECTOR};
use crate::irq_frame::IrqFrame;
use crate::syscall::{i386, seccomp};

/// `struct sigcontext`: the registers, as words.
type Context = [u32; 22];

/// How many words the frame has, with and without information about the signal.
const PLAIN: usize = 183;
const INFORMED: usize = 67;
/// The largest frame.
pub type Words = [u32; PLAIN];

/// Where a plain frame keeps the blocked signals from 33 on.
const PLAIN_MASK: usize = 180;
const PLAIN_CONTEXT: usize = 2;
const INFORMATION: usize = 4;
const RECORD: usize = 36;
const INFORMED_CONTEXT: usize = RECORD + 5;
const INFORMED_MASK: usize = INFORMED_CONTEXT + 22;

/// The floating-point registers start in the form of the 80387, which `fxsave` does not write.
pub const OLD_STATE: u64 = 112;

pub const fn frame_size(is_informed: bool) -> u64 {
    4 * if is_informed { INFORMED } else { PLAIN } as u64
}

/// Where a handler's stack starts if it may use memory below `top`: the addresses of the
/// floating-point registers, whose new form has `size` bytes, and of the frame.
pub fn places(top: u64, size: u64, is_informed: bool) -> Option<(u64, u64)> {
    let state = (top.checked_sub(size)? & !63).checked_sub(OLD_STATE)?;
    // On entry the stack pointer is 4 bytes below a multiple of 16, as after a call.
    let frame = (state.checked_sub(frame_size(is_informed))?.checked_add(4)? & !15).checked_sub(4)?;
    Some((state, frame))
}

/// What the handler is told.
pub struct Delivery<'a> {
    pub signal: u32,
    pub sender: Sender,
    pub fault: Option<&'a Fault>,
    pub restorer: u64,
    /// The signals that are blocked again after the handler.
    pub mask: u64,
    /// The alternate stack: address, flags and size.
    pub stack: [u64; 3],
    pub floating_point: u64,
    pub is_informed: bool,
}

fn context(frame: &IrqFrame, segments: &Segments, delivery: &Delivery) -> Context {
    let [data, extra, fs, gs] = segments.selectors.map(u32::from);
    let (trap, error, address) =
        delivery.fault.map_or((0, 0, 0), |fault| (fault.trap as u32, fault.error as u32, fault.page_address as u32));
    [
        gs, fs, extra, data, frame.rdi as u32, frame.rsi as u32, frame.rbp as u32, frame.rsp as u32, frame.rbx as u32,
        frame.rdx as u32, frame.rcx as u32, frame.rax as u32, trap, error, frame.rip as u32, frame.cs as u32,
        frame.rflags as u32, frame.rsp as u32, frame.ss as u32, delivery.floating_point as u32, delivery.mask as u32,
        address,
    ]
}

fn put(words: &mut Words, at: usize, from: &[u32]) {
    for (place, &word) in words.iter_mut().skip(at).zip(from) {
        *place = word;
    }
}

/// The frame for `address`, of which `frame_size` bytes are used.
pub fn build(frame: &IrqFrame, segments: &Segments, address: u64, delivery: &Delivery) -> Words {
    let mut words = [0; PLAIN];
    let context = context(frame, segments, delivery);
    put(&mut words, 0, &[delivery.restorer as u32, delivery.signal]);
    if !delivery.is_informed {
        put(&mut words, PLAIN_CONTEXT, &context);
        put(&mut words, PLAIN_MASK, &[(delivery.mask >> 32) as u32]);
        return words;
    }
    let place = |word: usize| (address as u32).wrapping_add(4 * word as u32);
    put(&mut words, 2, &[place(INFORMATION), place(RECORD)]);
    let mut wide = information(delivery.signal, delivery.sender);
    if let Some(fault) = delivery.fault {
        let [_, error, _, _, low, high, call, architecture, ..] = &mut wide;
        (*low, *high) = (fault.address as u32, 0);
        if let Some([detail, number]) = fault.call {
            (*error, *call, *architecture) = (detail, number, seccomp::NARROW_ARCHITECTURE);
        }
    }
    put(&mut words, INFORMATION, &i386::signal_information(&wide));
    // The state behind the old one is there too.
    let [stack, flags, size] = delivery.stack.map(|word| word as u32);
    put(&mut words, RECORD, &[1, 0, stack, flags, size]);
    put(&mut words, INFORMED_CONTEXT, &context);
    put(&mut words, INFORMED_MASK, &[delivery.mask as u32, (delivery.mask >> 32) as u32]);
    words
}

/// Let the program continue in its handler, with such a frame at `address`.
pub fn enter(frame: &mut IrqFrame, address: u64, handler: u64, delivery: &Delivery) {
    let place = |word: usize| address.wrapping_add(4 * word as u64) & 0xffff_ffff;
    // Some handlers take their arguments from registers.
    let [information, record] = if delivery.is_informed { [place(INFORMATION), place(RECORD)] } else { [0; 2] };
    (frame.rax, frame.rdx, frame.rcx) = (delivery.signal.into(), information, record);
    (frame.rip, frame.rsp, frame.cs) = (handler, address, USER32_CS_SELECTOR.into());
    frame.rflags &= !DIRECTION;
}

/// The segment registers for a handler.
pub fn segments_of_handler(own: Segments) -> Segments {
    let [_, _, fs, gs] = own.selectors;
    Segments { selectors: [USER_DS_SELECTOR, USER_DS_SELECTOR, fs, gs], ..own }
}

/// What to restore besides the registers in the frame.
pub struct Restored {
    pub selectors: [u16; 4],
    pub mask: u64,
    /// The alternate stack, if the frame has it.
    pub stack: Option<[u64; 3]>,
    pub floating_point: u64,
}

/// Let the program continue where the handler interrupted it.
pub fn restore(words: &Words, frame: &mut IrqFrame, is_informed: bool) -> Option<Restored> {
    let word = |at: usize| words.get(at).copied();
    let at = if is_informed { INFORMED_CONTEXT } else { PLAIN_CONTEXT };
    let context: &Context = words.get(at..)?.first_chunk()?;
    let [gs, fs, extra, data, rdi, rsi, rbp, rsp, rbx, rdx, rcx, rax, _, _, rip, _, flags, _, _, floating_point, low, _] =
        *context;
    for (register, word) in [
        (&mut frame.rdi, rdi), (&mut frame.rsi, rsi), (&mut frame.rbp, rbp), (&mut frame.rsp, rsp),
        (&mut frame.rbx, rbx), (&mut frame.rdx, rdx), (&mut frame.rcx, rcx), (&mut frame.rax, rax),
        (&mut frame.rip, rip),
    ] {
        *register = word.into();
    }
    frame.rflags = frame.rflags & !USER_FLAGS | u64::from(flags) & USER_FLAGS;
    frame.cs = USER32_CS_SELECTOR.into();
    let join = |low: u32, high: u32| u64::from(high) << 32 | u64::from(low);
    let (mask, stack) = if is_informed {
        let stack = [word(RECORD + 2)?, word(RECORD + 3)?, word(RECORD + 4)?].map(u64::from);
        (join(word(INFORMED_MASK)?, word(INFORMED_MASK + 1)?), Some(stack))
    } else {
        (join(low, word(PLAIN_MASK)?), None)
    };
    let selectors = [data, extra, fs, gs].map(|selector| selector as u16);
    Some(Restored { selectors, mask, stack, floating_point: floating_point.into() })
}

/// The registers of the 80387 in its own form, from the start of what `fxsave` writes.
pub fn old_state(new: &[u8; 512]) -> [u8; OLD_STATE as usize] {
    let half = |at: usize| u16::from_le_bytes([new.get(at).copied().unwrap_or(0), new.get(at + 1).copied().unwrap_or(0)]);
    let (control, status, used) = (half(0), half(2), half(4));
    let register = |index: usize| new.get(32 + 16 * index..).and_then(|rest| rest.first_chunk::<10>()).copied().unwrap_or([0; 10]);
    let first = usize::from(status >> 11 & 7);
    let mut tags = 0u32;
    for place in 0..8usize {
        let value = register(place.wrapping_sub(first) & 7);
        let [low @ .., nine, ten] = value;
        let (number, exponent) = (u64::from_le_bytes(low), u16::from_le_bytes([nine, ten]) & 0x7fff);
        let tag = match exponent {
            _ if used >> place & 1 == 0 => 3,
            0x7fff => 2,
            0 if number == 0 => 1,
            0 => 2,
            _ if number >> 63 != 0 => 0,
            _ => 2,
        };
        tags |= tag << (2 * place);
    }
    let word = |at: usize| u32::from(half(at)) | u32::from(half(at + 2)) << 16;
    let words = [
        0xffff_0000 | u32::from(control), 0xffff_0000 | u32::from(status), 0xffff_0000 | tags,
        word(8), u32::from(USER32_CS_SELECTOR) | u32::from(half(6)) << 16, word(16), 0xffff_0000 | u32::from(USER_DS_SELECTOR),
    ];
    let mut old = [0; OLD_STATE as usize];
    let bytes = words.into_iter().flat_map(u32::to_le_bytes).chain((0..8).flat_map(register))
        // That the new form follows is said by a zero.
        .chain(u32::from(status).to_le_bytes());
    for (place, byte) in old.iter_mut().zip(bytes) {
        *place = byte;
    }
    old
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender { code: 0, pid: 7, uid: 1000, status: 0, is_timer: false };

    fn before() -> IrqFrame {
        IrqFrame {
            rdi: 1, rsi: 2, rbp: 3, rbx: 4, rdx: 5, rax: 6, rcx: 7, rsp: 0xFFFF_7000, rip: 0x804_9000,
            rflags: 0x602, cs: 0x23, ss: 0x2b, vector: 0x80, ..IrqFrame::default()
        }
    }

    fn delivery(is_informed: bool) -> Delivery<'static> {
        Delivery {
            signal: 10, sender: SENDER, fault: None, restorer: 0xF700_1000, mask: 5 << 32 | 1, stack: [0x9000, 1, 8192],
            floating_point: 0xFFFF_6F00, is_informed,
        }
    }

    #[test]
    fn a_handler_returns_to_the_interrupted_registers() {
        let own = Segments { selectors: [0x2b, 0x2b, 0, 0x63], entries: [1, 0, 0] };
        for is_informed in [false, true] {
            let delivery = delivery(is_informed);
            let words = build(&before(), &own, 0xFFFF_6000, &delivery);
            assert_eq!(words[..2], [0xF700_1000, 10]);
            let mut frame = before();
            enter(&mut frame, 0xFFFF_6000, 0x804_8000, &delivery);
            let expected = if is_informed { [0xFFFF_6010, 0xFFFF_6090] } else { [0; 2] };
            assert_eq!([frame.rdx, frame.rcx], expected);
            assert_eq!((frame.rax, frame.rip, frame.rsp, frame.rflags), (10, 0x804_8000, 0xFFFF_6000, 0x202));
            frame.rbx = 0;
            let restored = restore(&words, &mut frame, is_informed).unwrap();
            assert_eq!(frame, before());
            assert_eq!((restored.selectors, restored.mask), (own.selectors, 5 << 32 | 1));
            assert_eq!(restored.stack, is_informed.then_some([0x9000, 1, 8192]));
            assert_eq!(restored.floating_point, 0xFFFF_6F00);
        }
    }

    #[test]
    fn the_information_is_where_the_handler_looks() {
        let words = build(&before(), &Segments::new(true), 0xFFFF_6000, &delivery(true));
        assert_eq!(words[2..9], [0xFFFF_6010, 0xFFFF_6090, 10, 0, 0, 7, 1000]);
        let fault = Fault { signal: 11, code: 1, address: 0x1234, trap: 14, error: 6, page_address: 0x1234, call: None };
        let told = Delivery { signal: 11, sender: Sender { code: 1, ..Sender::KERNEL }, fault: Some(&fault), ..delivery(true) };
        let words = build(&before(), &Segments::new(true), 0xFFFF_6000, &told);
        assert_eq!(words[4..8], [11, 0, 1, 0x1234]);
        // The exception, its error and the address in the registers.
        assert_eq!((words[41 + 12], words[41 + 13], words[41 + 21]), (14, 6, 0x1234));
    }

    #[test]
    fn a_program_cannot_change_system_flags_or_become_a_64_bit_one() {
        let mut words = build(&before(), &Segments::new(true), 0, &delivery(false));
        words[2 + 15] = 0x33;
        words[2 + 16] = u32::MAX;
        let mut frame = IrqFrame { rflags: 0x202, ..before() };
        restore(&words, &mut frame, false).unwrap();
        assert_eq!((frame.cs, frame.rflags), (0x23, 0x202 | USER_FLAGS));
    }

    #[test]
    fn the_stack_is_aligned_as_after_a_call() {
        for top in 0xF000_0000..0xF000_0080u64 {
            for is_informed in [false, true] {
                let (state, frame) = places(top, 836, is_informed).unwrap();
                assert_eq!(((state + OLD_STATE) % 64, (frame + 4) % 16), (0, 0));
                assert!(state + OLD_STATE + 836 <= top && frame + frame_size(is_informed) <= state);
            }
        }
        assert_eq!(places(1000, 836, true), None);
    }

    #[test]
    fn the_old_form_says_which_registers_are_used() {
        let mut new = [0; 512];
        new[..2].copy_from_slice(&0x37Fu16.to_le_bytes());
        // Two values, 1.0 at the top and 0 below it.
        new[2..4].copy_from_slice(&(6u16 << 11).to_le_bytes());
        new[4] = 0b1100_0000;
        new[32..42].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
        let old = old_state(&new);
        assert_eq!(old[..4], [0x7F, 3, 0xFF, 0xFF]);
        assert_eq!(u32::from_le_bytes(old[8..12].try_into().unwrap()), 0xFFFF_0000 | 0b0100_1111_1111_1111);
        assert_eq!(old[28..38], new[32..42]);
        assert_eq!(old[110..], [0, 0]);
    }
}
