//! Filters: small programs (Linux "classic BPF") that a program attaches to its
//! socket, where they decide how much of each message arrives, or to itself,
//! where they decide which system calls it can make.

/// The steps of a filter for messages. They fit in a page.
pub const MOST: usize = 512;
const WORDS: usize = 16;
/// Offsets from here on ask for facts that are not in the message.
const FACTS: u32 = 0xFFFF_F000;

/// One step, as the program stores it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub code: u16,
    /// The steps to skip if a comparison holds, and if not.
    pub yes: u8,
    pub no: u8,
    pub value: u32,
}

// The kinds of steps.
const LOAD: u16 = 0;
const LOAD_INDEX: u16 = 1;
const STORE: u16 = 2;
const STORE_INDEX: u16 = 3;
const COMPUTE: u16 = 4;
const JUMP: u16 = 5;
const RETURN: u16 = 6;
const MOVE: u16 = 7;

fn compute(operation: u16, a: u32, b: u32) -> Option<u32> {
    Some(match operation {
        0x00 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 => a.checked_div(b)?,
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a.checked_shl(b).unwrap_or(0),
        0x70 => a.checked_shr(b).unwrap_or(0),
        0x80 => a.wrapping_neg(),
        0x90 => a.checked_rem(b)?,
        0xA0 => a ^ b,
        _ => return None,
    })
}

fn holds(comparison: u16, a: u32, b: u32) -> Option<bool> {
    Some(match comparison {
        0x10 => a == b,
        0x20 => a > b,
        0x30 => a >= b,
        0x40 => a & b != 0,
        _ => return None,
    })
}

/// Whether every step is known, every jump stays inside, and the end is not
/// passed.
pub fn is_valid(steps: &[Step]) -> bool {
    let known = |(index, step): (usize, &Step)| {
        let Step { code, yes, no, value } = *step;
        let left = steps.len() - index - 1;
        let in_words = (value as usize) < WORDS;
        match code & 7 {
            LOAD => match code >> 3 {
                // A word, half or byte at a place, or at a place after X.
                0x04 | 0x05 | 0x06 | 0x08 | 0x09 | 0x0A => value < FACTS,
                0x00 | 0x10 => true,
                0x0C => in_words,
                _ => false,
            },
            LOAD_INDEX => match code >> 3 {
                0x00 | 0x10 => true,
                0x0C => in_words,
                0x16 => value < FACTS,
                _ => false,
            },
            STORE | STORE_INDEX => code >> 3 == 0 && in_words,
            COMPUTE => {
                let (operation, by_index) = (code & 0xF0, code & 8 != 0);
                code >> 8 == 0 && compute(operation, 1, 1).is_some()
                    && (by_index || value != 0 || !matches!(operation, 0x30 | 0x90))
                    && (by_index || value < 32 || !matches!(operation, 0x60 | 0x70))
            }
            JUMP if code == JUMP => (value as usize) < left,
            JUMP => {
                code >> 8 == 0 && holds(code & 0xF0, 0, 0).is_some()
                    && usize::from(yes.max(no)) < left
            }
            RETURN => matches!(code >> 3, 0 | 2),
            MOVE => matches!(code >> 3, 0 | 0x10),
            _ => false,
        }
    };
    let ends = steps.last().is_some_and(|step| step.code & 7 == RETURN);
    ends && steps.iter().enumerate().all(known)
}

/// How many bytes of a message to keep. `byte` reads one of its `length`.
pub fn run(steps: &[Step], length: u32, byte: impl Fn(u32) -> Option<u8>) -> u32 {
    keep(steps, length, byte).unwrap_or(0)
}

/// `None` if a step reads past the message.
fn keep(steps: &[Step], length: u32, byte: impl Fn(u32) -> Option<u8>) -> Option<u32> {
    // The number at a place starts with its highest byte.
    let number = |place: u32, bytes: u32| {
        (0..bytes).try_fold(0u32, |number, next| {
            Some(number << 8 | u32::from(byte(place.checked_add(next)?)?))
        })
    };
    let (mut a, mut x, mut words, mut next) = (0u32, 0u32, [0u32; WORDS], 0usize);
    loop {
        // Every jump leads forward, so this ends.
        let Step { code, yes, no, value } = *steps.get(next)?;
        next += 1;
        let operand = if code & 8 != 0 { x } else { value };
        let word = value as usize;
        match code & 7 {
            LOAD | LOAD_INDEX => {
                let bytes = match code >> 3 & 3 {
                    0 => 4,
                    1 => 2,
                    _ => 1,
                };
                let loaded = match code >> 5 {
                    0 => value,
                    1 => number(value, bytes)?,
                    2 => number(x.checked_add(value)?, bytes)?,
                    3 => *words.get(word)?,
                    4 => length,
                    _ => u32::from(byte(value)? & 0xF) * 4,
                };
                if code & 7 == LOAD { a = loaded } else { x = loaded }
            }
            STORE => *words.get_mut(word)? = a,
            STORE_INDEX => *words.get_mut(word)? = x,
            COMPUTE => a = compute(code & 0xF0, a, operand)?,
            JUMP if code == JUMP => next += word,
            JUMP => next += usize::from(if holds(code & 0xF0, a, operand)? { yes } else { no }),
            RETURN => return Some(if code >> 3 == 2 { a } else { value }),
            _ if code >> 3 == 0 => x = a,
            _ => a = x,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn step(code: u16, yes: u8, no: u8, value: u32) -> Step {
        Step { code, yes, no, value }
    }

    fn on(steps: &[Step], message: &[u8]) -> u32 {
        assert!(is_valid(steps));
        run(steps, message.len() as u32, |place| message.get(place as usize).copied())
    }

    #[test]
    fn a_filter_like_the_one_of_udev_picks_messages() {
        // Keep messages without the magic number, and those with one subsystem.
        let steps = [
            step(0x20, 0, 0, 8),
            step(0x15, 1, 0, 0xFEED_CAFE),
            step(0x06, 0, 0, u32::MAX),
            step(0x20, 0, 0, 12),
            step(0x15, 0, 1, 0x1234_5678),
            step(0x06, 0, 0, u32::MAX),
            step(0x06, 0, 0, 0),
        ];
        let message = |magic: u32, subsystem: u32| {
            let mut bytes = [0u8; 16];
            bytes[8..12].copy_from_slice(&magic.to_be_bytes());
            bytes[12..].copy_from_slice(&subsystem.to_be_bytes());
            bytes
        };
        assert_eq!(on(&steps, &message(0xFEED_CAFE, 0x1234_5678)), u32::MAX);
        assert_eq!(on(&steps, &message(0xFEED_CAFE, 1)), 0);
        assert_eq!(on(&steps, &message(1, 1)), u32::MAX);
        // Too short to have the number.
        assert_eq!(on(&steps, b"short"), 0);
    }

    #[test]
    fn steps_compute_store_and_jump() {
        let steps = [
            step(0x80, 0, 0, 0),    // A = length
            step(0x07, 0, 0, 0),    // X = A
            step(0x02, 0, 0, 3),    // word 3 = A
            step(0x50, 0, 0, 0),    // A = byte at X: none
            step(0x16, 0, 0, 0),
        ];
        assert_eq!(on(&steps, b"abc"), 0);
        let steps = [
            step(0xB1, 0, 0, 0),    // X = 4 * (byte 0 & 15)
            step(0x48, 0, 0, 1),    // A = half at X + 1
            step(0x54, 0, 0, 0xFF),
            step(0x0C, 0, 0, 0),    // A += X
            step(0x05, 0, 0, 1),
            step(0x06, 0, 0, 99),
            step(0x16, 0, 0, 0),
        ];
        assert_eq!(on(&steps, &[0x41, 0, 0, 0, 0, 1, 7]), 11);
    }

    #[test]
    fn broken_programs_are_refused() {
        const END: Step = step(0x06, 0, 0, 0);
        assert!(!is_valid(&[]));
        assert!(!is_valid(&[step(0x20, 0, 0, 0)]));
        for bad in [
            step(0x15, 1, 0, 0),            // past the end
            step(0x05, 0, 0, u32::MAX),
            step(0x02, 0, 0, 16),           // no such word
            step(0x34, 0, 0, 0),            // division by zero
            step(0x20, 0, 0, FACTS + 4),
            step(0xFFFF, 0, 0, 0),
        ] {
            assert!(!is_valid(&[bad, END]), "{bad:?}");
        }
        // X can still be zero.
        assert_eq!(on(&[step(0x3C, 0, 0, 0), step(0x06, 0, 0, 5)], b"x"), 0);
    }
}
