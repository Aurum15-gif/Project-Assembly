//! A disk that the loader has read into memory. It takes the commands of queue 1 in place of
//! a controller, so everything else works as with a real disk. Changes are lost when the
//! computer is turned off.

use super::{Command, IO_ENTRIES};

const FLUSH: u32 = 0;
const WRITE: u32 = 1;
const READ: u32 = 2;
/// The status "LBA Out of Range", and "Invalid Command Opcode".
const OUTSIDE: u32 = 0x80;
const UNKNOWN: u32 = 1;

/// What a command copies: between the page and this place of the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copy {
    pub is_write: bool,
    pub page: u64,
    pub offset: u64,
    pub bytes: u64,
}

/// What to do for a command on a disk with this size, or the status of its failure.
pub fn copy_of(command: &Command, disk_bytes: u64) -> Result<Option<Copy>, u32> {
    let &[first, _, _, _, _, _, page_low, page_high, _, _, low, high, count, ..] = command;
    let opcode = first & 0xFF;
    match opcode {
        FLUSH => return Ok(None),
        WRITE | READ => {}
        _ => return Err(UNKNOWN),
    }
    let wide = |low: u32, high: u32| u64::from(high) << 32 | u64::from(low);
    let bytes = (u64::from(count & 0xFFFF) + 1) * 512;
    let offset = wide(low, high).checked_mul(512).ok_or(OUTSIDE)?;
    if offset.checked_add(bytes).is_none_or(|end| end > disk_bytes) {
        return Err(OUTSIDE);
    }
    Ok(Some(Copy { is_write: opcode == WRITE, page: wide(page_low, page_high), offset, bytes }))
}

/// How far the disk is in both queues, which have the same length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    next: u32,
    phase: u32,
}

impl Progress {
    pub const START: Self = Self { next: 0, phase: 1 };

    /// Carry out all commands before `tail`. `run` gets the place of each, does what it says and
    /// returns its number and status; `end` gets the place and the last word of the completion.
    pub fn catch_up(&mut self, tail: u32, mut run: impl FnMut(u32) -> (u16, u32), mut end: impl FnMut(u32, u32)) {
        while self.next != tail && tail < IO_ENTRIES {
            let (cid, status) = run(self.next);
            end(self.next, status << 17 | self.phase << 16 | u32::from(cid));
            self.next += 1;
            if self.next == IO_ENTRIES {
                (self.next, self.phase) = (0, self.phase ^ 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Operation, Request};
    use super::*;
    use std::vec::Vec;

    #[test]
    fn commands_of_the_driver_name_their_place_on_the_disk() {
        const BYTES: u64 = 1 << 33;
        let last = BYTES / 512 - 8;
        for (op, is_write) in [(Operation::Read, false), (Operation::Write, true), (Operation::WriteFua, true)] {
            let command = Request { op, page: 0x1_2345_6000, lba: last, nlb: 7 }.command(5).unwrap();
            let copy = Copy { is_write, page: 0x1_2345_6000, offset: BYTES - 4096, bytes: 4096 };
            assert_eq!(copy_of(&command, BYTES), Ok(Some(copy)));
            assert_eq!(copy_of(&command, BYTES - 1), Err(OUTSIDE));
        }
        let command = Request { op: Operation::Read, page: 4096, lba: u64::MAX - 7, nlb: 7 }.command(5).unwrap();
        assert_eq!(copy_of(&command, BYTES), Err(OUTSIDE));
        assert_eq!(copy_of(&[5 << 16; 16], BYTES), Ok(None));
        assert_eq!(copy_of(&[9; 16], BYTES), Err(UNKNOWN));
    }

    #[test]
    fn completions_follow_the_commands_around_the_queue() {
        let mut progress = Progress::START;
        let mut words = Vec::new();
        for tail in [3, 3, 63, 0, 2] {
            progress.catch_up(tail, |place| (place as u16 + 100, u32::from(place == 1)), |place, word| words.push((place, word)));
        }
        assert_eq!(words.len(), 66);
        assert_eq!(words[..2], [(0, 1 << 16 | 100), (1, 1 << 17 | 1 << 16 | 101)]);
        assert_eq!(words[63..], [(63, 1 << 16 | 163), (0, 100), (1, 1 << 17 | 101)]);
        progress.catch_up(IO_ENTRIES, |_| unreachable!(), |_, _| unreachable!());
    }
}
