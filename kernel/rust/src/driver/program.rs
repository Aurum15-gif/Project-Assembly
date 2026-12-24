//! Which parts of a driver's file go where.

use super::{BASE, PAGE, PROGRAM_END};

const MOST_PARTS: usize = 4;
const HEADER: usize = 64;
const PART: usize = 56;
const LOAD: u32 = 1;
const EXECUTE: u32 = 1;
const WRITE: u32 = 2;

/// A range of pages with the same rights.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Part {
    pub start: u64,
    /// Bytes in memory. Those after the ones from the file are zero.
    pub bytes: u64,
    pub place_in_file: u64,
    pub bytes_in_file: u64,
    pub may_write: bool,
    pub may_execute: bool,
}

#[derive(Debug, PartialEq)]
pub struct Program {
    pub entry: u64,
    pub parts: [Part; MOST_PARTS],
}

fn number(bytes: &[u8], at: usize, length: usize) -> Option<u64> {
    let bytes = bytes.get(at..at.checked_add(length)?)?;
    Some(bytes.iter().rev().fold(0, |number, &byte| number << 8 | u64::from(byte)))
}

impl Program {
    /// Read the header of an ELF file. `start` is its first page.
    pub fn read(start: &[u8], file_bytes: u64) -> Option<Self> {
        // 64 bits, little end first, version 1; a fixed address; x86-64.
        if number(start, 0, 8)? & 0x00FF_FFFF_FFFF_FFFF != 0x01_0102_464C_457F
            || number(start, 16, 4)? != 62 << 16 | 2
            || number(start, 32, 8)? != HEADER as u64
            || number(start, 54, 2)? != PART as u64
        {
            return None;
        }
        let count = number(start, 56, 2)? as usize;
        let mut program = Self { entry: number(start, 24, 8)?, parts: [Part::default(); MOST_PARTS] };
        if count > MOST_PARTS {
            return None;
        }
        let mut free = BASE;
        for (place, part) in program.parts.iter_mut().enumerate().take(count) {
            let header = start.get(HEADER + place * PART..)?;
            let flags = number(header, 4, 4)? as u32;
            *part = Part {
                start: number(header, 16, 8)?,
                bytes: number(header, 40, 8)?,
                place_in_file: number(header, 8, 8)?,
                bytes_in_file: number(header, 32, 8)?,
                may_write: flags & WRITE != 0,
                may_execute: flags & EXECUTE != 0,
            };
            let is_sound = number(header, 0, 4)? as u32 == LOAD
                && part.start % PAGE == 0
                && part.start >= free
                && part.start <= PROGRAM_END
                && part.bytes <= PROGRAM_END - part.start
                && part.bytes_in_file <= part.bytes
                && part.place_in_file.checked_add(part.bytes_in_file)? <= file_bytes
                && !(part.may_write && part.may_execute);
            if !is_sound {
                return None;
            }
            free = (part.start + part.bytes).next_multiple_of(PAGE);
        }
        let entry = program.entry;
        program.parts.iter()
            .any(|part| part.may_execute && entry >= part.start && entry - part.start < part.bytes_in_file)
            .then_some(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Code of 100 bytes, and data that is longer in memory than in the file.
    fn file() -> Vec<u8> {
        let mut file = std::vec![0; 4096];
        file[..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        put(&mut file, 16, 2, 2);
        put(&mut file, 18, 62, 2);
        put(&mut file, 24, BASE + 0x1010, 8);
        put(&mut file, 32, 64, 8);
        put(&mut file, 54, 56, 2);
        put(&mut file, 56, 2, 2);
        for (at, flags, place, start, stored, bytes) in
            [(64, 5, 0x1000, BASE + 0x1000, 100, 100), (120, 6, 0x2000, BASE + 0x2000, 10, 0x5000)]
        {
            put(&mut file, at, 1, 4);
            put(&mut file, at + 4, flags, 4);
            put(&mut file, at + 8, place, 8);
            put(&mut file, at + 16, start, 8);
            put(&mut file, at + 32, stored, 8);
            put(&mut file, at + 40, bytes, 8);
        }
        file
    }

    fn put(file: &mut [u8], at: usize, value: u64, length: usize) {
        file[at..at + length].copy_from_slice(&value.to_le_bytes()[..length]);
    }

    #[test]
    fn a_driver_has_code_and_data() {
        let program = Program::read(&file(), 0x200A).unwrap();
        assert_eq!(program.entry, BASE + 0x1010);
        let [code, data, rest @ ..] = program.parts;
        assert!(code.may_execute && !code.may_write && code.place_in_file == 0x1000);
        assert!(data.may_write && !data.may_execute && data.bytes == 0x5000 && data.bytes_in_file == 10);
        assert_eq!(rest, [Part::default(); 2]);
    }

    #[test]
    fn other_files_are_refused() {
        assert_eq!(Program::read(&file(), 0x2009), None, "the file is too short");
        assert_eq!(Program::read(&file()[..150], 0x200A), None, "the header is not complete");
        assert_eq!(Program::read(&[], 0), None);
        for (at, value, length, what) in [
            (0, 0, 1, "not ELF"),
            (16, 1, 2, "not linked"),
            (18, 3, 2, "another processor"),
            (24, BASE + 0x2000, 8, "the entry is in the data"),
            (24, BASE + 0x1064, 8, "the entry is behind the code"),
            (56, 5, 2, "too many parts"),
            (64, 3, 4, "wants an interpreter"),
            (68, 7, 4, "code that can be written"),
            (72, u64::MAX, 8, "a place beyond every file"),
            (80, BASE + 0x1008, 8, "not on a page"),
            (80, BASE - 0x1000, 8, "below the area"),
            (80, u64::MAX - 0xFFF, 8, "above the area"),
            (104, 99, 8, "less memory than file"),
            (136, BASE + 0x1000, 8, "two parts on one page"),
            (160, u64::MAX, 8, "longer than the area"),
        ] {
            let mut file = file();
            put(&mut file, at, value, length);
            assert_eq!(Program::read(&file, 0x200A), None, "{what}");
        }
    }
}
