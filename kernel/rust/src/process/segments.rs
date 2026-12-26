//! The segment registers of a thread. 64-bit programs do not use them. A 32-bit program has
//! no other way to find a thread's own data: `set_thread_area` describes where they are in
//! one of three entries of the processor's table, and the program names it in GS.

use crate::cpu::user_descriptors::{GDT_THREAD_ENTRY, USER32_CS_SELECTOR, USER_CS_SELECTOR, USER_DS_SELECTOR};

const EINVAL: i64 = -22;
const ESRCH: i64 = -3;
pub const ENTRIES: usize = 3;

/// `struct user_desc`: the number of the entry, the address, the limit and the kind.
pub type Description = [u32; 4];

const WIDE_OPERANDS: u32 = 1;
const CONTENTS: u32 = 3 << 1;
const READ_ONLY: u32 = 1 << 3;
const COUNTS_PAGES: u32 = 1 << 4;
const ABSENT: u32 = 1 << 5;
const USEABLE: u32 = 1 << 6;

const PRESENT: u64 = 1 << 47;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segments {
    /// DS, ES, FS and GS.
    pub selectors: [u16; 4],
    /// The thread's entries of the table.
    pub entries: [u64; ENTRIES],
}

/// The entry of the processor's table for this description. An empty one gives zero.
fn descriptor([_, base, limit, kind]: Description) -> Result<u64, i64> {
    let is_empty = base == 0 && limit == 0 && matches!(kind & 0x7f, 0 | 0x28);
    if is_empty {
        return Ok(0);
    }
    // Only data, and only for 32-bit code. The stack may be one that grows downwards.
    if kind & WIDE_OPERANDS == 0 || kind & CONTENTS > 1 << 1 || kind & ABSENT != 0 {
        return Err(EINVAL);
    }
    let has = |bit: u32| u64::from(kind & bit != 0);
    let (base, limit) = (u64::from(base), u64::from(limit));
    let access = 0xF1 | (1 - has(READ_ONLY)) << 1 | u64::from(kind & CONTENTS) << 1;
    let flags = has(USEABLE) | 1 << 2 | has(COUNTS_PAGES) << 3;
    Ok(limit & 0xffff | (base & 0xff_ffff) << 16 | access << 40 | (limit >> 16 & 0xf) << 48 | flags << 52
        | (base >> 24) << 56)
}

/// What `get_thread_area` tells about an entry.
fn description(number: u32, entry: u64) -> Description {
    if entry == 0 {
        return [number, 0, 0, READ_ONLY | ABSENT];
    }
    let bit = |at: u32, flag: u32| if entry >> at & 1 != 0 { flag } else { 0 };
    let base = (entry >> 16 & 0xff_ffff | entry >> 56 << 24) as u32;
    let limit = (entry & 0xffff | entry >> 32 & 0xf_0000) as u32;
    let read_only = READ_ONLY ^ bit(41, READ_ONLY);
    let kind = bit(54, WIDE_OPERANDS) | (entry >> 42 & 3) as u32 * 2 | read_only | bit(55, COUNTS_PAGES) | bit(52, USEABLE);
    [number, base, limit, kind]
}

impl Segments {
    /// Those of a program that starts.
    pub const fn new(is_narrow: bool) -> Self {
        let data = if is_narrow { USER_DS_SELECTOR } else { 0 };
        Self { selectors: [data, data, 0, 0], entries: [0; ENTRIES] }
    }

    /// `set_thread_area`. The number of the entry that was changed.
    pub fn describe(&mut self, wanted: Description) -> Result<u32, i64> {
        let entry = descriptor(wanted)?;
        let place = match wanted[0] {
            u32::MAX => self.entries.iter().position(|&entry| entry == 0).ok_or(ESRCH)?,
            number => (number as usize).wrapping_sub(GDT_THREAD_ENTRY),
        };
        *self.entries.get_mut(place).ok_or(EINVAL)? = entry;
        Ok((GDT_THREAD_ENTRY + place) as u32)
    }

    /// `get_thread_area`.
    pub fn described(&self, number: u32) -> Result<Description, i64> {
        let entry = self.entries.get((number as usize).wrapping_sub(GDT_THREAD_ENTRY)).ok_or(EINVAL)?;
        Ok(description(number, *entry))
    }

    /// Where FS and GS lead if they name one of the thread's entries.
    pub fn bases(&self) -> [Option<u64>; 2] {
        let [_, _, fs, gs] = self.selectors;
        [fs, gs].map(|selector| match self.described(u32::from(selector >> 3)) {
            Ok([_, base, ..]) if self.may_hold(selector) => Some(base.into()),
            _ => None,
        })
    }

    /// Whether the processor would load this selector. For another one it reports an error, and
    /// to the kernel.
    fn may_hold(&self, selector: u16) -> bool {
        match selector | 3 {
            USER32_CS_SELECTOR | USER_DS_SELECTOR | USER_CS_SELECTOR => true,
            other => {
                let place = usize::from(other >> 3).wrapping_sub(GDT_THREAD_ENTRY);
                other & 4 == 0 && self.entries.get(place).is_some_and(|entry| entry & PRESENT != 0)
            }
        }
    }

    /// The selectors, with 0 for every one that cannot be loaded.
    fn loadable(&self) -> [u16; 4] {
        self.selectors.map(|selector| if self.may_hold(selector) { selector } else { 0 })
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    use super::*;
    use core::arch::asm;

    /// In the table of this processor.
    fn entries() -> *mut [u64; ENTRIES] {
        let mut register = [0u16; 5];
        // SAFETY: stores ten bytes: the size of the table and its address.
        unsafe { asm!("sgdt [{}]", in(reg) register.as_mut_ptr(), options(nostack, preserves_flags)) };
        let [_, first, second, third, fourth] = register.map(u64::from);
        ((first | second << 16 | third << 32 | fourth << 48) + 8 * GDT_THREAD_ENTRY as u64) as *mut [u64; ENTRIES]
    }

    /// What the running thread has.
    pub fn read() -> Segments {
        let [mut data, mut extra, mut fs, mut gs] = [0u16; 4];
        // SAFETY: reads four registers and this processor's table, which only it uses.
        unsafe {
            asm!("mov {0:x}, ds", "mov {1:x}, es", "mov {2:x}, fs", "mov {3:x}, gs",
                inout(reg) data, inout(reg) extra, inout(reg) fs, inout(reg) gs,
                options(nomem, nostack, preserves_flags));
            Segments { selectors: [data, extra, fs, gs], entries: entries().read() }
        }
    }

    /// Give the running thread these. The bases of FS and GS change with their selectors.
    pub fn write(segments: &Segments) {
        let [data, extra, fs, gs] = segments.loadable();
        // SAFETY: as above. The kernel uses none of the four registers, and the processor accepts
        // these selectors.
        unsafe {
            entries().write(segments.entries);
            asm!("mov ds, {0:x}", "mov es, {1:x}", "mov fs, {2:x}", "mov gs, {3:x}",
                in(reg) data, in(reg) extra, in(reg) fs, in(reg) gs,
                options(nostack, preserves_flags));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_register_leads_to_the_entry_that_it_names() {
        let mut segments = Segments::new(true);
        assert_eq!(segments.bases(), [None; 2]);
        segments.selectors[3] = 0x63;
        assert_eq!(segments.bases(), [None; 2]);
        segments.describe(USUAL).unwrap();
        assert_eq!(segments.bases(), [None, Some(0xF7D1_2340)]);
        segments.describe([12, 0x1000, 0xF_FFFF, 0x51]).unwrap();
        assert_eq!(segments.bases(), [None, Some(0x1000)]);
        segments.selectors = [0x2b, 0x2b, 0x67, 0x33];
        assert_eq!(segments.bases(), [None; 2]);
    }

    /// What glibc asks for.
    const USUAL: Description = [u32::MAX, 0xF7D1_2340, 0xF_FFFF, 0x51];

    #[test]
    fn an_entry_says_what_the_program_described() {
        let mut segments = Segments::new(true);
        assert_eq!(segments.describe(USUAL), Ok(12));
        assert_eq!(segments.entries, [0xF7DF_F3D1_2340_FFFF, 0, 0]);
        assert_eq!(segments.described(12), Ok([12, USUAL[1], USUAL[2], USUAL[3]]));
        assert_eq!(segments.described(13), Ok([13, 0, 0, 0x28]));
        assert_eq!((segments.described(11), segments.described(15)), (Err(EINVAL), Err(EINVAL)));
        for number in [13, 14] {
            assert_eq!(segments.describe(USUAL), Ok(number));
        }
        assert_eq!(segments.describe(USUAL), Err(ESRCH));
        assert_eq!(segments.describe([13, 0, 0, 0x28]), Ok(13));
        assert_eq!(segments.describe(USUAL), Ok(13));
    }

    #[test]
    fn only_data_for_32_bit_code_can_be_described() {
        let mut segments = Segments::new(true);
        for kind in [0x50, 0x51 | 2 << 1, 0x51 | 3 << 1, 0x51 | ABSENT] {
            assert_eq!(segments.describe([u32::MAX, 1, 1, kind]), Err(EINVAL), "{kind:x}");
        }
        for number in [0, 5, 11, 15, 0x8000_0000] {
            assert_eq!(segments.describe([number, 1, 1, 0x51]), Err(EINVAL));
        }
        for kind in [0x51, 0x59, 0x53, 0x41, 0x11] {
            assert_eq!(segments.describe([14, 0x1234_5678, 0xA_BCDE, kind]), Ok(14));
            assert_eq!(segments.described(14), Ok([14, 0x1234_5678, 0xA_BCDE, kind]), "{kind:x}");
        }
    }

    #[test]
    fn only_selectors_that_the_processor_accepts_are_loaded() {
        let mut segments = Segments::new(true);
        assert_eq!(segments.loadable(), [0x2B, 0x2B, 0, 0]);
        segments.selectors = [0x63, 0x23, 0x6B, 0x33];
        assert_eq!(segments.loadable(), [0, 0x23, 0, 0x33]);
        segments.describe(USUAL).unwrap();
        assert_eq!(segments.loadable(), [0x63, 0x23, 0, 0x33]);
        segments.selectors = [0x08, 0x10, 0x40, 0x67];
        assert_eq!(segments.loadable(), [0; 4]);
        assert_eq!(Segments::new(false).loadable(), [0; 4]);
    }
}
