//! What `/sys/devices/system/cpu/cpuN` tells about each processor that runs programs:
//! with which others it shares a core and each cache.
//!
//! All processors have the same files, so there is one table for them. The rows of the
//! first one follow those of `system_files`, then come those of the next.

use super::{item, numbered, Body, Item, Line, Text, ITEMS, NAME_BYTES, ROOT};
use crate::process::processors::MOST;
use crate::syscall::affinity;
use core::arch::x86_64::{CpuidResult, __cpuid_count};
use core::ops::Range;

/// The directory of the first processor.
pub(super) const FIRST: usize = super::PROCESSORS + 5;

/// What a file tells about one processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::syscall) enum Told {
    Core,
    /// There is only one chip with processors.
    Chip,
    /// Those of the same core, as a list or as a mask.
    CoreMates { is_list: bool },
    ChipMates { is_list: bool },
    Cache(u8, CacheFact),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::syscall) enum CacheFact {
    Kind,
    Level,
    Size,
    Line,
    Ways,
    Sets,
    Mates { is_list: bool },
}

const CORE_FILES: [(&[u8], Told); 13] = [
    (b"core_id", Told::Core),
    (b"physical_package_id", Told::Chip),
    (b"die_id", Told::Chip),
    (b"core_cpus", Told::CoreMates { is_list: false }),
    (b"core_cpus_list", Told::CoreMates { is_list: true }),
    (b"thread_siblings", Told::CoreMates { is_list: false }),
    (b"thread_siblings_list", Told::CoreMates { is_list: true }),
    (b"package_cpus", Told::ChipMates { is_list: false }),
    (b"package_cpus_list", Told::ChipMates { is_list: true }),
    (b"core_siblings", Told::ChipMates { is_list: false }),
    (b"core_siblings_list", Told::ChipMates { is_list: true }),
    (b"die_cpus", Told::ChipMates { is_list: false }),
    (b"die_cpus_list", Told::ChipMates { is_list: true }),
];
const CACHE_FILES: [(&[u8], CacheFact); 8] = [
    (b"type", CacheFact::Kind),
    (b"level", CacheFact::Level),
    (b"size", CacheFact::Size),
    (b"coherency_line_size", CacheFact::Line),
    (b"ways_of_associativity", CacheFact::Ways),
    (b"number_of_sets", CacheFact::Sets),
    (b"shared_cpu_map", CacheFact::Mates { is_list: false }),
    (b"shared_cpu_list", CacheFact::Mates { is_list: true }),
];
/// The first level has one for instructions as well.
const CACHES: usize = 4;

/// The places in the table of one processor. `TOPOLOGY` is its own parent there, as
/// `CACHE` is: both are in the directory of the processor.
const TOPOLOGY: usize = 0;
const CACHE: usize = 1 + CORE_FILES.len();
const EACH: usize = CACHE + 1 + CACHES * PER_CACHE;
const PER_CACHE: usize = 1 + CACHE_FILES.len();

const fn table() -> [Item; EACH] {
    let mut items = [item(TOPOLOGY, b"topology", Body::Directory); EACH];
    let mut index = 0;
    while index < CORE_FILES.len() {
        let (name, told) = CORE_FILES[index];
        items[1 + index] = item(TOPOLOGY, name, Body::File(Text::Processor(0, told)));
        index += 1;
    }
    items[CACHE] = item(CACHE, b"cache", Body::Directory);
    let mut cache = 0;
    while cache < CACHES {
        let directory = CACHE + 1 + cache * PER_CACHE;
        items[directory] = numbered(CACHE, b"index", cache, Body::Directory);
        let mut index = 0;
        while index < CACHE_FILES.len() {
            let (name, fact) = CACHE_FILES[index];
            let told = Told::Cache(cache as u8, fact);
            items[directory + 1 + index] = item(directory, name, Body::File(Text::Processor(0, told)));
            index += 1;
        }
        cache += 1;
    }
    items
}

static TABLE: [Item; EACH] = table();

/// The processor that a row below its directory is about, and its place in the table.
fn place(row: usize) -> Option<(usize, usize)> {
    row.checked_sub(ITEMS).map(|own| (own / EACH, own % EACH)).filter(|&(number, _)| number < MOST)
}

pub(super) fn body(row: usize) -> Option<Body> {
    let (number, place) = place(row)?;
    Some(match TABLE.get(place)?.body {
        Body::File(Text::Processor(_, told)) => Body::File(Text::Processor(number as u8, told)),
        body => body,
    })
}

pub(super) fn parent(row: usize) -> usize {
    let Some((number, place)) = place(row) else { return ROOT };
    match TABLE.get(place) {
        Some(item) if usize::from(item.parent) != place => row - place + usize::from(item.parent),
        _ => FIRST + number,
    }
}

pub(super) fn name(row: usize) -> Option<&'static [u8; NAME_BYTES]> {
    Some(&TABLE.get(place(row)?.1)?.name)
}

/// The rows among which those in this directory are.
pub(super) fn below(directory: usize) -> Range<usize> {
    let number = match directory.checked_sub(FIRST) {
        None => return 0..ITEMS,
        Some(number) if number < MOST => number,
        Some(_) => place(directory).map_or(0, |(number, _)| number),
    };
    let first = ITEMS + number * EACH;
    first..first + EACH
}

/// Whether there is such a processor, and such a cache or any. The row is `FIRST` or a later one.
pub(super) fn is_there(row: usize) -> bool {
    let number = place(row).map_or(row - FIRST, |(number, _)| number);
    let cache = place(row).and_then(|(_, place)| place.checked_sub(CACHE));
    affinity::active() >> number & 1 != 0 && cache.is_none_or(|place| Cache::find(place.saturating_sub(1) / PER_CACHE).is_some())
}

/// Ask the processor. All are of the same kind.
fn ask(number: u32, part: u32) -> CpuidResult {
    // SAFETY: every x86-64 processor has this instruction, and tells the highest number.
    if __cpuid_count(0, 0).eax >= number {
        __cpuid_count(number, part)
    } else {
        CpuidResult { eax: 0, ebx: 0, ecx: 0, edx: 0 }
    }
}

struct Cache(CpuidResult);

impl Cache {
    fn find(index: usize) -> Option<Self> {
        Some(Self(ask(4, index as u32))).filter(|cache| cache.kind().is_some())
    }

    fn kind(&self) -> Option<&'static [u8]> {
        match self.0.eax & 31 {
            1 => Some(b"Data"),
            2 => Some(b"Instruction"),
            3 => Some(b"Unified"),
            _ => None,
        }
    }

    fn level(&self) -> u32 {
        self.0.eax >> 5 & 7
    }

    fn line(&self) -> u32 {
        (self.0.ebx & 0xFFF) + 1
    }

    fn ways(&self) -> u32 {
        (self.0.ebx >> 22) + 1
    }

    fn sets(&self) -> u64 {
        u64::from(self.0.ecx) + 1
    }

    fn bytes(&self) -> u64 {
        let parts = (self.0.ebx >> 12 & 0x3FF) + 1;
        self.sets() * u64::from(self.line()) * u64::from(parts) * u64::from(self.ways())
    }

    /// Processors that differ only in this many of the lowest bits share it.
    fn shared_bits(&self) -> u32 {
        u32::BITS - (self.0.eax >> 14 & 0xFFF).leading_zeros()
    }
}

/// The number that the hardware gives a processor.
fn hardware_number(index: usize) -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::processors::kernel::hardware_number(index);
    #[cfg(not(target_os = "none"))]
    (index as u32)
}

/// Processors that differ only in this many of the lowest bits are one core.
fn core_bits() -> u32 {
    ask(11, 0).eax & 31
}

/// The number of a processor's core, and how many cores there are.
pub(in crate::syscall) fn cores(index: usize) -> (u32, usize) {
    let (bits, active) = (core_bits(), affinity::active());
    let is_first = |&other: &usize| {
        let mates = mates(other, bits, active, hardware_number);
        mates != 0 && mates.trailing_zeros() == other as u32
    };
    (hardware_number(index) >> bits, (0..MOST).filter(is_first).count())
}

/// The processors of `active` that differ from this one only in so many of the lowest
/// bits of their numbers.
fn mates(index: usize, bits: u32, active: u64, number: impl Fn(usize) -> u32) -> u64 {
    let group = |index| number(index).checked_shr(bits).unwrap_or(0);
    (0..MOST).filter(|&other| active >> other & 1 != 0 && group(other) == group(index))
        .fold(0, |all, other| all | 1 << other)
}

/// Add a set of processors as Linux does. A mask has a digit for every four that there are.
fn push_set(line: &mut Line, set: u64, active: u64, is_list: bool) {
    if is_list {
        line.push_ranges(set);
    } else {
        line.push_padded(set, 16, (u64::BITS - active.leading_zeros()).div_ceil(4));
    }
}

pub(super) fn push(line: &mut Line, index: u8, told: Told) {
    let (index, active) = (usize::from(index), affinity::active());
    match told {
        Told::Core => line.push_number((hardware_number(index) >> core_bits()).into(), 10),
        Told::Chip => line.push(b"0"),
        Told::CoreMates { is_list } => {
            push_set(line, mates(index, core_bits(), active, hardware_number), active, is_list);
        }
        Told::ChipMates { is_list } => push_set(line, active, active, is_list),
        Told::Cache(number, fact) => {
            if let Some(cache) = Cache::find(number.into()) {
                push_cache(line, &cache, index, fact, active);
            }
        }
    }
    line.push(b"\n");
}

fn push_cache(line: &mut Line, cache: &Cache, index: usize, fact: CacheFact, active: u64) {
    match fact {
        CacheFact::Kind => line.push(cache.kind().unwrap_or(&[])),
        CacheFact::Level => line.push_number(cache.level().into(), 10),
        CacheFact::Size => {
            line.push_number(cache.bytes() / 1024, 10);
            line.push(b"K");
        }
        CacheFact::Line => line.push_number(cache.line().into(), 10),
        CacheFact::Ways => line.push_number(cache.ways().into(), 10),
        CacheFact::Sets => line.push_number(cache.sets(), 10),
        CacheFact::Mates { is_list } => {
            push_set(line, mates(index, cache.shared_bits(), active, hardware_number), active, is_list);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{step, PROCESSORS};
    use super::*;

    #[test]
    fn processors_with_the_same_upper_bits_belong_together() {
        // Two for each core, of which the first four and then the others were found.
        let number = |index: usize| [0, 2, 4, 6, 1, 3, 5, 7][index];
        assert_eq!(mates(1, 1, 0xFF, number), 0b10_0010);
        assert_eq!(mates(6, 1, 0xFF, number), 0b100_0100);
        assert_eq!(mates(6, 1, 0xF, number), 0b100);
        assert_eq!(mates(3, 0, 0xFF, number), 0b1000);
        assert_eq!(mates(3, 32, 0xFF, number), 0xFF);
    }

    #[test]
    fn a_mask_has_a_digit_for_every_four() {
        for (set, active, mask, list) in [
            (0b100_0001, 0xFFF, "041", "0,6"), (1, 1, "1", "0"), (0xF, 0x1F, "0f", "0-3"), (0xFFFF, 0xFFFF, "ffff", "0-15"),
        ] {
            for (is_list, text) in [(false, mask), (true, list)] {
                let mut line = Line::EMPTY;
                push_set(&mut line, set, active, is_list);
                assert_eq!(line.text(), text.as_bytes());
            }
        }
    }

    #[test]
    fn a_cache_is_described_by_the_processor() {
        // The largest cache of an i5-11400: 12 MiB for all, and the data cache of a core.
        let answer = |eax, ebx, ecx| Cache(CpuidResult { eax, ebx, ecx, edx: 0 });
        let text = |cache: &Cache, fact| {
            let mut line = Line::EMPTY;
            push_cache(&mut line, cache, 0, fact, 1);
            String::from_utf8(line.text().to_vec()).unwrap()
        };
        let largest = answer(0x1C03_C163, 0x02C0_003F, 0x3FFF);
        let data = answer(0x1C00_4121, 0x02C0_003F, 0x3F);
        let facts = [CacheFact::Kind, CacheFact::Level, CacheFact::Size, CacheFact::Line, CacheFact::Ways, CacheFact::Sets];
        assert_eq!(facts.map(|fact| text(&largest, fact)), ["Unified", "3", "12288K", "64", "12", "16384"]);
        assert_eq!(facts.map(|fact| text(&data, fact)), ["Data", "1", "48K", "64", "12", "64"]);
        assert_eq!((largest.shared_bits(), data.shared_bits()), (4, 1));
        assert!(answer(0, 0, 0).kind().is_none());
    }

    #[test]
    fn every_row_is_found_by_its_name() {
        for number in 0..MOST {
            for row in below(FIRST + number) {
                assert_eq!(below(parent(row)), below(FIRST + number));
                assert_eq!(super::super::parent(row), parent(row));
                let short = super::super::name(row);
                assert!(!short.is_empty() && short != b"cpu0");
                let same = below(row).filter(|&other| parent(other) == parent(row) && super::super::name(other) == short);
                assert_eq!(same.collect::<Vec<_>>(), [row]);
            }
        }
        assert_eq!(body(ITEMS + MOST * EACH), None);
    }

    #[test]
    fn only_processors_that_run_programs_are_shown() {
        // Tests have one processor.
        let cpu = PROCESSORS + 1;
        assert_eq!(step(cpu, b"cpu0", true), Ok(FIRST));
        let file = step(cpu, b"cpu0/topology/thread_siblings_list", true).unwrap();
        assert_eq!(body(file), Some(Body::File(Text::Processor(0, Told::CoreMates { is_list: true }))));
        assert_eq!(super::super::current_text(Text::Processor(0, Told::CoreMates { is_list: true })).text(), b"0\n");
        assert!(step(cpu, b"cpu1", true).is_err());
        assert_eq!(cores(0), (0, 1));
        let names = |directory| (0..).map_while(|position| super::super::entry(directory, position)).flatten()
            .map(|(_, name)| String::from_utf8(name.as_ref().to_vec()).unwrap()).collect::<Vec<_>>();
        assert_eq!(names(cpu), [".", "..", "online", "possible", "present", "cpu0"]);
        assert_eq!(names(FIRST).get(..3), Some(&[".", "..", "topology"].map(String::from)[..]));
        assert_eq!(names(ITEMS).len(), 2 + CORE_FILES.len());
    }
}
