//! Prospective direct-map layout planning (ported from
//! `direct_map_plan_build` in `kernel/mm/direct_map.asm`).
//!
//! The plan covers allocator-managed write-back-eligible RAM only. It never
//! maps, dereferences or zeroes physical memory: the returned virtual
//! addresses are prospective offsets, and `PLAN_ONLY` stays set until a later
//! backend installs and verifies every entry in a kernel-owned address space.
//! Every source range is fully checked before any output range is written.

use core::mem::size_of;

use super::direct_map_address::{
    ERROR_ADDRESS_WIDTH, ERROR_ALIAS, ERROR_INPUT, ERROR_NONE, ERROR_OVERFLOW, FLAG_LA57, FLAG_PLAN_ONLY,
    RANGE_FLAG_VALID,
};
use super::direct_map_resolver::{DirectMapInfo, DirectMapRange, FLAG_VALID, MAX_RANGES};
use super::records::{PagingInfo, PAGING_FLAG_VALID};

pub const ERROR_PAGING: u32 = 2;
pub const ERROR_USABLE: u32 = 3;
pub const ERROR_CAPACITY: u32 = 4;
pub const ERROR_RANGE: u32 = 6;

const PAGING_FLAG_LA57: u32 = 1 << 2;
const USABLE_FLAG_VALID: u32 = 1 << 0;
const USABLE_MAX_RANGES: u32 = 1024;
const PAGE_SHIFT: u32 = 12;
const PAGE_MASK: u64 = (1 << PAGE_SHIFT) - 1;

/// `MEMORY_USABLE_INFO` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryUsableInfo {
    pub flags: u32,
    pub candidate_count: u32,
    pub blocked_count: u32,
    pub output_count: u32,
    pub usable_bytes: u64,
    pub page_count: u64,
    pub ranges_pointer: u64,
    pub ranges_capacity: u32,
    pub reserved0: u32,
}

/// `MEMORY_USABLE_RANGE` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryUsableRange {
    pub base: u64,
    pub length: u64,
}

const _: () = {
    assert!(size_of::<MemoryUsableInfo>() == 48);
    assert!(size_of::<MemoryUsableRange>() == 16);
    assert!(size_of::<PagingInfo>() == 64);
};

/// Boot progress lines on the serial console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trace {
    Entered,
    InputsValidated,
    OutputInitialized,
    PagingModeValid,
    ValidatingRange(u64),
    RangeValidated(u64),
    AllRangesValidated,
    CopyStarting,
    CopyingRange(u64),
    RangeCopied(u64),
    Success,
}

fn disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 >= b.1 || b.0 >= a.1
}

fn extent(start: u64, size: u64) -> Result<(u64, u64), u32> {
    Ok((start, start.checked_add(size).ok_or(ERROR_OVERFLOW)?))
}

/// Build a plan into `info` and the `capacity` rows at `rows`; returns a
/// `DIRECT_MAP_ERROR_*` code. Once the five records are known to be valid and
/// disjoint, the output record is reset first and a failure leaves it with
/// zero flags and `last_error` set.
///
/// # Safety
/// Non-null, aligned pointers must name readable `PAGING_INFO` and
/// `MEMORY_USABLE_INFO` records (whose range table, once validated, is
/// readable for its capacity), a writable `DIRECT_MAP_INFO` and `capacity`
/// writable `DIRECT_MAP_RANGE` rows.
pub unsafe fn build(paging: u64, usable: u64, info: u64, rows: u64, capacity: u32, trace: &mut impl FnMut(Trace)) -> u32 {
    trace(Trace::Entered);
    let mut writable = false;
    // SAFETY: forwarded caller contract.
    let status = match unsafe { plan(paging, usable, info, rows, capacity, trace, &mut writable) } {
        Ok(()) => return ERROR_NONE,
        Err(status) => status,
    };
    if writable {
        let record = info as *mut DirectMapInfo;
        // SAFETY: a validated, disjoint, writable output record.
        unsafe {
            (*record).last_error = status;
            (*record).flags = 0;
        }
    }
    status
}

unsafe fn plan(
    paging: u64, usable: u64, info: u64, rows: u64, capacity: u32, trace: &mut impl FnMut(Trace), writable: &mut bool,
) -> Result<(), u32> {
    let aligned = |p: u64| p != 0 && p & 7 == 0;
    if !aligned(paging) || !aligned(usable) || !aligned(info) || !aligned(rows) || capacity == 0 || capacity > MAX_RANGES {
        return Err(ERROR_INPUT);
    }
    let paging_extent = extent(paging, size_of::<PagingInfo>() as u64)?;
    let usable_extent = extent(usable, size_of::<MemoryUsableInfo>() as u64)?;
    let info_extent = extent(info, size_of::<DirectMapInfo>() as u64)?;
    let rows_extent = extent(rows, u64::from(capacity) * size_of::<DirectMapRange>() as u64)?;

    // SAFETY: aligned, readable source record (caller contract).
    let source: MemoryUsableInfo = unsafe { core::ptr::read(usable as *const MemoryUsableInfo) };
    if source.flags != USABLE_FLAG_VALID
        || source.reserved0 != 0
        || source.output_count > USABLE_MAX_RANGES
        || source.output_count > source.ranges_capacity
    {
        return Err(ERROR_USABLE);
    }
    if source.output_count > capacity {
        return Err(ERROR_CAPACITY);
    }
    let sources = source.ranges_pointer;
    if source.ranges_capacity == 0 || source.ranges_capacity > USABLE_MAX_RANGES || !aligned(sources) {
        return Err(ERROR_USABLE);
    }
    let sources_extent = extent(sources, u64::from(source.ranges_capacity) * size_of::<MemoryUsableRange>() as u64)?;
    let records = [sources_extent, rows_extent, paging_extent, usable_extent, info_extent];
    for (i, a) in records.iter().enumerate() {
        if records.iter().skip(i + 1).any(|&b| !disjoint(*a, b)) {
            return Err(ERROR_ALIAS);
        }
    }
    trace(Trace::InputsValidated);

    *writable = true;
    let output = info as *mut DirectMapInfo;
    // SAFETY: a validated, disjoint, writable output record.
    unsafe {
        output.write(DirectMapInfo { ranges_pointer: rows, range_capacity: capacity, ..Default::default() });
    }
    trace(Trace::OutputInitialized);

    // SAFETY: aligned, readable paging record (caller contract).
    let mode: PagingInfo = unsafe { core::ptr::read(paging as *const PagingInfo) };
    if mode.flags & PAGING_FLAG_VALID == 0 || mode.reserved != 0 || !(32..=52).contains(&mode.physical_address_bits) {
        return Err(ERROR_PAGING);
    }
    let la57 = mode.flags & PAGING_FLAG_LA57 != 0;
    // The direct map starts at the bottom of the upper canonical half and
    // can cover at most the lower half's size.
    let (virtual_base, canonical_limit) = match (mode.level_count, mode.virtual_address_bits, la57) {
        (4, 48, false) => (0xFFFF_8000_0000_0000u64, 1u64 << 47),
        (5, 57, true) => (0xFF00_0000_0000_0000u64, 1u64 << 56),
        _ => return Err(ERROR_PAGING),
    };
    let physical_limit = 1u64 << mode.physical_address_bits;
    if mode.root_physical & PAGE_MASK != 0 || mode.root_physical >= physical_limit {
        return Err(ERROR_PAGING);
    }
    trace(Trace::PagingModeValid);

    if source.page_count >> 52 != 0 || source.page_count << PAGE_SHIFT != source.usable_bytes {
        return Err(ERROR_USABLE);
    }
    let count = u64::from(source.output_count);
    let read_source = |index: u64| -> MemoryUsableRange {
        // SAFETY: index < count <= ranges_capacity; the table is readable.
        unsafe { core::ptr::read((sources + index * 16) as *const MemoryUsableRange) }
    };
    let mut pages = 0u64;
    let mut bytes = 0u64;
    let mut highest = 0u64;
    for index in 0..=count {
        trace(Trace::ValidatingRange(index));
        if index == count {
            break;
        }
        let range = read_source(index);
        if range.length == 0 || range.base & PAGE_MASK != 0 || range.length & PAGE_MASK != 0 {
            return Err(ERROR_RANGE);
        }
        if range.length >> 52 != 0 {
            return Err(ERROR_OVERFLOW);
        }
        let end = range.base.checked_add(range.length).ok_or(ERROR_OVERFLOW)?;
        if end > physical_limit || end > canonical_limit {
            return Err(ERROR_ADDRESS_WIDTH);
        }
        virtual_base.checked_add(range.base).ok_or(ERROR_OVERFLOW)?;
        virtual_base.checked_add(end - 1).ok_or(ERROR_OVERFLOW)?;
        if index != 0 && range.base <= highest {
            return Err(ERROR_RANGE);
        }
        highest = end;
        pages = pages.checked_add(range.length >> PAGE_SHIFT).ok_or(ERROR_OVERFLOW)?;
        bytes = bytes.checked_add(range.length).ok_or(ERROR_OVERFLOW)?;
        trace(Trace::RangeValidated(index));
    }
    trace(Trace::AllRangesValidated);
    if pages != source.page_count || bytes != source.usable_bytes {
        return Err(ERROR_USABLE);
    }
    if count != 0 && highest == 0 {
        return Err(ERROR_USABLE);
    }

    let mut flags = FLAG_VALID | FLAG_PLAN_ONLY;
    if la57 {
        flags |= FLAG_LA57;
    }
    // SAFETY: the validated output record.
    unsafe {
        output.write(DirectMapInfo {
            flags,
            range_count: source.output_count,
            range_capacity: capacity,
            ranges_pointer: rows,
            virtual_base,
            total_pages: pages,
            total_bytes: bytes,
            highest_physical_end: highest,
            physical_address_bits: mode.physical_address_bits,
            virtual_address_bits: mode.virtual_address_bits,
            level_count: mode.level_count,
            ..Default::default()
        });
    }
    if count != 0 {
        trace(Trace::CopyStarting);
        for index in 0..=count {
            trace(Trace::CopyingRange(index));
            if index == count {
                break;
            }
            let range = read_source(index);
            let row = DirectMapRange {
                physical_base: range.base,
                virtual_base: virtual_base.wrapping_add(range.base),
                page_count: range.length >> PAGE_SHIFT,
                flags: RANGE_FLAG_VALID,
                reserved: 0,
            };
            // SAFETY: index < count <= capacity writable output rows.
            unsafe { ((rows + index * 32) as *mut DirectMapRange).write(row) };
            trace(Trace::RangeCopied(index));
        }
    }
    trace(Trace::Success);
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use super::Trace;
    use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};

    fn emit(event: Trace) {
        let (text, index): (&[u8], Option<u64>) = match event {
            Trace::Entered => (b"Project Assembly: direct-map builder entered\r\n\0", None),
            Trace::InputsValidated => (b"Project Assembly: direct-map fixed inputs validated\r\n\0", None),
            Trace::OutputInitialized => (b"Project Assembly: direct-map output record initialized\r\n\0", None),
            Trace::PagingModeValid => (b"Project Assembly: direct-map paging mode validated\r\n\0", None),
            Trace::ValidatingRange(i) => (b"Project Assembly: direct-map validating range index (hex): \0", Some(i)),
            Trace::RangeValidated(i) => (b"Project Assembly: direct-map validated range index (hex): \0", Some(i)),
            Trace::AllRangesValidated => (b"Project Assembly: all direct-map input ranges validated\r\n\0", None),
            Trace::CopyStarting => (b"Project Assembly: direct-map output ledger copy starting\r\n\0", None),
            Trace::CopyingRange(i) => (b"Project Assembly: direct-map copying range index (hex): \0", Some(i)),
            Trace::RangeCopied(i) => (b"Project Assembly: direct-map copied range index (hex): \0", Some(i)),
            Trace::Success => (b"Project Assembly: direct-map builder completed successfully\r\n\0", None),
        };
        // SAFETY: NUL-terminated static text; boot-time console output.
        unsafe { arch_serial_write(text.as_ptr()) };
        if let Some(value) = index {
            // SAFETY: boot-time console output.
            unsafe { arch_serial_write_hex64(value) };
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_INFO*`, RSI =
    /// `MEMORY_USABLE_INFO*`, RDX = `DIRECT_MAP_INFO*`, RCX =
    /// `DIRECT_MAP_RANGE*`, R8D = capacity; EAX = `DIRECT_MAP_ERROR_*`.
    ///
    /// # Safety
    /// As for [`super::build`]; boot-time, BSP only.
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_plan_build(paging: u64, usable: u64, info: u64, rows: u64, capacity: u32) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::build(paging, usable, info, rows, capacity, &mut emit) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::direct_map_address::{plan_address, ERROR_NOT_COVERED};

    const BASE4: u64 = 0xFFFF_8000_0000_0000;
    const PAGE: u64 = 0x1000;

    fn paging(physical_bits: u32, levels: u32) -> PagingInfo {
        let la57 = levels == 5;
        PagingInfo {
            flags: PAGING_FLAG_VALID | if la57 { PAGING_FLAG_LA57 } else { 0 },
            root_physical: 0x1000,
            physical_address_bits: physical_bits,
            virtual_address_bits: if la57 { 57 } else { 48 },
            level_count: levels,
            ..Default::default()
        }
    }

    struct Fixture {
        paging: Box<PagingInfo>,
        usable: Box<MemoryUsableInfo>,
        sources: Vec<MemoryUsableRange>,
        info: Box<DirectMapInfo>,
        rows: Vec<DirectMapRange>,
    }

    impl Fixture {
        fn new(mode: PagingInfo, ranges: &[(u64, u64)], capacity: usize) -> Self {
            let mut sources: Vec<MemoryUsableRange> =
                ranges.iter().map(|&(base, length)| MemoryUsableRange { base, length }).collect();
            if sources.is_empty() {
                sources.push(MemoryUsableRange::default());
            }
            let bytes: u64 = ranges.iter().map(|r| r.1).sum();
            let usable = MemoryUsableInfo {
                flags: USABLE_FLAG_VALID,
                output_count: ranges.len() as u32,
                usable_bytes: bytes,
                page_count: bytes >> 12,
                ranges_pointer: sources.as_ptr() as u64,
                ranges_capacity: sources.len() as u32,
                ..Default::default()
            };
            Fixture {
                paging: Box::new(mode),
                usable: Box::new(usable),
                sources,
                info: Box::new(DirectMapInfo::default()),
                rows: vec![DirectMapRange::default(); capacity],
            }
        }

        fn run(&mut self) -> (u32, Vec<Trace>) {
            let mut events = Vec::new();
            // SAFETY: test records sized as declared.
            let status = unsafe {
                build(
                    &*self.paging as *const _ as u64,
                    &*self.usable as *const _ as u64,
                    &mut *self.info as *mut _ as u64,
                    self.rows.as_mut_ptr() as u64,
                    self.rows.len() as u32,
                    &mut |t| events.push(t),
                )
            };
            (status, events)
        }
    }

    fn status(mode: PagingInfo, ranges: &[(u64, u64)]) -> u32 {
        Fixture::new(mode, ranges, 8).run().0
    }

    #[test]
    fn builds_a_four_level_plan() {
        let mut f = Fixture::new(paging(46, 4), &[(0x10_0000, 0x4000), (0x20_0000, 0x3000)], 8);
        let (code, events) = f.run();
        assert_eq!(code, ERROR_NONE);
        assert_eq!(f.info.flags, FLAG_VALID | FLAG_PLAN_ONLY);
        assert_eq!(f.info.virtual_base, BASE4);
        assert_eq!((f.info.total_pages, f.info.total_bytes, f.info.range_count), (7, 7 * PAGE, 2));
        assert_eq!(f.info.highest_physical_end, 0x20_3000);
        assert_eq!(f.rows[0].virtual_base, BASE4 + 0x10_0000);
        assert_eq!(f.rows[1].page_count, 3);
        assert_eq!(f.rows[1].flags, RANGE_FLAG_VALID);
        assert_eq!(events.first(), Some(&Trace::Entered));
        assert!(events.contains(&Trace::ValidatingRange(2)) && events.contains(&Trace::CopyingRange(2)));
        assert_eq!(events.last(), Some(&Trace::Success));
        let info = &*f.info as *const _ as u64;
        let out = Box::new(0u64);
        let out = &*out as *const u64 as u64;
        // SAFETY: test records.
        unsafe {
            assert_eq!(plan_address(info, 0x10_0123, 0x80, out), Ok(BASE4 + 0x10_0123));
            assert_eq!(plan_address(info, 0x10_3FF0, 0x10_0020, out), Err(ERROR_NOT_COVERED));
        }
    }

    #[test]
    fn five_level_plans_reach_above_128_tib() {
        let high = (1u64 << 48) + 0x80_0000;
        let mut f = Fixture::new(paging(52, 5), &[(high, 3 * PAGE)], 4);
        assert_eq!(f.run().0, ERROR_NONE);
        assert_eq!(f.info.flags, FLAG_VALID | FLAG_PLAN_ONLY | FLAG_LA57);
        assert_eq!(f.rows[0].virtual_base, 0xFF00_0000_0000_0000 + high);
        assert_eq!(status(paging(52, 4), &[(1 << 47, PAGE)]), ERROR_ADDRESS_WIDTH);
        assert_eq!(status(paging(52, 4), &[(0x10_0000, PAGE)]), ERROR_NONE);
    }

    #[test]
    fn empty_plans_are_valid() {
        let mut f = Fixture::new(paging(46, 4), &[], 2);
        let (code, events) = f.run();
        assert_eq!(code, ERROR_NONE);
        assert_eq!((f.info.flags, f.info.range_count, f.info.virtual_base), (FLAG_VALID | FLAG_PLAN_ONLY, 0, BASE4));
        assert!(!events.contains(&Trace::CopyStarting));
    }

    #[test]
    fn rejects_bad_ranges_and_records_the_error() {
        let ok = paging(46, 4);
        assert_eq!(status(ok, &[(0x10_0000, 0x3000), (0x10_2000, 0x2000)]), ERROR_RANGE);
        assert_eq!(status(ok, &[(0x10_0000, 0x1000), (0x10_1000, 0x1000)]), ERROR_RANGE, "adjacent");
        assert_eq!(status(ok, &[(0x10_0001, PAGE)]), ERROR_RANGE);
        assert_eq!(status(ok, &[(u64::MAX - 0xFFF, PAGE)]), ERROR_OVERFLOW);
        let mut f = Fixture::new(ok, &[(0x10_0000, PAGE)], 1);
        f.usable.page_count = 1;
        f.usable.usable_bytes = PAGE;
        f.sources[0].length = 2 * PAGE;
        f.info.flags = 7;
        assert_eq!(f.run().0, ERROR_USABLE);
        assert_eq!((f.info.flags, f.info.last_error), (0, ERROR_USABLE));
    }

    #[test]
    fn rejects_bad_modes_and_inputs() {
        let mut mode = paging(46, 4);
        mode.virtual_address_bits = 57;
        assert_eq!(status(mode, &[(0x10_0000, PAGE)]), ERROR_PAGING);
        let mut mode = paging(46, 4);
        mode.root_physical = 3;
        assert_eq!(status(mode, &[(0x10_0000, PAGE)]), ERROR_PAGING);

        let mut f = Fixture::new(paging(46, 4), &[(0x10_0000, PAGE), (0x20_0000, PAGE)], 1);
        f.info.last_error = 77;
        assert_eq!(f.run().0, ERROR_CAPACITY);
        assert_eq!(f.info.last_error, 77, "capacity failures precede the output reset");

        let mut f = Fixture::new(paging(46, 4), &[(0x10_0000, PAGE)], 1);
        f.usable.reserved0 = 1;
        assert_eq!(f.run().0, ERROR_USABLE);
        let mut f = Fixture::new(paging(46, 4), &[(0x10_0000, PAGE)], 1);
        f.usable.ranges_pointer = f.rows.as_ptr() as u64;
        assert_eq!(f.run().0, ERROR_ALIAS);

        let mut events = Vec::new();
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { build(8, 16, 24, 32, MAX_RANGES + 1, &mut |t| events.push(t)) }, ERROR_INPUT);
    }
}
