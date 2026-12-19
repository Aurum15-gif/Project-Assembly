//! Page-aligned physical memory candidates. No physical memory is touched.
use crate::memory_info::*;
use crate::memory_ownership::{aligned_record, Extent};
use core::mem::{size_of, MaybeUninit};

const VALID: u32 = 1;
const CAPACITY: u32 = 2;
const OVERLAP: u32 = 4;
const INVALID: u32 = 8;
const OVERFLOW: u32 = 16;
const MAX_OUTPUT: u32 = 1024;
const PAGE: u64 = 4096;
const MASK: u64 = PAGE - 1;

#[repr(C)]
#[derive(Default, Debug)]
pub struct Plan {
    flags: u32,
    candidates: u32,
    blocked: u32,
    count: u32,
    bytes: u64,
    pages: u64,
    ranges: u64,
    capacity: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    base: u64,
    length: u64,
}

const _: () = {
    assert!(size_of::<Plan>() == 48);
    assert!(core::mem::offset_of!(Plan, ranges) == 32);
    assert!(size_of::<Range>() == 16);
};

fn reservation(r: &MemoryReservation) -> Result<(u64, u64), u32> {
    if r.flags != MEMORY_RESERVATION_FLAG_VALID || r.base == 0 || r.length == 0 {
        return Err(INVALID);
    }
    let limit = r.base.checked_add(r.length).and_then(|v| v.checked_add(MASK)).ok_or(OVERFLOW)?;
    Ok((r.base & !MASK, limit & !MASK))
}

fn conventional(r: &MemoryRange) -> bool {
    r.flags & (MEMORY_RANGE_FLAG_CONVENTIONAL | MEMORY_RANGE_FLAG_RUNTIME)
        == MEMORY_RANGE_FLAG_CONVENTIONAL
}

fn validate(ranges: &[MemoryRange], reservations: &[MemoryReservation]) -> Result<(), u32> {
    for r in ranges {
        let kind = r.flags & (MEMORY_RANGE_FLAG_CONVENTIONAL | MEMORY_RANGE_FLAG_RESERVED);
        if r.flags & MEMORY_RANGE_FLAG_VALID == 0
            || !matches!(kind, MEMORY_RANGE_FLAG_CONVENTIONAL | MEMORY_RANGE_FLAG_RESERVED)
            || r.length == 0 || (r.base | r.length) & MASK != 0
        {
            return Err(INVALID);
        }
        r.base.checked_add(r.length).ok_or(OVERFLOW)?;
    }
    for r in reservations {
        reservation(r)?;
    }
    // Even cache-ineligible conventional rows participate in ambiguity checks.
    let mut rest = ranges;
    while let Some((a, tail)) = rest.split_first() {
        if conventional(a) && tail.iter().any(|b| conventional(b)
            && a.base < b.base + b.length && b.base < a.base + a.length)
        {
            return Err(OVERLAP);
        }
        rest = tail;
    }
    Ok(())
}

// Only the initialized prefix may be read. Keep its length independent of
// the published plan so a failed split still reports the prior output count.
struct Buffer<'a> {
    slots: &'a mut [MaybeUninit<Range>],
    len: usize,
}

impl Buffer<'_> {
    fn push(&mut self, range: Range) -> Result<(), u32> {
        self.slots.get_mut(self.len).ok_or(CAPACITY)?.write(range);
        self.len += 1;
        Ok(())
    }

    fn get(&self, i: usize) -> Result<Range, u32> {
        if i >= self.len { return Err(INVALID); }
        let slot = self.slots.get(i).ok_or(INVALID)?;
        // SAFETY: push initializes before incrementing len. Removal and
        // compaction only copy initialized records and shorten the prefix.
        Ok(unsafe { slot.assume_init_read() })
    }

    fn put(&mut self, i: usize, range: Range) -> Result<(), u32> {
        self.slots.get_mut(i).ok_or(INVALID)?.write(range);
        Ok(())
    }

    fn subtract(&mut self, start: usize, lo: u64, hi: u64) -> Result<(), u32> {
        let mut i = start;
        while i < self.len {
            let r = self.get(i)?;
            let end = r.base.checked_add(r.length).ok_or(OVERFLOW)?;
            if lo < end && hi > r.base {
                if lo <= r.base && hi >= end {
                    for next in i + 1..self.len {
                        self.put(next - 1, self.get(next)?)?;
                    }
                    self.len -= 1;
                    continue;
                }
                if lo <= r.base {
                    self.put(i, Range { base: hi, length: end - hi })?;
                } else {
                    if hi < end {
                        self.push(Range { base: hi, length: end - hi })?;
                    }
                    self.put(i, Range { base: r.base, length: lo - r.base })?;
                }
            }
            i += 1;
        }
        Ok(())
    }

    fn normalize(&mut self) -> Result<(), u32> {
        for i in 1..self.len {
            let current = self.get(i)?;
            let mut j = i;
            while j > 0 {
                let left = self.get(j - 1)?;
                if left.base <= current.base { break; }
                self.put(j, left)?;
                j -= 1;
            }
            self.put(j, current)?;
        }
        let mut written = 0;
        for i in 0..self.len {
            let next = self.get(i)?;
            if written > 0 {
                let mut prior = self.get(written - 1)?;
                let end = prior.base.checked_add(prior.length).ok_or(OVERFLOW)?;
                if next.base < end { return Err(OVERLAP); }
                if next.base == end {
                    end.checked_add(next.length).ok_or(OVERFLOW)?;
                    prior.length += next.length;
                    self.put(written - 1, prior)?;
                    continue;
                }
            }
            self.put(written, next)?;
            written += 1;
        }
        self.len = written;
        Ok(())
    }
}

fn generate(
    plan: &mut Plan, out: &mut Buffer<'_>, ranges: &[MemoryRange],
    reservations: &[MemoryReservation],
) -> Result<(), u32> {
    validate(ranges, reservations)?;
    for r in ranges {
        if !conventional(r) || r.flags & MEMORY_RANGE_FLAG_MAP_INELIGIBLE != 0 { continue; }
        let start = out.len;
        out.push(Range { base: r.base, length: r.length })?;
        plan.candidates += 1;
        for block in ranges {
            if block.flags & (MEMORY_RANGE_FLAG_RESERVED | MEMORY_RANGE_FLAG_RUNTIME) != 0 {
                plan.blocked += 1;
                out.subtract(start, block.base, block.base + block.length)?;
            }
        }
        for block in reservations {
            let (lo, hi) = reservation(block)?;
            out.subtract(start, lo, hi)?;
            plan.blocked += 1;
        }
        out.subtract(start, 0, PAGE)?;
    }
    out.normalize()?;
    for i in 0..out.len {
        let r = out.get(i)?;
        plan.bytes = plan.bytes.checked_add(r.length).ok_or(OVERFLOW)?;
        plan.pages += r.length / PAGE;
    }
    Ok(())
}

fn extent<T>(ptr: *const T, count: u32) -> Option<Extent> {
    let first = aligned_record(ptr)?;
    Extent::new(first.start, (count as usize).checked_mul(size_of::<T>())?)
}

/// # Safety
/// The caller provides resident initialized inputs and writable, disjoint
/// summary and range outputs for the given capacities. Invalid metadata
/// produces an invalid plan without reading the backing arrays.
#[no_mangle]
pub unsafe extern "sysv64" fn memory_map_plan_usable(
    input: *const MemoryMapInfo, summary: *mut Plan, output: *mut Range, capacity: u32,
) -> u32 {
    let Some(header) = aligned_record(summary) else { return 0 };
    // SAFETY: caller provides a writable, aligned plan record.
    unsafe { summary.write(Plan { flags: INVALID, ..Default::default() }) };
    let Some(source) = aligned_record(input) else { return 0 };
    if capacity == 0 || capacity > MAX_OUTPUT || !header.disjoint(source) { return 0; }
    // SAFETY: input is aligned, resident and separate from the output header.
    let info = unsafe { input.read() };
    let n = info.stored_count;
    if info.flags & 0x3f != MEMORY_MAP_FLAG_VALID || n == 0 || n > MEMORY_MAP_MAX_RANGES
        || n != info.valid_count || n != info.descriptor_count || n > info.ranges_capacity
        || info.reservation_count != MEMORY_MAP_MAX_RESERVATIONS
        || info.reservations_capacity != MEMORY_MAP_MAX_RESERVATIONS
    {
        return 0;
    }
    let rows = info.ranges_pointer as *const MemoryRange;
    let overlays = info.reservations_pointer as *const MemoryReservation;
    let Some(a) = extent(rows, n) else { return 0 };
    let Some(b) = extent(overlays, info.reservation_count) else { return 0 };
    let Some(dest) = extent(output, capacity) else { return 0 };
    if !dest.disjoint(a) || !dest.disjoint(b) || !dest.disjoint(source)
        || !dest.disjoint(header) || !header.disjoint(a) || !header.disjoint(b)
    {
        return 0;
    }
    // SAFETY: bounded resident inputs and disjoint writable slots, checked
    // above. Storage need not be initialized until each candidate is pushed.
    let (ranges, reservations, slots) = unsafe {
        (core::slice::from_raw_parts(rows, n as usize),
         core::slice::from_raw_parts(overlays, info.reservation_count as usize),
         core::slice::from_raw_parts_mut(output.cast::<MaybeUninit<Range>>(), capacity as usize))
    };
    let mut buffer = Buffer { slots, len: 0 };
    let mut plan = Plan { ranges: output as u64, capacity, ..Default::default() };
    plan.flags = match generate(&mut plan, &mut buffer, ranges, reservations) {
        Ok(()) => VALID,
        Err(error) => error,
    };
    plan.count = buffer.len as u32;
    let success = plan.flags == VALID;
    // SAFETY: the checked header is writable and separate from the arrays.
    unsafe { summary.write(plan) };
    u32::from(success)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(base: u64, pages: u64, flags: u32) -> MemoryRange {
        MemoryRange { base, length: pages * PAGE, flags: flags | MEMORY_RANGE_FLAG_VALID,
                      ..Default::default() }
    }

    fn run(rows: &[MemoryRange], output: &mut [Range], first: MemoryReservation) -> Plan {
        let mut overlays = [MemoryReservation {
            flags: 1, base: 0x100000, length: 1, ..Default::default()
        }; 5];
        overlays[0] = first;
        let n = rows.len() as u32;
        let info = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID, valid_count: n, stored_count: n,
            descriptor_count: n, ranges_capacity: n, ranges_pointer: rows.as_ptr() as u64,
            reservation_count: 5, reservations_capacity: 5,
            reservations_pointer: overlays.as_ptr() as u64, ..Default::default()
        };
        let mut plan = Plan::default();
        // SAFETY: live independent buffers with capacities taken from the slices.
        let ok = unsafe {
            memory_map_plan_usable(&info, &mut plan, output.as_mut_ptr(), output.len() as u32)
        };
        assert_eq!(ok, u32::from(plan.flags == VALID));
        plan
    }

    const FREE: u32 = MEMORY_RANGE_FLAG_CONVENTIONAL;
    const EMPTY: Range = Range { base: 0, length: 0 };
    const BLOCK: MemoryReservation = MemoryReservation {
        flags: 1, base: 0x3fff, length: 2, kind: 1,
    };

    #[test]
    fn sort_merge_split_and_exclude_page_zero() {
        let mut out = [EMPTY; 8];
        let plan = run(&[
            row(0x8000, 2, FREE), row(0, 8, FREE), row(0x6000, 1, MEMORY_RANGE_FLAG_RESERVED),
            row(0x1000, 1, FREE | MEMORY_RANGE_FLAG_RUNTIME),
            row(0xa000, 1, FREE | MEMORY_RANGE_FLAG_MAP_INELIGIBLE),
        ], &mut out, BLOCK);
        assert_eq!(plan.flags, VALID);
        assert_eq!((plan.candidates, plan.blocked, plan.count), (2, 14, 3));
        assert_eq!((plan.pages, plan.bytes), (5, 5 * PAGE));
        assert_eq!(&out[..3], &[
            Range { base: 0x2000, length: PAGE },
            Range { base: 0x5000, length: PAGE },
            Range { base: 0x7000, length: 3 * PAGE },
        ]);
    }

    #[test]
    fn reject_ambiguous_or_invalid_inputs_before_generation() {
        let mut out = [EMPTY; 4];
        let overlap = [row(0, 4, FREE), row(PAGE, 1, FREE | MEMORY_RANGE_FLAG_MAP_INELIGIBLE)];
        assert_eq!(run(&overlap, &mut out, BLOCK).flags, OVERLAP);
        assert_eq!(run(&[row(1, 1, FREE)], &mut out, BLOCK).flags, INVALID);
        assert_eq!(run(&[row(u64::MAX - MASK, 1, FREE)], &mut out, BLOCK).flags, OVERFLOW);
        let wrap = MemoryReservation { base: u64::MAX - 10, length: 1, ..BLOCK };
        assert_eq!(run(&[row(0, 8, FREE)], &mut out, wrap).flags, OVERFLOW);
    }

    #[test]
    fn split_needs_capacity_and_full_removal_can_leave_empty_success() {
        let mut out = [EMPTY; 1];
        let short = run(&[row(PAGE, 8, FREE)], &mut out, BLOCK);
        assert_eq!((short.flags, short.count, short.blocked), (CAPACITY, 1, 0));
        assert_eq!(out[0], Range { base: PAGE, length: 8 * PAGE });
        let empty = run(&[row(0, 1, FREE)], &mut out, BLOCK);
        assert_eq!((empty.flags, empty.count, empty.pages), (VALID, 0, 0));
    }
}
