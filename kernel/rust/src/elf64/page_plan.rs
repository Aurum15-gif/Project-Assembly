//! Page-granular plans built from byte-range load plans.
//!
//! * `kernel_elf64_build_page_plan(RDI=load plan, RSI=page plan)
//!   -> EAX=ELF64_STATUS_*` turns each revalidated `PT_LOAD` into whole 4-KiB
//!   user pages with their mapping policy. Segments whose rounded page
//!   extents share a page are rejected, even when their bytes do not
//!   overlap: each page gets exactly one set of permissions.
//! * `kernel_elf64_combine_page_plans(RDI=main, RSI=interpreter, RDX=output)
//!   -> EAX=ELF64_STATUS_*` concatenates two disjoint image page plans,
//!   keeping the main entry and tagging each descriptor with its source image.
//!
//! An output plan is valid only on success. Once the pointers are known to be
//! usable, every rejection leaves the output zeroed.

use super::plan::{
    LoadPlan, PagePlan, PageSegment, EHDR_SIZE, ET_DYN, ET_EXEC, MAX_LOAD_SEGMENTS,
    MAX_USER_PAGES, PAGE_MAP_NX, PAGE_MAP_USER, PAGE_MAP_WRITE, PAGE_MASK,
    PAGE_PLAN_FLAG_VALID, PF_R, PF_W, PF_X, PLAN_FLAG_VALID, STATUS_BOUNDS, STATUS_CAPACITY,
    STATUS_INVALID, STATUS_OK, USER_ADDRESS_LIMIT, USER_MIN_ADDRESS,
};

const USER_RANGE: core::ops::Range<u64> = USER_MIN_ADDRESS..USER_ADDRESS_LIMIT;

fn page_end(segment: &PageSegment) -> Option<u64> {
    segment.page_count.checked_mul(4096)?.checked_add(segment.virtual_page_base)
}

/// Check the load plan's type-specific metadata (`ET_EXEC` or `ET_DYN`).
fn image_metadata_valid(plan: &LoadPlan) -> bool {
    match plan.image_type {
        ET_EXEC if plan.dynamic_size == 0 => {
            plan.load_bias == 0
                && plan.interpreter_offset == 0
                && plan.interpreter_size == 0
                && plan.dynamic_offset == 0
                && plan.dynamic_virtual_address == 0
        }
        ET_EXEC | ET_DYN => {
            let within_image = |offset: u64, size: u64| {
                offset.checked_add(size).is_some_and(|end| end <= plan.image_size)
            };
            (plan.load_bias != 0) == (plan.image_type == ET_DYN)
                && plan.load_bias & PAGE_MASK == 0
                && plan.dynamic_size != 0
                && within_image(plan.dynamic_offset, plan.dynamic_size)
                && USER_RANGE.contains(&plan.dynamic_virtual_address)
                && if plan.interpreter_size == 0 {
                    plan.interpreter_offset == 0
                } else {
                    within_image(plan.interpreter_offset, plan.interpreter_size)
                }
        }
        _ => false,
    }
}

/// Fill `out` (already zeroed) from `plan`; return a status.
pub fn build_page_plan(plan: &LoadPlan, out: &mut PagePlan) -> u32 {
    if plan.flags != PLAN_FLAG_VALID || plan.is_narrow != 0 || !image_metadata_valid(plan) {
        return STATUS_INVALID;
    }
    let count = plan.segment_count;
    if count == 0 {
        return STATUS_INVALID;
    }
    let Some(segments) = plan.segments.get(..count as usize) else {
        return STATUS_CAPACITY;
    };
    if plan.image_size < EHDR_SIZE {
        return STATUS_BOUNDS;
    }
    if !USER_RANGE.contains(&plan.entry_point) {
        return STATUS_INVALID;
    }

    let mut entry_covered = false;
    let mut total_pages = 0u64;
    for (index, segment) in segments.iter().enumerate() {
        let flags = segment.flags;
        if flags & !(PF_R | PF_W | PF_X) != 0 || flags & PF_R == 0
            || flags & (PF_W | PF_X) == PF_W | PF_X || segment.reserved != 0
        {
            return STATUS_INVALID;
        }
        // Revalidate file and memory byte ranges.
        if segment.memory_size == 0 || segment.file_size > segment.memory_size {
            return STATUS_INVALID;
        }
        if segment.file_offset > plan.image_size
            || !segment.file_offset.checked_add(segment.file_size).is_some_and(|end| end <= plan.image_size)
        {
            return STATUS_BOUNDS;
        }
        let start = segment.virtual_address;
        if !USER_RANGE.contains(&start) {
            return STATUS_INVALID;
        }
        let Some(end) = start.checked_add(segment.memory_size).filter(|&end| end <= USER_ADDRESS_LIMIT) else {
            return STATUS_INVALID;
        };
        // p_align and p_offset/p_vaddr congruence.
        let align = segment.alignment;
        if align > 1 && (!align.is_power_of_two() || (segment.file_offset ^ start) & (align - 1) != 0) {
            return STATUS_INVALID;
        }

        let base = start & !PAGE_MASK;
        let first_page_offset = start & PAGE_MASK;
        let Some(pages) = first_page_offset
            .checked_add(segment.memory_size)
            .and_then(|bytes| bytes.checked_add(PAGE_MASK))
            .map(|bytes| bytes >> 12)
        else {
            return STATUS_INVALID;
        };
        if pages == 0 {
            return STATUS_INVALID;
        }
        if pages > MAX_USER_PAGES {
            return STATUS_CAPACITY;
        }
        let descriptor = PageSegment {
            virtual_page_base: base,
            page_count: pages,
            file_offset: segment.file_offset,
            file_size: segment.file_size,
            virtual_address: start,
            memory_size: segment.memory_size,
            first_page_offset: first_page_offset as u32,
            map_flags: PAGE_MAP_USER
                | if flags & PF_W != 0 { PAGE_MAP_WRITE } else { 0 }
                | if flags & PF_X == 0 { PAGE_MAP_NX } else { 0 },
            source_index: 0,
            reserved: 0,
        };
        let Some(page_limit) = page_end(&descriptor).filter(|&limit| limit <= USER_ADDRESS_LIMIT) else {
            return STATUS_INVALID;
        };
        // Reject any page sharing with an accepted segment.
        for accepted in out.segments.get(..index).unwrap_or(&[]) {
            let Some(accepted_end) = page_end(accepted) else {
                return STATUS_INVALID;
            };
            if base < accepted_end && accepted.virtual_page_base < page_limit {
                return STATUS_INVALID;
            }
        }
        // The entry point must lie in an executable byte interval.
        if flags & PF_X != 0 && (start..end).contains(&plan.entry_point) {
            entry_covered = true;
        }
        let Some(slot) = out.segments.get_mut(index) else {
            return STATUS_CAPACITY;
        };
        *slot = descriptor;
        total_pages = match total_pages.checked_add(pages) {
            Some(total) if total <= MAX_USER_PAGES => total,
            _ => return STATUS_CAPACITY,
        };
    }
    if !entry_covered {
        return STATUS_INVALID;
    }
    out.image_size = plan.image_size;
    out.entry_point = plan.entry_point;
    out.total_page_count = total_pages;
    out.segment_count = count;
    out.flags = PAGE_PLAN_FLAG_VALID;
    STATUS_OK
}

/// Check the plan-level fields both combined inputs must satisfy, returning
/// `(segment count, total pages)`.
fn combinable(plan: &PagePlan) -> Result<(u32, u64), u32> {
    if plan.flags != PAGE_PLAN_FLAG_VALID || plan.reserved != 0 || plan.reserved2 != 0 {
        return Err(STATUS_INVALID);
    }
    Ok((plan.segment_count, plan.total_page_count))
}

/// Check one input descriptor's base, mapping flags and page count.
fn descriptor_valid(segment: &PageSegment) -> Result<(), u32> {
    let base = segment.virtual_page_base;
    if base & PAGE_MASK != 0 {
        return Err(STATUS_INVALID);
    }
    if base < USER_MIN_ADDRESS {
        return Err(STATUS_BOUNDS);
    }
    let flags = segment.map_flags;
    if flags & PAGE_MAP_USER == 0
        || flags & !(PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX) != 0
        || (flags & PAGE_MAP_WRITE != 0 && flags & PAGE_MAP_NX == 0)
    {
        return Err(STATUS_INVALID);
    }
    if segment.page_count == 0 {
        return Err(STATUS_INVALID);
    }
    if segment.page_count > MAX_USER_PAGES {
        return Err(STATUS_CAPACITY);
    }
    Ok(())
}

/// A checked descriptor's page-aligned end inside user space.
fn descriptor_end(segment: &PageSegment) -> Result<u64, u32> {
    match page_end(segment) {
        Some(end) if end <= USER_ADDRESS_LIMIT => Ok(end),
        _ => Err(STATUS_BOUNDS),
    }
}

fn add_pages(sum: &mut u64, pages: u64) -> Result<(), u32> {
    *sum = match sum.checked_add(pages) {
        Some(total) if total <= MAX_USER_PAGES => total,
        _ => return Err(STATUS_CAPACITY),
    };
    Ok(())
}

/// Validate two page plans for combination; return the combined page count.
/// `Err` holds the status; the caller clears the output.
pub fn check_combination(main: &PagePlan, interpreter: &PagePlan) -> Result<u64, u32> {
    let (main_count, main_pages) = combinable(main)?;
    let (interpreter_count, interpreter_pages) = combinable(interpreter)?;
    if main_count == 0 || interpreter_count == 0 {
        return Err(STATUS_INVALID);
    }
    let limit = MAX_LOAD_SEGMENTS as u32;
    if main_count > limit || interpreter_count > limit || main_count + interpreter_count > limit {
        return Err(STATUS_CAPACITY);
    }
    if main_pages == 0 || interpreter_pages == 0 {
        return Err(STATUS_INVALID);
    }
    let total = match main_pages.checked_add(interpreter_pages) {
        Some(total) if total <= MAX_USER_PAGES => total,
        _ => return Err(STATUS_CAPACITY),
    };
    if main.image_size < EHDR_SIZE || interpreter.image_size < EHDR_SIZE
        || !USER_RANGE.contains(&main.entry_point) || !USER_RANGE.contains(&interpreter.entry_point)
    {
        return Err(STATUS_INVALID);
    }
    Ok(total)
}

/// Check every cross-image page range and both entries; the inputs' own
/// planners already established internal non-overlap.
fn check_segments(main: &PagePlan, interpreter: &PagePlan, total: u64) -> Result<(), u32> {
    let main_segments = main.segments.get(..main.segment_count as usize).ok_or(STATUS_CAPACITY)?;
    let interpreter_segments =
        interpreter.segments.get(..interpreter.segment_count as usize).ok_or(STATUS_CAPACITY)?;
    let executable_entry = |segment: &PageSegment, end: u64, entry: u64| {
        segment.map_flags & PAGE_MAP_NX == 0 && (segment.virtual_page_base..end).contains(&entry)
    };
    let mut counted = 0u64;
    let mut main_entry = false;
    let mut interpreter_entry = false;
    for (index, segment) in main_segments.iter().enumerate() {
        descriptor_valid(segment)?;
        add_pages(&mut counted, segment.page_count)?;
        let main_end = descriptor_end(segment)?;
        main_entry |= executable_entry(segment, main_end, main.entry_point);
        for other in interpreter_segments {
            descriptor_valid(other)?;
            if index == 0 {
                add_pages(&mut counted, other.page_count)?;
            }
            let other_end = descriptor_end(other)?;
            interpreter_entry |= executable_entry(other, other_end, interpreter.entry_point);
            if other.virtual_page_base < main_end && segment.virtual_page_base < other_end {
                return Err(STATUS_INVALID);
            }
        }
    }
    if !main_entry || !interpreter_entry || counted != total {
        return Err(STATUS_INVALID);
    }
    Ok(())
}

/// Write the combined plan into `out` from checked inputs.
fn write_combination(main: &PagePlan, interpreter: &PagePlan, total: u64, out: &mut PagePlan) {
    *out = PagePlan {
        image_size: main.image_size.max(interpreter.image_size),
        entry_point: main.entry_point,
        total_page_count: total,
        segment_count: main.segment_count + interpreter.segment_count,
        ..PagePlan::default()
    };
    let main_segments = main.segments.iter().take(main.segment_count as usize).map(|segment| (segment, 0));
    let interpreter_segments =
        interpreter.segments.iter().take(interpreter.segment_count as usize).map(|segment| (segment, 1));
    for (slot, (segment, source_index)) in out.segments.iter_mut().zip(main_segments.chain(interpreter_segments)) {
        *slot = PageSegment { source_index, reserved: 0, ..*segment };
    }
    out.flags = PAGE_PLAN_FLAG_VALID;
}

/// Combine two checked page plans into `out`; on failure `out` is zeroed.
pub fn combine_page_plans(main: &PagePlan, interpreter: &PagePlan, out: &mut PagePlan) -> u32 {
    match check_combination(main, interpreter)
        .and_then(|total| check_segments(main, interpreter, total).map(|()| total))
    {
        Ok(total) => {
            write_combination(main, interpreter, total, out);
            STATUS_OK
        }
        Err(status) => {
            *out = PagePlan::default();
            status
        }
    }
}

fn disjoint(a: u64, a_size: u64, b: u64, b_size: u64) -> Option<bool> {
    let a_end = a.checked_add(a_size)?;
    let b_end = b.checked_add(b_size)?;
    Some(b >= a_end || a >= b_end)
}

const LOAD_PLAN_BYTES: u64 = core::mem::size_of::<LoadPlan>() as u64;
const PAGE_PLAN_BYTES: u64 = core::mem::size_of::<PagePlan>() as u64;

/// See the module documentation.
///
/// # Safety
/// A nonzero `plan` points at a readable `ELF64_LOAD_PLAN` (any alignment);
/// a nonzero `out` at a writable page plan.
pub unsafe extern "sysv64" fn kernel_elf64_build_page_plan(plan: *const LoadPlan, out: *mut PagePlan) -> u32 {
    // Validate both objects and their separation before clearing the output:
    // a malformed pointer pair must not destroy the input plan.
    if plan.is_null() || out.is_null() || out as u64 & 15 != 0
        || disjoint(plan as u64, LOAD_PLAN_BYTES, out as u64, PAGE_PLAN_BYTES) != Some(true)
    {
        return STATUS_INVALID;
    }
    // SAFETY: a readable, possibly unaligned plan disjoint from the output.
    let plan = unsafe { plan.read_unaligned() };
    // SAFETY: an aligned, writable page plan by the caller contract.
    let out = unsafe { &mut *out };
    *out = PagePlan::default();
    let status = build_page_plan(&plan, out);
    if status != STATUS_OK {
        *out = PagePlan::default();
    }
    status
}

/// See the module documentation.
///
/// # Safety
/// Nonzero arguments point at page plans; `out` is writable.
pub unsafe extern "sysv64" fn kernel_elf64_combine_page_plans(
    main: *const PagePlan,
    interpreter: *const PagePlan,
    out: *mut PagePlan,
) -> u32 {
    let (a, b, c) = (main as u64, interpreter as u64, out as u64);
    if a == 0 || b == 0 || c == 0 || (a | b | c) & 15 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: aligned, live page plans by the caller contract.
    let (main_plan, interpreter_plan) = unsafe { (&*main, &*interpreter) };
    // Plan-level checks precede the overlap proof and never touch the output.
    if let Err(status) = check_combination(main_plan, interpreter_plan) {
        return status;
    }
    let separate = |x, y| disjoint(x, PAGE_PLAN_BYTES, y, PAGE_PLAN_BYTES) == Some(true);
    if !separate(a, b) || !separate(c, a) || !separate(c, b) {
        return STATUS_INVALID;
    }
    // SAFETY: the output is aligned, writable and disjoint from both inputs.
    let out = unsafe { &mut *out };
    combine_page_plans(main_plan, interpreter_plan, out)
}

#[cfg(test)]
mod tests {
    use super::super::plan::LoadSegment;
    use super::*;

    const BASE: u64 = 0x40_0000;

    fn load_plan(segments: &[(u64, u64, u64, u64, u32)]) -> LoadPlan {
        let mut plan = LoadPlan {
            image_size: 0x4000,
            entry_point: BASE + 0x100,
            segment_count: segments.len() as u32,
            flags: PLAN_FLAG_VALID,
            image_type: ET_EXEC,
            ..LoadPlan::default()
        };
        for (slot, &(file_offset, file_size, virtual_address, memory_size, flags)) in
            plan.segments.iter_mut().zip(segments)
        {
            *slot = LoadSegment { file_offset, file_size, virtual_address, memory_size, flags, alignment: 4096, reserved: 0 };
        }
        plan
    }

    fn static_plan() -> LoadPlan {
        load_plan(&[(0, 0x1800, BASE, 0x1800, PF_R | PF_X), (0x2010, 0x100, BASE + 0x2010, 0x3000, PF_R | PF_W)])
    }

    fn build(plan: &LoadPlan) -> (u32, PagePlan) {
        let mut out = PagePlan::default();
        out.flags = 7;
        let status = unsafe { kernel_elf64_build_page_plan(plan, &mut out) };
        (status, out)
    }

    #[test]
    fn page_plans_round_to_pages_and_derive_permissions() {
        let (status, out) = build(&static_plan());
        assert_eq!(status, STATUS_OK);
        assert_eq!((out.segment_count, out.flags, out.total_page_count), (2, PAGE_PLAN_FLAG_VALID, 2 + 4));
        assert_eq!((out.image_size, out.entry_point), (0x4000, BASE + 0x100));
        assert_eq!(out.segments[0], PageSegment {
            virtual_page_base: BASE, page_count: 2, file_offset: 0, file_size: 0x1800,
            virtual_address: BASE, memory_size: 0x1800, first_page_offset: 0,
            map_flags: PAGE_MAP_USER, source_index: 0, reserved: 0,
        });
        assert_eq!(out.segments[1].virtual_page_base, BASE + 0x2000);
        assert_eq!(out.segments[1].first_page_offset, 0x10);
        assert_eq!(out.segments[1].page_count, 4);
        assert_eq!(out.segments[1].map_flags, PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX);
    }

    #[test]
    fn page_plan_rejections_clear_the_output() {
        let check = |plan: LoadPlan, expected| {
            let (status, out) = build(&plan);
            assert_eq!(status, expected);
            assert_eq!(out, PagePlan::default());
        };
        let edit = |change: &dyn Fn(&mut LoadPlan)| {
            let mut plan = static_plan();
            change(&mut plan);
            plan
        };
        check(edit(&|p| p.flags = 0), STATUS_INVALID);
        check(edit(&|p| p.is_narrow = 1), STATUS_INVALID);
        check(edit(&|p| p.load_bias = 0x1000), STATUS_INVALID);
        check(edit(&|p| p.image_type = 4), STATUS_INVALID);
        check(edit(&|p| p.segment_count = 0), STATUS_INVALID);
        check(edit(&|p| p.segment_count = 17), STATUS_CAPACITY);
        check(edit(&|p| p.image_size = 63), STATUS_BOUNDS);
        check(edit(&|p| p.entry_point = 0x1000), STATUS_INVALID);
        check(edit(&|p| p.entry_point = BASE + 0x2100), STATUS_INVALID); // not executable
        check(edit(&|p| p.segments[0].flags = PF_R | PF_W | PF_X), STATUS_INVALID);
        check(edit(&|p| p.segments[0].flags = PF_X), STATUS_INVALID);
        check(edit(&|p| p.segments[0].flags |= 8), STATUS_INVALID);
        check(edit(&|p| p.segments[0].reserved = 1), STATUS_INVALID);
        check(edit(&|p| p.segments[1].file_size = 0x3001), STATUS_INVALID);
        check(edit(&|p| p.segments[1].file_offset = 0x3F80), STATUS_BOUNDS);
        check(edit(&|p| p.segments[1].virtual_address = USER_ADDRESS_LIMIT - 0x10), STATUS_INVALID);
        check(edit(&|p| p.segments[1].alignment = 0x3000), STATUS_INVALID);
        check(edit(&|p| p.segments[1].file_offset = 0x2020), STATUS_INVALID); // not congruent
        // Disjoint bytes that share a page are rejected.
        check(edit(&|p| { p.segments[1].virtual_address = BASE + 0x1810; p.segments[1].file_offset = 0x1810; }),
            STATUS_INVALID);
        check(edit(&|p| p.segments[1].memory_size = (MAX_USER_PAGES + 1) * 4096), STATUS_CAPACITY);
        check(edit(&|p| p.segments[1].memory_size = (MAX_USER_PAGES - 1) * 4096), STATUS_CAPACITY);
    }

    #[test]
    fn dynamic_page_plans_need_consistent_metadata() {
        let mut plan = static_plan();
        plan.image_type = ET_DYN;
        plan.load_bias = BASE;
        plan.dynamic_offset = 0x2010;
        plan.dynamic_size = 0x100;
        plan.dynamic_virtual_address = BASE + 0x2010;
        assert_eq!(build(&plan).0, STATUS_OK);
        plan.interpreter_offset = 0x200;
        assert_eq!(build(&plan).0, STATUS_INVALID, "offset without interpreter");
        plan.interpreter_size = 0x1C;
        assert_eq!(build(&plan).0, STATUS_OK);
        let fixed = LoadPlan { image_type: ET_EXEC, ..plan };
        assert_eq!(build(&fixed).0, STATUS_INVALID, "moved from its fixed address");
        assert_eq!(build(&LoadPlan { load_bias: 0, ..fixed }).0, STATUS_OK);
        plan.interpreter_size = 0x4000;
        assert_eq!(build(&plan).0, STATUS_INVALID);
        plan.interpreter_size = 0x1C;
        plan.dynamic_virtual_address = 0;
        assert_eq!(build(&plan).0, STATUS_INVALID);
    }

    #[test]
    fn build_preflight_keeps_overlapping_or_misaligned_outputs() {
        let mut storage = [PagePlan::default(); 3];
        let out = (storage.as_mut_ptr() as u64 + 8) as *mut PagePlan;
        assert_eq!(unsafe { kernel_elf64_build_page_plan(&static_plan(), out) }, STATUS_INVALID);
        let aliased = storage.as_mut_ptr();
        unsafe { (*aliased).flags = 9 };
        assert_eq!(unsafe { kernel_elf64_build_page_plan(aliased.cast::<LoadPlan>(), aliased) }, STATUS_INVALID);
        assert_eq!(storage[0].flags, 9, "overlapping output is not cleared");
    }

    fn page_plan(entry: u64, segments: &[(u64, u64, u32)]) -> PagePlan {
        let mut plan = PagePlan {
            image_size: 0x2000,
            entry_point: entry,
            segment_count: segments.len() as u32,
            flags: PAGE_PLAN_FLAG_VALID,
            ..PagePlan::default()
        };
        for (slot, &(base, pages, map_flags)) in plan.segments.iter_mut().zip(segments) {
            *slot = PageSegment { virtual_page_base: base, page_count: pages, map_flags, source_index: 5, reserved: 6, ..PageSegment::default() };
            plan.total_page_count += pages;
        }
        plan
    }

    const RX: u32 = PAGE_MAP_USER;
    const RW: u32 = PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX;
    const INTERP: u64 = 0x10_0000_0000;

    fn combine(main: &PagePlan, interpreter: &PagePlan) -> (u32, PagePlan) {
        let mut out = PagePlan { flags: 3, ..PagePlan::default() };
        let status = unsafe { kernel_elf64_combine_page_plans(main, interpreter, &mut out) };
        (status, out)
    }

    #[test]
    fn combining_concatenates_and_tags_sources() {
        let main = page_plan(BASE + 0x10, &[(BASE, 2, RX), (BASE + 0x3000, 1, RW)]);
        let mut interpreter = page_plan(INTERP + 0x20, &[(INTERP, 3, RX)]);
        interpreter.image_size = 0x9000;
        let (status, out) = combine(&main, &interpreter);
        assert_eq!(status, STATUS_OK);
        assert_eq!((out.segment_count, out.total_page_count, out.flags), (3, 6, PAGE_PLAN_FLAG_VALID));
        assert_eq!((out.image_size, out.entry_point), (0x9000, BASE + 0x10));
        let sources: Vec<_> = out.segments[..3].iter().map(|s| (s.virtual_page_base, s.source_index, s.reserved)).collect();
        assert_eq!(sources, [(BASE, 0, 0), (BASE + 0x3000, 0, 0), (INTERP, 1, 0)]);
        assert_eq!(out.segments[3], PageSegment::default());
    }

    #[test]
    fn combining_rejections() {
        let main = page_plan(BASE + 0x10, &[(BASE, 2, RX), (BASE + 0x3000, 1, RW)]);
        let interpreter = page_plan(INTERP + 0x20, &[(INTERP, 3, RX)]);
        let cleared = |main: &PagePlan, interpreter: &PagePlan, expected| {
            let (status, out) = combine(main, interpreter);
            assert_eq!(status, expected);
            assert_eq!(out, PagePlan::default());
        };
        // A cross-image page collision.
        cleared(&main, &page_plan(BASE + 0x1010, &[(BASE + 0x1000, 1, RX)]), STATUS_INVALID);
        // An entry outside executable pages.
        cleared(&page_plan(BASE + 0x3010, &main.segments_list()), &interpreter, STATUS_INVALID);
        // Writable without NX, unknown flags, a misaligned or low base.
        cleared(&page_plan(BASE + 0x10, &[(BASE, 2, RX | PAGE_MAP_WRITE)]), &interpreter, STATUS_INVALID);
        cleared(&page_plan(BASE + 0x10, &[(BASE, 2, RX | 8)]), &interpreter, STATUS_INVALID);
        cleared(&page_plan(BASE + 0x10, &[(BASE + 1, 2, RX)]), &interpreter, STATUS_INVALID);
        cleared(&page_plan(0x1_0010, &[(0x1_0000, 1, RX), (0x8000, 1, RW)]), &interpreter, STATUS_BOUNDS);
        // A total that does not match the descriptors.
        let mut miscounted = main;
        miscounted.total_page_count = 4;
        cleared(&miscounted, &interpreter, STATUS_INVALID);
        // Too many pages within one descriptor.
        let mut huge = interpreter;
        huge.segments[0].page_count = MAX_USER_PAGES + 1;
        cleared(&main, &huge, STATUS_CAPACITY);

        // Plan-level rejections leave the output untouched.
        let untouched = |main: &PagePlan, interpreter: &PagePlan, expected| {
            let (status, out) = combine(main, interpreter);
            assert_eq!(status, expected);
            assert_eq!(out.flags, 3);
        };
        let mut unvalidated = main;
        unvalidated.flags = 0;
        untouched(&unvalidated, &interpreter, STATUS_INVALID);
        let mut reserved = interpreter;
        reserved.reserved2 = 1;
        untouched(&main, &reserved, STATUS_INVALID);
        let mut crowded = interpreter;
        crowded.segment_count = 15;
        untouched(&main, &crowded, STATUS_CAPACITY);
        let mut small = interpreter;
        small.image_size = 63;
        untouched(&main, &small, STATUS_INVALID);
        let mut empty = interpreter;
        empty.total_page_count = 0;
        untouched(&main, &empty, STATUS_INVALID);
        let mut aliased = main;
        let pointer: *mut PagePlan = &mut aliased;
        assert_eq!(unsafe { kernel_elf64_combine_page_plans(pointer, &interpreter, pointer) }, STATUS_INVALID);
        assert_eq!(aliased, main);
    }

    trait SegmentsList {
        fn segments_list(&self) -> Vec<(u64, u64, u32)>;
    }

    impl SegmentsList for PagePlan {
        fn segments_list(&self) -> Vec<(u64, u64, u32)> {
            self.segments[..self.segment_count as usize]
                .iter()
                .map(|s| (s.virtual_page_base, s.page_count, s.map_flags))
                .collect()
        }
    }
}
