//! The start-up check of the program loader. It plans, loads, maps and runs
//! the built-in test program, then starts `/init`. The plan and result checks
//! are plain functions; `kernel` drives the real memory and serial port.

use super::initial_stack::{
    BOOTSTRAP_SEGMENT_COUNT, BOOTSTRAP_STACK_BASE, BOOTSTRAP_STACK_FRAME_OFFSET,
    BOOTSTRAP_STACK_PAGE_COUNT, BOOTSTRAP_TOTAL_PAGES,
};
use super::page_plan::kernel_elf64_build_page_plan;
use super::parse::build_plan;
use super::plan::*;
use super::process_map::{ProcessState, PROCESS_STATE_RETAINED_FLAGS};

/// Reported when a step claims success but its result is wrong.
pub const MISMATCH: u32 = 0xFFFF;
/// The exit status of the built-in program.
pub const EXIT_STATUS: u32 = 42;

const ENTRY: u64 = 0x40_0000;
const HEAP_BASE: u64 = 0x40_2000;
const HEAP_PAGES: u64 = 16;
const MMAP_BASE: u64 = 0x1000_0000;
const MMAP_PAGES: u64 = 64;
const STACK_TOP: u64 = BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_PAGE_COUNT * PAGE_SIZE;
const SEGMENTS: usize = BOOTSTRAP_SEGMENT_COUNT as usize;
const TEXT_OFFSET: u64 = PAGE_SIZE;

/// Where the built-in program keeps its reserves.
pub const LAYOUT: ProcessLayout = ProcessLayout {
    image_segment_count: 2,
    stack_segment_index: 2,
    stack_base: BOOTSTRAP_STACK_BASE,
    stack_top: STACK_TOP,
    heap_base: HEAP_BASE,
    heap_limit: HEAP_BASE + HEAP_PAGES * PAGE_SIZE,
    mmap_base: MMAP_BASE,
    mmap_limit: MMAP_BASE + MMAP_PAGES * PAGE_SIZE,
};

fn failure(status: u32) -> u32 {
    if status == STATUS_OK { MISMATCH } else { status }
}

/// The segments the built-in program must have, in order.
fn expected_segments(text_bytes: u64) -> [LoadSegment; SEGMENTS] {
    let segment = |virtual_address, file_size, memory_size, flags| LoadSegment {
        file_offset: TEXT_OFFSET, virtual_address, file_size, memory_size, flags,
        reserved: 0, alignment: PAGE_SIZE,
    };
    let data = PF_R | PF_W;
    [
        segment(ENTRY, text_bytes, text_bytes, PF_R | PF_X),
        segment(ENTRY + PAGE_SIZE, 0, 16, data),
        segment(BOOTSTRAP_STACK_BASE, 0, BOOTSTRAP_STACK_PAGE_COUNT * PAGE_SIZE, data),
        segment(HEAP_BASE, 0, HEAP_PAGES * PAGE_SIZE, data),
        segment(MMAP_BASE, 0, MMAP_PAGES * PAGE_SIZE, data),
    ]
}

/// Plan the built-in program in `plan`, after checking that a truncated copy
/// is rejected and clears an earlier plan.
pub fn plan_image(image: &[u8], plan: &mut LoadPlan) -> Result<(), u32> {
    plan.flags = PLAN_FLAG_VALID;
    plan.segment_count = 1;
    let truncated = image.get(..TEXT_OFFSET as usize).ok_or(STATUS_BOUNDS)?;
    let status = build_plan(truncated, plan);
    if status != STATUS_BOUNDS || plan.flags != 0 || plan.segment_count != 0 {
        return Err(failure(status));
    }

    let status = build_plan(image, plan);
    let size = image.len() as u64;
    let expected = expected_segments(size.saturating_sub(TEXT_OFFSET));
    let correct = plan.flags == PLAN_FLAG_VALID
        && plan.image_size == size
        && plan.entry_point == ENTRY
        && plan.segment_count == BOOTSTRAP_SEGMENT_COUNT
        && plan.segments.iter().zip(&expected).all(|(found, wanted)| found == wanted);
    if status == STATUS_OK && correct { Ok(()) } else { Err(failure(status)) }
}

fn page_plan_correct(plan: &LoadPlan, pages: &PagePlan) -> bool {
    pages.flags == PAGE_PLAN_FLAG_VALID
        && pages.segment_count == BOOTSTRAP_SEGMENT_COUNT
        && pages.total_page_count == BOOTSTRAP_TOTAL_PAGES
        && pages.segments.iter().zip(&plan.segments).take(SEGMENTS).all(|(found, load)| {
            let write = if load.flags & PF_W != 0 { PAGE_MAP_WRITE } else { 0 };
            let no_execute = if load.flags & PF_X == 0 { PAGE_MAP_NX } else { 0 };
            found.virtual_page_base == load.virtual_address
                && found.page_count == load.memory_size.div_ceil(PAGE_SIZE)
                && found.file_size == load.file_size
                && found.memory_size == load.memory_size
                && found.first_page_offset == 0
                && found.map_flags == PAGE_MAP_USER | write | no_execute
        })
}

/// The exported builder, which also clears `pages` when it fails.
fn build_pages(plan: &LoadPlan, pages: &mut PagePlan) -> u32 {
    // SAFETY: both references are live, and they cannot overlap.
    unsafe { kernel_elf64_build_page_plan(plan, pages) }
}

/// Derive the pages of a plan checked by [`plan_image`], after checking that
/// two segments on one page are rejected and clear an earlier page plan.
pub fn plan_pages(plan: &LoadPlan, pages: &mut PagePlan) -> Result<(), u32> {
    let status = build_pages(plan, pages);
    if status != STATUS_OK || !page_plan_correct(plan, pages) {
        return Err(failure(status));
    }

    // These byte ranges are separate, but one page cannot have both sets of
    // permissions.
    let mut overlap = *plan;
    overlap.segments[1].virtual_address = ENTRY + 0x18;
    overlap.segments[1].alignment = 1;
    let status = build_pages(&overlap, pages);
    if status != STATUS_INVALID || pages.flags != 0 || pages.segment_count != 0
        || pages.total_page_count != 0
    {
        return Err(failure(status));
    }

    let status = build_pages(plan, pages);
    if status == STATUS_OK && page_plan_correct(plan, pages) { Ok(()) } else { Err(failure(status)) }
}

/// The physical `(start, end)` of every segment, or `None` if the plan is not
/// complete, aligned and free of shared frames.
pub fn frame_extents(backing: &BackingPlan) -> Option<[(u64, u64); SEGMENTS]> {
    if backing.flags != BACKING_PLAN_FLAG_VALID
        || backing.segment_count != BOOTSTRAP_SEGMENT_COUNT
        || backing.total_page_count != BOOTSTRAP_TOTAL_PAGES
    {
        return None;
    }
    let wanted = expected_segments(PAGE_SIZE);
    let mut extents = [(0, 0); SEGMENTS];
    for ((extent, segment), load) in extents.iter_mut().zip(&backing.segments).zip(&wanted) {
        let start = segment.physical_base;
        if start == 0 || start & PAGE_MASK != 0
            || segment.page_count != load.memory_size.div_ceil(PAGE_SIZE)
        {
            return None;
        }
        *extent = (start, start.checked_add(segment.page_count.checked_mul(PAGE_SIZE)?)?);
    }
    let shared = extents.iter().enumerate().any(|(index, a)| {
        extents.iter().skip(index + 1).any(|b| a.0 < b.1 && b.0 < a.1)
    });
    if shared { None } else { Some(extents) }
}

/// Whether the mapper published a complete, separate root for the program.
pub fn process_ready(state: &ProcessState, kernel_root: u64) -> bool {
    state.flags == PROCESS_STATE_RETAINED_FLAGS
        && state.root_physical != 0
        && state.root_physical & PAGE_MASK == 0
        && state.root_physical != kernel_root
        && state.root_set_generation != 0
        && state.entry_point == ENTRY
        && state.initial_rsp == BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_FRAME_OFFSET
        && state.stack_base == BOOTSTRAP_STACK_BASE
        && state.stack_top == STACK_TOP
        && state.paging_info != 0
        && state.root_set != 0
        && state.space_info != 0
        && state.space_context != 0
}

#[cfg(target_os = "none")]
pub(crate) mod kernel;

#[cfg(test)]
mod tests {
    use super::super::fixture::kernel_elf64_test_image as IMAGE;
    use super::*;

    fn planned() -> (LoadPlan, PagePlan) {
        let (mut plan, mut pages) = (LoadPlan::default(), PagePlan::default());
        assert_eq!(plan_image(&IMAGE, &mut plan), Ok(()));
        assert_eq!(plan_pages(&plan, &mut pages), Ok(()));
        (plan, pages)
    }

    #[test]
    fn the_built_in_program_passes_and_leaves_usable_plans() {
        let (plan, pages) = planned();
        assert_eq!((plan.flags, plan.entry_point), (PLAN_FLAG_VALID, ENTRY));
        assert_eq!((pages.flags, pages.total_page_count), (PAGE_PLAN_FLAG_VALID, BOOTSTRAP_TOTAL_PAGES));
        assert_eq!(plan.segments[LAYOUT.stack_segment_index as usize].virtual_address, LAYOUT.stack_base);
    }

    #[test]
    fn a_different_program_is_refused() {
        let mut plan = LoadPlan::default();
        let mut image = IMAGE;
        image[0] = 0;
        // Not even the truncated copy gets as far as its missing bytes.
        assert_eq!(plan_image(&image, &mut plan), Err(STATUS_INVALID));
        assert_eq!(plan_image(&IMAGE[..100], &mut plan), Err(STATUS_BOUNDS));
        // One more page of heap still parses, but it is not our program.
        let heap_size = 64 + 3 * 56 + 40;
        let mut image = IMAGE;
        image[heap_size..heap_size + 8].copy_from_slice(&((HEAP_PAGES + 1) * PAGE_SIZE).to_le_bytes());
        assert_eq!(plan_image(&image, &mut plan), Err(MISMATCH));
    }

    #[test]
    fn page_plans_are_refused_for_bad_load_plans() {
        let (mut plan, mut pages) = planned();
        plan.segments[0].virtual_address += 0x18;
        assert!(plan_pages(&plan, &mut pages).is_err());
        assert_eq!(plan_pages(&LoadPlan::default(), &mut pages), Err(STATUS_INVALID));
    }

    fn backing() -> BackingPlan {
        let mut backing = BackingPlan {
            total_page_count: BOOTSTRAP_TOTAL_PAGES, segment_count: BOOTSTRAP_SEGMENT_COUNT,
            flags: BACKING_PLAN_FLAG_VALID, ..Default::default()
        };
        let mut base = 0x10_0000;
        for (segment, count) in backing.segments.iter_mut().zip([1, 1, 4, 16, 64]) {
            (segment.physical_base, segment.page_count) = (base, count);
            base += count * PAGE_SIZE;
        }
        backing
    }

    #[test]
    fn frame_extents_cover_each_segment_once() {
        let extents = frame_extents(&backing()).unwrap();
        assert_eq!(extents[0], (0x10_0000, 0x10_1000));
        assert_eq!(extents[2], (0x10_2000, 0x10_6000));
        assert_eq!(extents[4], (0x11_6000, 0x15_6000));

        let cases: [fn(&mut BackingPlan); 7] = [
            |plan| plan.flags = 0,
            |plan| plan.segment_count = 4,
            |plan| plan.total_page_count += 1,
            |plan| plan.segments[1].physical_base = 0,
            |plan| plan.segments[1].physical_base += 8,
            |plan| plan.segments[2].page_count = 3,
            |plan| plan.segments[1].physical_base = plan.segments[4].physical_base + PAGE_SIZE,
        ];
        for (index, change) in cases.into_iter().enumerate() {
            let mut plan = backing();
            change(&mut plan);
            assert_eq!(frame_extents(&plan), None, "case {index}");
        }
    }

    #[test]
    fn an_incomplete_process_is_not_ready() {
        let ready = ProcessState {
            flags: PROCESS_STATE_RETAINED_FLAGS, root_physical: 0x9000, root_set_generation: 3,
            entry_point: ENTRY, initial_rsp: 0x7000_3FA0, stack_base: 0x7000_0000,
            stack_top: 0x7000_4000, paging_info: 8, root_set: 8, space_info: 8, space_context: 8,
            ..Default::default()
        };
        assert!(process_ready(&ready, 0x8000));
        assert!(!process_ready(&ready, 0x9000), "the kernel's own root");
        let cases: [fn(&mut ProcessState); 12] = [
            |state| state.flags = 0x1F,
            |state| state.root_physical = 0,
            |state| state.root_physical += 1,
            |state| state.root_set_generation = 0,
            |state| state.entry_point += 1,
            |state| state.initial_rsp -= 8,
            |state| state.stack_base += PAGE_SIZE,
            |state| state.stack_top += PAGE_SIZE,
            |state| state.paging_info = 0,
            |state| state.root_set = 0,
            |state| state.space_info = 0,
            |state| state.space_context = 0,
        ];
        for (index, change) in cases.into_iter().enumerate() {
            let mut state = ready;
            change(&mut state);
            assert!(!process_ready(&state, 0x8000), "case {index}");
        }
    }
}
