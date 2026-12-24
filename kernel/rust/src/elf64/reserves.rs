//! `kernel_elf64_append_process_reserves(RDI=load plan, RSI=layout)
//! -> EAX=ELF64_STATUS_*`.
//!
//! Appends the stack and brk heap reserves to a validated
//! plan that holds only an executable's `PT_LOAD`s, and describes them in an
//! `ELF64_PROCESS_LAYOUT`. For a 64-bit program the stack ends at `PROCESS_STACK_TOP`, the heap
//! starts on the first page after the highest image byte and `mmap`
//! gets the addresses from there to `PROCESS_MMAP_LIMIT`. `CAPACITY` means the plan has no room for
//! the reserves and `BOUNDS` that the image and heap pass `PROCESS_IMAGE_LIMIT`.
//! The layout is always cleared first; on failure the plan is unchanged.

use super::plan::{
    page_round_up, Addresses, LoadPlan, LoadSegment, ProcessLayout, MAX_LOAD_SEGMENTS, PAGE_SIZE, PF_R,
    PF_W, PLAN_FLAG_VALID, PROCESS_HEAP_PAGE_COUNT,
    PROCESS_RESERVE_COUNT, PROCESS_STACK_PAGE_COUNT, STATUS_BOUNDS, STATUS_CAPACITY, STATUS_INVALID, STATUS_OK,
};

/// See the module documentation.
pub fn append_process_reserves(plan: &mut LoadPlan, layout: &mut ProcessLayout) -> u32 {
    *layout = ProcessLayout::default();
    if plan.flags != PLAN_FLAG_VALID || plan.segment_count == 0 {
        return STATUS_INVALID;
    }
    let count = plan.segment_count;
    if count > MAX_LOAD_SEGMENTS as u32 - PROCESS_RESERVE_COUNT {
        return STATUS_CAPACITY;
    }
    let Some(image) = plan.segments.get(..count as usize) else {
        return STATUS_CAPACITY;
    };
    let mut image_end = 0u64;
    for segment in image {
        let Some(end) = segment.virtual_address.checked_add(segment.memory_size) else {
            return STATUS_BOUNDS;
        };
        image_end = image_end.max(end);
    }
    let Some(heap_base) = page_round_up(image_end) else {
        return STATUS_BOUNDS;
    };
    let addresses = Addresses::of(plan.is_narrow);
    let stack_base = addresses.stack_top - PROCESS_STACK_PAGE_COUNT * PAGE_SIZE;
    let heap_limit = match heap_base.checked_add(PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE) {
        Some(limit) if limit <= addresses.image_limit => limit,
        _ => return STATUS_BOUNDS,
    };

    *layout = ProcessLayout {
        image_segment_count: count,
        stack_segment_index: count,
        stack_base,
        stack_top: addresses.stack_top,
        heap_base,
        heap_limit,
        mmap_base: heap_limit,
        mmap_limit: addresses.mmap_limit,
    };
    // Zero-fill RW reserves; file offset 0 keeps them congruent with their
    // page-aligned addresses.
    let reserves = [
        (stack_base, PROCESS_STACK_PAGE_COUNT),
        (heap_base, PROCESS_HEAP_PAGE_COUNT),
    ];
    let slots = plan.segments.iter_mut().skip(count as usize);
    for (slot, (virtual_address, pages)) in slots.zip(reserves) {
        *slot = LoadSegment {
            file_offset: 0,
            virtual_address,
            file_size: 0,
            memory_size: pages * PAGE_SIZE,
            flags: PF_R | PF_W,
            reserved: 0,
            alignment: PAGE_SIZE,
        };
    }
    plan.segment_count = count + PROCESS_RESERVE_COUNT;
    STATUS_OK
}

/// See the module documentation.
///
/// # Safety
/// A nonzero `plan` is a live, writable load plan and a nonzero `layout` a
/// writable `ELF64_PROCESS_LAYOUT`.
pub unsafe extern "sysv64" fn kernel_elf64_append_process_reserves(
    plan: *mut LoadPlan,
    layout: *mut ProcessLayout,
) -> u32 {
    // SAFETY: a nonzero layout is writable by the caller contract.
    let Some(layout) = (unsafe { layout.as_mut() }) else {
        return STATUS_INVALID;
    };
    // SAFETY: a nonzero plan is live and writable by the caller contract.
    match unsafe { plan.as_mut() } {
        Some(plan) => append_process_reserves(plan, layout),
        None => {
            *layout = ProcessLayout::default();
            STATUS_INVALID
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::plan::{PROCESS_IMAGE_LIMIT, PROCESS_MMAP_LIMIT, PROCESS_STACK_TOP};
    const PROCESS_STACK_BASE: u64 = PROCESS_STACK_TOP - PROCESS_STACK_PAGE_COUNT * PAGE_SIZE;

    fn plan(segments: &[(u64, u64)]) -> LoadPlan {
        let mut plan = LoadPlan { flags: PLAN_FLAG_VALID, segment_count: segments.len() as u32, ..LoadPlan::default() };
        for (slot, &(virtual_address, memory_size)) in plan.segments.iter_mut().zip(segments) {
            *slot = LoadSegment { virtual_address, memory_size, flags: PF_R, alignment: PAGE_SIZE, ..LoadSegment::default() };
        }
        plan
    }

    fn dirty_layout() -> ProcessLayout {
        ProcessLayout { image_segment_count: 9, heap_base: 1, ..ProcessLayout::default() }
    }

    #[test]
    fn appends_stack_and_heap_after_the_image() {
        let mut loaded = plan(&[(0x40_0000, 0x1234), (0x40_3000, 0x2001)]);
        let mut layout = dirty_layout();
        assert_eq!(append_process_reserves(&mut loaded, &mut layout), STATUS_OK);
        let heap = 0x40_6000;
        assert_eq!(layout, ProcessLayout {
            image_segment_count: 2,
            stack_segment_index: 2,
            stack_base: PROCESS_STACK_BASE,
            stack_top: PROCESS_STACK_TOP,
            heap_base: heap,
            heap_limit: heap + PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE,
            mmap_base: heap + PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE,
            mmap_limit: PROCESS_MMAP_LIMIT,
        });
        assert_eq!(loaded.segment_count, 4);
        let reserve = |virtual_address, pages: u64| LoadSegment {
            virtual_address, memory_size: pages * PAGE_SIZE, flags: PF_R | PF_W, alignment: PAGE_SIZE,
            ..LoadSegment::default()
        };
        assert_eq!(loaded.segments[2], reserve(PROCESS_STACK_BASE, PROCESS_STACK_PAGE_COUNT));
        assert_eq!(loaded.segments[3], reserve(heap, PROCESS_HEAP_PAGE_COUNT));
        assert_eq!(PROCESS_STACK_TOP - PROCESS_STACK_BASE, PROCESS_STACK_PAGE_COUNT * PAGE_SIZE);
    }

    #[test]
    fn a_32_bit_program_gets_addresses_below_4_gib() {
        let mut loaded = LoadPlan { is_narrow: 1, ..plan(&[(0x804_8000, 0x1234)]) };
        let mut layout = dirty_layout();
        assert_eq!(append_process_reserves(&mut loaded, &mut layout), STATUS_OK);
        assert_eq!((layout.heap_base, layout.mmap_limit, layout.stack_top), (0x804_A000, 0xF700_0000, 0xFFFF_D000));
        let mut high = LoadPlan { is_narrow: 1, ..plan(&[(0xF780_0000, 0x1000)]) };
        assert_eq!(append_process_reserves(&mut high, &mut layout), STATUS_BOUNDS);
    }

    #[test]
    fn failures_clear_the_layout_and_keep_the_plan() {
        let check = |input: LoadPlan, status| {
            let mut loaded = input;
            let mut layout = dirty_layout();
            assert_eq!(append_process_reserves(&mut loaded, &mut layout), status);
            assert_eq!(layout, ProcessLayout::default());
            assert_eq!(loaded, input);
        };
        check(plan(&[]), STATUS_INVALID);
        let mut unvalidated = plan(&[(0x40_0000, 0x1000)]);
        unvalidated.flags = 0;
        check(unvalidated, STATUS_INVALID);
        check(plan(&[(0x40_0000, 0x1000); 15]), STATUS_CAPACITY);
        check(plan(&[(u64::MAX - 10, 0x1000)]), STATUS_BOUNDS);
        check(plan(&[(u64::MAX - 0xFFE, 0x10)]), STATUS_BOUNDS);
        // The heap would end one page past the limit.
        let reach = PROCESS_IMAGE_LIMIT - PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE + 1;
        check(plan(&[(0x40_0000, 0x1000), (reach - 1, 1)]), STATUS_BOUNDS);
    }

    #[test]
    fn fourteen_image_segments_and_a_heap_ending_at_the_limit_fit() {
        let edge = PROCESS_IMAGE_LIMIT - PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE;
        let mut loaded = plan(&[(edge - PAGE_SIZE, PAGE_SIZE); 14]);
        let mut layout = ProcessLayout::default();
        assert_eq!(append_process_reserves(&mut loaded, &mut layout), STATUS_OK);
        assert_eq!(layout.heap_limit, PROCESS_IMAGE_LIMIT);
        assert_eq!(loaded.segment_count, 16);
    }

    #[test]
    fn export_rejects_null_pointers() {
        let mut layout = dirty_layout();
        let status = unsafe { kernel_elf64_append_process_reserves(core::ptr::null_mut(), &mut layout) };
        assert_eq!(status, STATUS_INVALID);
        assert_eq!(layout, ProcessLayout::default());
        let mut loaded = plan(&[(0x40_0000, 0x1000)]);
        let status = unsafe { kernel_elf64_append_process_reserves(&mut loaded, core::ptr::null_mut()) };
        assert_eq!(status, STATUS_INVALID);
        assert_eq!(loaded.segment_count, 1);
    }
}
