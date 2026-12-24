//! `kernel_elf64_place_interpreter_plan(RDI=main plan, RSI=interpreter plan)
//! -> EAX=0|1`: move a validated, non-nested `ET_DYN` interpreter into the
//! fixed arena at `INTERP_LOAD_BASE`, or at its counterpart for a 32-bit program.
//!
//! The main image plus its brk heap must end at or below the arena and the
//! interpreter must end below the process mmap arena, so the interpreter is
//! disjoint from the main image, heap, mmap and stack reservations. Every
//! check runs before any field changes: a rejected interpreter plan is left
//! untouched.

use super::plan::{
    page_round_up, Addresses, LoadPlan, DYN_MAX_ALIGNMENT, ET_DYN, MAX_LOAD_SEGMENTS,
    PAGE_MASK, PAGE_SIZE, PLAN_FLAG_VALID, PROCESS_HEAP_PAGE_COUNT,
    PROCESS_RESERVE_COUNT, USER_MIN_ADDRESS,
};

const IMAGE_SEGMENT_LIMIT: u32 = MAX_LOAD_SEGMENTS as u32 - PROCESS_RESERVE_COUNT;

/// The delta that moves `interpreter` into its arena, or `None` to reject.
pub fn placement_delta(main: &LoadPlan, interpreter: &LoadPlan) -> Option<u64> {
    let both = [main, interpreter];
    if both.iter().any(|plan| plan.flags != PLAN_FLAG_VALID || plan.dynamic_size == 0)
        || interpreter.image_type != ET_DYN
        || main.interpreter_size == 0
        || interpreter.interpreter_size != 0
        || main.is_narrow != interpreter.is_narrow
    {
        return None;
    }
    let Addresses { interpreter: base, image_limit, limit, .. } = Addresses::of(main.is_narrow);
    let main_count = main.segment_count;
    let interpreter_count = interpreter.segment_count;
    if main_count == 0 || interpreter_count == 0
        || main_count.checked_add(interpreter_count)? > IMAGE_SEGMENT_LIMIT
    {
        return None;
    }
    let main_segments = main.segments.get(..main_count as usize)?;
    let segments = interpreter.segments.get(..interpreter_count as usize)?;

    // The highest page-rounded main-image end; its brk heap follows it.
    let mut main_end = 0u64;
    for segment in main_segments {
        if segment.memory_size == 0 {
            return None;
        }
        main_end = main_end.max(page_round_up(segment.virtual_address.checked_add(segment.memory_size)?)?);
    }
    if main_end.checked_add(PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE)? > base {
        return None;
    }

    // The interpreter's lowest linked page and largest p_align.
    let mut lowest = u64::MAX;
    let mut alignment = PAGE_SIZE;
    for segment in segments {
        lowest = lowest.min(segment.virtual_address & !PAGE_MASK);
        let align = segment.alignment;
        if align > 1 {
            if !align.is_power_of_two() || align > DYN_MAX_ALIGNMENT {
                return None;
            }
            alignment = alignment.max(align);
        }
    }
    let align_mask = alignment - 1;
    if lowest == u64::MAX || lowest & align_mask != 0 || base & align_mask != 0
        || lowest >= base
    {
        return None;
    }
    let delta = base - lowest;
    interpreter.load_bias.checked_add(delta)?;

    let entry = interpreter.entry_point.checked_add(delta)?;
    if !(USER_MIN_ADDRESS..limit).contains(&entry) {
        return None;
    }
    let dynamic = interpreter.dynamic_virtual_address.checked_add(delta)?;
    if dynamic < USER_MIN_ADDRESS || dynamic.checked_add(interpreter.dynamic_size)? > limit {
        return None;
    }
    for segment in segments {
        let start = segment.virtual_address.checked_add(delta)?;
        if start < base || segment.memory_size == 0 {
            return None;
        }
        let end = start.checked_add(segment.memory_size)?;
        if end > limit || page_round_up(end)? > image_limit {
            return None;
        }
    }
    Some(delta)
}

/// Rebase `interpreter` by `delta` (from [`placement_delta`]).
pub fn rebase(interpreter: &mut LoadPlan, delta: u64) {
    interpreter.load_bias = interpreter.load_bias.wrapping_add(delta);
    interpreter.entry_point = interpreter.entry_point.wrapping_add(delta);
    interpreter.dynamic_virtual_address = interpreter.dynamic_virtual_address.wrapping_add(delta);
    let count = (interpreter.segment_count as usize).min(MAX_LOAD_SEGMENTS);
    for segment in interpreter.segments.iter_mut().take(count) {
        segment.virtual_address = segment.virtual_address.wrapping_add(delta);
    }
}

/// See the module documentation. Plans must be distinct and 16-byte aligned.
///
/// # Safety
/// Nonzero arguments are live load plans; `interpreter` is writable.
pub unsafe extern "sysv64" fn kernel_elf64_place_interpreter_plan(
    main: *const LoadPlan,
    interpreter: *mut LoadPlan,
) -> u32 {
    if main.is_null() || interpreter.is_null() || main as u64 & 15 != 0
        || interpreter as u64 & 15 != 0 || main == interpreter.cast_const()
    {
        return 1;
    }
    // SAFETY: distinct, aligned, live plans by the caller contract.
    let (main, interpreter) = unsafe { (&*main, &mut *interpreter) };
    match placement_delta(main, interpreter) {
        Some(delta) => {
            rebase(interpreter, delta);
            0
        }
        None => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::super::plan::{LoadSegment, INTERP_LOAD_BASE, PROCESS_IMAGE_LIMIT, USER_ADDRESS_LIMIT};
    use super::*;

    fn plan(interpreter_size: u64, segments: &[(u64, u64, u64)]) -> LoadPlan {
        let mut plan = LoadPlan {
            flags: PLAN_FLAG_VALID,
            image_type: ET_DYN,
            interpreter_size,
            dynamic_size: 16,
            segment_count: segments.len() as u32,
            ..LoadPlan::default()
        };
        for (slot, &(virtual_address, memory_size, alignment)) in plan.segments.iter_mut().zip(segments) {
            *slot = LoadSegment { virtual_address, memory_size, file_size: memory_size, alignment, ..LoadSegment::default() };
        }
        plan
    }

    fn main_plan() -> LoadPlan {
        let mut main = plan(28, &[(0x5555_4000, 0x3000, 0x1000)]);
        main.load_bias = 0x5555_4000;
        main
    }

    fn interpreter_plan() -> LoadPlan {
        let mut interpreter = plan(0, &[(0x40_0000, 0x1800, 0x1000), (0x40_2000, 0x900, 0x20_0000)]);
        interpreter.load_bias = 0x40_0000;
        interpreter.entry_point = 0x40_0100;
        interpreter.dynamic_virtual_address = 0x40_2100;
        interpreter
    }

    #[test]
    fn moves_the_interpreter_to_its_arena() {
        let main = main_plan();
        let mut interpreter = interpreter_plan();
        assert_eq!(unsafe { kernel_elf64_place_interpreter_plan(&main, &mut interpreter) }, 0);
        let delta = INTERP_LOAD_BASE - 0x40_0000;
        assert_eq!(interpreter.load_bias, 0x40_0000 + delta);
        assert_eq!(interpreter.entry_point, INTERP_LOAD_BASE + 0x100);
        assert_eq!(interpreter.dynamic_virtual_address, INTERP_LOAD_BASE + 0x2100);
        assert_eq!(interpreter.segments[0].virtual_address, INTERP_LOAD_BASE);
        assert_eq!(interpreter.segments[1].virtual_address, INTERP_LOAD_BASE + 0x2000);
        assert_eq!(interpreter.segments[2], LoadSegment::default());
    }

    #[test]
    fn rejections_leave_the_interpreter_plan_unchanged() {
        let check = |main: LoadPlan, interpreter: LoadPlan| {
            let mut placed = interpreter;
            assert_eq!(unsafe { kernel_elf64_place_interpreter_plan(&main, &mut placed) }, 1);
            assert_eq!(placed, interpreter);
        };
        let interpreter = interpreter_plan();

        let mut nested = interpreter;
        nested.interpreter_size = 9;
        check(main_plan(), nested);
        let mut static_main = main_plan();
        static_main.interpreter_size = 0;
        check(static_main, interpreter);
        let mut no_dynamic = interpreter;
        no_dynamic.dynamic_size = 0;
        check(main_plan(), no_dynamic);
        let mut exec = interpreter;
        exec.image_type = 2;
        check(main_plan(), exec);
        let mut unvalidated = interpreter;
        unvalidated.flags = 0;
        check(main_plan(), unvalidated);

        // The main image's brk heap would reach the arena.
        check(plan(28, &[(INTERP_LOAD_BASE - 0x10_0000, 0x1000, 0x1000)]), interpreter);
        // Too many image segments to leave the process reserves.
        let mut crowded = main_plan();
        crowded.segment_count = 13;
        let first = crowded.segments[0];
        for slot in crowded.segments.iter_mut().take(13) {
            *slot = first;
        }
        check(crowded, interpreter);
        // A zero-length PT_LOAD, a bad p_align and an oversized p_align.
        check(main_plan(), plan(0, &[(0x40_0000, 0, 0x1000)]));
        let mut odd = interpreter;
        odd.segments[1].alignment = 0x3000;
        check(main_plan(), odd);
        let mut huge = interpreter;
        huge.segments[1].alignment = DYN_MAX_ALIGNMENT * 2;
        check(main_plan(), huge);
        // The lowest page must satisfy the largest p_align.
        let mut misaligned = interpreter;
        misaligned.segments[0].virtual_address = 0x40_1000;
        check(main_plan(), misaligned);
        // Already at or above the arena.
        check(main_plan(), plan(0, &[(INTERP_LOAD_BASE, 0x1000, 0x1000)]));
        // Rebased into the mmap arena.
        let mut long = interpreter;
        long.segments[1].memory_size = PROCESS_IMAGE_LIMIT - INTERP_LOAD_BASE;
        check(main_plan(), long);
        // A rebased entry or PT_DYNAMIC outside user space.
        let mut entry = interpreter;
        entry.entry_point = u64::MAX - 0x1000;
        check(main_plan(), entry);
        let mut dynamic = interpreter;
        dynamic.dynamic_size = USER_ADDRESS_LIMIT;
        check(main_plan(), dynamic);
    }

    #[test]
    fn export_rejects_null_aliased_or_misaligned_plans() {
        let main = main_plan();
        let mut interpreter = interpreter_plan();
        let null = unsafe { kernel_elf64_place_interpreter_plan(core::ptr::null(), &mut interpreter) };
        assert_eq!(null, 1);
        let alias: *mut LoadPlan = &mut interpreter;
        assert_eq!(unsafe { kernel_elf64_place_interpreter_plan(alias.cast_const(), alias) }, 1);
        let shifted = (alias as u64 + 8) as *mut LoadPlan;
        assert_eq!(unsafe { kernel_elf64_place_interpreter_plan(&main, shifted) }, 1);
        assert_eq!(interpreter, interpreter_plan());
    }
}
