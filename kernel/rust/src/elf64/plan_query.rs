//! Read-only queries over a validated `ELF64_LOAD_PLAN`:
//!
//! * `kernel_elf64_copy_interpreter_path(RDI=image, RSI=plan, RDX=dest,
//!   RCX=capacity) -> EAX=ELF64_STATUS_*` copies the NUL-terminated
//!   `PT_INTERP` path into a kernel-owned buffer.
//! * `kernel_elf64_interpreter_plan_is_acceptable(RDI=main plan,
//!   RSI=interpreter plan) -> EAX=1|0` accepts a non-nested `ET_DYN`
//!   interpreter that leaves segment slots for the stack and heap.
//! * `kernel_elf64_phdr_address(RDI=image, RSI=plan, EDX=image segments)
//!   -> RAX` gives `AT_PHDR`: the user address of the program-header table
//!   when one image `PT_LOAD` maps all of its file bytes, else 0.

use super::plan::{
    LoadPlan, LoadSegment, EHDR_PHNUM, EHDR_PHOFF, ET_DYN, MAX_LOAD_SEGMENTS,
    PAGE_MASK, PF_R, PF_W, PHDR_SIZE,
    PLAN_FLAG_VALID, PROCESS_RESERVE_COUNT, STATUS_BOUNDS, STATUS_CAPACITY, STATUS_INVALID, STATUS_OK,
    STATUS_UNSUPPORTED,
};

/// Bounds-check the plan's `PT_INTERP` range and copy it to `destination`.
///
/// # Safety
/// `image` holds `plan.image_size` readable bytes; `destination` has
/// `capacity` writable bytes and does not overlap the image.
pub unsafe fn copy_interpreter_path(
    image: *const u8,
    plan: &LoadPlan,
    destination: *mut u8,
    capacity: u64,
) -> u32 {
    if image.is_null() || destination.is_null() || plan.flags != PLAN_FLAG_VALID {
        return STATUS_INVALID;
    }
    let size = plan.interpreter_size;
    if size == 0 {
        return STATUS_UNSUPPORTED;
    }
    if size > capacity {
        return STATUS_CAPACITY;
    }
    let offset = plan.interpreter_offset;
    let Some(end) = offset.checked_add(size) else {
        return STATUS_BOUNDS;
    };
    if end > plan.image_size || (image as u64).checked_add(offset).is_none() {
        return STATUS_BOUNDS;
    }
    let (Ok(offset), Ok(size)) = (usize::try_from(offset), usize::try_from(size)) else {
        return STATUS_BOUNDS;
    };
    // SAFETY: offset + size <= image_size bytes of the readable image; the
    // destination holds at least `size` bytes by the capacity check.
    unsafe {
        let source = image.add(offset);
        if source.add(size - 1).read() != 0 {
            return STATUS_INVALID;
        }
        core::ptr::copy_nonoverlapping(source, destination, size);
    }
    STATUS_OK
}

/// See the module documentation.
pub fn interpreter_plan_is_acceptable(main: &LoadPlan, interpreter: &LoadPlan) -> bool {
    interpreter.image_type == ET_DYN
        && interpreter.interpreter_size == 0
        && main
            .segment_count
            .checked_add(interpreter.segment_count)
            .is_some_and(|total| total <= MAX_LOAD_SEGMENTS as u32 - PROCESS_RESERVE_COUNT)
}

/// `AT_PHDR` for an image whose ELF header gives `phoff` and `phnum`.
pub fn phdr_address(phoff: u64, phnum: u16, segments: &[LoadSegment]) -> u64 {
    let Some(table_end) = u64::from(phnum)
        .checked_mul(PHDR_SIZE)
        .and_then(|bytes| bytes.checked_add(phoff))
    else {
        return 0;
    };
    for segment in segments {
        if phoff < segment.file_offset {
            continue;
        }
        let Some(file_end) = segment.file_offset.checked_add(segment.file_size) else {
            continue;
        };
        if table_end > file_end {
            continue;
        }
        return (phoff - segment.file_offset).wrapping_add(segment.virtual_address);
    }
    0
}

/// Compute the initial `brk` from only the leading executable PT_LOADs.
/// The appended stack, heap and mmap reserve segments are not part of the image.
fn initial_break_for_plan(plan: &LoadPlan, image_segments: u32) -> u64 {
    if plan.flags != PLAN_FLAG_VALID
        || plan.segment_count as usize > MAX_LOAD_SEGMENTS
        || image_segments > plan.segment_count
    {
        return 0;
    }
    let Some(segments) = plan.segments.get(..image_segments as usize) else {
        return 0;
    };
    let mut highest = 0u64;
    for segment in segments {
        let Some(end) = segment.virtual_address.checked_add(segment.memory_size) else {
            return 0;
        };
        let Some(rounded) = end.checked_add(PAGE_MASK) else {
            return 0;
        };
        highest = highest.max(rounded & !PAGE_MASK);
    }
    highest
}

#[cfg(not(test))]
extern "C" {
    static kernel_elf64_test_plan: LoadPlan;
    static kernel_user_image_segments: u32;
}

#[cfg(target_os = "none")]
#[inline]
fn shared_plan_pointer() -> *const LoadPlan {
    let address: u64;
    // SAFETY: LEA materializes the flat kernel image address without a GOT
    // reference, preserving the kernel's relocation model.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_elf64_test_plan,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *const LoadPlan
}

#[cfg(target_os = "none")]
#[inline]
fn image_segment_count_pointer() -> *const u32 {
    let address: u64;
    // SAFETY: LEA materializes the flat kernel image address without a GOT
    // reference, preserving the kernel's relocation model.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_image_segments,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *const u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn shared_plan_pointer() -> *const LoadPlan {
    core::ptr::addr_of!(kernel_elf64_test_plan)
}

#[cfg(not(target_os = "none"))]
#[inline]
fn image_segment_count_pointer() -> *const u32 {
    core::ptr::addr_of!(kernel_user_image_segments)
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_elf64_test_plan: LoadPlan = LoadPlan::ZERO;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_image_segments: u32 = 0;

/// Preserve the zero-argument System V ABI used by the syscall path.
///
/// The BSP publishes the validated plan and leading image-segment count before
/// entering ring 3. They remain stable for the lifetime of this initial task.
#[no_mangle]
pub extern "sysv64" fn kernel_user_initial_break() -> u64 {
    // SAFETY: the BSP-owned BSS plan is initialized before user entry and is
    // not mutated while the initial process is running.
    let plan = unsafe { core::ptr::read_volatile(shared_plan_pointer()) };
    // SAFETY: this BSP-owned count is published with the plan and then read-only.
    let image_segments = unsafe { core::ptr::read_volatile(image_segment_count_pointer()) };
    initial_break_for_plan(&plan, image_segments)
}

/// Kernel ABI: RDI = user address, RSI = length, EAX = 1 or 0.
#[no_mangle]
pub extern "sysv64" fn kernel_user_range_readable(address: u64, length: u64) -> u32 {
    u32::from(ranges::accessible(address, length, false))
}

/// Kernel ABI: RDI = user address, RSI = length, EAX = 1 or 0.
#[no_mangle]
pub extern "sysv64" fn kernel_user_range_writable(address: u64, length: u64) -> u32 {
    u32::from(ranges::accessible(address, length, true))
}

/// Consecutive readable bytes from this address, up to some boundary.
/// String scans can recheck there without reading past a NUL.
#[cfg(not(test))]
pub(crate) fn user_readable_span(address: u64) -> u64 {
    ranges::readable_span(address)
}

/// What the running process may access, by its page tables.
#[cfg(target_os = "none")]
mod ranges {
    use crate::mm::user_memory::PAGE;
    pub(super) use crate::mm::user_memory::kernel::accessible;

    pub(super) fn readable_span(address: u64) -> u64 {
        if accessible(address, 1, false) { PAGE - address % PAGE } else { 0 }
    }
}

/// Host tests have no page tables; there the load plan says what is mapped.
#[cfg(not(target_os = "none"))]
mod ranges {
    use super::*;

    /// Check that one user range is wholly contained in a single PT_LOAD
    /// carrying the requested ELF permission bits.
    pub(super) fn user_range_has_permission(
        plan: &LoadPlan,
        address: u64,
        length: u64,
        permission: u32,
    ) -> bool {
        permitted_segment_end(plan, address, length, permission).is_some()
    }

    /// End of the first eligible segment covering the complete requested range.
    pub(super) fn permitted_segment_end(
        plan: &LoadPlan, address: u64, length: u64, permission: u32,
    ) -> Option<u64> {
        let range_end = address.checked_add(length)?;
        if plan.flags != PLAN_FLAG_VALID || plan.segment_count as usize > MAX_LOAD_SEGMENTS {
            return None;
        }
        for segment in plan.segments.get(..plan.segment_count as usize)? {
            if segment.flags & permission == 0 || address < segment.virtual_address {
                continue;
            }
            let segment_end = segment.virtual_address.checked_add(segment.memory_size)?;
            if range_end <= segment_end {
                return Some(segment_end);
            }
        }
        None
    }

    pub(super) fn accessible(address: u64, length: u64, write: bool) -> bool {
        // SAFETY: the test keeps its plan stable during the call.
        let plan = unsafe { &*shared_plan_pointer() };
        user_range_has_permission(plan, address, length, if write { PF_W } else { PF_R })
    }

    #[cfg(not(test))]
    pub(super) fn readable_span(address: u64) -> u64 {
        // SAFETY: as for `accessible`.
        let plan = unsafe { &*shared_plan_pointer() };
        permitted_segment_end(plan, address, 1, PF_R).map_or(0, |end| end - address)
    }
}

#[cfg(test)]
use ranges::*;

/// See [`copy_interpreter_path`].
///
/// # Safety
/// As for [`copy_interpreter_path`]; a nonzero `plan` is a live load plan.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_copy_interpreter_path(
    image: *const u8,
    plan: *const LoadPlan,
    destination: *mut u8,
    capacity: u64,
) -> u32 {
    // SAFETY: a nonzero plan is a live, readable ELF64_LOAD_PLAN.
    let Some(plan) = (unsafe { plan.as_ref() }) else {
        return STATUS_INVALID;
    };
    // SAFETY: forwarded caller contract.
    unsafe { copy_interpreter_path(image, plan, destination, capacity) }
}

/// See [`interpreter_plan_is_acceptable`].
///
/// # Safety
/// Both plans are live, readable load plans built by `kernel_elf64_build_plan`.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_interpreter_plan_is_acceptable(
    main: *const LoadPlan,
    interpreter: *const LoadPlan,
) -> u32 {
    // SAFETY: forwarded caller contract; null plans are rejected.
    match unsafe { (main.as_ref(), interpreter.as_ref()) } {
        (Some(main), Some(interpreter)) => u32::from(interpreter_plan_is_acceptable(main, interpreter)),
        _ => 0,
    }
}

/// See [`phdr_address`]. The leading-segment count is bounded by the plan's
/// fixed segment table.
///
/// # Safety
/// `image` holds a 64-byte ELF header accepted by `kernel_elf64_build_plan`
/// and `plan` is its live load plan.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_phdr_address(
    image: *const u8,
    plan: *const LoadPlan,
    image_segments: u32,
) -> u64 {
    if image.is_null() {
        return 0;
    }
    // SAFETY: a nonzero plan is a live, readable ELF64_LOAD_PLAN.
    let Some(plan) = (unsafe { plan.as_ref() }) else {
        return 0;
    };
    // SAFETY: the validated ELF header covers e_phoff and e_phnum.
    let (phoff, phnum) = unsafe {
        (
            image.add(EHDR_PHOFF).cast::<u64>().read_unaligned(),
            image.add(EHDR_PHNUM).cast::<u16>().read_unaligned(),
        )
    };
    let count = (image_segments as usize).min(MAX_LOAD_SEGMENTS);
    match plan.segments.get(..count) {
        Some(segments) => phdr_address(phoff, phnum, segments),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(file_offset: u64, file_size: u64, virtual_address: u64) -> LoadSegment {
        LoadSegment { file_offset, file_size, virtual_address, ..LoadSegment::default() }
    }

    fn interpreter_plan(image_size: u64, offset: u64, size: u64) -> LoadPlan {
        LoadPlan {
            image_size,
            flags: PLAN_FLAG_VALID,
            interpreter_offset: offset,
            interpreter_size: size,
            ..LoadPlan::default()
        }
    }

    #[test]
    fn copies_a_terminated_interpreter_path() {
        let mut image = [0u8; 64];
        image[16..32].copy_from_slice(b"/lib/ld-x.so.2\0\0");
        let plan = interpreter_plan(64, 16, 15);
        let mut out = [0xAAu8; 32];
        let status = unsafe { copy_interpreter_path(image.as_ptr(), &plan, out.as_mut_ptr(), 15) };
        assert_eq!(status, STATUS_OK);
        assert_eq!(&out[..15], b"/lib/ld-x.so.2\0");
        assert_eq!(out[15], 0xAA, "nothing past the path is written");
    }

    #[test]
    fn interpreter_path_rejections_keep_their_status_and_leave_the_buffer() {
        let mut image = [b'x'; 64];
        image[40] = 0;
        let mut out = [0xAAu8; 64];
        let mut copy = |plan: &LoadPlan, capacity: u64| unsafe {
            copy_interpreter_path(image.as_ptr(), plan, out.as_mut_ptr(), capacity)
        };
        assert_eq!(copy(&interpreter_plan(64, 0, 0), 64), STATUS_UNSUPPORTED);
        assert_eq!(copy(&interpreter_plan(64, 30, 11), 10), STATUS_CAPACITY);
        assert_eq!(copy(&interpreter_plan(64, 60, 8), 64), STATUS_BOUNDS);
        assert_eq!(copy(&interpreter_plan(64, u64::MAX, 2), 64), STATUS_BOUNDS);
        assert_eq!(copy(&interpreter_plan(64, 30, 10), 64), STATUS_INVALID, "no trailing NUL");
        let mut unvalidated = interpreter_plan(64, 30, 11);
        unvalidated.flags = 0;
        assert_eq!(copy(&unvalidated, 64), STATUS_INVALID);
        assert_eq!(copy(&interpreter_plan(64, 30, 11), 64), STATUS_OK);
        assert!(out[11..].iter().all(|&byte| byte == 0xAA));
        let null = unsafe {
            copy_interpreter_path(core::ptr::null(), &interpreter_plan(64, 30, 11), out.as_mut_ptr(), 64)
        };
        assert_eq!(null, STATUS_INVALID);
    }

    #[test]
    fn interpreter_pairs_need_a_flat_et_dyn_and_spare_slots() {
        let main = LoadPlan { segment_count: 4, ..LoadPlan::default() };
        let mut interpreter = LoadPlan { image_type: ET_DYN, segment_count: 10, ..LoadPlan::default() };
        assert!(interpreter_plan_is_acceptable(&main, &interpreter));
        interpreter.segment_count = 11;
        assert!(!interpreter_plan_is_acceptable(&main, &interpreter));
        interpreter.segment_count = u32::MAX;
        assert!(!interpreter_plan_is_acceptable(&main, &interpreter), "count overflow");
        interpreter.segment_count = 2;
        interpreter.interpreter_size = 28;
        assert!(!interpreter_plan_is_acceptable(&main, &interpreter), "nested interpreter");
        interpreter.interpreter_size = 0;
        interpreter.image_type = 2;
        assert!(!interpreter_plan_is_acceptable(&main, &interpreter), "ET_EXEC interpreter");
        let null = unsafe { kernel_elf64_interpreter_plan_is_acceptable(&main, core::ptr::null()) };
        assert_eq!(null, 0);
    }

    #[test]
    fn phdr_needs_a_load_that_maps_the_whole_table() {
        // Four 56-byte headers at offset 64 end at 288.
        let whole = [segment(0, 0x1000, 0x40_0000)];
        assert_eq!(phdr_address(64, 4, &whole), 0x40_0040);
        assert_eq!(phdr_address(64, 4, &[segment(0, 287, 0x40_0000)]), 0);
        assert_eq!(phdr_address(64, 4, &[segment(65, 0x1000, 0x40_0000)]), 0);
        let second = [segment(0x2000, 0x100, 0x50_0000), segment(0, 0x1000, 0x40_0000)];
        assert_eq!(phdr_address(64, 4, &second), 0x40_0040);
        assert_eq!(phdr_address(64, 4, &second[..1]), 0, "only leading image segments count");
        assert_eq!(phdr_address(64, 4, &[]), 0);
        assert_eq!(phdr_address(u64::MAX - 10, 1, &whole), 0, "table end overflow");
        assert_eq!(phdr_address(64, 4, &[segment(1, u64::MAX, 0x40_0000)]), 0, "file end overflow");
    }

    #[test]
    fn phdr_export_reads_the_elf_header_and_bounds_the_segment_count() {
        let mut image = [0u8; 64];
        image[EHDR_PHOFF..EHDR_PHOFF + 8].copy_from_slice(&64u64.to_le_bytes());
        image[EHDR_PHNUM..EHDR_PHNUM + 2].copy_from_slice(&4u16.to_le_bytes());
        let mut plan = LoadPlan::default();
        plan.segments[1] = segment(0, 0x1000, 0x40_0000);
        assert_eq!(unsafe { kernel_elf64_phdr_address(image.as_ptr(), &plan, 2) }, 0x40_0040);
        assert_eq!(unsafe { kernel_elf64_phdr_address(image.as_ptr(), &plan, 1) }, 0);
        assert_eq!(unsafe { kernel_elf64_phdr_address(image.as_ptr(), &plan, u32::MAX) }, 0x40_0040);
        assert_eq!(unsafe { kernel_elf64_phdr_address(core::ptr::null(), &plan, 2) }, 0);
    }

    #[test]
    fn initial_break_uses_only_leading_image_segments_and_rounds_up() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 3;
        plan.segments[0] = LoadSegment {
            virtual_address: 0x400123,
            memory_size: 0x1a00,
            ..LoadSegment::default()
        };
        plan.segments[1] = LoadSegment {
            virtual_address: 0x200000,
            memory_size: 0x234,
            ..LoadSegment::default()
        };
        // A high reserve segment must not move the initial break.
        plan.segments[2] = LoadSegment {
            virtual_address: 0x7fff_0000_0000,
            memory_size: 0x1000,
            ..LoadSegment::default()
        };
        assert_eq!(initial_break_for_plan(&plan, 2), 0x402000);
        assert_eq!(initial_break_for_plan(&plan, 1), 0x402000);
        assert_eq!(initial_break_for_plan(&plan, 0), 0);
    }

    #[test]
    fn initial_break_rejects_invalid_plan_and_inconsistent_counts() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 1;
        assert_eq!(initial_break_for_plan(&plan, 1), 0);
        assert_eq!(initial_break_for_plan(&plan, 2), 0);

        plan.segment_count = MAX_LOAD_SEGMENTS as u32 + 1;
        assert_eq!(initial_break_for_plan(&plan, 0), 0);
        plan.segment_count = 1;
        plan.flags = 0;
        assert_eq!(initial_break_for_plan(&plan, 1), 0);
    }

    #[test]
    fn initial_break_rejects_address_overflow() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 1;
        plan.segments[0] = LoadSegment {
            virtual_address: u64::MAX - 100,
            memory_size: 200,
            ..LoadSegment::default()
        };
        assert_eq!(initial_break_for_plan(&plan, 1), 0);
    }

    #[test]
    fn user_range_queries_enforce_permissions_and_single_segment_bounds() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 3;
        plan.segments[0] = LoadSegment {
            virtual_address: 0x400000,
            memory_size: 0x1000,
            flags: PF_R,
            ..LoadSegment::default()
        };
        plan.segments[1] = LoadSegment {
            virtual_address: 0x600000,
            memory_size: 0x1000,
            flags: PF_W,
            ..LoadSegment::default()
        };
        plan.segments[2] = LoadSegment {
            virtual_address: 0x401000,
            memory_size: 0x1000,
            flags: PF_R,
            ..LoadSegment::default()
        };
        assert!(user_range_has_permission(&plan, 0x400100, 0x20, PF_R));
        assert!(user_range_has_permission(&plan, 0x400ff0, 0x10, PF_R));
        assert!(!user_range_has_permission(&plan, 0x400ff0, 0x20, PF_R));
        assert!(!user_range_has_permission(&plan, 0x600100, 0x20, PF_R));
        assert!(user_range_has_permission(&plan, 0x600100, 0x20, PF_W));
        assert!(!user_range_has_permission(&plan, 0x400100, 0x20, PF_W));
    }

    #[test]
    fn user_range_queries_reject_invalid_plans_and_overflow() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 1;
        plan.segments[0] = LoadSegment {
            virtual_address: 0x400000,
            memory_size: 0x1000,
            flags: PF_R | PF_W,
            ..LoadSegment::default()
        };
        assert!(!user_range_has_permission(&plan, u64::MAX - 8, 16, PF_R));
        assert!(user_range_has_permission(&plan, 0x400000, 0x1000, PF_R));
        plan.flags = 0;
        assert!(!user_range_has_permission(&plan, 0x400000, 1, PF_R));
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = MAX_LOAD_SEGMENTS as u32 + 1;
        assert!(!user_range_has_permission(&plan, 0x400000, 1, PF_R));
        plan.segment_count = 1;
        plan.segments[0] = LoadSegment {
            virtual_address: u64::MAX - 8,
            memory_size: 16,
            flags: PF_R,
            ..LoadSegment::default()
        };
        assert!(!user_range_has_permission(&plan, u64::MAX - 4, 0, PF_R));
    }

    #[test]
    fn exported_sysv_user_queries_read_the_published_plan() {
        let mut plan = LoadPlan::default();
        plan.flags = PLAN_FLAG_VALID;
        plan.segment_count = 3;
        plan.segments[0] = LoadSegment {
            virtual_address: 0x400000,
            memory_size: 0x1a00,
            flags: PF_R,
            ..LoadSegment::default()
        };
        plan.segments[1] = LoadSegment {
            virtual_address: 0x600000,
            memory_size: 0x1000,
            flags: PF_W,
            ..LoadSegment::default()
        };
        plan.segments[2] = LoadSegment {
            virtual_address: 0x7fff_0000_0000,
            memory_size: 0x1000,
            flags: PF_R | PF_W,
            ..LoadSegment::default()
        };
        // SAFETY: this is the only unit test that touches these test-only
        // globals; the plan and image count are published before each read.
        unsafe {
            core::ptr::addr_of_mut!(kernel_elf64_test_plan).write(plan);
            core::ptr::addr_of_mut!(kernel_user_image_segments).write(1);
        }
        assert_eq!(kernel_user_initial_break(), 0x402000);
        assert_eq!(kernel_user_range_readable(0x400100, 0x20), 1);
        assert_eq!(kernel_user_range_readable(0x600100, 0x20), 0);
        assert_eq!(kernel_user_range_writable(0x600100, 0x20), 1);
        assert_eq!(kernel_user_range_writable(0x400100, 0x20), 0);
    }

}
