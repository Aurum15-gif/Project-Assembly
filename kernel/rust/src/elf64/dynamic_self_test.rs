//! `kernel_elf64_test_dynamic_plan() -> EAX`: the boot-time self-test of the
//! `ET_DYN`/`PT_INTERP`/`PT_DYNAMIC` loader path on a bounded synthetic PIE.
//!
//! It parses the image, copies its interpreter path, builds its page plan,
//! clones it as a non-nested interpreter, places that in the interpreter
//! arena, combines both page plans, checks that a cross-image page collision
//! is rejected with a cleared output, and that placement rejects a main image
//! whose brk heap would reach the arena without changing the candidate.
//! Returns 0 when every published field agrees, else the failing step:
//! 1 parse, copy or main page plan; 2 pair acceptance; 3 placement;
//! 4 placed fields; 5 interpreter page plan; 6 collision accepted;
//! 7 rejected placement changed the plan; 8 combination; 9 combined fields;
//! 10 overlapping combination accepted or left output.

use core::cell::UnsafeCell;

use super::interpreter::{placement_delta, rebase};
use super::page_plan::{build_page_plan, combine_page_plans};
use super::parse::{build_plan, DYN_LOAD_BASE, MAX_INTERPRETER_BYTES};
use super::plan::{LoadPlan, PagePlan, ET_DYN, INTERP_LOAD_BASE, PAGE_SIZE, STATUS_OK};
use super::plan_query::{copy_interpreter_path, interpreter_plan_is_acceptable};

const IMAGE_SIZE: usize = 0x2000;
const INTERPRETER: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";
const INTERPRETER_OFFSET: usize = 0x300;
const DYNAMIC_OFFSET: usize = 0x400;

const fn put(mut image: [u8; IMAGE_SIZE], at: usize, bytes: &[u8]) -> [u8; IMAGE_SIZE] {
    let mut index = 0;
    while index < bytes.len() {
        image[at + index] = bytes[index];
        index += 1;
    }
    image
}

const fn put_u16(image: [u8; IMAGE_SIZE], at: usize, value: u16) -> [u8; IMAGE_SIZE] {
    put(image, at, &value.to_le_bytes())
}
const fn put_u32(image: [u8; IMAGE_SIZE], at: usize, value: u32) -> [u8; IMAGE_SIZE] {
    put(image, at, &value.to_le_bytes())
}
const fn put_u64(image: [u8; IMAGE_SIZE], at: usize, value: u64) -> [u8; IMAGE_SIZE] {
    put(image, at, &value.to_le_bytes())
}

/// One program header at `index`.
#[allow(clippy::too_many_arguments)]
const fn phdr(
    image: [u8; IMAGE_SIZE], index: usize, kind: u32, flags: u32, offset: u64, vaddr: u64, size: u64, align: u64,
) -> [u8; IMAGE_SIZE] {
    let at = 64 + index * 56;
    let image = put_u32(image, at, kind);
    let image = put_u32(image, at + 4, flags);
    let image = put_u64(image, at + 8, offset);
    let image = put_u64(image, at + 16, vaddr);
    let image = put_u64(image, at + 32, size);
    let image = put_u64(image, at + 40, size);
    put_u64(image, at + 48, align)
}

/// A PIE with one RX `PT_LOAD` covering the image, `PT_INTERP` at 0x300 and
/// a 16-byte (`DT_NULL`-only) `PT_DYNAMIC` at 0x400; entry 0x200.
const fn test_image() -> [u8; IMAGE_SIZE] {
    let image = put([0; IMAGE_SIZE], 0, &[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0]);
    let image = put_u16(image, 16, ET_DYN as u16);
    let image = put_u16(image, 18, 62); // EM_X86_64
    let image = put_u32(image, 20, 1); // EV_CURRENT
    let image = put_u64(image, 24, 0x200);
    let image = put_u64(image, 32, 64);
    let image = put_u16(image, 52, 64);
    let image = put_u16(image, 54, 56);
    let image = put_u16(image, 56, 3);
    let image = put_u16(image, 58, 64); // e_shentsize
    let image = phdr(image, 0, 1, 4 | 1, 0, 0, IMAGE_SIZE as u64, PAGE_SIZE);
    let image = phdr(image, 1, 3, 4, INTERPRETER_OFFSET as u64, INTERPRETER_OFFSET as u64, INTERPRETER.len() as u64, 1);
    let image = phdr(image, 2, 2, 4 | 2, DYNAMIC_OFFSET as u64, DYNAMIC_OFFSET as u64, 16, 8);
    put(image, INTERPRETER_OFFSET, INTERPRETER)
}

#[repr(C, align(4096))]
struct Image([u8; IMAGE_SIZE]);
static IMAGE: Image = Image(test_image());

/// Working storage, kept out of the boot stack. Only the BSP runs the test.
struct Work {
    plan: LoadPlan,
    page_plan: PagePlan,
    interpreter_plan: LoadPlan,
    interpreter_page_plan: PagePlan,
    combined: PagePlan,
    path: [u8; MAX_INTERPRETER_BYTES as usize],
}

struct Storage(UnsafeCell<Work>);
// SAFETY: the self-test runs once, on the BSP, before any other user.
unsafe impl Sync for Storage {}
static STORAGE: Storage = Storage(UnsafeCell::new(Work {
    plan: LoadPlan::ZERO,
    page_plan: PagePlan::ZERO,
    interpreter_plan: LoadPlan::ZERO,
    interpreter_page_plan: PagePlan::ZERO,
    combined: PagePlan::ZERO,
    path: [0; MAX_INTERPRETER_BYTES as usize],
}));

fn fresh_page_plan(plan: &LoadPlan, out: &mut PagePlan) -> u32 {
    *out = PagePlan::ZERO;
    let status = build_page_plan(plan, out);
    if status != STATUS_OK {
        *out = PagePlan::ZERO;
    }
    status
}

/// Place `interpreter` beside `main`; the plan is unchanged on rejection.
fn place(main: &LoadPlan, interpreter: &mut LoadPlan) -> bool {
    match placement_delta(main, interpreter) {
        Some(delta) => {
            rebase(interpreter, delta);
            true
        }
        None => false,
    }
}

/// Run the self-test in `work`.
fn run(image: &[u8], work: &mut Work) -> u32 {
    let base = DYN_LOAD_BASE;
    let plan = &mut work.plan;
    if build_plan(image, plan) != STATUS_OK || plan.image_type != ET_DYN || plan.load_bias != base
        || plan.entry_point != base + 0x200 || plan.segment_count != 1
        || plan.interpreter_offset != INTERPRETER_OFFSET as u64
        || plan.interpreter_size != INTERPRETER.len() as u64
        || plan.dynamic_offset != DYNAMIC_OFFSET as u64 || plan.dynamic_size != 16
        || plan.dynamic_virtual_address != base + DYNAMIC_OFFSET as u64
    {
        return 1;
    }
    // Copy the validated PT_INTERP string into a disjoint kernel buffer.
    // SAFETY: the image and path buffer are live and disjoint.
    let copied = unsafe {
        copy_interpreter_path(image.as_ptr(), plan, work.path.as_mut_ptr(), MAX_INTERPRETER_BYTES)
    };
    if copied != STATUS_OK || work.path.get(..INTERPRETER.len()) != Some(INTERPRETER) {
        return 1;
    }
    // The rebased byte plan must produce the matching page plan.
    let page_plan = &mut work.page_plan;
    if fresh_page_plan(plan, page_plan) != STATUS_OK || page_plan.segment_count != 1
        || page_plan.entry_point != base + 0x200 || page_plan.segments[0].virtual_page_base != base
        || page_plan.segments[0].page_count != 2
    {
        return 1;
    }

    // Clone the parser-validated PIE as a non-nested interpreter candidate.
    let interpreter = &mut work.interpreter_plan;
    *interpreter = *plan;
    interpreter.interpreter_offset = 0;
    interpreter.interpreter_size = 0;
    if !interpreter_plan_is_acceptable(plan, interpreter) {
        return 2;
    }
    if !place(plan, interpreter) {
        return 3;
    }
    if interpreter.load_bias != INTERP_LOAD_BASE || interpreter.entry_point != INTERP_LOAD_BASE + 0x200
        || interpreter.dynamic_virtual_address != INTERP_LOAD_BASE + DYNAMIC_OFFSET as u64
        || interpreter.segments[0].virtual_address != INTERP_LOAD_BASE
    {
        return 4;
    }
    let interpreter_pages = &mut work.interpreter_page_plan;
    if fresh_page_plan(interpreter, interpreter_pages) != STATUS_OK || interpreter_pages.segment_count != 1
        || interpreter_pages.entry_point != INTERP_LOAD_BASE + 0x200
        || interpreter_pages.segments[0].virtual_page_base != INTERP_LOAD_BASE
    {
        return 5;
    }

    // Combine both disjoint page sets while keeping the main entry point.
    let combined = &mut work.combined;
    if combine_page_plans(page_plan, interpreter_pages, combined) != STATUS_OK {
        return 8;
    }
    if combined.segment_count != 2 || combined.total_page_count != 4 || combined.entry_point != base + 0x200 {
        return 9;
    }
    // A cross-image page collision is rejected and clears the output.
    interpreter_pages.segments[0].virtual_page_base = base;
    if combine_page_plans(page_plan, interpreter_pages, combined) == STATUS_OK || combined.flags != 0 {
        return 10;
    }
    interpreter_pages.segments[0].virtual_page_base = INTERP_LOAD_BASE;

    // The main brk heap must fit before the interpreter arena; rejection
    // leaves the candidate unchanged.
    *interpreter = *plan;
    interpreter.interpreter_offset = 0;
    interpreter.interpreter_size = 0;
    plan.segments[0].virtual_address = INTERP_LOAD_BASE - PAGE_SIZE;
    if place(plan, interpreter) {
        return 6;
    }
    if interpreter.load_bias != base || interpreter.segments[0].virtual_address != base {
        return 7;
    }
    plan.segments[0].virtual_address = base;
    0
}

/// See the module documentation.
#[no_mangle]
pub extern "sysv64" fn kernel_elf64_test_dynamic_plan() -> u32 {
    // SAFETY: the BSP runs this once at boot; nothing else uses the storage.
    let work = unsafe { &mut *STORAGE.0.get() };
    run(&IMAGE.0, work)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_self_test_passes() {
        let mut work = Box::new(Work {
            plan: LoadPlan::ZERO,
            page_plan: PagePlan::ZERO,
            interpreter_plan: LoadPlan::ZERO,
            interpreter_page_plan: PagePlan::ZERO,
            combined: PagePlan::ZERO,
            path: [0; MAX_INTERPRETER_BYTES as usize],
        });
        assert_eq!(run(&IMAGE.0, &mut work), 0);
        assert_eq!(work.combined.flags, 0, "the overlap check leaves the output cleared");
        assert_eq!(&work.path[..INTERPRETER.len()], INTERPRETER);
    }

    #[test]
    fn a_broken_image_fails_the_first_step() {
        let mut image = IMAGE.0;
        image[INTERPRETER_OFFSET + 1] = 0;
        let mut work = Box::new(Work {
            plan: LoadPlan::ZERO,
            page_plan: PagePlan::ZERO,
            interpreter_plan: LoadPlan::ZERO,
            interpreter_page_plan: PagePlan::ZERO,
            combined: PagePlan::ZERO,
            path: [0; MAX_INTERPRETER_BYTES as usize],
        });
        assert_eq!(run(&image, &mut work), 1);
    }
}
