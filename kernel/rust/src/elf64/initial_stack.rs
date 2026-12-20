//! `kernel_elf64_prepare_initial_stack(RDI=page plan, RSI=backing plan,
//! RDX=backing context) -> EAX=ELF64_STACK_STATUS_*`: build the bootstrap
//! process-entry stack in the already materialized four-page user stack.
//!
//! The page and backing plans must describe the exact bootstrap layout: the
//! third of five segments is four zero-fill user RW+NX pages at
//! `BOOTSTRAP_STACK_BASE`, backed by one valid, page-aligned physical extent.
//! With IF=0 and the global paging mutation lock held, the extent must still
//! be owned by `PAGE_OWNER_USER_IMAGE` with a page-access generation that
//! matches the allocator, and it is written only through its verified
//! direct-map alias. The frame is argc=1, argv[0]="hello", empty envp and an
//! auxv of `AT_PAGESZ`, `AT_ENTRY` and `AT_NULL`; it is read back before the
//! user RSP and argv[0] addresses are published. User addresses are never
//! dereferenced. Any failure publishes zeros.
//!
//! `kernel_elf64_initial_stack_diag_stage` records how far plan validation
//! got (1-13) for boot diagnostics.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::plan::{
    BackingContext, BackingPlan, PagePlan, BACKING_CONTEXT_VALID, BACKING_PLAN_FLAG_VALID,
    BACKING_SEGMENT_FLAG_VALID, PAGE_MAP_NX, PAGE_MAP_USER, PAGE_MAP_WRITE, PAGE_PLAN_FLAG_VALID,
    PAGE_SIZE, USER_ADDRESS_LIMIT, USER_MIN_ADDRESS,
};

pub const STACK_STATUS_OK: u32 = 0;
pub const STACK_STATUS_INVALID: u32 = 1;
pub const STACK_STATUS_PLAN: u32 = 2;
pub const STACK_STATUS_BACKING: u32 = 3;
pub const STACK_STATUS_ALIAS: u32 = 4;
pub const STACK_STATUS_VERIFY: u32 = 5;
pub const STACK_STATUS_STATE: u32 = 6;
pub const STACK_STATUS_LOCK: u32 = 7;

pub const BOOTSTRAP_STACK_BASE: u64 = 0x7000_0000;
pub const BOOTSTRAP_STACK_PAGE_COUNT: u64 = 4;
pub const BOOTSTRAP_STACK_SEGMENT_INDEX: usize = 2;
pub const BOOTSTRAP_SEGMENT_COUNT: u32 = 5;
/// Text, BSS, stack, heap (16) and mmap (64) pages.
pub const BOOTSTRAP_TOTAL_PAGES: u64 = 2 + BOOTSTRAP_STACK_PAGE_COUNT + 16 + 64;
const STACK_BYTES: u64 = BOOTSTRAP_STACK_PAGE_COUNT * PAGE_SIZE;
pub const BOOTSTRAP_STACK_FRAME_OFFSET: u64 = STACK_BYTES - 96;
pub const BOOTSTRAP_STACK_ARGV0_OFFSET: u64 = STACK_BYTES - 16;
pub(super) const PAGE_OWNER_USER_IMAGE: u32 = 8;
const AT_NULL: u64 = 0;
const AT_PAGESZ: u64 = 6;
const AT_ENTRY: u64 = 9;
const ARGV0: [u8; 6] = *b"hello\0";
/// `PAGE_ALLOCATOR_INFO.generation` and `PAGE_ACCESS_INFO.allocator_generation`.
pub(super) const ALLOCATOR_GENERATION: u64 = 64;
pub(super) const ACCESS_ALLOCATOR_GENERATION: u64 = 24;

/// Initial user RSP of the bootstrap process, or zero.
#[no_mangle]
pub static kernel_elf64_initial_stack_rsp: AtomicU64 = AtomicU64::new(0);
/// User address of the bootstrap argv[0] string, or zero.
#[no_mangle]
pub static kernel_elf64_initial_stack_argv0: AtomicU64 = AtomicU64::new(0);
/// Last plan-validation stage reached.
#[no_mangle]
pub static kernel_elf64_initial_stack_diag_stage: AtomicU32 = AtomicU32::new(0);

/// The kernel services the stack builder uses.
pub trait StackPlatform {
    fn set_stage(&mut self, stage: u32);
    fn publish(&mut self, rsp: u64, argv0: u64);
    fn interrupts_enabled(&self) -> bool;
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    /// Read a qword of a kernel record.
    fn read_u64(&self, address: u64) -> u64;
    /// `page_access_owner_contains`: zero when `[start, end)` has `owner`.
    fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32;
    /// `page_allocator_mapping_resolve_direct_alias`, or zero.
    fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64;
}

/// The page plan's exact bootstrap stack descriptor; returns the entry.
fn check_page_plan(plan: &PagePlan, platform: &mut impl StackPlatform) -> Result<u64, u32> {
    let mut stage = 0;
    let mut require = |ok: bool| {
        stage += 1;
        platform.set_stage(stage);
        if ok { Ok(()) } else { Err(STACK_STATUS_PLAN) }
    };
    require(plan.flags == PAGE_PLAN_FLAG_VALID)?;
    require(plan.segment_count == BOOTSTRAP_SEGMENT_COUNT)?;
    require(plan.total_page_count == BOOTSTRAP_TOTAL_PAGES)?;
    require(plan.reserved == 0)?;
    require(plan.reserved2 == 0)?;
    let entry = plan.entry_point;
    require(entry >= USER_MIN_ADDRESS)?;
    require(entry < USER_ADDRESS_LIMIT)?;
    let stack = plan.segments.get(BOOTSTRAP_STACK_SEGMENT_INDEX).ok_or(STACK_STATUS_PLAN)?;
    require(stack.virtual_page_base == BOOTSTRAP_STACK_BASE)?;
    require(stack.page_count == BOOTSTRAP_STACK_PAGE_COUNT)?;
    require(stack.file_size == 0)?;
    require(stack.memory_size == STACK_BYTES)?;
    require(stack.first_page_offset == 0)?;
    require(stack.map_flags == PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX)?;
    Ok(entry)
}

/// The backing plan's stack extent and the context; returns the physical base.
fn check_backing(plan: &PagePlan, backing: &BackingPlan, context: &BackingContext, entry: u64) -> Result<u64, u32> {
    let stack = backing.segments.get(BOOTSTRAP_STACK_SEGMENT_INDEX).ok_or(STACK_STATUS_BACKING)?;
    let valid = backing.flags == BACKING_PLAN_FLAG_VALID
        && backing.segment_count == BOOTSTRAP_SEGMENT_COUNT
        && backing.total_page_count == BOOTSTRAP_TOTAL_PAGES
        && backing.entry_point == entry
        && backing.image_size == plan.image_size
        && backing.reserved == 0
        && backing.reserved2 == 0
        && stack.physical_base != 0
        && stack.physical_base & (PAGE_SIZE - 1) == 0
        && stack.virtual_page_base == BOOTSTRAP_STACK_BASE
        && stack.page_count == BOOTSTRAP_STACK_PAGE_COUNT
        && stack.flags == BACKING_SEGMENT_FLAG_VALID
        && stack.reserved == 0
        && context.flags == BACKING_CONTEXT_VALID
        && context.reserved == 0
        && context.allocator_info != 0
        && context.page_access_info != 0
        && context.page_access_ranges != 0;
    if valid { Ok(stack.physical_base) } else { Err(STACK_STATUS_BACKING) }
}

/// Write the frame and argv[0] through `alias`, then read them back.
///
/// # Safety
/// `alias` addresses the writable four-page stack extent.
unsafe fn write_frame(alias: u64, entry: u64) -> Result<(), u32> {
    let frame_address = alias.checked_add(BOOTSTRAP_STACK_FRAME_OFFSET).ok_or(STACK_STATUS_ALIAS)?;
    let argv_address = alias.checked_add(BOOTSTRAP_STACK_ARGV0_OFFSET).ok_or(STACK_STATUS_ALIAS)?;
    let frame = [
        1,
        BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_ARGV0_OFFSET,
        0, // argv terminator
        0, // envp terminator
        AT_PAGESZ,
        PAGE_SIZE,
        AT_ENTRY,
        entry,
        AT_NULL,
        0,
    ];
    let words = frame_address as *mut u64;
    let string = argv_address as *mut u8;
    // SAFETY: the frame and string lie inside the stack extent's top 96 bytes.
    unsafe {
        for (index, &word) in frame.iter().enumerate() {
            words.add(index).write_volatile(word);
        }
        for (index, &byte) in ARGV0.iter().enumerate() {
            string.add(index).write_volatile(byte);
        }
        // Read back every ABI word and the argv string before publication.
        let words_match = frame.iter().enumerate().all(|(index, &word)| words.add(index).read_volatile() == word);
        let string_matches = ARGV0.iter().enumerate().all(|(index, &byte)| string.add(index).read_volatile() == byte);
        if !words_match || !string_matches {
            return Err(STACK_STATUS_VERIFY);
        }
    }
    Ok(())
}

/// The locked part: ownership, generation, alias resolution and the write.
///
/// # Safety
/// As for [`prepare_initial_stack`].
unsafe fn locked(context: &BackingContext, physical: u64, entry: u64, platform: &mut impl StackPlatform) -> Result<(), u32> {
    let generation = platform.read_u64(context.allocator_info + ALLOCATOR_GENERATION);
    if generation != platform.read_u64(context.page_access_info + ACCESS_ALLOCATOR_GENERATION) {
        return Err(STACK_STATUS_BACKING);
    }
    let end = physical.checked_add(STACK_BYTES).ok_or(STACK_STATUS_BACKING)?;
    if platform.owner_contains(context.allocator_info, physical, end, PAGE_OWNER_USER_IMAGE) != 0 {
        return Err(STACK_STATUS_BACKING);
    }
    let alias_context = context.direct_alias_context;
    if alias_context == 0 || alias_context & 7 != 0 {
        return Err(STACK_STATUS_BACKING);
    }
    let alias = platform.resolve_alias(physical, BOOTSTRAP_STACK_PAGE_COUNT, alias_context);
    if alias == 0 {
        return Err(STACK_STATUS_ALIAS);
    }
    // SAFETY: the resolver proved a writable alias of the owned extent.
    unsafe { write_frame(alias, entry) }
}

/// See the module documentation. Arguments were null- and alignment-checked.
///
/// # Safety
/// The records are live; the resolved alias of a valid extent is writable.
pub unsafe fn prepare_initial_stack(
    plan: &PagePlan,
    backing: &BackingPlan,
    context: &BackingContext,
    platform: &mut impl StackPlatform,
) -> u32 {
    platform.set_stage(0);
    let result = (|| {
        let entry = check_page_plan(plan, platform)?;
        let physical = check_backing(plan, backing, context, entry)?;
        // The check/write transaction reads allocator ownership and writes
        // the active direct alias: require IF=0 and serialize it.
        if platform.interrupts_enabled() {
            return Err(STACK_STATUS_STATE);
        }
        if !platform.lock_try_acquire() {
            return Err(STACK_STATUS_LOCK);
        }
        // SAFETY: forwarded caller contract.
        let result = unsafe { locked(context, physical, entry, platform) };
        platform.lock_release();
        result
    })();
    match result {
        Ok(()) => {
            platform.publish(
                BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_FRAME_OFFSET,
                BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_ARGV0_OFFSET,
            );
            STACK_STATUS_OK
        }
        Err(status) => {
            platform.publish(0, 0);
            status
        }
    }
}

#[cfg(target_os = "none")]
pub(super) mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
    }

    /// The address of a Rust-owned exported static, kept PC-relative for the
    /// flat image.
    macro_rules! static_address {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: LEA only computes the address of a resident static.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    pub struct Kernel;

    impl StackPlatform for Kernel {
        fn set_stage(&mut self, stage: u32) {
            let address = static_address!(kernel_elf64_initial_stack_diag_stage);
            // SAFETY: the exported, aligned diagnostic word.
            unsafe { &*(address as *const AtomicU32) }.store(stage, Ordering::Relaxed);
        }
        fn publish(&mut self, rsp: u64, argv0: u64) {
            let rsp_address = static_address!(kernel_elf64_initial_stack_rsp);
            let argv_address = static_address!(kernel_elf64_initial_stack_argv0);
            // SAFETY: the exported, aligned publication words.
            unsafe {
                (&*(rsp_address as *const AtomicU64)).store(rsp, Ordering::Release);
                (&*(argv_address as *const AtomicU64)).store(argv0, Ordering::Release);
            }
        }
        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }
        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging mutation lock with IF=0.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn lock_release(&mut self) {
            // SAFETY: released only after a successful acquire.
            unsafe { paging_global_lock_release() }
        }
        fn read_u64(&self, address: u64) -> u64 {
            // SAFETY: a field of the context's live, aligned allocator record.
            unsafe { (address as *const u64).read_volatile() }
        }
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            // SAFETY: the context's live allocator under the mutation lock.
            unsafe { crate::mm::page_access::page_access_owner_contains(allocator, start, end, owner) }
        }
        fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64 {
            // SAFETY: the context's live direct-map alias record.
            unsafe { crate::mm::allocator_mapping::page_allocator_mapping_resolve_direct_alias(physical, pages, context) }
        }
    }
}

/// See the module documentation.
///
/// # Safety
/// Nonzero arguments are live records; see [`prepare_initial_stack`].
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_prepare_initial_stack(
    plan: *const PagePlan,
    backing: *const BackingPlan,
    context: *const BackingContext,
) -> u32 {
    let mut platform = kernel::Kernel;
    if plan.is_null() || backing.is_null() || context.is_null()
        || plan as u64 & 15 != 0 || backing as u64 & 15 != 0 || context as u64 & 7 != 0
    {
        platform.publish(0, 0);
        return STACK_STATUS_INVALID;
    }
    // SAFETY: aligned, live records by the caller contract.
    unsafe { prepare_initial_stack(&*plan, &*backing, &*context, &mut platform) }
}

#[cfg(test)]
mod tests {
    use super::super::plan::{BackingSegment, PageSegment};
    use super::*;

    #[repr(C, align(4096))]
    struct Stack([u8; STACK_BYTES as usize]);

    struct Fake {
        stage: u32,
        published: Option<(u64, u64)>,
        interrupts: bool,
        lock_free: bool,
        locked: bool,
        generations: (u64, u64),
        owned: bool,
        alias: u64,
        calls: Vec<&'static str>,
    }

    impl Fake {
        fn new(alias: u64) -> Self {
            Fake { stage: 99, published: None, interrupts: false, lock_free: true, locked: false,
                generations: (7, 7), owned: true, alias, calls: Vec::new() }
        }
    }

    impl StackPlatform for Fake {
        fn set_stage(&mut self, stage: u32) { self.stage = stage; }
        fn publish(&mut self, rsp: u64, argv0: u64) { self.published = Some((rsp, argv0)); }
        fn interrupts_enabled(&self) -> bool { self.interrupts }
        fn lock_try_acquire(&mut self) -> bool {
            self.locked = self.lock_free;
            self.lock_free
        }
        fn lock_release(&mut self) {
            assert!(self.locked);
            self.locked = false;
            self.calls.push("release");
        }
        fn read_u64(&self, address: u64) -> u64 {
            assert!(self.locked);
            if address == 0x1000 + ALLOCATOR_GENERATION {
                self.generations.0
            } else if address == 0x2000 + ACCESS_ALLOCATOR_GENERATION {
                self.generations.1
            } else {
                panic!("unexpected read {address:#x}")
            }
        }
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            assert_eq!((allocator, start, end, owner), (0x1000, 0x80_0000, 0x80_4000, PAGE_OWNER_USER_IMAGE));
            self.calls.push("owner");
            if self.owned { 0 } else { 3 }
        }
        fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64 {
            assert_eq!((physical, pages, context), (0x80_0000, 4, 0x3000));
            self.calls.push("alias");
            self.alias
        }
    }

    const ENTRY: u64 = 0x40_0000;

    fn page_plan() -> PagePlan {
        let mut plan = PagePlan {
            image_size: 0x3000,
            entry_point: ENTRY,
            total_page_count: BOOTSTRAP_TOTAL_PAGES,
            segment_count: BOOTSTRAP_SEGMENT_COUNT,
            flags: PAGE_PLAN_FLAG_VALID,
            ..PagePlan::default()
        };
        plan.segments[BOOTSTRAP_STACK_SEGMENT_INDEX] = PageSegment {
            virtual_page_base: BOOTSTRAP_STACK_BASE,
            page_count: 4,
            memory_size: STACK_BYTES,
            virtual_address: BOOTSTRAP_STACK_BASE,
            map_flags: PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX,
            ..PageSegment::default()
        };
        plan
    }

    fn backing_plan() -> BackingPlan {
        let mut backing = BackingPlan {
            image_size: 0x3000,
            entry_point: ENTRY,
            total_page_count: BOOTSTRAP_TOTAL_PAGES,
            segment_count: BOOTSTRAP_SEGMENT_COUNT,
            flags: BACKING_PLAN_FLAG_VALID,
            ..BackingPlan::default()
        };
        backing.segments[BOOTSTRAP_STACK_SEGMENT_INDEX] = BackingSegment {
            physical_base: 0x80_0000,
            page_count: 4,
            virtual_page_base: BOOTSTRAP_STACK_BASE,
            flags: BACKING_SEGMENT_FLAG_VALID,
            reserved: 0,
        };
        backing
    }

    fn context() -> BackingContext {
        BackingContext {
            allocator_info: 0x1000,
            page_access_info: 0x2000,
            page_access_ranges: 0x2800,
            direct_alias_context: 0x3000,
            page_access_capacity: 4,
            flags: BACKING_CONTEXT_VALID,
            reserved: 0,
        }
    }

    fn word(stack: &Stack, offset: u64) -> u64 {
        let at = offset as usize;
        u64::from_le_bytes(stack.0[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn writes_verifies_and_publishes_the_frame() {
        let mut stack = Box::new(Stack([0xA5; STACK_BYTES as usize]));
        let mut fake = Fake::new(stack.0.as_mut_ptr() as u64);
        let status = unsafe { prepare_initial_stack(&page_plan(), &backing_plan(), &context(), &mut fake) };
        assert_eq!(status, STACK_STATUS_OK);
        assert_eq!(fake.stage, 13);
        assert_eq!(fake.calls, ["owner", "alias", "release"]);
        let rsp = BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_FRAME_OFFSET;
        let argv0 = BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_ARGV0_OFFSET;
        assert_eq!(fake.published, Some((rsp, argv0)));
        assert_eq!(rsp % 16, 0);
        let frame: Vec<u64> = (0..10).map(|i| word(&stack, BOOTSTRAP_STACK_FRAME_OFFSET + i * 8)).collect();
        assert_eq!(frame, [1, argv0, 0, 0, AT_PAGESZ, 4096, AT_ENTRY, ENTRY, AT_NULL, 0]);
        let at = BOOTSTRAP_STACK_ARGV0_OFFSET as usize;
        assert_eq!(&stack.0[at..at + 6], b"hello\0");
        assert_eq!(stack.0[at + 6], 0xA5, "nothing past the string");
        assert_eq!(BOOTSTRAP_STACK_FRAME_OFFSET + 80, BOOTSTRAP_STACK_ARGV0_OFFSET, "the string follows the frame");
        assert_eq!(stack.0[BOOTSTRAP_STACK_FRAME_OFFSET as usize - 1], 0xA5, "nothing below the frame");
    }

    #[test]
    fn plan_failures_record_their_stage() {
        let edits: [(u32, &dyn Fn(&mut PagePlan)); 13] = [
            (1, &|p| p.flags = 0),
            (2, &|p| p.segment_count = 4),
            (3, &|p| p.total_page_count += 1),
            (4, &|p| p.reserved = 1),
            (5, &|p| p.reserved2 = 1),
            (6, &|p| p.entry_point = 0x1000),
            (7, &|p| p.entry_point = USER_ADDRESS_LIMIT),
            (8, &|p| p.segments[2].virtual_page_base += 4096),
            (9, &|p| p.segments[2].page_count = 3),
            (10, &|p| p.segments[2].file_size = 1),
            (11, &|p| p.segments[2].memory_size -= 1),
            (12, &|p| p.segments[2].first_page_offset = 8),
            (13, &|p| p.segments[2].map_flags = PAGE_MAP_USER | PAGE_MAP_WRITE),
        ];
        for (stage, edit) in edits {
            let mut plan = page_plan();
            edit(&mut plan);
            let mut fake = Fake::new(0);
            let status = unsafe { prepare_initial_stack(&plan, &backing_plan(), &context(), &mut fake) };
            assert_eq!((status, fake.stage), (STACK_STATUS_PLAN, stage));
            assert_eq!(fake.published, Some((0, 0)));
            assert!(fake.calls.is_empty());
        }
    }

    #[test]
    fn backing_state_lock_and_alias_failures() {
        let run = |backing: BackingPlan, context: BackingContext, fake: &mut Fake| unsafe {
            prepare_initial_stack(&page_plan(), &backing, &context, fake)
        };
        let backing_edits: [&dyn Fn(&mut BackingPlan); 7] = [
            &|b| b.flags = 0,
            &|b| b.entry_point += 1,
            &|b| b.image_size += 1,
            &|b| b.segments[2].physical_base = 0,
            &|b| b.segments[2].physical_base += 8,
            &|b| b.segments[2].page_count = 5,
            &|b| b.segments[2].reserved = 1,
        ];
        for edit in backing_edits {
            let mut backing = backing_plan();
            edit(&mut backing);
            let mut fake = Fake::new(0);
            assert_eq!(run(backing, context(), &mut fake), STACK_STATUS_BACKING);
            assert!(fake.calls.is_empty() && !fake.locked);
        }
        let mut no_ranges = context();
        no_ranges.page_access_ranges = 0;
        assert_eq!(run(backing_plan(), no_ranges, &mut Fake::new(0)), STACK_STATUS_BACKING);

        let mut interrupts = Fake::new(0);
        interrupts.interrupts = true;
        assert_eq!(run(backing_plan(), context(), &mut interrupts), STACK_STATUS_STATE);
        let mut busy = Fake::new(0);
        busy.lock_free = false;
        assert_eq!(run(backing_plan(), context(), &mut busy), STACK_STATUS_LOCK);
        assert!(busy.calls.is_empty());

        // Failures under the lock release it and publish zeros.
        let mut stale = Fake::new(0);
        stale.generations = (7, 6);
        assert_eq!(run(backing_plan(), context(), &mut stale), STACK_STATUS_BACKING);
        assert_eq!(stale.calls, ["release"]);
        let mut foreign = Fake::new(0);
        foreign.owned = false;
        assert_eq!(run(backing_plan(), context(), &mut foreign), STACK_STATUS_BACKING);
        assert_eq!(foreign.calls, ["owner", "release"]);
        let mut misaligned = context();
        misaligned.direct_alias_context = 0x3004;
        assert_eq!(run(backing_plan(), misaligned, &mut Fake::new(0)), STACK_STATUS_BACKING);
        let mut unresolved = Fake::new(0);
        assert_eq!(run(backing_plan(), context(), &mut unresolved), STACK_STATUS_ALIAS);
        assert_eq!(unresolved.calls, ["owner", "alias", "release"]);
        assert_eq!(unresolved.published, Some((0, 0)));
    }
}
