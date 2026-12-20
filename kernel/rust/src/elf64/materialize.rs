//! `kernel_elf64_materialize_backing(RDI=source image, RSI=page plan,
//! RDX=backing plan output, RCX=backing context, R8=source table or 0)
//! -> EAX=ELF64_BACKING_STATUS_*`: back a validated page plan with private,
//! allocator-owned frames and fill them from the source image.
//!
//! Each page segment gets a distinct contiguous `PAGE_OWNER_USER_IMAGE`
//! extent. Allocation runs with IF=0 under the global paging mutation lock
//! and is rolled back on failure. Under a second lock hold the page-access
//! registry is rebuilt for the current allocator generation, each extent's
//! verified direct-map alias is registered and every owned page is zeroed.
//! Only then are `p_filesz` bytes copied at each segment's first-page offset
//! through the alias, and the copy, the BSS suffix and the page padding on
//! both sides are checked. It never installs user PTEs or switches CR3.
//!
//! A combined main/interpreter plan passes a two-entry source table; each
//! descriptor's `source_index` picks its image. Without a table the single
//! image's length is the plan's `image_size`.
//!
//! Input and plan errors leave the output untouched. Later failures leave a
//! zeroed, invalid backing plan; allocator ownership deliberately stays
//! recorded after a post-allocation failure, so the caller must halt rather
//! than expose or retry this backing set.

use super::plan::{
    BackingContext, BackingPlan, BackingSegment, PagePlan, PageSegment, BACKING_CONTEXT_VALID,
    BACKING_PLAN_FLAG_VALID, BACKING_SEGMENT_FLAG_VALID, EHDR_SIZE, MAX_LOAD_SEGMENTS,
    MAX_USER_PAGES, PAGE_MAP_NX, PAGE_MAP_USER, PAGE_MAP_WRITE, PAGE_MASK, PAGE_PLAN_FLAG_VALID,
    PAGE_SIZE, USER_ADDRESS_LIMIT,
};

pub const BACKING_STATUS_OK: u32 = 0;
pub const BACKING_STATUS_INPUT: u32 = 1;
pub const BACKING_STATUS_PLAN: u32 = 2;
pub const BACKING_STATUS_ALLOC: u32 = 3;
pub const BACKING_STATUS_ALIAS: u32 = 4;
pub const BACKING_STATUS_ACCESS: u32 = 5;
pub const BACKING_STATUS_ZERO: u32 = 6;
pub const BACKING_STATUS_POPULATE: u32 = 7;

const PAGE_OWNER_USER_IMAGE: u32 = 8;
const ALLOCATOR_FLAG_VALID: u32 = 1;
const ACCESS_MAX_MAPPINGS: u32 = 256;
const ALLOCATOR_INFO_BYTES: u64 = 72;
const ACCESS_INFO_BYTES: u64 = 40;
/// `PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.active_paging_info` and
/// `PAGING_INFO.virtual_address_bits`.
const ALIAS_CONTEXT_PAGING_INFO: u64 = 0;
const PAGING_INFO_VIRTUAL_BITS: u64 = 52;
pub const SOURCE_TABLE_VALID: u32 = 1;
pub const SOURCE_COUNT: u32 = 2;

/// `ELF64_BACKING_SOURCE`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackingSource {
    pub image_base: u64,
    pub image_size: u64,
}

/// `ELF64_BACKING_SOURCE_TABLE`: index 0 is the main executable, 1 the
/// interpreter.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackingSourceTable {
    pub source_count: u32,
    pub flags: u32,
    pub reserved: u64,
    pub sources: [BackingSource; 2],
}

const _: () = assert!(core::mem::size_of::<BackingSourceTable>() == 48);

/// The kernel services materialization needs.
pub trait BackingPlatform {
    /// Save RFLAGS and disable interrupts.
    fn save_and_disable_interrupts(&mut self) -> u64;
    fn restore_interrupts(&mut self, flags: u64);
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    /// `page_allocator_allocate` with one-page alignment into `*physical`.
    fn allocate(&mut self, allocator: u64, pages: u64, owner: u32, physical: &mut u64) -> bool;
    /// `page_allocator_release`.
    fn release(&mut self, allocator: u64, physical: u64, pages: u64, owner: u32) -> bool;
    /// `page_access_init`; 1 on success.
    fn access_init(&mut self, info: u64, ranges: u64, capacity: u32, allocator: u64, width: u32) -> u32;
    /// `page_allocator_mapping_resolve_direct_alias`, or zero.
    fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64;
    /// `page_access_register_verified`; 1 on success.
    fn register(&mut self, info: u64, allocator: u64, alias: u64, physical: u64, pages: u64, owner: u32) -> u32;
    /// `page_access_zero_owned`; 1 on success.
    fn zero_owned(&mut self, info: u64, allocator: u64, physical: u64, pages: u64, owner: u32) -> u32;
}

// SAFETY (helpers): callers pass addresses of live kernel records.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

/// `[a, a + a_size)` and `[b, b + b_size)` do not overlap.
fn disjoint(a: u64, a_size: u64, b: u64, b_size: u64) -> Option<bool> {
    Some(b >= a.checked_add(a_size)? || a >= b.checked_add(b_size)?)
}

/// Where each descriptor's file bytes come from.
#[derive(Clone, Copy)]
pub enum Sources<'a> {
    Single { image: u64, size: u64 },
    Table(&'a BackingSourceTable),
}

impl Sources<'_> {
    fn source(&self, index: u32) -> Option<BackingSource> {
        match self {
            Sources::Single { image, size } => (index == 0).then_some(BackingSource { image_base: *image, image_size: *size }),
            Sources::Table(table) => table.sources.get(index as usize).copied(),
        }
    }
}

fn check_table(table: &BackingSourceTable) -> bool {
    let source_ok = |source: &BackingSource| {
        source.image_base != 0 && source.image_size >= EHDR_SIZE
            && source.image_base.checked_add(source.image_size).is_some()
    };
    let [main, interpreter] = &table.sources;
    table.source_count == SOURCE_COUNT && table.flags == SOURCE_TABLE_VALID && table.reserved == 0
        && source_ok(main) && source_ok(interpreter)
        // Aliased images would make per-image provenance ambiguous.
        && disjoint(main.image_base, main.image_size, interpreter.image_base, interpreter.image_size) == Some(true)
}

/// Page-plan checks; `Err` is `PLAN`.
fn check_segments(plan: &PagePlan, sources: Sources) -> Result<(), ()> {
    let segments = plan.segments.get(..plan.segment_count as usize).ok_or(())?;
    let mut pages_total = 0u64;
    for (index, segment) in segments.iter().enumerate() {
        let base = segment.virtual_page_base;
        if base & PAGE_MASK != 0 || segment.page_count == 0 || segment.page_count > MAX_USER_PAGES {
            return Err(());
        }
        let bytes = segment.page_count << 12;
        let end = bytes.checked_add(base).filter(|&end| end <= USER_ADDRESS_LIMIT).ok_or(())?;
        let first = u64::from(segment.first_page_offset);
        if first >= PAGE_SIZE || segment.memory_size == 0 || segment.file_size > segment.memory_size
            || !first.checked_add(segment.memory_size).is_some_and(|used| used <= bytes)
            || segment.reserved != 0
        {
            return Err(());
        }
        let source = sources.source(segment.source_index).ok_or(())?;
        if !segment.file_offset.checked_add(segment.file_size).is_some_and(|file_end| file_end <= source.image_size) {
            return Err(());
        }
        let flags = segment.map_flags;
        if flags & PAGE_MAP_USER == 0 || flags & !(PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX) != 0
            || (flags & PAGE_MAP_WRITE != 0 && flags & PAGE_MAP_NX == 0)
            || segment.virtual_address & PAGE_MASK != first
        {
            return Err(());
        }
        for earlier in segments.get(..index).unwrap_or(&[]) {
            let earlier_end = (earlier.page_count << 12).checked_add(earlier.virtual_page_base).ok_or(())?;
            if base < earlier_end && earlier.virtual_page_base < end {
                return Err(());
            }
        }
        pages_total = pages_total.checked_add(segment.page_count).filter(|&total| total <= MAX_USER_PAGES).ok_or(())?;
    }
    if pages_total != plan.total_page_count {
        return Err(());
    }
    Ok(())
}

/// Allocate every extent, rolling back on failure.
fn allocate(plan: &PagePlan, out: &mut BackingPlan, allocator: u64, platform: &mut impl BackingPlatform) -> Result<(), u32> {
    let flags = platform.save_and_disable_interrupts();
    if !platform.lock_try_acquire() {
        platform.restore_interrupts(flags);
        return Err(BACKING_STATUS_ALLOC);
    }
    let count = plan.segment_count as usize;
    let mut allocated = 0;
    let mut result = Ok(());
    for (page, back) in plan.segments.iter().zip(out.segments.iter_mut()).take(count) {
        if !platform.allocate(allocator, page.page_count, PAGE_OWNER_USER_IMAGE, &mut back.physical_base) {
            result = Err(BACKING_STATUS_ALLOC);
            break;
        }
        back.page_count = page.page_count;
        back.virtual_page_base = page.virtual_page_base;
        back.flags = BACKING_SEGMENT_FLAG_VALID;
        back.reserved = 0;
        allocated += 1;
    }
    if result.is_err() {
        // Earlier extents are unpublished and unregistered: return them.
        for back in out.segments.iter().take(allocated) {
            if !platform.release(allocator, back.physical_base, back.page_count, PAGE_OWNER_USER_IMAGE) {
                break;
            }
        }
    }
    platform.lock_release();
    platform.restore_interrupts(flags);
    result
}

/// Rebuild the access registry, register every alias and zero every page.
///
/// # Safety
/// The context's records are live.
unsafe fn register_and_zero(out: &BackingPlan, context: &BackingContext, platform: &mut impl BackingPlatform) -> Result<(), u32> {
    let flags = platform.save_and_disable_interrupts();
    if !platform.lock_try_acquire() {
        platform.restore_interrupts(flags);
        return Err(BACKING_STATUS_ACCESS);
    }
    let result = (|| {
        // SAFETY: the context's live alias record and paging info.
        let paging = unsafe { r64(context.direct_alias_context + ALIAS_CONTEXT_PAGING_INFO) };
        if paging == 0 {
            return Err(BACKING_STATUS_ACCESS);
        }
        // SAFETY: the live paging record.
        let width = unsafe { r32(paging + PAGING_INFO_VIRTUAL_BITS) };
        let (info, allocator) = (context.page_access_info, context.allocator_info);
        if platform.access_init(info, context.page_access_ranges, context.page_access_capacity, allocator, width) != 1 {
            return Err(BACKING_STATUS_ACCESS);
        }
        let segments = out.segments.iter().take(out.segment_count as usize);
        for back in segments.clone() {
            let alias = platform.resolve_alias(back.physical_base, back.page_count, context.direct_alias_context);
            if alias == 0 {
                return Err(BACKING_STATUS_ALIAS);
            }
            if platform.register(info, allocator, alias, back.physical_base, back.page_count, PAGE_OWNER_USER_IMAGE) != 1 {
                return Err(BACKING_STATUS_ACCESS);
            }
        }
        for back in segments {
            if platform.zero_owned(info, allocator, back.physical_base, back.page_count, PAGE_OWNER_USER_IMAGE) != 1 {
                return Err(BACKING_STATUS_ZERO);
            }
        }
        Ok(())
    })();
    platform.lock_release();
    platform.restore_interrupts(flags);
    result
}

/// Bytes `[start, start + length)` are all zero.
///
/// # Safety
/// The range is readable.
unsafe fn zero(start: u64, length: u64) -> bool {
    // SAFETY: forwarded.
    (0..length).all(|offset| unsafe { ((start + offset) as *const u8).read_volatile() } == 0)
}

/// Copy and check one segment's bytes through its alias.
///
/// # Safety
/// `alias` maps the zeroed extent; the source holds the checked file range.
unsafe fn populate(page: &PageSegment, back: &BackingSegment, alias: u64, source: BackingSource) -> Result<(), u32> {
    let failed = BACKING_STATUS_POPULATE;
    let first = u64::from(page.first_page_offset);
    let destination = alias.checked_add(first).ok_or(failed)?;
    let from = source.image_base.checked_add(page.file_offset).ok_or(failed)?;
    let (Ok(length), Ok(memory)) = (usize::try_from(page.file_size), usize::try_from(page.memory_size)) else {
        return Err(failed);
    };
    // SAFETY: checked source range and the owned, aliased destination.
    unsafe {
        core::ptr::copy(from as *const u8, destination as *mut u8, length);
        // Independently compare the copy and prove the BSS suffix is zero.
        let copied = (0..page.file_size)
            .all(|offset| ((destination + offset) as *const u8).read_volatile() == ((from + offset) as *const u8).read_volatile());
        let bss_start = destination.checked_add(page.file_size).ok_or(failed)?;
        if !copied || !zero(bss_start, (memory - length) as u64) || !zero(alias, first) {
            return Err(failed);
        }
        // The page padding after the PT_LOAD memory end is still zero.
        let extent = back.page_count << 12;
        let used = first.checked_add(page.memory_size).filter(|&used| used <= extent).ok_or(failed)?;
        let padding = alias.checked_add(used).ok_or(failed)?;
        if !zero(padding, extent - used) {
            return Err(failed);
        }
    }
    Ok(())
}

/// See the module documentation. Pointers were checked by the export.
///
/// # Safety
/// The records are live; the source images hold their stated bytes; the
/// output is writable and disjoint from every input and context record.
pub unsafe fn materialize_backing(
    plan: &PagePlan,
    out: &mut BackingPlan,
    context: &BackingContext,
    sources: Sources,
    platform: &mut impl BackingPlatform,
) -> u32 {
    *out = BackingPlan {
        image_size: plan.image_size,
        entry_point: plan.entry_point,
        total_page_count: plan.total_page_count,
        segment_count: plan.segment_count,
        ..BackingPlan::default()
    };
    if let Err(status) = allocate(plan, out, context.allocator_info, platform) {
        return status;
    }
    // SAFETY: forwarded caller contract.
    if let Err(status) = unsafe { register_and_zero(out, context, platform) } {
        return status;
    }
    // The aliases stay stable after the lock is released.
    let count = plan.segment_count as usize;
    for (page, back) in plan.segments.iter().zip(out.segments.iter()).take(count) {
        let alias = platform.resolve_alias(back.physical_base, back.page_count, context.direct_alias_context);
        if alias == 0 {
            return BACKING_STATUS_ALIAS;
        }
        let Some(source) = sources.source(page.source_index) else {
            return BACKING_STATUS_POPULATE;
        };
        // SAFETY: forwarded caller contract.
        if let Err(status) = unsafe { populate(page, back, alias, source) } {
            return status;
        }
    }
    out.flags = BACKING_PLAN_FLAG_VALID;
    BACKING_STATUS_OK
}

/// Input and plan checks before the output is touched.
///
/// # Safety
/// Nonzero record addresses in the context are live.
pub unsafe fn preflight(
    image: u64,
    plan: &PagePlan,
    out: u64,
    context: &BackingContext,
    table: Option<&BackingSourceTable>,
) -> Result<(), u32> {
    let (input, bad_plan) = (Err(BACKING_STATUS_INPUT), Err(BACKING_STATUS_PLAN));
    if plan.image_size < EHDR_SIZE || plan.flags != PAGE_PLAN_FLAG_VALID || plan.reserved != 0
        || plan.reserved2 != 0 || plan.image_size == u64::MAX
    {
        return bad_plan;
    }
    match table {
        None if image.checked_add(plan.image_size).is_none() => return bad_plan,
        Some(table) if !check_table(table) => return input,
        _ => {}
    }
    let count = plan.segment_count;
    if count == 0 || count as usize > MAX_LOAD_SEGMENTS || plan.total_page_count == 0
        || plan.total_page_count > MAX_USER_PAGES
    {
        return bad_plan;
    }
    let pointer_ok = |address: u64| address != 0 && address & 7 == 0;
    // SAFETY: a nonzero, aligned allocator record is live.
    if context.flags != BACKING_CONTEXT_VALID || context.reserved != 0 || !pointer_ok(context.allocator_info)
        || unsafe { r32(context.allocator_info) } != ALLOCATOR_FLAG_VALID
        || !pointer_ok(context.page_access_info) || !pointer_ok(context.page_access_ranges)
        || context.page_access_capacity == 0 || context.page_access_capacity > ACCESS_MAX_MAPPINGS
        || context.page_access_capacity < count || !pointer_ok(context.direct_alias_context)
    {
        return input;
    }
    let sources = match table {
        Some(table) => Sources::Table(table),
        None => Sources::Single { image, size: plan.image_size },
    };
    if check_segments(plan, sources).is_err() {
        return bad_plan;
    }
    // The output may not overlap any input, its context or the records that
    // govern allocation and zeroing.
    let out_bytes = core::mem::size_of::<BackingPlan>() as u64;
    let separate = |address: u64, size: u64| disjoint(out, out_bytes, address, size) == Some(true);
    let mut ok = separate(plan as *const PagePlan as u64, core::mem::size_of::<PagePlan>() as u64);
    match table {
        Some(table) => {
            ok &= separate(table as *const BackingSourceTable as u64, core::mem::size_of::<BackingSourceTable>() as u64);
            ok &= table.sources.iter().all(|source| separate(source.image_base, source.image_size));
        }
        None => ok &= separate(image, plan.image_size),
    }
    ok = ok
        && separate(context as *const BackingContext as u64, core::mem::size_of::<BackingContext>() as u64)
        && separate(context.allocator_info, ALLOCATOR_INFO_BYTES)
        && separate(context.page_access_info, ACCESS_INFO_BYTES);
    if !ok {
        return input;
    }
    Ok(())
}

#[cfg(target_os = "none")]
mod kernel {
    use super::BackingPlatform;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
    }

    pub struct Kernel;

    impl BackingPlatform for Kernel {
        fn save_and_disable_interrupts(&mut self) -> u64 {
            let flags: u64;
            // SAFETY: saves RFLAGS and clears IF.
            unsafe { core::arch::asm!("pushfq", "pop {}", "cli", out(reg) flags) };
            flags
        }
        fn restore_interrupts(&mut self, flags: u64) {
            // SAFETY: restores the RFLAGS saved above.
            unsafe { core::arch::asm!("push {}", "popfq", in(reg) flags) };
        }
        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging mutation lock with IF=0.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn lock_release(&mut self) {
            // SAFETY: released only after a successful acquire.
            unsafe { paging_global_lock_release() }
        }
        fn allocate(&mut self, allocator: u64, pages: u64, owner: u32, physical: &mut u64) -> bool {
            // SAFETY: the live allocator under the mutation lock.
            unsafe {
                crate::mm::allocator_claim::page_allocator_allocate(allocator, pages, 1, owner, physical as *mut u64 as u64) != 0
            }
        }
        fn release(&mut self, allocator: u64, physical: u64, pages: u64, owner: u32) -> bool {
            // SAFETY: an unpublished extent this routine allocated.
            unsafe { crate::mm::allocator_claim::page_allocator_release(allocator, physical, pages, owner) != 0 }
        }
        fn access_init(&mut self, info: u64, ranges: u64, capacity: u32, allocator: u64, width: u32) -> u32 {
            // SAFETY: the context's live access record and range array.
            unsafe { crate::mm::page_access::page_access_init(info, ranges, capacity, allocator, width) }
        }
        fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64 {
            // SAFETY: the context's live direct-map alias record.
            unsafe { crate::mm::allocator_mapping::page_allocator_mapping_resolve_direct_alias(physical, pages, context) }
        }
        fn register(&mut self, info: u64, allocator: u64, alias: u64, physical: u64, pages: u64, owner: u32) -> u32 {
            // SAFETY: a verified alias of an owned extent under the lock.
            unsafe { crate::mm::page_access::page_access_register_verified(info, allocator, alias, physical, pages, owner) }
        }
        fn zero_owned(&mut self, info: u64, allocator: u64, physical: u64, pages: u64, owner: u32) -> u32 {
            // SAFETY: a registered owned extent under the lock.
            unsafe { crate::mm::page_access::page_access_zero_owned(info, allocator, physical, pages, owner) }
        }
    }
}

/// See the module documentation.
///
/// # Safety
/// As for [`materialize_backing`]; nonzero records are live.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_materialize_backing(
    image: u64,
    plan: *const PagePlan,
    out: *mut BackingPlan,
    context: *const BackingContext,
    table: *const BackingSourceTable,
) -> u32 {
    if (image == 0 && table.is_null()) || plan.is_null() || out.is_null() || out as u64 & 15 != 0
        || context.is_null() || context as u64 & 15 != 0
    {
        return BACKING_STATUS_INPUT;
    }
    // SAFETY: nonzero records are live by the caller contract.
    let (plan, context) = unsafe { (&*plan, &*context) };
    // A misaligned table is rejected before it is read.
    if !table.is_null() && table as u64 & 7 != 0 {
        // Plan errors still take precedence, as in the NASM routine.
        if plan.image_size < EHDR_SIZE || plan.flags != PAGE_PLAN_FLAG_VALID || plan.reserved != 0
            || plan.reserved2 != 0 || plan.image_size == u64::MAX
        {
            return BACKING_STATUS_PLAN;
        }
        return BACKING_STATUS_INPUT;
    }
    // SAFETY: an aligned, live source table.
    let table = unsafe { table.as_ref() };
    // SAFETY: forwarded caller contract.
    if let Err(status) = unsafe { preflight(image, plan, out as u64, context, table) } {
        return status;
    }
    let sources = match table {
        Some(table) => Sources::Table(table),
        None => Sources::Single { image, size: plan.image_size },
    };
    // SAFETY: the output is aligned, writable and disjoint from every input.
    unsafe { materialize_backing(plan, &mut *out, context, sources, &mut kernel::Kernel) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    #[derive(Clone)]
    struct Page([u8; 4096]);

    /// Hands out host pages as "physical" memory; aliases are identity.
    struct Fake {
        pool: Vec<Box<[Page]>>,
        fail_allocation_at: Option<usize>,
        released: Vec<u64>,
        registered: Vec<(u64, u64)>,
        zero_result: u32,
        lock_free: bool,
        locked: bool,
        restores: usize,
    }

    impl Fake {
        fn new() -> Self {
            Fake { pool: Vec::new(), fail_allocation_at: None, released: Vec::new(), registered: Vec::new(),
                zero_result: 1, lock_free: true, locked: false, restores: 0 }
        }
    }

    impl BackingPlatform for Fake {
        fn save_and_disable_interrupts(&mut self) -> u64 { 0x202 }
        fn restore_interrupts(&mut self, flags: u64) {
            assert_eq!(flags, 0x202);
            self.restores += 1;
        }
        fn lock_try_acquire(&mut self) -> bool {
            self.locked = self.lock_free;
            self.lock_free
        }
        fn lock_release(&mut self) {
            assert!(self.locked);
            self.locked = false;
        }
        fn allocate(&mut self, _: u64, pages: u64, owner: u32, physical: &mut u64) -> bool {
            assert!(self.locked);
            assert_eq!(owner, PAGE_OWNER_USER_IMAGE);
            if self.fail_allocation_at == Some(self.pool.len()) {
                return false;
            }
            let extent = vec![Page([0xA5; 4096]); pages as usize].into_boxed_slice();
            *physical = extent.as_ptr() as u64;
            self.pool.push(extent);
            true
        }
        fn release(&mut self, _: u64, physical: u64, _: u64, _: u32) -> bool {
            self.released.push(physical);
            true
        }
        fn access_init(&mut self, _: u64, _: u64, capacity: u32, _: u64, width: u32) -> u32 {
            assert!(self.locked);
            assert_eq!((capacity, width), (8, 48));
            1
        }
        fn resolve_alias(&mut self, physical: u64, _: u64, _: u64) -> u64 { physical }
        fn register(&mut self, _: u64, _: u64, alias: u64, physical: u64, pages: u64, _: u32) -> u32 {
            assert!(self.locked);
            assert_eq!(alias, physical);
            self.registered.push((physical, pages));
            1
        }
        fn zero_owned(&mut self, _: u64, _: u64, physical: u64, pages: u64, _: u32) -> u32 {
            assert!(self.locked);
            unsafe { core::ptr::write_bytes(physical as *mut u8, 0, (pages * 4096) as usize) };
            self.zero_result
        }
    }

    struct Records {
        allocator: [u64; 9],
        access: [u64; 5],
        ranges: [u64; 32],
        paging: [u32; 16],
        alias: [u64; 4],
    }

    fn records() -> Box<Records> {
        let mut records = Box::new(Records { allocator: [0; 9], access: [0; 5], ranges: [0; 32], paging: [0; 16], alias: [0; 4] });
        records.allocator[0] = u64::from(ALLOCATOR_FLAG_VALID);
        records.paging[13] = 48; // virtual_address_bits at byte 52
        records.alias[0] = records.paging.as_ptr() as u64;
        records
    }

    fn context(records: &Records) -> BackingContext {
        BackingContext {
            allocator_info: records.allocator.as_ptr() as u64,
            page_access_info: records.access.as_ptr() as u64,
            page_access_ranges: records.ranges.as_ptr() as u64,
            direct_alias_context: records.alias.as_ptr() as u64,
            page_access_capacity: 8,
            flags: BACKING_CONTEXT_VALID,
            reserved: 0,
        }
    }

    /// Text at 0x40_0000 (0x180 file bytes at page offset 0x40) and data with
    /// BSS at 0x40_2010 (0x20 file bytes, 0x1100 in memory).
    fn plan(image: &[u8]) -> PagePlan {
        let mut plan = PagePlan {
            image_size: image.len() as u64,
            entry_point: 0x40_0040,
            total_page_count: 3,
            segment_count: 2,
            flags: PAGE_PLAN_FLAG_VALID,
            ..PagePlan::default()
        };
        plan.segments[0] = PageSegment {
            virtual_page_base: 0x40_0000, page_count: 1, file_offset: 0x40, file_size: 0x180,
            virtual_address: 0x40_0040, memory_size: 0x180, first_page_offset: 0x40,
            map_flags: PAGE_MAP_USER, source_index: 0, reserved: 0,
        };
        plan.segments[1] = PageSegment {
            virtual_page_base: 0x40_2000, page_count: 2, file_offset: 0x210, file_size: 0x20,
            virtual_address: 0x40_2010, memory_size: 0x1100, first_page_offset: 0x10,
            map_flags: PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX, source_index: 0, reserved: 0,
        };
        plan
    }

    fn image() -> Vec<u8> {
        (0..0x300u32).map(|i| (i % 251 + 1) as u8).collect()
    }

    fn run(image: &[u8], plan: &PagePlan, fake: &mut Fake) -> (u32, BackingPlan) {
        let records = records();
        let context = context(&records);
        let mut out = BackingPlan { flags: 9, ..BackingPlan::default() };
        let status = unsafe {
            match preflight(image.as_ptr() as u64, plan, &out as *const BackingPlan as u64, &context, None) {
                Err(status) => status,
                Ok(()) => materialize_backing(plan, &mut out, &context,
                    Sources::Single { image: image.as_ptr() as u64, size: plan.image_size }, fake),
            }
        };
        (status, out)
    }

    #[test]
    fn copies_file_bytes_and_keeps_everything_else_zero() {
        let image = image();
        let plan = plan(&image);
        let mut fake = Fake::new();
        let (status, out) = run(&image, &plan, &mut fake);
        assert_eq!(status, BACKING_STATUS_OK);
        assert_eq!((out.flags, out.segment_count, out.total_page_count, out.entry_point), (BACKING_PLAN_FLAG_VALID, 2, 3, 0x40_0040));
        assert_eq!(out.segments[1].virtual_page_base, 0x40_2000);
        assert_eq!((out.segments[1].page_count, out.segments[1].flags), (2, BACKING_SEGMENT_FLAG_VALID));
        let text = &fake.pool[0][0].0;
        assert!(text[..0x40].iter().all(|&b| b == 0));
        assert_eq!(&text[0x40..0x1C0], &image[0x40..0x1C0]);
        assert!(text[0x1C0..].iter().all(|&b| b == 0));
        let data: Vec<u8> = fake.pool[1].iter().flat_map(|page| page.0).collect();
        assert!(data[..0x10].iter().all(|&b| b == 0));
        assert_eq!(&data[0x10..0x30], &image[0x210..0x230]);
        assert!(data[0x30..].iter().all(|&b| b == 0));
        assert_eq!(fake.registered.len(), 2);
        assert_eq!((fake.restores, fake.locked), (2, false));
    }

    #[test]
    fn plan_and_input_errors_leave_the_output() {
        let image = image();
        let check = |edit: &dyn Fn(&mut PagePlan), expected: u32| {
            let mut plan = plan(&image);
            edit(&mut plan);
            let mut fake = Fake::new();
            let (status, out) = run(&image, &plan, &mut fake);
            assert_eq!(status, expected);
            assert_eq!(out.flags, 9, "untouched");
            assert!(fake.pool.is_empty());
        };
        check(&|p| p.flags = 0, BACKING_STATUS_PLAN);
        check(&|p| p.image_size = 63, BACKING_STATUS_PLAN);
        check(&|p| p.total_page_count = 4, BACKING_STATUS_PLAN);
        check(&|p| p.segments[1].virtual_page_base = 0x40_0000, BACKING_STATUS_PLAN); // shared page
        check(&|p| p.segments[1].map_flags = PAGE_MAP_USER | PAGE_MAP_WRITE, BACKING_STATUS_PLAN);
        check(&|p| p.segments[1].file_offset = 0x2F0, BACKING_STATUS_PLAN); // past the image
        check(&|p| p.segments[1].source_index = 1, BACKING_STATUS_PLAN); // no source table
        check(&|p| p.segments[0].virtual_address = 0x40_0080, BACKING_STATUS_PLAN);
        check(&|p| p.segments[1].memory_size = 0x2000, BACKING_STATUS_PLAN); // past its pages
    }

    #[test]
    fn allocation_failure_rolls_back() {
        let image = image();
        let plan = plan(&image);
        let mut fake = Fake::new();
        fake.fail_allocation_at = Some(1);
        let (status, out) = run(&image, &plan, &mut fake);
        assert_eq!(status, BACKING_STATUS_ALLOC);
        assert_eq!(fake.released, [fake.pool[0].as_ptr() as u64]);
        assert_eq!(out.flags, 0);
        assert!(!fake.locked);
    }

    #[test]
    fn later_failures_leave_an_invalid_plan() {
        let image = image();
        let plan = plan(&image);
        let mut zero = Fake::new();
        zero.zero_result = 0;
        let (status, out) = run(&image, &plan, &mut zero);
        assert_eq!((status, out.flags, zero.locked), (BACKING_STATUS_ZERO, 0, false));
        assert!(zero.released.is_empty(), "ownership stays recorded");
        let mut busy = Fake::new();
        busy.lock_free = false;
        assert_eq!(run(&image, &plan, &mut busy).0, BACKING_STATUS_ALLOC);
    }

    #[test]
    fn source_tables_pick_each_image() {
        let main = image();
        let interpreter: Vec<u8> = (0..0x400u32).map(|i| (i % 7 + 100) as u8).collect();
        let mut plan = plan(&main);
        plan.image_size = 0x400;
        plan.segments[1].source_index = 1;
        plan.segments[1].file_offset = 0x310;
        let table = BackingSourceTable {
            source_count: SOURCE_COUNT,
            flags: SOURCE_TABLE_VALID,
            reserved: 0,
            sources: [
                BackingSource { image_base: main.as_ptr() as u64, image_size: main.len() as u64 },
                BackingSource { image_base: interpreter.as_ptr() as u64, image_size: interpreter.len() as u64 },
            ],
        };
        let records = records();
        let context = context(&records);
        let mut out = BackingPlan::default();
        let mut fake = Fake::new();
        let status = unsafe {
            preflight(0, &plan, &out as *const BackingPlan as u64, &context, Some(&table)).unwrap();
            materialize_backing(&plan, &mut out, &context, Sources::Table(&table), &mut fake)
        };
        assert_eq!(status, BACKING_STATUS_OK);
        let data = &fake.pool[1][0].0;
        assert_eq!(&data[0x10..0x30], &interpreter[0x310..0x330]);
        let mut aliased = table;
        aliased.sources[1] = aliased.sources[0];
        let result = unsafe { preflight(0, &plan, &out as *const BackingPlan as u64, &context, Some(&aliased)) };
        assert_eq!(result, Err(BACKING_STATUS_INPUT));
    }
}
