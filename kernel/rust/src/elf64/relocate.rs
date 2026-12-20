//! `kernel_elf64_apply_relative_relocations(RDI=source image, RSI=rebased
//! load plan, RDX=combined page plan, RCX=matching backing plan, R8=backing
//! context, R9D=source index) -> EAX=ELF64_STATUS_*`: apply the supported
//! dynamic RELA subset to an image's materialized backing.
//!
//! Only symbol-free `R_X86_64_RELATIVE` entries are accepted; `DT_REL`,
//! `DT_RELR`, `DT_JMPREL`, `DT_TEXTREL` and their companions are
//! unsupported. `PT_DYNAMIC` must hold a `DT_NULL`; `DT_RELA`, `DT_RELASZ`
//! and `DT_RELAENT` appear together or not at all, at most once each, and the
//! table must lie in exactly one file-backed `PT_LOAD`. Source index 0 is the
//! main executable, whose plan also holds the three process reserves; 1 is
//! the interpreter.
//!
//! With interrupts disabled and the global paging mutation lock held, a first
//! pass checks every entry: no duplicate targets, 8-byte-aligned targets in
//! a writable image segment and its writable page descriptor, one matching
//! backing row and owner-checked page, and exactly one current page-access
//! alias. Only then does a second pass write each value through that alias
//! and read it back. A target that does not resolve returns `0x100` plus the
//! last resolution step reached (a boot diagnostic).

use super::plan::{
    BackingContext, BackingPlan, LoadPlan, PagePlan, BACKING_CONTEXT_VALID, BACKING_PLAN_FLAG_VALID,
    BACKING_SEGMENT_FLAG_VALID, ET_DYN, MAX_LOAD_SEGMENTS, PAGE_MAP_WRITE, PAGE_MASK,
    PAGE_PLAN_FLAG_VALID, PAGE_SIZE, PF_W, PLAN_FLAG_VALID, PROCESS_RESERVE_COUNT, STATUS_BOUNDS,
    STATUS_CAPACITY, STATUS_INVALID, STATUS_OK, STATUS_UNSUPPORTED, USER_ADDRESS_LIMIT,
    USER_MIN_ADDRESS,
};

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_RELENT: u64 = 19;
const DT_PLTREL: u64 = 20;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
const DT_RELACOUNT: u64 = 0x6FFF_FFF9;
pub const R_X86_64_RELATIVE: u64 = 8;
pub const RELA_ENTRY_SIZE: u64 = 24;
pub const MAX_RELATIVE_RELOCATIONS: u64 = 4096;
pub const MAX_DYNAMIC_ENTRIES: u64 = 256;

const PAGE_OWNER_USER_IMAGE: u32 = 8;
const ALLOCATOR_GENERATION: u64 = 64;
/// `PAGE_ACCESS_INFO` fields.
const ACCESS_FLAGS: u64 = 0;
const ACCESS_COUNT: u64 = 8;
const ACCESS_CAPACITY: u64 = 12;
const ACCESS_MAPPINGS: u64 = 16;
const ACCESS_GENERATION: u64 = 24;
const ACCESS_RESERVED: u64 = 36;
const ACCESS_FLAG_VALID: u32 = 1;
const ACCESS_MAX_MAPPINGS: u32 = 256;
/// `PAGE_ACCESS_RANGE`: virtual, physical, pages, owner, flags.
const RANGE_SIZE: u64 = 32;
const RANGE_REQUIRED: u32 = 0x1F;

/// Resolution steps reported as `0x100 + step` when a target fails.
mod step {
    pub const START: u32 = 1;
    pub const LOAD: u32 = 0x20;
    pub const PAGE_ADDRESS: u32 = 0x12;
    pub const PAGE_SIZE: u32 = 0x13;
    pub const BACKING: u32 = 3;
    pub const BACKING_ROW: u32 = 0x31;
    pub const BACKING_PAGE: u32 = 0x32;
    pub const PHYSICAL: u32 = 0x33;
    pub const ACCESS: u32 = 4;
    pub const RANGES: u32 = 5;
    pub const RANGE: u32 = 6;
}

/// The kernel services relocation needs.
pub trait RelocatePlatform {
    /// Save RFLAGS and disable interrupts.
    fn save_and_disable_interrupts(&mut self) -> u64;
    fn restore_interrupts(&mut self, flags: u64);
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    /// `page_access_owner_contains`: zero when `[start, end)` has `owner`.
    fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32;
}

// SAFETY (all helpers): callers pass addresses of live kernel records.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

/// The checked inputs.
struct Inputs<'a> {
    image: u64,
    plan: &'a LoadPlan,
    pages: &'a PagePlan,
    backing: &'a BackingPlan,
    context: &'a BackingContext,
    source: u32,
}

impl Inputs<'_> {
    /// The image's own `PT_LOAD`s: the main plan's process reserves excluded.
    fn image_segments(&self) -> Option<&[super::plan::LoadSegment]> {
        let mut count = self.plan.segment_count;
        if self.source == 0 {
            count = count.checked_sub(PROCESS_RESERVE_COUNT).filter(|&rest| rest != 0)?;
        }
        if count == 0 || count as usize > MAX_LOAD_SEGMENTS {
            return None;
        }
        self.plan.segments.get(..count as usize)
    }

    fn generation_matches(&self) -> bool {
        // SAFETY: the context's live, aligned allocator and access records.
        unsafe {
            r64(self.context.allocator_info + ALLOCATOR_GENERATION)
                == r64(self.context.page_access_info + ACCESS_GENERATION)
        }
    }

    /// The kernel alias of the 8-byte `target`, or the step that failed.
    ///
    /// # Safety
    /// The context's records and range array are live.
    unsafe fn resolve(&self, target: u64, platform: &mut impl RelocatePlatform) -> Result<u64, u32> {
        let mut at = step::START;
        let segments = self.image_segments().ok_or(at)?;
        let end = target.checked_add(8).filter(|_| target & 7 == 0).ok_or(at)?;
        let mut load = None;
        for segment in segments {
            if target < segment.virtual_address {
                continue;
            }
            let segment_end = segment.virtual_address.checked_add(segment.memory_size).ok_or(at)?;
            if end > segment_end {
                continue;
            }
            if segment.flags & PF_W == 0 {
                return Err(at);
            }
            load = Some(segment);
            break;
        }
        let load = load.ok_or(at)?;

        // The page descriptor from this image, not an equal one from the other.
        at = step::LOAD;
        let mut found = None;
        for descriptor in self.pages.segments.iter().take(self.pages.segment_count as usize) {
            if descriptor.source_index != self.source || descriptor.virtual_address != load.virtual_address {
                continue;
            }
            at = step::PAGE_ADDRESS;
            if descriptor.memory_size != load.memory_size {
                continue;
            }
            at = step::PAGE_SIZE;
            if descriptor.map_flags & PAGE_MAP_WRITE == 0 {
                return Err(at);
            }
            let offset = target.checked_sub(descriptor.virtual_page_base).ok_or(at)?;
            let in_page = offset & PAGE_MASK;
            let page = offset >> 12;
            if in_page > PAGE_SIZE - 8 || page >= descriptor.page_count {
                return Err(at);
            }
            found = Some((descriptor, page, in_page));
            break;
        }
        let (descriptor, page, in_page) = found.ok_or(at)?;

        // Exactly one backing row covers the descriptor's virtual extent.
        at = step::BACKING;
        let mut row = None;
        for candidate in self.backing.segments.iter().take(self.backing.segment_count as usize) {
            if candidate.virtual_page_base != descriptor.virtual_page_base {
                continue;
            }
            if candidate.flags != BACKING_SEGMENT_FLAG_VALID || candidate.reserved != 0
                || candidate.page_count != descriptor.page_count || row.is_some()
            {
                return Err(at);
            }
            at = step::BACKING_ROW;
            row = Some(candidate);
        }
        let row = row.ok_or(at)?;
        at = step::BACKING_PAGE;
        if row.page_count <= page {
            return Err(at);
        }
        let physical = (page << 12).checked_add(row.physical_base).ok_or(at)?;
        at = step::PHYSICAL;
        let physical_end = physical.checked_add(PAGE_SIZE).ok_or(at)?;
        if platform.owner_contains(self.context.allocator_info, physical, physical_end, PAGE_OWNER_USER_IMAGE) != 0 {
            return Err(at);
        }

        // Exactly one current page-access range maps this owned page.
        at = step::ACCESS;
        let info = self.context.page_access_info;
        // SAFETY: the context's live access record.
        let (flags, count, capacity, mappings, reserved) = unsafe {
            (r32(info + ACCESS_FLAGS), r32(info + ACCESS_COUNT), r32(info + ACCESS_CAPACITY),
                r64(info + ACCESS_MAPPINGS), r32(info + ACCESS_RESERVED))
        };
        if flags != ACCESS_FLAG_VALID || !self.generation_matches() || count > capacity
            || count > ACCESS_MAX_MAPPINGS || capacity > ACCESS_MAX_MAPPINGS || reserved != 0
            || mappings == 0 || mappings & 7 != 0 || self.context.page_access_ranges != mappings
            || mappings.checked_add(u64::from(capacity) * RANGE_SIZE).is_none()
        {
            return Err(at);
        }
        at = step::RANGES;
        let mut alias = None;
        for index in 0..u64::from(count) {
            let range = mappings + index * RANGE_SIZE;
            // SAFETY: a row of the live range array below its count.
            let (virtual_base, range_base, pages, owner, range_flags) = unsafe {
                (r64(range), r64(range + 8), r64(range + 16), r32(range + 24), r32(range + 28))
            };
            if owner != PAGE_OWNER_USER_IMAGE || range_flags & RANGE_REQUIRED != RANGE_REQUIRED {
                continue;
            }
            if range_base & PAGE_MASK != 0 || pages == 0 || pages > u64::MAX >> 12 {
                return Err(at);
            }
            let range_end = (pages << 12).checked_add(range_base).ok_or(at)?;
            if physical < range_base || physical_end > range_end {
                continue;
            }
            if alias.is_some() {
                return Err(at);
            }
            let address = virtual_base
                .checked_add(physical - range_base)
                .and_then(|address| address.checked_add(in_page))
                .ok_or(at)?;
            at = step::RANGE;
            alias = Some(address);
        }
        let alias = alias.ok_or(at)?;
        if !self.generation_matches() {
            return Err(at);
        }
        Ok(alias)
    }
}

/// The checked `DT_RELA` table: its kernel address and entry count.
struct Table {
    entries: u64,
    count: u64,
}

/// Read `PT_DYNAMIC` and locate the RELA table; `Ok(None)` when it is empty.
///
/// # Safety
/// `image` holds `plan.image_size` readable bytes.
unsafe fn find_table(inputs: &Inputs, segments: &[super::plan::LoadSegment]) -> Result<Option<Table>, u32> {
    let plan = inputs.plan;
    let size = plan.dynamic_size;
    if size == 0 || size & 15 != 0 {
        return Err(STATUS_INVALID);
    }
    if !plan.dynamic_offset.checked_add(size).is_some_and(|end| end <= plan.image_size) {
        return Err(STATUS_BOUNDS);
    }
    let mut cursor = inputs.image.checked_add(plan.dynamic_offset).ok_or(STATUS_BOUNDS)?;
    let mut remaining = size >> 4;
    if remaining > MAX_DYNAMIC_ENTRIES {
        return Err(STATUS_CAPACITY);
    }
    let (mut rela, mut relasz, mut relaent, mut relacount, mut seen) = (0, 0, 0, 0, 0u64);
    loop {
        if remaining == 0 {
            return Err(STATUS_INVALID); // no DT_NULL
        }
        // SAFETY: inside the bounds-checked PT_DYNAMIC bytes.
        let (tag, value) = unsafe { (r64(cursor), r64(cursor + 8)) };
        cursor += 16;
        remaining -= 1;
        let (bit, slot) = match tag {
            DT_NULL => break,
            DT_RELA => (1, &mut rela),
            DT_RELASZ => (2, &mut relasz),
            DT_RELAENT => (4, &mut relaent),
            DT_RELACOUNT => (8, &mut relacount),
            DT_PLTRELSZ | DT_REL | DT_RELSZ | DT_RELENT | DT_PLTREL | DT_TEXTREL | DT_JMPREL
            | DT_RELRSZ | DT_RELR | DT_RELRENT => return Err(STATUS_UNSUPPORTED),
            _ => continue,
        };
        if seen & bit != 0 {
            return Err(STATUS_INVALID);
        }
        seen |= bit;
        *slot = value;
    }
    if seen & 7 == 0 {
        // No table: DT_RELACOUNT alone is malformed.
        return if seen & 8 != 0 || relacount != 0 { Err(STATUS_INVALID) } else { Ok(None) };
    }
    if seen & 7 != 7 || relaent != RELA_ENTRY_SIZE {
        return Err(STATUS_INVALID);
    }
    if relasz == 0 {
        return if relacount != 0 { Err(STATUS_INVALID) } else { Ok(None) };
    }
    if relasz % RELA_ENTRY_SIZE != 0 {
        return Err(STATUS_INVALID);
    }
    let count = relasz / RELA_ENTRY_SIZE;
    if count > MAX_RELATIVE_RELOCATIONS {
        return Err(STATUS_CAPACITY);
    }
    if relacount > count {
        return Err(STATUS_INVALID);
    }
    let start = rela.checked_add(plan.load_bias).ok_or(STATUS_BOUNDS)?;
    let end = start.checked_add(relasz).ok_or(STATUS_BOUNDS)?;
    if start < USER_MIN_ADDRESS || end > USER_ADDRESS_LIMIT {
        return Err(STATUS_BOUNDS);
    }
    // Exactly one file-backed PT_LOAD range holds the whole table.
    let mut entries = None;
    for segment in segments {
        if start < segment.virtual_address {
            continue;
        }
        let file_end = segment.virtual_address.checked_add(segment.file_size).ok_or(STATUS_BOUNDS)?;
        if end > file_end {
            continue;
        }
        let offset = segment.file_offset.checked_add(start - segment.virtual_address).ok_or(STATUS_BOUNDS)?;
        let address = inputs.image.checked_add(offset).ok_or(STATUS_BOUNDS)?;
        if !offset.checked_add(relasz).is_some_and(|table_end| table_end <= plan.image_size) {
            return Err(STATUS_BOUNDS);
        }
        if entries.is_some() {
            return Err(STATUS_INVALID);
        }
        entries = Some(address);
    }
    let entries = entries.ok_or(STATUS_INVALID)?;
    Ok(Some(Table { entries, count }))
}

/// One table entry's relocated target and value.
///
/// # Safety
/// `index` is below the table's count.
unsafe fn entry(table: &Table, index: u64, bias: u64) -> Result<(u64, u64, u64), u32> {
    let address = table.entries + index * RELA_ENTRY_SIZE;
    // SAFETY: inside the bounds-checked table.
    let (offset, kind, addend) = unsafe { (r64(address), r64(address + 8), r64(address + 16)) };
    let target = offset.checked_add(bias).ok_or(STATUS_BOUNDS)?;
    let value = (bias as i64).checked_add(addend as i64).ok_or(STATUS_BOUNDS)? as u64;
    Ok((kind, target, value))
}

/// Both passes, under the lock.
///
/// # Safety
/// As for [`apply_relative_relocations`].
unsafe fn relocate(inputs: &Inputs, table: &Table, platform: &mut impl RelocatePlatform) -> u32 {
    // SAFETY: the context's live access record.
    if unsafe { r32(inputs.context.page_access_info + ACCESS_FLAGS) } != ACCESS_FLAG_VALID
        || !inputs.generation_matches()
    {
        return STATUS_INVALID;
    }
    let bias = inputs.plan.load_bias;
    // First pass: validate every entry and resolve every target.
    for index in 0..table.count {
        // SAFETY: indices below the count.
        let offset = |i: u64| unsafe { r64(table.entries + i * RELA_ENTRY_SIZE) };
        if (0..index).any(|earlier| offset(earlier) == offset(index)) {
            return STATUS_INVALID; // duplicate destination
        }
        let address = table.entries + index * RELA_ENTRY_SIZE;
        // SAFETY: inside the bounds-checked table.
        let (offset, kind, addend) = unsafe { (r64(address), r64(address + 8), r64(address + 16)) };
        if kind != R_X86_64_RELATIVE {
            return STATUS_UNSUPPORTED;
        }
        let Some(target) = offset.checked_add(bias) else {
            return STATUS_BOUNDS;
        };
        if target & 7 != 0 {
            return STATUS_INVALID;
        }
        if target < USER_MIN_ADDRESS || !target.checked_add(8).is_some_and(|end| end <= USER_ADDRESS_LIMIT) {
            return STATUS_BOUNDS;
        }
        match (bias as i64).checked_add(addend as i64) {
            Some(value) if (USER_MIN_ADDRESS..USER_ADDRESS_LIMIT).contains(&(value as u64)) => {}
            _ => return STATUS_BOUNDS,
        }
        // SAFETY: forwarded caller contract.
        if let Err(at) = unsafe { inputs.resolve(target, platform) } {
            return 0x100 + at;
        }
    }
    // Second pass: write every value through its alias and read it back.
    for index in 0..table.count {
        // SAFETY: index below the count.
        let (_, target, value) = match unsafe { entry(table, index, bias) } {
            Ok(fields) => fields,
            Err(status) => return status,
        };
        // SAFETY: forwarded caller contract.
        let alias = match unsafe { inputs.resolve(target, platform) } {
            Ok(alias) => alias as *mut u64,
            Err(at) => return 0x100 + at,
        };
        // SAFETY: the resolver proved a registered writable alias of the
        // owned page holding these 8 bytes.
        unsafe {
            alias.write_volatile(value);
            if alias.read_volatile() != value {
                return STATUS_INVALID;
            }
        }
    }
    STATUS_OK
}

/// See the module documentation. Pointer arguments were checked.
///
/// # Safety
/// `image` holds `plan.image_size` readable bytes; the context's records are
/// live; registered aliases of owned pages are writable.
pub unsafe fn apply_relative_relocations(
    image: u64,
    plan: &LoadPlan,
    pages: &PagePlan,
    backing: &BackingPlan,
    context: &BackingContext,
    source: u32,
    platform: &mut impl RelocatePlatform,
) -> u32 {
    if source > 1 || plan.flags != PLAN_FLAG_VALID {
        return STATUS_INVALID;
    }
    if plan.image_type != ET_DYN {
        return STATUS_UNSUPPORTED;
    }
    let pointer_ok = |address: u64| address != 0 && address & 7 == 0;
    if pages.flags != PAGE_PLAN_FLAG_VALID || backing.flags != BACKING_PLAN_FLAG_VALID
        || pages.segment_count == 0 || pages.segment_count as usize > MAX_LOAD_SEGMENTS
        || pages.segment_count != backing.segment_count
        || pages.total_page_count != backing.total_page_count
        || context.flags != BACKING_CONTEXT_VALID || context.reserved != 0
        || !pointer_ok(context.allocator_info) || !pointer_ok(context.page_access_info)
        || !pointer_ok(context.page_access_ranges)
    {
        return STATUS_INVALID;
    }
    let inputs = Inputs { image, plan, pages, backing, context, source };
    let Some(segments) = inputs.image_segments() else {
        return STATUS_INVALID;
    };
    // SAFETY: forwarded caller contract.
    let table = match unsafe { find_table(&inputs, segments) } {
        Ok(Some(table)) => table,
        Ok(None) => return STATUS_OK,
        Err(status) => return status,
    };
    // Serialize allocator ownership and page-access reads and writes.
    let flags = platform.save_and_disable_interrupts();
    if !platform.lock_try_acquire() {
        platform.restore_interrupts(flags);
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    let status = unsafe { relocate(&inputs, &table, platform) };
    platform.lock_release();
    platform.restore_interrupts(flags);
    status
}

#[cfg(target_os = "none")]
mod kernel {
    use super::RelocatePlatform;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
    }

    pub struct Kernel;

    impl RelocatePlatform for Kernel {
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
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            // SAFETY: the context's live allocator under the mutation lock.
            unsafe { crate::mm::page_access::page_access_owner_contains(allocator, start, end, owner) }
        }
    }
}

/// See the module documentation.
///
/// # Safety
/// As for [`apply_relative_relocations`]; nonzero records are live.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_apply_relative_relocations(
    image: u64,
    plan: *const LoadPlan,
    pages: *const PagePlan,
    backing: *const BackingPlan,
    context: *const BackingContext,
    source: u32,
) -> u32 {
    if image == 0 || plan.is_null() || pages.is_null() || backing.is_null() || context.is_null()
        || plan as u64 & 15 != 0 || pages as u64 & 15 != 0 || backing as u64 & 15 != 0
        || context as u64 & 7 != 0
    {
        return STATUS_INVALID;
    }
    // SAFETY: aligned, live records by the caller contract.
    unsafe {
        apply_relative_relocations(image, &*plan, &*pages, &*backing, &*context, source, &mut kernel::Kernel)
    }
}

#[cfg(test)]
mod tests {
    use super::super::plan::{BackingSegment, LoadSegment, PageSegment, PAGE_MAP_NX, PAGE_MAP_USER, PF_R};
    use super::*;

    const BIAS: u64 = 0x10_0000_0000;
    const PHYSICAL: u64 = 0x80_0000;

    #[repr(C, align(4096))]
    struct Pages([u8; 0x3000]);

    #[repr(C, align(8))]
    struct AccessInfo {
        flags: u32,
        last_error: u32,
        count: u32,
        capacity: u32,
        mappings: u64,
        generation: u64,
        bits: u32,
        reserved: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Range {
        virtual_base: u64,
        physical_base: u64,
        pages: u64,
        owner: u32,
        flags: u32,
    }

    struct Fake {
        flags: u64,
        restored: Option<u64>,
        lock_free: bool,
        locked: bool,
        owned: bool,
    }

    impl RelocatePlatform for Fake {
        fn save_and_disable_interrupts(&mut self) -> u64 { self.flags }
        fn restore_interrupts(&mut self, flags: u64) { self.restored = Some(flags); }
        fn lock_try_acquire(&mut self) -> bool {
            self.locked = self.lock_free;
            self.lock_free
        }
        fn lock_release(&mut self) {
            assert!(self.locked);
            self.locked = false;
        }
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            assert!(self.locked);
            assert_eq!((end - start, owner), (4096, PAGE_OWNER_USER_IMAGE));
            assert_ne!(allocator, 0);
            if self.owned { 0 } else { 5 }
        }
    }

    /// A one-segment RW image with PT_DYNAMIC at 0x2000 and RELA at 0x2100.
    struct World {
        image: Vec<u8>,
        plan: LoadPlan,
        pages: PagePlan,
        backing: BackingPlan,
        allocator: [u64; 9],
        access: AccessInfo,
        ranges: [Range; 4],
        target: Box<Pages>,
        fake: Fake,
    }

    fn put(image: &mut [u8], at: usize, value: u64) {
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    impl World {
        fn new(relocations: &[(u64, u64, u64)]) -> Box<World> {
            let mut image = vec![0u8; 0x3000];
            let dynamic = [(DT_RELA, 0x2100), (DT_RELASZ, relocations.len() as u64 * 24), (DT_RELAENT, 24), (DT_NULL, 0)];
            for (index, (tag, value)) in dynamic.iter().enumerate() {
                put(&mut image, 0x2000 + index * 16, *tag);
                put(&mut image, 0x2008 + index * 16, *value);
            }
            for (index, (offset, kind, addend)) in relocations.iter().enumerate() {
                put(&mut image, 0x2100 + index * 24, *offset);
                put(&mut image, 0x2108 + index * 24, *kind);
                put(&mut image, 0x2110 + index * 24, *addend);
            }
            let mut plan = LoadPlan {
                image_size: 0x3000,
                segment_count: 1,
                flags: PLAN_FLAG_VALID,
                image_type: ET_DYN,
                load_bias: BIAS,
                dynamic_offset: 0x2000,
                dynamic_size: 0x40,
                dynamic_virtual_address: BIAS + 0x2000,
                ..LoadPlan::default()
            };
            plan.segments[0] = LoadSegment {
                file_offset: 0, virtual_address: BIAS, file_size: 0x3000, memory_size: 0x3000,
                flags: PF_R | PF_W, reserved: 0, alignment: 4096,
            };
            let mut pages = PagePlan { flags: PAGE_PLAN_FLAG_VALID, segment_count: 1, total_page_count: 3, ..PagePlan::default() };
            pages.segments[0] = PageSegment {
                virtual_page_base: BIAS, page_count: 3, file_size: 0x3000, virtual_address: BIAS,
                memory_size: 0x3000, map_flags: PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX,
                source_index: 1, ..PageSegment::default()
            };
            let mut backing = BackingPlan { flags: BACKING_PLAN_FLAG_VALID, segment_count: 1, total_page_count: 3, ..BackingPlan::default() };
            backing.segments[0] = BackingSegment {
                physical_base: PHYSICAL, page_count: 3, virtual_page_base: BIAS, flags: BACKING_SEGMENT_FLAG_VALID, reserved: 0,
            };
            let mut world = Box::new(World {
                image,
                plan,
                pages,
                backing,
                allocator: [0; 9],
                access: AccessInfo { flags: 1, last_error: 0, count: 1, capacity: 4, mappings: 0, generation: 5, bits: 48, reserved: 0 },
                ranges: [Range::default(); 4],
                target: Box::new(Pages([0; 0x3000])),
                fake: Fake { flags: 0x202, restored: None, lock_free: true, locked: false, owned: true },
            });
            world.allocator[8] = 5;
            world.access.mappings = world.ranges.as_ptr() as u64;
            world.ranges[0] = Range {
                virtual_base: world.target.0.as_ptr() as u64,
                physical_base: PHYSICAL,
                pages: 3,
                owner: PAGE_OWNER_USER_IMAGE,
                flags: RANGE_REQUIRED,
            };
            world
        }

        fn context(&self) -> BackingContext {
            BackingContext {
                allocator_info: self.allocator.as_ptr() as u64,
                page_access_info: &self.access as *const AccessInfo as u64,
                page_access_ranges: self.ranges.as_ptr() as u64,
                direct_alias_context: 0,
                page_access_capacity: 4,
                flags: BACKING_CONTEXT_VALID,
                reserved: 0,
            }
        }

        fn run(&mut self) -> u32 {
            let context = self.context();
            let image = self.image.as_ptr() as u64;
            unsafe {
                apply_relative_relocations(image, &self.plan, &self.pages, &self.backing, &context, 1, &mut self.fake)
            }
        }

        fn word(&self, offset: usize) -> u64 {
            u64::from_le_bytes(self.target.0[offset..offset + 8].try_into().unwrap())
        }
    }

    #[test]
    fn applies_relative_entries_through_the_registered_alias() {
        let mut world = World::new(&[(0x2200, R_X86_64_RELATIVE, 0x10), (0x2208, R_X86_64_RELATIVE, 0x20)]);
        assert_eq!(world.run(), STATUS_OK);
        assert_eq!((world.word(0x2200), world.word(0x2208)), (BIAS + 0x10, BIAS + 0x20));
        assert_eq!(world.fake.restored, Some(0x202));
        assert!(!world.fake.locked);
    }

    #[test]
    fn rejections_write_nothing() {
        let entries = |kind| [(0x2200, R_X86_64_RELATIVE, 0x10), (0x2208, kind, 0x20)];
        let cases: [(Box<World>, u32); 4] = [
            (World::new(&[(0x2200, R_X86_64_RELATIVE, 0x10), (0x2200, R_X86_64_RELATIVE, 0x20)]), STATUS_INVALID),
            (World::new(&entries(1)), STATUS_UNSUPPORTED),
            (World::new(&[(0x2204, R_X86_64_RELATIVE, 0)]), STATUS_INVALID),
            (World::new(&[(0x2200, R_X86_64_RELATIVE, -(BIAS as i64) as u64)]), STATUS_BOUNDS),
        ];
        for (mut world, expected) in cases {
            assert_eq!(world.run(), expected);
            assert!(world.target.0.iter().all(|&byte| byte == 0));
            assert!(!world.fake.locked);
        }
    }

    #[test]
    fn unresolved_targets_report_their_step() {
        let reloc = [(0x2200, R_X86_64_RELATIVE, 0x10)];
        let check = |edit: &dyn Fn(&mut World), expected: u32| {
            let mut world = World::new(&reloc);
            edit(&mut *world);
            assert_eq!(world.run(), expected);
            assert_eq!(world.word(0x2200), 0);
            assert!(!world.fake.locked);
        };
        check(&|w| w.plan.segments[0].flags = PF_R, 0x100 + step::START);
        check(&|w| w.pages.segments[0].source_index = 0, 0x100 + step::LOAD);
        check(&|w| w.pages.segments[0].memory_size = 0x2000, 0x100 + step::PAGE_ADDRESS);
        check(&|w| w.pages.segments[0].map_flags = PAGE_MAP_USER, 0x100 + step::PAGE_SIZE);
        check(&|w| w.backing.segments[0].virtual_page_base = 0, 0x100 + step::BACKING);
        check(&|w| w.fake.owned = false, 0x100 + step::PHYSICAL);
        check(&|w| w.ranges[0].owner = 3, 0x100 + step::RANGES);
        check(&|w| { w.ranges[1] = w.ranges[0]; w.access.count = 2; }, 0x100 + step::RANGE);
    }

    #[test]
    fn dynamic_section_rules() {
        let reloc = [(0x2200, R_X86_64_RELATIVE, 0x10)];
        let check = |edit: &dyn Fn(&mut World), expected: u32| {
            let mut world = World::new(&reloc);
            edit(&mut *world);
            assert_eq!(world.run(), expected);
        };
        check(&|w| put(&mut w.image, 0x2030, DT_RELACOUNT), STATUS_INVALID); // no DT_NULL
        check(&|w| put(&mut w.image, 0x2010, DT_RELR), STATUS_UNSUPPORTED);
        check(&|w| put(&mut w.image, 0x2010, DT_RELA), STATUS_INVALID); // duplicate tag
        check(&|w| put(&mut w.image, 0x2028, 16), STATUS_INVALID); // DT_RELAENT
        check(&|w| { put(&mut w.image, 0x2000, 1); put(&mut w.image, 0x2010, 1); put(&mut w.image, 0x2020, 1); }, STATUS_OK);
        check(&|w| { put(&mut w.image, 0x2000, DT_RELACOUNT); put(&mut w.image, 0x2010, 1); put(&mut w.image, 0x2020, 1); }, STATUS_INVALID);
        check(&|w| put(&mut w.image, 0x2008, 0x2FF0), STATUS_INVALID); // table not file-backed
        check(&|w| w.plan.image_type = 2, STATUS_UNSUPPORTED);
        check(&|w| w.plan.dynamic_size = 0x48, STATUS_INVALID);
        check(&|w| w.access.generation = 6, STATUS_INVALID);
        check(&|w| w.fake.lock_free = false, STATUS_INVALID);
    }
}
