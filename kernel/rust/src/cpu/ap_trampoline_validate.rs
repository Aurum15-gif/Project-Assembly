//! Concrete AP trampoline page and target-root validators.
//!
//! These callbacks can be installed directly in `AP_TRAMPOLINE_REQUEST`. The
//! request's cookie points to an `AP_TRAMPOLINE_VALIDATE_CONTEXT`. They prove
//! that the low SIPI page is the exact boot-owned UEFI loader allocation and
//! that the supplied transition root maps the page, the complete AP stack, the
//! complete CPU-local object and the AP entry code with the required
//! permissions, write-back caching and ownership.
//!
//! Walks use a local copy of the target `PAGING_INFO`, so the snapshot stays
//! read-only. Progress is recorded in the startup diagnostic globals so a
//! failed boot names the exact check that rejected the root.
//!
//! * `ap_trampoline_validate_page(RDI=request) -> EAX=1|0`
//! * `ap_trampoline_validate_root(RDI=request) -> EAX=1|0` (runs the page
//!   proof first)
//! * `ap_trampoline_validate_canonical(RDI=address, ESI=width) -> EAX=1|0`;
//!   clobbers only RAX, RCX and RDX.

use crate::mm::records::{
    PagingResult, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_USER,
    PAGING_RESULT_WRITABLE,
};

const PAGE: u64 = 4096;
const IMAGE_SIZE: u64 = 4096;
#[cfg_attr(test, allow(dead_code))]
const PAGING_ERROR_INPUT: u32 = 1;

mod request {
    pub const IMAGE_PHYSICAL: u64 = 8;
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const STACK_TOP: u64 = 40;
    pub const ENTRY: u64 = 48;
    pub const CPU_LOCAL: u64 = 56;
    pub const ROOT_GENERATION: u64 = 72;
    pub const COOKIE: u64 = 96;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 104;
}

const CONTEXT_SIZE: u64 = 128;
const CONTEXT_VALID: u32 = 1;
mod context {
    pub const BOOT_INFO: u64 = 0;
    pub const MEMORY_MAP_INFO: u64 = 8;
    pub const TARGET_PAGING_INFO: u64 = 16;
    pub const TABLE_RESOLVER: u64 = 24;
    pub const RESOLVER_COOKIE: u64 = 32;
    pub const CACHE_POLICY_INFO: u64 = 40;
    pub const EXPECTED_ROOT_GENERATION: u64 = 48;
    pub const FLAGS: u64 = 56;
    pub const RESERVED: u64 = 60;
    pub const ALLOCATOR_INFO: u64 = 64;
    pub const EXPECTED_ALLOCATOR_GENERATION: u64 = 72;
    pub const STACK_SIZE: u64 = 80;
    pub const CPU_LOCAL_SIZE: u64 = 88;
    pub const ENTRY_CODE_BASE: u64 = 96;
    pub const ENTRY_CODE_SIZE: u64 = 104;
    pub const STACK_PHYSICAL_BASE: u64 = 112;
    pub const CPU_LOCAL_PHYSICAL_BASE: u64 = 120;
}

const CACHE_POLICY_INFO_SIZE: u64 = 152;

const BOOTINFO_SIZE: u64 = 176;
const BOOTINFO_MAGIC: u64 = 0x314D_5341_2D4A_5250;
const BOOTINFO_VERSION: u32 = 2;
const BOOTINFO_FLAG_AP_TRAMPOLINE: u64 = 0x04;
mod boot {
    pub const MAGIC: u64 = 0;
    pub const VERSION: u64 = 8;
    pub const SIZE: u64 = 12;
    pub const FLAGS: u64 = 16;
    pub const RESERVED: u64 = 156;
    pub const AP_TRAMPOLINE_BASE: u64 = 160;
    pub const AP_TRAMPOLINE_SIZE: u64 = 168;
}

const PAGING_INFO_SIZE: u64 = 64;
const PAGING_FLAG_VALID: u32 = 1 << 0;
const PAGING_FLAG_NXE: u32 = 1 << 1;
const PAGING_FLAG_LA57: u32 = 1 << 2;
mod paging {
    pub const FLAGS: u64 = 0;
    pub const CR0: u64 = 8;
    pub const ROOT_PHYSICAL: u64 = 24;
    pub const CR4: u64 = 32;
    pub const EFER: u64 = 40;
    pub const PHYSICAL_ADDRESS_BITS: u64 = 48;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 52;
    pub const LEVEL_COUNT: u64 = 56;
    pub const RESERVED: u64 = 60;
}
const CR0_PE: u64 = 1;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const CR4_LA57: u64 = 1 << 12;
const EFER_LONG_MODE: u64 = (1 << 8) | (1 << 10) | (1 << 11);

const MEMORY_MAP_INFO_SIZE: u64 = 104;
const MEMORY_MAP_FLAG_VALID: u32 = 1;
const MEMORY_MAP_MAX_RANGES: u32 = 512;
const MEMORY_MAP_MAX_RESERVATIONS: u32 = 5;
mod memory_map {
    pub const FLAGS: u64 = 0;
    pub const DESCRIPTOR_COUNT: u64 = 4;
    pub const VALID_COUNT: u64 = 8;
    pub const STORED_COUNT: u64 = 16;
    pub const RANGES_POINTER: u64 = 72;
    pub const RESERVATIONS_POINTER: u64 = 80;
    pub const RANGES_CAPACITY: u64 = 88;
    pub const RESERVATION_COUNT: u64 = 92;
    pub const RESERVATIONS_CAPACITY: u64 = 96;
    pub const RESERVED0: u64 = 100;
}
const MEMORY_RANGE_SIZE: u64 = 32;
const MEMORY_RANGE_FLAG_VALID: u32 = 1;
const MEMORY_RANGE_FLAG_MAP_INELIGIBLE: u32 = 1 << 9;
const EFI_LOADER_DATA: u32 = 2;
const EFI_UNACCEPTED_MEMORY: u32 = 15;
const EFI_MEMORY_WB: u64 = 1 << 3;
const EFI_MEMORY_FORBIDDEN: u64 = (1 << 9) // RP
    | (1 << 8) // WP
    | (1 << 13) // RO
    | (1 << 11) // NV
    | (1 << 14) // SP
    | (1 << 15) // CPU_CRYPTO
    | (1 << 16) // HOT_PLUGGABLE
    | (1 << 10) // XP
    | (1 << 62); // ISA_VALID
const MEMORY_RESERVATION_SIZE: u64 = 24;
const MEMORY_RESERVATION_FLAG_VALID: u32 = 1;
const MEMORY_RESERVATION_KERNEL: u32 = 1;
const MEMORY_RESERVATION_AP_TRAMPOLINE: u32 = 5;
const ALL_RESERVATION_KINDS: u32 = 0x3E;

const PAGE_ALLOCATOR_INFO_SIZE: u64 = 72;
const PAGE_ALLOCATOR_FLAG_VALID: u32 = 1;
const ALLOCATOR_FLAGS: u64 = 0;
const ALLOCATOR_GENERATION: u64 = 64;

pub const PAGE_OWNER_KERNEL: u32 = 1;
pub const PAGE_OWNER_AP_STACK: u32 = 6;
pub const PAGE_OWNER_AP_CPU_LOCAL: u32 = 7;

const MIN_STACK_BYTES: u64 = 4096;
const MAX_STACK_BYTES: u64 = 65536;
const MAX_CPU_LOCAL_BYTES: u64 = 16384;
const MAX_ENTRY_CODE_BYTES: u64 = 1_048_576;

/// Startup diagnostic slots, one per exported global in entry.asm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    RootStage(u32),
    PageStage(u32),
    CodeRangeStage(u32),
    DescriptorIndex(u32),
    DescriptorFlags(u32),
    DescriptorType(u32),
    DescriptorBase(u64),
    DescriptorLength(u64),
    DescriptorAttributes(u64),
    PageWalkStatus(u32),
    PageWalkPhysical(u64),
    PageWalkSize(u64),
    PageWalkFlags(u64),
    OwnedActualPhysical(u64),
    OwnedVirtualPage(u64),
    OwnedOwner(u32),
    OwnedExpectedPhysical(u64),
    OwnedOwnerStatus(u32),
    CodePhysical(u64),
    KernelReservationCount(u32),
    KernelReservationBase(u64),
    KernelReservationLength(u64),
    KernelReservationMatchCount(u32),
}

/// Kernel services the validators depend on.
pub trait Platform {
    /// Walk `address` through a private copy of the `PAGING_INFO` at `info`.
    fn walk(&mut self, info: u64, address: u64, resolver: u64, cookie: u64) -> Result<PagingResult, u32>;
    /// `cache_policy_range_is_wb`: zero when the range is effective WB.
    fn range_is_wb(&mut self, policy: u64, base: u64, length: u64) -> u32;
    /// `page_access_owner_contains`: zero when `owner` owns `[start, end)`.
    fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32;
    /// Record a startup diagnostic.
    fn note(&mut self, note: Note);
}

// SAFETY (all helpers): callers pass addresses inside a record that the
// validator has range-checked or that the caller's contract guarantees.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

/// Canonical-form check for a 48- or 57-bit virtual address space.
pub fn canonical(address: u64, bits: u32) -> bool {
    let shift = match bits {
        48 => 16,
        57 => 7,
        _ => return false,
    };
    (((address << shift) as i64) >> shift) as u64 == address
}

/// A nonzero, `align`-aligned record of `size` bytes whose end does not wrap.
fn record(address: u64, align: u64, size: u64) -> Option<u64> {
    if address == 0 || address & (align - 1) != 0 {
        return None;
    }
    address.checked_add(size).map(|_| address)
}

fn ensure(condition: bool) -> Option<()> {
    condition.then_some(())
}

/// Require PAT index zero and no PWT/PCD on the leaf (PAT is bit 7 in a
/// 4-KiB PTE and bit 12 in a large leaf), then prove effective WB for the
/// physical 4-KiB page containing the probe.
fn require_wb_leaf(platform: &mut impl Platform, policy: u64, result: &PagingResult) -> Option<()> {
    ensure(result.leaf_entry & ((1 << 3) | (1 << 4)) == 0)?;
    let pat = if result.page_size == PAGE { 1 << 7 } else { 1 << 12 };
    ensure(result.leaf_entry & pat == 0)?;
    ensure(platform.range_is_wb(policy, result.physical_address & !(PAGE - 1), PAGE) == 0)
}

const PERMISSIONS: u64 =
    PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE;

/// `ap_trampoline_validate_page`.
///
/// # Safety
/// A nonzero, 16-byte-aligned `req` is a live request whose nonzero context
/// pointers that pass the checks name live records of their types.
pub unsafe fn validate_page(req: u64, platform: &mut impl Platform) -> bool {
    if req == 0 || req & 15 != 0 {
        return false;
    }
    // SAFETY: forwarded caller contract.
    unsafe { page_checked(req, platform) }.is_some()
}

unsafe fn page_checked(req: u64, platform: &mut impl Platform) -> Option<()> {
    // SAFETY: every read below is inside the request or a record whose
    // pointer, alignment and size were checked first.
    unsafe {
        let ctx = record(r64(req + request::COOKIE), 8, CONTEXT_SIZE)?;
        let policy = r64(ctx + context::CACHE_POLICY_INFO);
        record(policy, 8, CACHE_POLICY_INFO_SIZE)?;
        ensure(r32(ctx + context::FLAGS) == CONTEXT_VALID)?;
        ensure(r32(ctx + context::RESERVED) == 0)?;
        ensure(r64(ctx + context::EXPECTED_ROOT_GENERATION) == r64(req + request::ROOT_GENERATION))?;
        platform.note(Note::PageStage(1));

        let image = r64(req + request::IMAGE_PHYSICAL);
        ensure((0x1000..=0xF_F000).contains(&image) && image & (IMAGE_SIZE - 1) == 0)?;
        let image_end = image + IMAGE_SIZE;
        let info = record(r64(ctx + context::BOOT_INFO), 8, BOOTINFO_SIZE)?;
        ensure(r64(info + boot::MAGIC) == BOOTINFO_MAGIC)?;
        ensure(r32(info + boot::VERSION) == BOOTINFO_VERSION)?;
        ensure(r32(info + boot::SIZE) == BOOTINFO_SIZE as u32)?;
        ensure(r32(info + boot::RESERVED) == 0)?;
        ensure(r64(info + boot::FLAGS) & BOOTINFO_FLAG_AP_TRAMPOLINE != 0)?;
        ensure(r64(info + boot::AP_TRAMPOLINE_BASE) == image)?;
        ensure(r64(info + boot::AP_TRAMPOLINE_SIZE) == IMAGE_SIZE)?;
        platform.note(Note::PageStage(2));

        let target = record(r64(ctx + context::TARGET_PAGING_INFO), 8, PAGING_INFO_SIZE)?;
        check_target_paging(target, req)?;
        platform.note(Note::PageStage(3));

        let map = record(r64(ctx + context::MEMORY_MAP_INFO), 8, MEMORY_MAP_INFO_SIZE)?;
        ensure(r32(map + memory_map::FLAGS) == MEMORY_MAP_FLAG_VALID)?;
        ensure(r32(map + memory_map::RESERVED0) == 0)?;
        let descriptors = r32(map + memory_map::DESCRIPTOR_COUNT);
        ensure(descriptors == r32(map + memory_map::VALID_COUNT))?;
        ensure(descriptors == r32(map + memory_map::STORED_COUNT))?;
        let range_capacity = r32(map + memory_map::RANGES_CAPACITY);
        ensure(range_capacity <= MEMORY_MAP_MAX_RANGES && descriptors <= range_capacity)?;
        let reservations = r32(map + memory_map::RESERVATION_COUNT);
        ensure(reservations == MEMORY_MAP_MAX_RESERVATIONS)?;
        ensure(reservations == r32(map + memory_map::RESERVATIONS_CAPACITY))?;
        let ranges = record(
            r64(map + memory_map::RANGES_POINTER),
            8,
            u64::from(range_capacity) * MEMORY_RANGE_SIZE,
        )?;
        let reservation_table = record(
            r64(map + memory_map::RESERVATIONS_POINTER),
            8,
            u64::from(reservations) * MEMORY_RESERVATION_SIZE,
        )?;
        platform.note(Note::PageStage(4));

        // Exactly one valid loader-data WB descriptor covers the image page.
        let mut covering = 0u32;
        for index in 0..descriptors {
            let entry = ranges + u64::from(index) * MEMORY_RANGE_SIZE;
            let flags = r32(entry + 4);
            let kind = r32(entry);
            let base = r64(entry + 8);
            let length = r64(entry + 16);
            let attributes = r64(entry + 24);
            platform.note(Note::DescriptorIndex(index));
            platform.note(Note::DescriptorFlags(flags));
            platform.note(Note::DescriptorType(kind));
            platform.note(Note::DescriptorBase(base));
            platform.note(Note::DescriptorLength(length));
            platform.note(Note::DescriptorAttributes(attributes));
            ensure(flags & MEMORY_RANGE_FLAG_VALID != 0 && flags & !0x3FF == 0)?;
            ensure(kind <= EFI_UNACCEPTED_MEMORY)?;
            ensure(base & (PAGE - 1) == 0 && length != 0 && length & (PAGE - 1) == 0)?;
            let end = base.checked_add(length)?;
            if base >= image_end || image >= end {
                continue;
            }
            ensure(flags & MEMORY_RANGE_FLAG_MAP_INELIGIBLE == 0)?;
            ensure(base <= image && end >= image_end)?;
            ensure(kind == EFI_LOADER_DATA)?;
            ensure(attributes & EFI_MEMORY_WB != 0 && attributes & EFI_MEMORY_FORBIDDEN == 0)?;
            covering += 1;
        }
        ensure(covering == 1)?;
        platform.note(Note::PageStage(5));

        // Each reservation kind appears once; only the trampoline
        // reservation may touch the image, and it must be exactly the image.
        let (mut seen, mut trampolines) = (0u32, 0u32);
        for index in 0..reservations {
            let entry = reservation_table + u64::from(index) * MEMORY_RESERVATION_SIZE;
            ensure(r32(entry + 4) == MEMORY_RESERVATION_FLAG_VALID)?;
            let kind = r32(entry);
            ensure((MEMORY_RESERVATION_KERNEL..=MEMORY_RESERVATION_AP_TRAMPOLINE).contains(&kind))?;
            ensure(seen & (1 << kind) == 0)?;
            seen |= 1 << kind;
            let base = r64(entry + 8);
            let length = r64(entry + 16);
            ensure(base != 0 && length != 0)?;
            let end = base.checked_add(length)?;
            if kind == MEMORY_RESERVATION_AP_TRAMPOLINE {
                ensure(base == image && length == IMAGE_SIZE)?;
                trampolines += 1;
            } else {
                ensure(base >= image_end || image >= end)?;
            }
        }
        ensure(seen == ALL_RESERVATION_KINDS && trampolines == 1)?;
        platform.note(Note::PageStage(6));
        platform.note(Note::PageStage(61));

        let walked = platform.walk(
            target,
            image,
            r64(ctx + context::TABLE_RESOLVER),
            r64(ctx + context::RESOLVER_COOKIE),
        );
        let (status, result) = match walked {
            Ok(result) => (0, result),
            Err(status) => (status, PagingResult::default()),
        };
        platform.note(Note::PageWalkStatus(status));
        platform.note(Note::PageWalkPhysical(result.physical_address));
        platform.note(Note::PageWalkSize(result.page_size));
        platform.note(Note::PageWalkFlags(result.effective_flags));
        ensure(status == 0)?;
        platform.note(Note::PageStage(62));
        ensure(result.physical_address == image)?;
        platform.note(Note::PageStage(63));
        ensure(result.page_size == PAGE)?;
        platform.note(Note::PageStage(64));
        ensure(result.effective_flags & PERMISSIONS == PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)?;
        platform.note(Note::PageStage(65));
        require_wb_leaf(platform, policy, &result)?;
        platform.note(Note::PageStage(7));
    }
    Some(())
}

/// The target root must be a valid long-mode NX snapshot of the requested
/// root and width, with consistent LA57 state.
unsafe fn check_target_paging(target: u64, req: u64) -> Option<()> {
    // SAFETY: both records are validated live ranges.
    unsafe {
        let flags = r32(target + paging::FLAGS);
        ensure(flags & !0xFF == 0)?;
        ensure(flags & PAGING_FLAG_VALID != 0 && flags & PAGING_FLAG_NXE != 0)?;
        ensure(r32(target + paging::RESERVED) == 0)?;
        let cr0 = r64(target + paging::CR0);
        ensure(cr0 & (CR0_PG | CR0_PE) == CR0_PG | CR0_PE)?;
        ensure(cr0 & (CR0_CD | CR0_NW) == 0)?;
        let cr4 = r64(target + paging::CR4);
        ensure(cr4 & CR4_PAE != 0)?;
        ensure(r64(target + paging::EFER) & EFER_LONG_MODE == EFER_LONG_MODE)?;
        ensure(r64(target + paging::ROOT_PHYSICAL) == r64(req + request::ROOT_PHYSICAL))?;
        let bits = r32(target + paging::VIRTUAL_ADDRESS_BITS);
        ensure(bits == r32(req + request::VIRTUAL_ADDRESS_BITS))?;
        ensure((32..=52).contains(&r32(target + paging::PHYSICAL_ADDRESS_BITS)))?;
        let la57 = flags & PAGING_FLAG_LA57 != 0;
        match r32(target + paging::LEVEL_COUNT) {
            4 => ensure(bits == 48 && !la57 && cr4 & CR4_LA57 == 0),
            5 => ensure(bits == 57 && la57 && cr4 & CR4_LA57 != 0),
            _ => None,
        }
    }
}

/// `ap_trampoline_validate_root`.
///
/// # Safety
/// As for [`validate_page`].
pub unsafe fn validate_root(req: u64, platform: &mut impl Platform) -> bool {
    if req == 0 || req & 15 != 0 {
        return false;
    }
    // SAFETY: forwarded caller contract.
    unsafe { validate_page(req, platform) && root_checked(req, platform).is_some() }
}

unsafe fn root_checked(req: u64, platform: &mut impl Platform) -> Option<()> {
    // SAFETY: the page proof validated the request, its context and the
    // target paging record.
    unsafe {
        platform.note(Note::RootStage(1));
        let ctx = r64(req + request::COOKIE);
        let target = r64(ctx + context::TARGET_PAGING_INFO);
        let resolver = r64(ctx + context::TABLE_RESOLVER);
        let cookie = r64(ctx + context::RESOLVER_COOKIE);
        let bits = r32(req + request::VIRTUAL_ADDRESS_BITS);

        let stack_size = r64(ctx + context::STACK_SIZE);
        ensure((MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&stack_size) && stack_size & (PAGE - 1) == 0)?;
        let stack_top = r64(req + request::STACK_TOP);
        ensure(stack_top & (PAGE - 1) == 0)?;
        let stack_base = stack_top.checked_sub(stack_size)?;
        let cpu_size = r64(ctx + context::CPU_LOCAL_SIZE);
        ensure(cpu_size != 0 && cpu_size <= MAX_CPU_LOCAL_BYTES)?;
        let cpu_local = r64(req + request::CPU_LOCAL);
        ensure(cpu_local != 0)?;
        let cpu_end = cpu_local.checked_add(cpu_size)?;
        ensure(stack_base >= cpu_end || cpu_local >= stack_top)?;
        platform.note(Note::RootStage(2));

        let code = r64(ctx + context::ENTRY_CODE_BASE);
        let code_size = r64(ctx + context::ENTRY_CODE_SIZE);
        ensure(code != 0 && code_size != 0 && code_size <= MAX_ENTRY_CODE_BYTES)?;
        let code_end = code.checked_add(code_size)?;
        let entry = r64(req + request::ENTRY);
        ensure(entry >= code && entry < code_end)?;
        ensure(canonical(code, bits) && canonical(code_end - 1, bits))?;
        ensure(stack_base >= code_end || code >= stack_top)?;
        ensure(code >= cpu_end || cpu_local >= code_end)?;
        platform.note(Note::RootStage(3));

        ensure(owned_range(req, code, code_size, PAGE_OWNER_KERNEL, 0, platform))?;
        platform.note(Note::RootStage(4));
        let stack_physical = r64(ctx + context::STACK_PHYSICAL_BASE);
        ensure(owned_range(req, stack_base, stack_size, PAGE_OWNER_AP_STACK, stack_physical, platform))?;
        platform.note(Note::RootStage(5));
        let cpu_physical = r64(ctx + context::CPU_LOCAL_PHYSICAL_BASE);
        ensure(owned_range(req, cpu_local, cpu_size, PAGE_OWNER_AP_CPU_LOCAL, cpu_physical, platform))?;
        platform.note(Note::RootStage(6));

        let result = platform.walk(target, entry, resolver, cookie).ok()?;
        let wanted = PAGING_RESULT_PRESENT | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE;
        ensure(result.effective_flags & wanted == PAGING_RESULT_PRESENT)?;
        require_wb_leaf(platform, r64(ctx + context::CACHE_POLICY_INFO), &result)?;
        platform.note(Note::RootStage(7));
    }
    Some(())
}

/// Prove that every page of `[start, start+length)` is mapped in the target
/// root with the owner's permissions and WB caching, at `expected_physical`
/// plus the page offset when that is nonzero, and that the backing page is
/// owned by `owner` in the allocator (or, for kernel code, inside the single
/// kernel image reservation).
///
/// # Safety
/// `req` passed [`validate_page`].
unsafe fn owned_range(
    req: u64, start: u64, length: u64, owner: u32, expected_physical: u64, platform: &mut impl Platform,
) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe { owned_checked(req, start, length, owner, expected_physical, platform) }.is_some()
}

unsafe fn owned_checked(
    req: u64, start: u64, length: u64, owner: u32, expected: u64, platform: &mut impl Platform,
) -> Option<()> {
    // SAFETY: the page proof validated the request, context, memory map and
    // target paging record; the allocator record is checked below.
    unsafe {
        platform.note(Note::CodeRangeStage(1));
        let ctx = record(r64(req + request::COOKIE), 8, CONTEXT_SIZE)?;
        ensure(matches!(owner, PAGE_OWNER_AP_STACK | PAGE_OWNER_AP_CPU_LOCAL | PAGE_OWNER_KERNEL))?;
        ensure(start != 0 && length != 0)?;
        let end = start.checked_add(length)?;
        let first = start & !(PAGE - 1);
        let last = end.checked_add(PAGE - 1)? & !(PAGE - 1);
        ensure(first < last)?;
        if owner != PAGE_OWNER_KERNEL {
            ensure(expected != 0 && expected & (PAGE - 1) == 0)?;
        }
        expected.checked_add(last - first)?;
        let bits = r32(req + request::VIRTUAL_ADDRESS_BITS);
        ensure(canonical(first, bits) && canonical(last - 1, bits))?;
        platform.note(Note::CodeRangeStage(2));

        let allocator = record(r64(ctx + context::ALLOCATOR_INFO), 8, PAGE_ALLOCATOR_INFO_SIZE)?;
        ensure(r32(allocator + ALLOCATOR_FLAGS) == PAGE_ALLOCATOR_FLAG_VALID)?;
        let generation = r64(ctx + context::EXPECTED_ALLOCATOR_GENERATION);
        ensure(generation != 0 && generation == r64(allocator + ALLOCATOR_GENERATION))?;
        platform.note(Note::CodeRangeStage(3));

        let target = r64(ctx + context::TARGET_PAGING_INFO);
        let resolver = r64(ctx + context::TABLE_RESOLVER);
        let cookie = r64(ctx + context::RESOLVER_COOKIE);
        let policy = r64(ctx + context::CACHE_POLICY_INFO);
        let mut page = first;
        while page < last {
            let result = platform.walk(target, page, resolver, cookie).ok()?;
            platform.note(Note::CodeRangeStage(4));
            let permissions = result.effective_flags & PERMISSIONS;
            let wanted = if owner == PAGE_OWNER_KERNEL {
                PAGING_RESULT_PRESENT
            } else {
                PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE
            };
            ensure(permissions == wanted)?;
            require_wb_leaf(platform, policy, &result)?;
            platform.note(Note::CodeRangeStage(5));
            let physical = result.physical_address;
            platform.note(Note::OwnedActualPhysical(physical));
            platform.note(Note::OwnedVirtualPage(page));
            platform.note(Note::OwnedOwner(owner));
            ensure(physical & (PAGE - 1) == 0)?;
            platform.note(Note::CodeRangeStage(6));
            platform.note(Note::OwnedExpectedPhysical(expected));
            if expected != 0 {
                ensure(expected.checked_add(page - first)? == physical)?;
            }
            if owner != PAGE_OWNER_KERNEL {
                let physical_end = physical.checked_add(PAGE)?;
                let status = platform.owner_contains(allocator, physical, physical_end, owner);
                platform.note(Note::OwnedOwnerStatus(status));
                ensure(status == 0)?;
                platform.note(Note::CodeRangeStage(7));
            } else {
                check_kernel_reservation(ctx, physical, platform)?;
            }
            page = page.checked_add(PAGE)?;
        }
        platform.note(Note::CodeRangeStage(8));
        ensure(generation == r64(allocator + ALLOCATOR_GENERATION))?;
    }
    Some(())
}

/// Kernel code pages must lie inside the one kernel image reservation.
unsafe fn check_kernel_reservation(ctx: u64, physical: u64, platform: &mut impl Platform) -> Option<()> {
    // SAFETY: the page proof validated the memory map and its reservation
    // table (count equals capacity).
    unsafe {
        platform.note(Note::CodePhysical(physical));
        let map = r64(ctx + context::MEMORY_MAP_INFO);
        ensure(map != 0)?;
        let table = r64(map + memory_map::RESERVATIONS_POINTER);
        ensure(table != 0)?;
        let count = r32(map + memory_map::RESERVATION_COUNT);
        platform.note(Note::KernelReservationCount(count));
        let mut matches = 0u32;
        for index in 0..count {
            let entry = table + u64::from(index) * MEMORY_RESERVATION_SIZE;
            if r32(entry) != MEMORY_RESERVATION_KERNEL {
                continue;
            }
            matches += 1;
            let base = r64(entry + 8);
            platform.note(Note::KernelReservationBase(base));
            ensure(base != 0 && base & (PAGE - 1) == 0)?;
            platform.note(Note::CodeRangeStage(61));
            ensure(physical >= base)?;
            let length = r64(entry + 16);
            platform.note(Note::KernelReservationLength(length));
            ensure(length != 0)?;
            platform.note(Note::CodeRangeStage(62));
            let end = base.checked_add(length)?;
            platform.note(Note::CodeRangeStage(63));
            ensure(physical.checked_add(PAGE)? <= end)?;
            platform.note(Note::CodeRangeStage(64));
        }
        platform.note(Note::KernelReservationMatchCount(matches));
        ensure(matches == 1)?;
        platform.note(Note::CodeRangeStage(65));
    }
    Some(())
}

/// Keeps the original register contract: only RAX, RCX and RDX change.
#[cfg(not(test))]
#[no_mangle]
#[unsafe(naked)]
pub extern "sysv64" fn ap_trampoline_validate_canonical() {
    core::arch::naked_asm!(
        "mov ecx, esi",
        "cmp ecx, 48",
        "je 2f",
        "cmp ecx, 57",
        "jne 4f",
        "mov ecx, 7",
        "jmp 3f",
        "2:",
        "mov ecx, 16",
        "3:",
        "mov rax, rdi",
        "mov rdx, rax",
        "shl rdx, cl",
        "sar rdx, cl",
        "cmp rdx, rax",
        "jne 4f",
        "mov eax, 1",
        "ret",
        "4:",
        "xor eax, eax",
        "ret",
    );
}

#[cfg(not(test))]
mod kernel {
    use super::{validate_page, validate_root, Note, Platform, PAGING_ERROR_INPUT, PAGING_INFO_SIZE};
    use crate::mm::records::PagingResult;

    extern "sysv64" {
        fn paging_walk_virtual(info: u64, address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
        fn cache_policy_range_is_wb(info: u64, base: u64, length: u64) -> u32;
        fn page_access_owner_contains(allocator: u64, start: u64, end: u64, owner: u32) -> u32;
    }

    extern "C" {
        static mut ap_startup_root_validate_stage: u32;
        static mut ap_startup_page_validate_stage: u32;
        static mut ap_startup_code_range_stage: u32;
        static mut ap_startup_page_descriptor_index: u32;
        static mut ap_startup_page_descriptor_flags: u32;
        static mut ap_startup_page_descriptor_type: u32;
        static mut ap_startup_page_descriptor_base: u64;
        static mut ap_startup_page_descriptor_length: u64;
        static mut ap_startup_page_descriptor_attributes: u64;
        static mut ap_startup_page_walk_status: u32;
        static mut ap_startup_page_walk_physical: u64;
        static mut ap_startup_page_walk_size: u64;
        static mut ap_startup_page_walk_flags: u64;
        static mut ap_startup_owned_actual_physical: u64;
        static mut ap_startup_owned_virtual_page: u64;
        static mut ap_startup_owned_owner: u32;
        static mut ap_startup_owned_expected_physical: u64;
        static mut ap_startup_owned_owner_status: u32;
        static mut ap_startup_code_physical: u64;
        static mut ap_startup_kernel_reservation_count: u32;
        static mut ap_startup_kernel_reservation_base: u64;
        static mut ap_startup_kernel_reservation_length: u64;
        static mut ap_startup_kernel_reservation_match_count: u32;
    }

    macro_rules! address_of {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    fn put32(address: u64, value: u32) {
        // SAFETY: a 4-byte diagnostic global exported by the startup code.
        unsafe { core::ptr::write_volatile(address as *mut u32, value) }
    }
    fn put64(address: u64, value: u64) {
        // SAFETY: an 8-byte diagnostic global exported by the startup code.
        unsafe { core::ptr::write_volatile(address as *mut u64, value) }
    }

    struct Kernel;

    impl Platform for Kernel {
        fn walk(&mut self, info: u64, address: u64, resolver: u64, cookie: u64) -> Result<PagingResult, u32> {
            if info == 0 || resolver == 0 || info & 7 != 0 {
                return Err(PAGING_ERROR_INPUT);
            }
            // Walk a private copy so the snapshot cannot be altered.
            let mut copy = [0u64; (PAGING_INFO_SIZE / 8) as usize];
            // SAFETY: `info` names a validated 64-byte PAGING_INFO.
            unsafe {
                core::ptr::copy_nonoverlapping(info as *const u64, copy.as_mut_ptr(), copy.len());
            }
            let mut result = PagingResult::default();
            // SAFETY: private records; the resolver comes from the validated context.
            let status =
                unsafe { paging_walk_virtual(copy.as_mut_ptr() as u64, address, resolver, cookie, &mut result) };
            if status == 0 {
                Ok(result)
            } else {
                Err(status)
            }
        }
        fn range_is_wb(&mut self, policy: u64, base: u64, length: u64) -> u32 {
            // SAFETY: `policy` is the validated cache-policy snapshot.
            unsafe { cache_policy_range_is_wb(policy, base, length) }
        }
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            // SAFETY: `allocator` is the validated allocator record.
            unsafe { page_access_owner_contains(allocator, start, end, owner) }
        }
        fn note(&mut self, note: Note) {
            match note {
                Note::RootStage(v) => put32(address_of!(ap_startup_root_validate_stage), v),
                Note::PageStage(v) => put32(address_of!(ap_startup_page_validate_stage), v),
                Note::CodeRangeStage(v) => put32(address_of!(ap_startup_code_range_stage), v),
                Note::DescriptorIndex(v) => put32(address_of!(ap_startup_page_descriptor_index), v),
                Note::DescriptorFlags(v) => put32(address_of!(ap_startup_page_descriptor_flags), v),
                Note::DescriptorType(v) => put32(address_of!(ap_startup_page_descriptor_type), v),
                Note::DescriptorBase(v) => put64(address_of!(ap_startup_page_descriptor_base), v),
                Note::DescriptorLength(v) => put64(address_of!(ap_startup_page_descriptor_length), v),
                Note::DescriptorAttributes(v) => put64(address_of!(ap_startup_page_descriptor_attributes), v),
                Note::PageWalkStatus(v) => put32(address_of!(ap_startup_page_walk_status), v),
                Note::PageWalkPhysical(v) => put64(address_of!(ap_startup_page_walk_physical), v),
                Note::PageWalkSize(v) => put64(address_of!(ap_startup_page_walk_size), v),
                Note::PageWalkFlags(v) => put64(address_of!(ap_startup_page_walk_flags), v),
                Note::OwnedActualPhysical(v) => put64(address_of!(ap_startup_owned_actual_physical), v),
                Note::OwnedVirtualPage(v) => put64(address_of!(ap_startup_owned_virtual_page), v),
                Note::OwnedOwner(v) => put32(address_of!(ap_startup_owned_owner), v),
                Note::OwnedExpectedPhysical(v) => put64(address_of!(ap_startup_owned_expected_physical), v),
                Note::OwnedOwnerStatus(v) => put32(address_of!(ap_startup_owned_owner_status), v),
                Note::CodePhysical(v) => put64(address_of!(ap_startup_code_physical), v),
                Note::KernelReservationCount(v) => put32(address_of!(ap_startup_kernel_reservation_count), v),
                Note::KernelReservationBase(v) => put64(address_of!(ap_startup_kernel_reservation_base), v),
                Note::KernelReservationLength(v) => put64(address_of!(ap_startup_kernel_reservation_length), v),
                Note::KernelReservationMatchCount(v) => {
                    put32(address_of!(ap_startup_kernel_reservation_match_count), v)
                }
            }
        }
    }

    /// `ap_trampoline_validate_page(RDI=AP_TRAMPOLINE_REQUEST*) -> EAX=1|0`.
    ///
    /// # Safety
    /// See [`validate_page`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_validate_page(request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { validate_page(request, &mut Kernel) })
    }

    /// `ap_trampoline_validate_root(RDI=AP_TRAMPOLINE_REQUEST*) -> EAX=1|0`.
    ///
    /// # Safety
    /// See [`validate_root`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_validate_root(request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { validate_root(request, &mut Kernel) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::vec::Vec;

    const IMAGE: u64 = 0x8000;
    const ROOT: u64 = 0x0020_0000;
    const KERNEL_BASE: u64 = 0x0010_0000;
    const KERNEL_LENGTH: u64 = 0x0010_0000;
    const CODE_VA: u64 = 0xFFFF_FFFF_8000_0000;
    const STACK_TOP: u64 = 0xFFFF_9000_0001_0000;
    const STACK_PHYS: u64 = 0x0300_0000;
    const CPU_VA: u64 = 0xFFFF_9100_0000_0000;
    const CPU_PHYS: u64 = 0x0310_0000;

    #[repr(C, align(16))]
    struct World {
        request: [u64; 16],
        context: [u64; 16],
        boot: [u64; 22],
        paging: [u64; 8],
        policy: [u64; 19],
        map: [u64; 13],
        ranges: [u64; 4 * 4],
        reservations: [u64; 3 * 5],
        allocator: [u64; 9],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn set64(slot: &mut [u64], offset: u64, value: u64) {
        slot[(offset / 8) as usize] = value;
    }

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                request: [0; 16],
                context: [0; 16],
                boot: [0; 22],
                paging: [0; 8],
                policy: [0; 19],
                map: [0; 13],
                ranges: [0; 16],
                reservations: [0; 15],
                allocator: [0; 9],
            });
            let context = w.context.as_ptr() as u64;
            let boot_info = w.boot.as_ptr() as u64;
            let paging_info = w.paging.as_ptr() as u64;
            let policy = w.policy.as_ptr() as u64;
            let map = w.map.as_ptr() as u64;
            let ranges = w.ranges.as_ptr() as u64;
            let reservations = w.reservations.as_ptr() as u64;
            let allocator = w.allocator.as_ptr() as u64;

            let r = &mut w.request;
            set64(r, request::IMAGE_PHYSICAL, IMAGE);
            set64(r, request::ROOT_PHYSICAL, ROOT);
            set64(r, request::STACK_TOP, STACK_TOP);
            set64(r, request::ENTRY, CODE_VA + 0x40);
            set64(r, request::CPU_LOCAL, CPU_VA);
            set64(r, request::ROOT_GENERATION, 9);
            set64(r, request::COOKIE, context);
            set32(r, request::VIRTUAL_ADDRESS_BITS, 48);

            let c = &mut w.context;
            set64(c, context::BOOT_INFO, boot_info);
            set64(c, context::MEMORY_MAP_INFO, map);
            set64(c, context::TARGET_PAGING_INFO, paging_info);
            set64(c, context::TABLE_RESOLVER, 0x1234);
            set64(c, context::RESOLVER_COOKIE, 0x5678);
            set64(c, context::CACHE_POLICY_INFO, policy);
            set64(c, context::EXPECTED_ROOT_GENERATION, 9);
            set32(c, context::FLAGS, CONTEXT_VALID);
            set64(c, context::ALLOCATOR_INFO, allocator);
            set64(c, context::EXPECTED_ALLOCATOR_GENERATION, 11);
            set64(c, context::STACK_SIZE, 0x2000);
            set64(c, context::CPU_LOCAL_SIZE, 336);
            set64(c, context::ENTRY_CODE_BASE, CODE_VA);
            set64(c, context::ENTRY_CODE_SIZE, 0x1800);
            set64(c, context::STACK_PHYSICAL_BASE, STACK_PHYS);
            set64(c, context::CPU_LOCAL_PHYSICAL_BASE, CPU_PHYS);

            let b = &mut w.boot;
            set64(b, boot::MAGIC, BOOTINFO_MAGIC);
            set32(b, boot::VERSION, BOOTINFO_VERSION);
            set32(b, boot::SIZE, BOOTINFO_SIZE as u32);
            set64(b, boot::FLAGS, BOOTINFO_FLAG_AP_TRAMPOLINE);
            set64(b, boot::AP_TRAMPOLINE_BASE, IMAGE);
            set64(b, boot::AP_TRAMPOLINE_SIZE, IMAGE_SIZE);

            let p = &mut w.paging;
            set32(p, paging::FLAGS, PAGING_FLAG_VALID | PAGING_FLAG_NXE);
            set64(p, paging::CR0, CR0_PG | CR0_PE);
            set64(p, paging::ROOT_PHYSICAL, ROOT);
            set64(p, paging::CR4, CR4_PAE);
            set64(p, paging::EFER, EFER_LONG_MODE);
            set32(p, paging::PHYSICAL_ADDRESS_BITS, 40);
            set32(p, paging::VIRTUAL_ADDRESS_BITS, 48);
            set32(p, paging::LEVEL_COUNT, 4);

            let m = &mut w.map;
            set32(m, memory_map::FLAGS, MEMORY_MAP_FLAG_VALID);
            for field in [memory_map::DESCRIPTOR_COUNT, memory_map::VALID_COUNT, memory_map::STORED_COUNT] {
                set32(m, field, 4);
            }
            set64(m, memory_map::RANGES_POINTER, ranges);
            set64(m, memory_map::RESERVATIONS_POINTER, reservations);
            set32(m, memory_map::RANGES_CAPACITY, 4);
            set32(m, memory_map::RESERVATION_COUNT, 5);
            set32(m, memory_map::RESERVATIONS_CAPACITY, 5);

            // Conventional below, loader data covering the image, two above.
            let descriptors: [(u32, u64, u64, u64); 4] = [
                (7, 0x1000, 0x7000, EFI_MEMORY_WB),
                (EFI_LOADER_DATA, 0x8000, 0x2000, EFI_MEMORY_WB),
                (7, KERNEL_BASE, KERNEL_LENGTH, EFI_MEMORY_WB),
                (7, 0x0300_0000, 0x0100_0000, EFI_MEMORY_WB | (1 << 0)),
            ];
            for (index, (kind, base, length, attributes)) in descriptors.iter().enumerate() {
                let slot = &mut w.ranges[index * 4..index * 4 + 4];
                set32(slot, 0, *kind);
                set32(slot, 4, MEMORY_RANGE_FLAG_VALID);
                set64(slot, 8, *base);
                set64(slot, 16, *length);
                set64(slot, 24, *attributes);
            }

            let kinds: [(u32, u64, u64); 5] = [
                (MEMORY_RESERVATION_KERNEL, KERNEL_BASE, KERNEL_LENGTH),
                (2, 0x0400_0000, 0x1000),
                (3, 0x0410_0000, 0x1000),
                (4, 0x0420_0000, 0x1000),
                (MEMORY_RESERVATION_AP_TRAMPOLINE, IMAGE, IMAGE_SIZE),
            ];
            for (index, (kind, base, length)) in kinds.iter().enumerate() {
                let slot = &mut w.reservations[index * 3..index * 3 + 3];
                set32(slot, 0, *kind);
                set32(slot, 4, MEMORY_RESERVATION_FLAG_VALID);
                set64(slot, 8, *base);
                set64(slot, 16, *length);
            }

            set32(&mut w.allocator, ALLOCATOR_FLAGS, PAGE_ALLOCATOR_FLAG_VALID);
            set64(&mut w.allocator, ALLOCATOR_GENERATION, 11);
            w
        }

        fn request(&self) -> u64 {
            self.request.as_ptr() as u64
        }
    }

    const RW_NX: u64 = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;

    struct Fake {
        maps: HashMap<u64, PagingResult>,
        not_wb: Option<u64>,
        foreign: Option<u64>,
        notes: Vec<Note>,
        walks: Vec<(u64, u64, u64, u64)>,
    }

    impl Fake {
        fn new() -> Self {
            let mut maps = HashMap::new();
            let map = |physical, flags| PagingResult {
                physical_address: physical,
                page_size: PAGE,
                leaf_entry: physical | 3,
                effective_flags: flags,
            };
            maps.insert(IMAGE, map(IMAGE, PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE));
            maps.insert(CODE_VA, map(KERNEL_BASE, PAGING_RESULT_PRESENT));
            maps.insert(CODE_VA + PAGE, map(KERNEL_BASE + PAGE, PAGING_RESULT_PRESENT));
            maps.insert(STACK_TOP - 2 * PAGE, map(STACK_PHYS, RW_NX));
            maps.insert(STACK_TOP - PAGE, map(STACK_PHYS + PAGE, RW_NX));
            maps.insert(CPU_VA, map(CPU_PHYS, RW_NX));
            Fake { maps, not_wb: None, foreign: None, notes: Vec::new(), walks: Vec::new() }
        }
        fn stages(&self, f: fn(&Note) -> Option<u32>) -> Vec<u32> {
            self.notes.iter().filter_map(f).collect()
        }
    }

    impl Platform for Fake {
        fn walk(&mut self, info: u64, address: u64, resolver: u64, cookie: u64) -> Result<PagingResult, u32> {
            self.walks.push((info, address, resolver, cookie));
            let page = address & !(PAGE - 1);
            self.maps.get(&page).map(|r| {
                let mut r = *r;
                r.physical_address += address - page;
                r
            }).ok_or(4)
        }
        fn range_is_wb(&mut self, _: u64, base: u64, length: u64) -> u32 {
            assert_eq!(length, PAGE);
            u32::from(self.not_wb == Some(base))
        }
        fn owner_contains(&mut self, _: u64, start: u64, end: u64, owner: u32) -> u32 {
            assert_eq!(end, start + PAGE);
            assert!(owner == PAGE_OWNER_AP_STACK || owner == PAGE_OWNER_AP_CPU_LOCAL);
            u32::from(self.foreign == Some(start)) * 3
        }
        fn note(&mut self, note: Note) {
            self.notes.push(note);
        }
    }

    fn page(world: &World, fake: &mut Fake) -> bool {
        // SAFETY: the world holds live records.
        unsafe { validate_page(world.request(), fake) }
    }
    fn root(world: &World, fake: &mut Fake) -> bool {
        // SAFETY: the world holds live records.
        unsafe { validate_root(world.request(), fake) }
    }
    fn root_after(edit: impl FnOnce(&mut World, &mut Fake)) -> bool {
        let mut world = World::new();
        let mut fake = Fake::new();
        edit(&mut world, &mut fake);
        root(&world, &mut fake)
    }

    #[test]
    fn canonical_widths() {
        assert!(canonical(0xFFFF_8000_0000_0000, 48));
        assert!(!canonical(0xFFFE_8000_0000_0000, 48));
        assert!(canonical(0xFF00_0000_0000_0000, 57));
        assert!(!canonical(0x0100_0000_0000_0000, 57));
        assert!(!canonical(0, 39));
    }

    #[test]
    fn valid_world_passes_page_and_root_with_full_stage_trail() {
        let world = World::new();
        let mut fake = Fake::new();
        assert!(root(&world, &mut fake));
        let page_stages = fake.stages(|n| if let Note::PageStage(v) = n { Some(*v) } else { None });
        assert_eq!(page_stages, [1, 2, 3, 4, 5, 6, 61, 62, 63, 64, 65, 7]);
        let root_stages = fake.stages(|n| if let Note::RootStage(v) = n { Some(*v) } else { None });
        assert_eq!(root_stages, [1, 2, 3, 4, 5, 6, 7]);
        assert!(fake.notes.contains(&Note::KernelReservationMatchCount(1)));
        assert!(fake.notes.contains(&Note::PageWalkPhysical(IMAGE)));
        // Every walk targets the snapshot with the context's resolver.
        let snapshot = world.paging.as_ptr() as u64;
        assert!(fake.walks.iter().all(|w| w.0 == snapshot && w.2 == 0x1234 && w.3 == 0x5678));
        // Code (2 pages), stack (2), CPU-local (1), image and entry.
        assert_eq!(fake.walks.len(), 7);
    }

    #[test]
    fn page_rejects_bad_request_and_context() {
        let mut fake = Fake::new();
        // SAFETY: rejected before any access.
        assert!(!unsafe { validate_page(0, &mut fake) });
        assert!(!unsafe { validate_page(8, &mut fake) });
        assert!(!root_after(|w, _| set32(&mut w.context, context::FLAGS, 3)));
        assert!(!root_after(|w, _| set64(&mut w.context, context::EXPECTED_ROOT_GENERATION, 8)));
        assert!(!root_after(|w, _| set64(&mut w.context, context::CACHE_POLICY_INFO, 0)));
        assert!(!root_after(|w, _| set64(&mut w.request, request::IMAGE_PHYSICAL, 0x10_0000)));
    }

    #[test]
    fn page_requires_matching_boot_info() {
        assert!(!root_after(|w, _| set64(&mut w.boot, boot::AP_TRAMPOLINE_BASE, 0x9000)));
        assert!(!root_after(|w, _| set64(&mut w.boot, boot::FLAGS, 0)));
        assert!(!root_after(|w, _| set32(&mut w.boot, boot::RESERVED, 1)));
    }

    #[test]
    fn page_requires_consistent_target_paging() {
        assert!(!root_after(|w, _| set64(&mut w.paging, paging::CR0, CR0_PG | CR0_PE | CR0_CD)));
        assert!(!root_after(|w, _| set64(&mut w.paging, paging::ROOT_PHYSICAL, ROOT + PAGE)));
        assert!(!root_after(|w, _| set32(&mut w.paging, paging::LEVEL_COUNT, 5)));
        assert!(!root_after(|w, _| set64(&mut w.paging, paging::CR4, CR4_PAE | CR4_LA57)));
        assert!(!root_after(|w, _| set32(&mut w.paging, paging::PHYSICAL_ADDRESS_BITS, 53)));
    }

    #[test]
    fn page_requires_one_loader_data_descriptor_over_the_image() {
        // Wrong type over the image.
        assert!(!root_after(|w, _| set32(&mut w.ranges[4..8], 0, 7)));
        // Descriptor ends inside the image page.
        assert!(!root_after(|w, _| {
            set64(&mut w.ranges[4..8], 8, 0x7000);
            set64(&mut w.ranges[4..8], 16, 0x1000);
        }));
        // Forbidden attribute and missing WB.
        assert!(!root_after(|w, _| set64(&mut w.ranges[4..8], 24, EFI_MEMORY_WB | (1 << 10))));
        assert!(!root_after(|w, _| set64(&mut w.ranges[4..8], 24, 1)));
        assert!(!root_after(|w, _| set32(&mut w.ranges[4..8], 4, MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_MAP_INELIGIBLE)));
        // Two descriptors cover the image.
        assert!(!root_after(|w, _| set64(&mut w.ranges[0..4], 16, 0x8000)));
        // Unaligned descriptor elsewhere still fails the whole proof.
        assert!(!root_after(|w, _| set64(&mut w.ranges[12..16], 8, 0x0300_0800)));
    }

    #[test]
    fn page_requires_exact_reservation_set() {
        // Duplicate kind.
        assert!(!root_after(|w, _| set32(&mut w.reservations[3..6], 0, MEMORY_RESERVATION_KERNEL)));
        // Trampoline reservation must be exactly the image.
        assert!(!root_after(|w, _| set64(&mut w.reservations[12..15], 16, 0x2000)));
        // Another reservation overlaps the image.
        assert!(!root_after(|w, _| set64(&mut w.reservations[3..6], 8, 0x8000)));
    }

    #[test]
    fn page_walk_must_be_identity_writable_nx_free_and_wb() {
        let mut world = World::new();
        let mut fake = Fake::new();
        fake.maps.remove(&IMAGE);
        assert!(!page(&world, &mut fake));
        assert!(fake.notes.contains(&Note::PageWalkStatus(4)));

        let reject = |edit: fn(&mut PagingResult)| {
            let mut fake = Fake::new();
            edit(fake.maps.get_mut(&IMAGE).unwrap());
            !page(&World::new(), &mut fake)
        };
        assert!(reject(|r| r.effective_flags |= PAGING_RESULT_NO_EXECUTE));
        assert!(reject(|r| r.effective_flags &= !PAGING_RESULT_WRITABLE));
        assert!(reject(|r| r.page_size = 0x20_0000));
        assert!(reject(|r| r.leaf_entry |= 1 << 4));
        assert!(reject(|r| r.leaf_entry |= 1 << 7));
        assert!(reject(|r| r.physical_address = 0x9000));

        fake = Fake::new();
        fake.not_wb = Some(IMAGE);
        assert!(!page(&world, &mut fake));
        set32(&mut world.request, request::VIRTUAL_ADDRESS_BITS, 57);
        assert!(!page(&world, &mut Fake::new()));
    }

    #[test]
    fn root_checks_stack_cpu_local_and_code_geometry() {
        assert!(!root_after(|w, _| set64(&mut w.context, context::STACK_SIZE, 0x1800)));
        assert!(!root_after(|w, _| set64(&mut w.context, context::STACK_SIZE, 0x2_0000)));
        assert!(!root_after(|w, _| set64(&mut w.context, context::CPU_LOCAL_SIZE, 0x8000)));
        // CPU-local overlaps the stack.
        assert!(!root_after(|w, _| set64(&mut w.request, request::CPU_LOCAL, STACK_TOP - 0x100)));
        // Entry outside the code range.
        assert!(!root_after(|w, _| set64(&mut w.request, request::ENTRY, CODE_VA + 0x1800)));
        // Code range overlaps the CPU-local object.
        assert!(!root_after(|w, _| set64(&mut w.context, context::ENTRY_CODE_BASE, CPU_VA)));
    }

    #[test]
    fn root_requires_owned_backing_pages() {
        // Stack page not at the expected physical address.
        assert!(!root_after(|_, f| f.maps.get_mut(&(STACK_TOP - PAGE)).unwrap().physical_address = 0x0500_0000));
        // Allocator says another owner holds the CPU-local page.
        assert!(!root_after(|_, f| f.foreign = Some(CPU_PHYS)));
        // Stack mapped executable.
        assert!(!root_after(|_, f| f.maps.get_mut(&(STACK_TOP - 2 * PAGE)).unwrap().effective_flags = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE));
        // Code mapped writable.
        assert!(!root_after(|_, f| f.maps.get_mut(&(CODE_VA + PAGE)).unwrap().effective_flags |= PAGING_RESULT_WRITABLE));
        // Code page outside the kernel reservation.
        assert!(!root_after(|_, f| f.maps.get_mut(&CODE_VA).unwrap().physical_address = 0x0500_0000));
        // Allocator generation mismatch.
        assert!(!root_after(|w, _| set64(&mut w.allocator, ALLOCATOR_GENERATION, 12)));
        // Missing stack physical base.
        assert!(!root_after(|w, _| set64(&mut w.context, context::STACK_PHYSICAL_BASE, 0)));
        // A user-accessible entry page.
        assert!(!root_after(|_, f| f.maps.get_mut(&CODE_VA).unwrap().effective_flags |= PAGING_RESULT_USER));
    }
}
