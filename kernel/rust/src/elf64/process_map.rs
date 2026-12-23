//! Build and check an inactive user root for the bootstrap executable or init.
//! The executable and its stack stay owned by the loader on both paths. Only
//! the retained path publishes a process, after the supervisor mappings and
//! the refreshed backing aliases have also passed their checks.

use super::plan::{
    BackingPlan, BackingSegment, PagePlan, PageSegment, BACKING_PLAN_FLAG_VALID,
    BACKING_SEGMENT_FLAG_VALID, MAX_LOAD_SEGMENTS, MAX_USER_PAGES, PAGE_MAP_NX, PAGE_MAP_USER,
    PAGE_MAP_WRITE, PAGE_MASK, PAGE_PLAN_FLAG_VALID, PAGE_SIZE, USER_ADDRESS_LIMIT, USER_MIN_ADDRESS,
};
use crate::mm::records::{*, MapRequest};
use crate::mm::root_set_validate::INACTIVE;
use crate::mm::space_ledger::MAP_FLAG_VALID;
use crate::mm::walk::ERROR_NOT_PRESENT;
use crate::mm::direct_map_install::{
    InstallInfo as DirectMapInstallInfo, INFO_BUILT_INACTIVE as DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
    INFO_VALID as DIRECT_MAP_INSTALL_INFO_VALID,
};
use crate::paging_flags::{PAGING_MAP_FLAG_NX, PAGING_MAP_FLAG_USER, PAGING_MAP_FLAG_WRITE};

#[cfg(target_os = "none")]
pub(crate) mod kernel;
#[cfg(target_os = "none")]
mod exit_return;
#[cfg(any(target_os = "none", test))]
pub(crate) mod exit_dispatch;
#[cfg(test)]
mod tests;

// ELF64_PROCESS_MAP_STATUS_*.
pub const INPUT: u32 = 1;
pub const ALLOC: u32 = 2;
pub const ALIAS: u32 = 3;
pub const ROOT: u32 = 4;
pub const SPACE: u32 = 5;
pub const PLAN: u32 = 6;
pub const COMMIT: u32 = 7;
pub const LEDGER: u32 = 8;
pub const WALK: u32 = 9;
pub const UNMAP: u32 = 10;
pub const FINALIZE: u32 = 11;
pub const OWNER: u32 = 12;
pub const ACCESS: u32 = 13;
pub const KERNEL_MAP: u32 = 14;

use super::initial_stack::PAGE_OWNER_USER_IMAGE as USER_IMAGE;
pub(super) const VALID: u32 = 1;
pub(super) const KEEP_ROOT: u32 = 2;
pub const PROCESS_STATE_RETAINED_FLAGS: u32 = 0x3f;
const RETAINED_FLAGS: u32 = PROCESS_STATE_RETAINED_FLAGS;
const USER_RW_NX: u32 = PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessMapContext {
    pub allocator_info: u64,
    pub root_set: u64,
    pub active_paging_info: u64,
    pub direct_map_context: u64,
    pub direct_alias_context: u64,
    pub mmio_registry: u64,
    pub cache_policy: u64,
    pub page_access_info: u64,
    pub page_access_ranges: u64,
    pub flags: u32,
    pub reserved: u32,
    pub stack_segment_index: u32,
    pub reserved2: u32,
}

mod state;
pub use state::ProcessState;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ProcessMapContext>() == 88);
    assert!(offset_of!(ProcessMapContext, stack_segment_index) == 80);
    assert!(size_of::<ProcessState>() == 104);
    assert!(offset_of!(ProcessState, kernel_root_physical) == 88);
    assert!(offset_of!(ProcessState, kernel_build_context) == 96);
};

impl ProcessMapContext {
    fn valid(&self) -> bool {
        let record = |p: u64| p != 0 && p & 7 == 0;
        self.flags & VALID != 0
            && self.flags & !(VALID | KEEP_ROOT) == 0
            && self.reserved == 0
            && self.reserved2 == 0
            && record(self.allocator_info)
            && record(self.root_set)
            && record(self.active_paging_info)
            && record(self.page_access_info)
            && record(self.page_access_ranges)
            && self.direct_map_context != 0
            && self.direct_alias_context != 0
            && self.mmio_registry != 0
            && self.cache_policy != 0
    }
}

/// A bounded pair of published plans. The index is always a u32 from the
/// header, independent of the sort order of the resulting lifecycle ledger.
struct Image<'a> {
    pages: &'a [PageSegment],
    backing: &'a [BackingSegment],
    stack: usize,
}

impl<'a> Image<'a> {
    fn new(pages: &'a PagePlan, backing: &'a BackingPlan, stack: u32) -> Result<Self, u32> {
        let count = pages.segment_count;
        if pages.flags != PAGE_PLAN_FLAG_VALID || backing.flags != BACKING_PLAN_FLAG_VALID
            || count != backing.segment_count || count as usize > MAX_LOAD_SEGMENTS || stack >= count
            || pages.reserved != 0 || pages.reserved2 != 0
            || backing.reserved != 0 || backing.reserved2 != 0
            || pages.image_size != backing.image_size || pages.entry_point != backing.entry_point
            || !(1..=MAX_USER_PAGES).contains(&pages.total_page_count)
            || pages.total_page_count != backing.total_page_count
        {
            return Err(PLAN);
        }
        let pages_slice = pages.segments.get(..count as usize).ok_or(PLAN)?;
        let total = pages_slice.iter().try_fold(0u64, |n, p| n.checked_add(p.page_count));
        if total != Some(pages.total_page_count) {
            return Err(PLAN);
        }
        Ok(Self {
            pages: pages_slice,
            backing: backing.segments.get(..count as usize).ok_or(PLAN)?,
            stack: stack as usize,
        })
    }

    fn pairs(&self) -> impl DoubleEndedIterator<Item = (&'a PageSegment, &'a BackingSegment)> + ExactSizeIterator {
        self.pages.iter().zip(self.backing)
    }

    fn stack_bounds(&self) -> Result<(u64, u64), u32> {
        let segment = self.pages.get(self.stack).ok_or(PLAN)?;
        let base = segment.virtual_page_base;
        if segment.map_flags != PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX
            || segment.page_count == 0 || base < USER_MIN_ADDRESS + PAGE_SIZE
        {
            return Err(PLAN);
        }
        let bytes = segment.page_count.checked_mul(PAGE_SIZE).ok_or(PLAN)?;
        let top = base.checked_add(bytes).filter(|&t| t <= USER_ADDRESS_LIMIT && t & 15 == 0).ok_or(PLAN)?;
        Ok((base, top))
    }

    /// Re-read every translation after the last commit. A valid leaf alone
    /// cannot prove that all parent entries grant exactly the intended access.
    fn verify(
        &self,
        space: &PagingSpaceInfo,
        rows: &[PagingSpaceMapping],
        mut walk: impl FnMut(u64) -> Result<PagingResult, u32>,
    ) -> Result<(u64, u64), u32> {
        if space.mapping_count as usize != self.pages.len()
            || space.generation != u64::from(space.mapping_count) + 1
        {
            return Err(LEDGER);
        }
        let live = rows.get(..self.pages.len()).ok_or(LEDGER)?;
        for (page, back) in self.pairs() {
            let request = request(page, back).map_err(|_| PLAN)?;
            let row = live.iter().find(|row| row.virtual_base == request.virtual_base).ok_or(LEDGER)?;
            if row.physical_base != request.physical_base || row.page_count != request.page_count
                || row.owner_id != USER_IMAGE || row.map_flags != request.map_flags || row.flags != MAP_FLAG_VALID
            {
                return Err(LEDGER);
            }
            for (va, pa) in addresses(&request) {
                let result = walk(va).map_err(|_| WALK)?;
                if !leaf_matches(&result, pa, request.map_flags) {
                    return Err(WALK);
                }
            }
        }
        let bounds = self.stack_bounds()?;
        if walk(bounds.0 - PAGE_SIZE) != Err(ERROR_NOT_PRESENT) {
            return Err(WALK);
        }
        Ok(bounds)
    }

    /// Reclaim child tables in the reverse order of their allocation journal.
    fn unmap(&self, mut remove: impl FnMut(u64) -> Result<(), u32>) -> Result<(), u32> {
        for segment in self.pages.iter().rev() {
            for index in (0..segment.page_count).rev() {
                let offset = index.checked_mul(PAGE_SIZE).ok_or(UNMAP)?;
                remove(segment.virtual_page_base.checked_add(offset).ok_or(UNMAP)?)?;
            }
        }
        Ok(())
    }

    /// Rewalk the retired root before finalization and the active root after
    /// it. Only a specific non-present walk result proves absence.
    fn check_absent(
        &self,
        mut walk: impl FnMut(u64) -> Result<PagingResult, u32>,
        mut owned: impl FnMut(u64) -> bool,
        error: u32,
    ) -> Result<(), u32> {
        for (page, back) in self.pairs() {
            let request = request(page, back).map_err(|_| error)?;
            for (va, pa) in addresses(&request) {
                if walk(va) != Err(ERROR_NOT_PRESENT) {
                    return Err(error);
                }
                if !owned(pa) {
                    return Err(OWNER);
                }
            }
        }
        Ok(())
    }
}

/// Return the failing diagnostic stage on malformed input. ELF and paging
/// use opposite bit positions for write and user.
fn request(page: &PageSegment, back: &BackingSegment) -> Result<MapRequest, u32> {
    if back.page_count == 0 || back.page_count != page.page_count || page.page_count > MAX_USER_PAGES {
        return Err(5);
    }
    if page.virtual_page_base != back.virtual_page_base {
        return Err(0x51);
    }
    if back.physical_base == 0 || back.physical_base & PAGE_MASK != 0 {
        return Err(0x52);
    }
    if back.flags != BACKING_SEGMENT_FLAG_VALID || back.reserved != 0 {
        return Err(0x53);
    }
    let flags = page.map_flags;
    if flags & PAGE_MAP_USER == 0 || flags & !(PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX) != 0 {
        return Err(0x54);
    }
    let map_flags = match flags & (PAGE_MAP_WRITE | PAGE_MAP_NX) {
        0 => PAGING_MAP_FLAG_USER,
        PAGE_MAP_NX => PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_NX,
        PAGE_MAP_WRITE => return Err(0x55), // No writable executable page.
        _ => USER_RW_NX,
    };
    let last = (page.page_count - 1) * PAGE_SIZE;
    if page.virtual_page_base.checked_add(last).is_none() || back.physical_base.checked_add(last).is_none() {
        return Err(0x57);
    }
    Ok(MapRequest {
        virtual_base: page.virtual_page_base,
        physical_base: back.physical_base,
        page_count: page.page_count,
        owner_id: USER_IMAGE,
        map_flags,
    })
}

/// Both last-page addresses and the page count were bounded by `request`.
fn addresses(r: &MapRequest) -> impl Iterator<Item = (u64, u64)> + '_ {
    (0..r.page_count).map(|i| (r.virtual_base + i * PAGE_SIZE, r.physical_base + i * PAGE_SIZE))
}

fn leaf_matches(result: &PagingResult, expected_pa: u64, flags: u32) -> bool {
    const PTE_PRESENT: u64 = 1;
    const PTE_WRITE: u64 = 2;
    const PTE_USER: u64 = 4;
    const PTE_NX: u64 = 1 << 63;
    let mut leaf = PTE_PRESENT | PTE_USER;
    let mut effective = PAGING_RESULT_PRESENT | PAGING_RESULT_USER;
    if flags & PAGING_MAP_FLAG_WRITE != 0 {
        leaf |= PTE_WRITE;
        effective |= PAGING_RESULT_WRITABLE;
    }
    if flags & PAGING_MAP_FLAG_NX != 0 {
        leaf |= PTE_NX;
        effective |= PAGING_RESULT_NO_EXECUTE;
    }
    result.physical_address == expected_pa && result.page_size == PAGE_SIZE
        && result.leaf_entry & (PTE_PRESENT | PTE_WRITE | PTE_USER | PTE_NX) == leaf
        && result.effective_flags & (PAGING_RESULT_PRESENT | PAGING_RESULT_USER
            | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE) == effective
}

fn active_unchanged(active: &PagingInfo, cr3: u64) -> bool {
    let bits = active.physical_address_bits;
    (32..=52).contains(&bits) && cr3 & ((1u64 << bits) - 1) & !PAGE_MASK == active.root_physical
}

fn retained(
    root: u64, active: u64, target: u64, root_generation: u64,
    descriptor: &PagingRootDescriptor, paging: &PagingInfo, space: &PagingSpaceInfo,
    context: &PagingSpaceContext,
) -> bool {
    descriptor.flags == INACTIVE && descriptor.paging_info == target
        && paging.root_physical == root && space.root_physical == root
        && space.flags == PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
        && space.pcid == 0 && space.mapping_count != 0 && space.generation != 0
        && context.target_paging_info == target && context.active_paging_info == active
        && root_generation != 0
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KernelMapBuildInfo {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    direct_error: u32,
    boot_error: u32,
    sealed_generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KernelMapBootInstallInfo {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    expected_pages: u64,
    committed_pages: u64,
    committed_bytes: u64,
    estimated_table_pages: u64,
    failed_physical: u64,
    current_range: u32,
    plan_error: u32,
    allocator_generation: u64,
}

const KERNEL_MAP_BUILD_READY_FLAGS: u32 =
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 6);
const KERNEL_MAP_BOOT_INSTALL_READY_FLAGS: u32 = (1 << 0) | (1 << 3);

const _: () = {
    assert!(core::mem::size_of::<KernelMapBuildInfo>() == 32);
    assert!(core::mem::size_of::<KernelMapBootInstallInfo>() == 72);
};

fn kernel_mapping_installations_complete(
    root_physical: u64,
    previous_mapping_count: u32,
    previous_generation: u64,
    build: &KernelMapBuildInfo,
    direct: &DirectMapInstallInfo,
    boot: &KernelMapBootInstallInfo,
    space: &PagingSpaceInfo,
) -> bool {
    build.flags == KERNEL_MAP_BUILD_READY_FLAGS
        && build.last_error == 0
        && build.root_physical == root_physical
        && direct.flags == (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        && direct.last_error == 0
        && direct.reserved == 0
        && direct.root_physical == root_physical
        && direct.expected_4k_leaves == direct.committed_4k_leaves
        && direct.expected_2m_leaves == direct.committed_2m_leaves
        && boot.flags == KERNEL_MAP_BOOT_INSTALL_READY_FLAGS
        && boot.last_error == 0
        && boot.plan_error == 0
        && boot.root_physical == root_physical
        && boot.expected_pages == boot.committed_pages
        && boot.committed_bytes != 0
        && space.flags == (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
        && space.pcid == 0
        && space.root_physical == root_physical
        && space.mapping_count > previous_mapping_count
        && space.generation > previous_generation
}

fn publication_flags(state: &ProcessState) -> Result<u32, u32> {
    if state.initial_rsp == 0 || !(state.stack_base..state.stack_top).contains(&state.initial_rsp) {
        return Err(ACCESS);
    }
    if state.kernel_root_physical == 0 || state.kernel_build_context == 0 {
        return Err(FINALIZE);
    }
    Ok(RETAINED_FLAGS)
}
