//! Mapping publication policy gate.
//!
//! Replaces kernel/mm/paging_map_policy.asm. Runs with the global
//! page-table mutation lock held and IF=0. Every new mapping consults the
//! MMIO registry: a claimed resource needs its matching live handle and is
//! mapped supervisor/NX with PAT index 3 after a fresh PAT[3]=UC proof;
//! ordinary memory is WB-only after a fresh effective-WB proof and may not
//! overlap any claimed resource. The only other mapping is the inherited GOP
//! framebuffer validated by boot_map, with PAT index 1 after a PAT[1]=WC proof. No page-table store,
//! CR/MSR write, TLB invalidation or MMIO access happens here.

use super::records::*;
use crate::cache_policy::CachePolicyInfo;
use crate::memory_ownership::Extent;
use crate::paging_flags::*;
use core::mem::size_of;

/// Owner ID ("FRBF") of the inherited firmware framebuffer mapping.
pub const BOOT_MAP_OWNER_FRAMEBUFFER: u32 = 0x4652_4246;
const FRAMEBUFFER_FLAGS: u32 =
    PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT;

/// How the processor caches a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caching {
    WriteBack,
    WriteCombining,
    Uncached,
}

/// The kernel state consulted by the mapping gate.
pub trait PolicyPlatform {
    /// Address of `paging_global_mutation_lock`.
    fn global_lock_address(&self) -> u64;
    /// Address of `boot_map_target_validate`.
    fn boot_map_validator_address(&self) -> u64;
    fn global_lock_is_owned(&mut self) -> bool;
    fn smp_mutations_allowed(&mut self) -> bool;
    /// The registered root descriptors, if the root set validates.
    fn root_descriptors(&mut self) -> Option<&[PagingRootDescriptor]>;
    /// `mmio_registry_authorize_mapping` status (0 = authorized).
    fn authorize(&mut self, registry: u64, handle: u64, physical: u64, length: u64, flags: u32, cache: u64) -> u32;
    /// `cache_policy_range_is_uc` / `_is_wc` / `_is_wb` status (0 = proven).
    fn range_is(&mut self, caching: Caching, cache: u64, physical: u64, length: u64) -> u32;
}

fn record_extent<T>(address: u64) -> Option<Extent> {
    let address = usize::try_from(address).ok()?;
    if address == 0 || address % 8 != 0 {
        return None;
    }
    Extent::new(address, size_of::<T>())
}

fn sized_extent(address: u64, bytes: usize) -> Option<Extent> {
    let address = usize::try_from(address).ok()?;
    if address == 0 || address % 8 != 0 {
        return None;
    }
    Extent::new(address, bytes)
}

/// Whether the edit target may receive new mappings: an unregistered root
/// is allowed (construction before sealing), a registered root only while
/// it is not RETIRING.
///
/// # Safety
/// A non-null, aligned `edit` and the PAGING_INFO it names must be readable.
unsafe fn target_not_retiring(platform: &mut impl PolicyPlatform, edit: u64) -> bool {
    if record_extent::<PagingEditContext>(edit).is_none() {
        return false;
    }
    // SAFETY: non-null, aligned; the caller guarantees it is readable.
    let edit = unsafe { &*(edit as usize as *const PagingEditContext) };
    if record_extent::<PagingInfo>(edit.paging_info).is_none() {
        return false;
    }
    // SAFETY: as above.
    let target_root = unsafe { (*(edit.paging_info as usize as *const PagingInfo)).root_physical };
    let Some(roots) = platform.root_descriptors() else { return false };
    for root in roots {
        let Some(info) = (root.paging_info != 0).then_some(root.paging_info) else { return false };
        // SAFETY: registered roots name readable PAGING_INFO records.
        if unsafe { (*(info as usize as *const PagingInfo)).root_physical } == target_root {
            return root.flags & PAGING_ROOT_FLAG_RETIRING == 0;
        }
    }
    true
}

/// The policy decision for publishing `plan` under `context`: 0, or
/// PAGING_ERROR_COMMIT_CONTEXT for malformed or aliasing inputs, or
/// PAGING_ERROR_COMMIT_POLICY for a mapping the policy refuses.
///
/// # Safety
/// Every non-null, 8-byte-aligned, non-wrapping record named by `context`
/// must be readable, as in the NASM ABI.
pub unsafe fn validate(platform: &mut impl PolicyPlatform, context: u64, plan: u64) -> u32 {
    const CONTEXT: u32 = PAGING_ERROR_COMMIT_CONTEXT;
    const POLICY: u32 = PAGING_ERROR_COMMIT_POLICY;
    let (Some(context_extent), Some(plan_extent)) =
        (record_extent::<PagingCommitContext>(context), record_extent::<PagingEditPlan>(plan))
    else {
        return CONTEXT;
    };
    // SAFETY: both records are non-null, aligned, non-wrapping and readable.
    let (ctx, plan) = unsafe {
        (&*(context as usize as *const PagingCommitContext), &*(plan as usize as *const PagingEditPlan))
    };
    if ctx.flags != PAGING_COMMIT_CONTEXT_VALID || ctx.reserved != 0 || ctx.reserved2 != 0 {
        return CONTEXT;
    }
    if ctx.serialization_lock != platform.global_lock_address() || !platform.global_lock_is_owned() {
        return CONTEXT;
    }
    if !platform.smp_mutations_allowed() {
        return POLICY;
    }
    if !context_extent.disjoint(plan_extent) {
        return CONTEXT;
    }
    let Some(registry) = sized_extent(ctx.mmio_registry, MMIO_REGISTRY_INFO_SIZE) else { return CONTEXT };
    if !registry.disjoint(context_extent) || !registry.disjoint(plan_extent) {
        return CONTEXT;
    }
    let edit = ctx.edit_context;
    if edit == 0 || edit % 8 != 0 {
        return CONTEXT;
    }
    // SAFETY: forwarded caller contract.
    if !unsafe { target_not_retiring(platform, edit) } {
        return POLICY;
    }

    // Which cache proof the mapping needs, after its records are checked.
    let cache = ctx.cache_policy;
    let caching = if ctx.mmio_handle != 0 {
        // A claimed MMIO mapping: a stable handle and a live UC snapshot.
        let Some(handle) = sized_extent(ctx.mmio_handle, MMIO_REGISTRY_HANDLE_SIZE) else { return CONTEXT };
        let Some(cache_extent) = record_extent::<CachePolicyInfo>(cache) else { return CONTEXT };
        if !handle.disjoint(context_extent) || !handle.disjoint(plan_extent) {
            return CONTEXT;
        }
        let others = [context_extent, plan_extent, registry, handle];
        if others.iter().any(|&other| !cache_extent.disjoint(other)) {
            return CONTEXT;
        }
        Caching::Uncached
    } else {
        let cache_bits = plan.map_flags & PAGING_MAP_FLAG_CACHE_MASK;
        if cache_bits != 0 {
            // Only the inherited GOP framebuffer, tied to boot_map's target
            // validator and owner, may be WC, and nothing may be UC without a registry handle.
            if plan.map_flags != FRAMEBUFFER_FLAGS
                || plan.owner_id != BOOT_MAP_OWNER_FRAMEBUFFER
            {
                return POLICY;
            }
            // SAFETY: `edit` is non-null and aligned (checked above).
            let edit = unsafe { &*(edit as usize as *const PagingEditContext) };
            if edit.target_validator != platform.boot_map_validator_address()
                || edit.target_owner_id != BOOT_MAP_OWNER_FRAMEBUFFER
                || edit.target_cookie == 0
            {
                return POLICY;
            }
        }
        let Some(cache_extent) = record_extent::<CachePolicyInfo>(cache) else { return CONTEXT };
        if [context_extent, plan_extent, registry].iter().any(|&other| !cache_extent.disjoint(other)) {
            return CONTEXT;
        }
        if cache_bits != 0 { Caching::WriteCombining } else { Caching::WriteBack }
    };

    // The complete 4-KiB or 2-MiB leaf interval.
    let physical = plan.physical_address;
    if physical & 0xFFF != 0 {
        return POLICY;
    }
    let length: u64 = if plan.map_flags & PAGING_MAP_FLAG_LARGE_2M != 0 {
        if physical & 0x1F_FFFF != 0 {
            return POLICY;
        }
        0x20_0000
    } else {
        0x1000
    };
    let Some(end) = physical.checked_add(length) else { return POLICY };

    // The whole interval must fit MAXPHYADDR, not only its base.
    if record_extent::<PagingInfo>(ctx.active_paging_info).is_none() {
        return CONTEXT;
    }
    // SAFETY: non-null, aligned, non-wrapping and readable per the caller.
    let active = unsafe { &*(ctx.active_paging_info as usize as *const PagingInfo) };
    // SAFETY: `cache` was checked above.
    let cache_bits = unsafe { (*(cache as usize as *const CachePolicyInfo)).physical_address_bits };
    let width = active.physical_address_bits;
    if active.flags & PAGING_FLAG_VALID == 0 || active.reserved != 0 || width != cache_bits {
        return CONTEXT;
    }
    if !(32..=52).contains(&width) {
        return CONTEXT;
    }
    if end > 1u64 << width {
        return POLICY;
    }

    if platform.authorize(ctx.mmio_registry, ctx.mmio_handle, physical, length, plan.map_flags, cache) != 0 {
        return POLICY;
    }
    if platform.range_is(caching, cache, physical, length) != 0 {
        return POLICY;
    }
    0
}

#[cfg(not(test))]
mod kernel {
    use super::*;

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
        static paging_root_set_info_record: PagingRootSetInfo;
        fn boot_map_target_validate(page: u64, owner: u32, flags: u32, row: u64) -> u32;
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_mutations_allowed() -> u32;
        fn paging_root_set_validate_locked(info: *const PagingRootSetInfo) -> u32;
    }

    struct Kernel;

    fn root_set_address() -> *const PagingRootSetInfo {
        let address: *const PagingRootSetInfo;
        // SAFETY: computes a RIP-relative address; no memory access.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_root_set_info_record,
                options(nomem, nostack, preserves_flags));
        }
        address
    }

    impl PolicyPlatform for Kernel {
        fn global_lock_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_global_mutation_lock,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn boot_map_validator_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym boot_map_target_validate,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn global_lock_is_owned(&mut self) -> bool {
            // SAFETY: reads the lock owner; no side effects.
            unsafe { paging_global_lock_is_owned() != 0 }
        }

        fn smp_mutations_allowed(&mut self) -> bool {
            // SAFETY: reads SMP shootdown state; no side effects.
            unsafe { paging_smp_mutations_allowed() != 0 }
        }

        fn root_descriptors(&mut self) -> Option<&[PagingRootDescriptor]> {
            let info = root_set_address();
            // SAFETY: validates the kernel's root-set record under the lock.
            if unsafe { paging_root_set_validate_locked(info) } == 0 {
                return None;
            }
            // SAFETY: a validated root set names `count` readable descriptors.
            unsafe {
                let info = &*info;
                let roots = usize::try_from(info.roots_pointer).ok()? as *const PagingRootDescriptor;
                Some(core::slice::from_raw_parts(roots, info.count as usize))
            }
        }

        fn authorize(&mut self, registry: u64, handle: u64, physical: u64, length: u64, flags: u32, cache: u64) -> u32 {
            // SAFETY: a read-only registry query under the global lock.
            unsafe { crate::mm::mmio_registry::mmio_registry_authorize_mapping(registry, handle, physical, length, flags, cache) }
        }

        fn range_is(&mut self, caching: Caching, cache: u64, physical: u64, length: u64) -> u32 {
            // SAFETY: read-only proofs over the captured policy and live PAT.
            unsafe {
                match caching {
                    Caching::Uncached => {
                        crate::cache_policy::cache_policy_range_is_uc(cache as *const _, physical, length)
                    }
                    Caching::WriteCombining => {
                        crate::cache_policy::cache_policy_range_is_wc(cache as *const _, physical, length)
                    }
                    Caching::WriteBack => {
                        crate::cache_policy::cache_policy_range_is_wb(cache as *const _, physical, length)
                    }
                }
            }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_COMMIT_CONTEXT*`,
    /// RSI = `PAGING_EDIT_PLAN*`; returns EAX = 0 or a PAGING_ERROR_COMMIT_*
    /// code.
    ///
    /// # Safety
    /// Called with the global page-table mutation lock held and IF=0; the
    /// records the context names must be readable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_mapping_policy_validate(context: u64, plan: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { validate(&mut Kernel, context, plan) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: u64 = 0x1000;
    const VALIDATOR: u64 = 0x2000;

    struct Fake {
        owned: bool,
        smp: bool,
        roots: Option<Vec<PagingRootDescriptor>>,
        authorize: u32,
        proof: u32,
        calls: Vec<String>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self { owned: true, smp: true, roots: Some(Vec::new()), authorize: 0, proof: 0, calls: Vec::new() }
        }
    }

    impl PolicyPlatform for Fake {
        fn global_lock_address(&self) -> u64 { LOCK }
        fn boot_map_validator_address(&self) -> u64 { VALIDATOR }
        fn global_lock_is_owned(&mut self) -> bool { self.owned }
        fn smp_mutations_allowed(&mut self) -> bool { self.smp }
        fn root_descriptors(&mut self) -> Option<&[PagingRootDescriptor]> { self.roots.as_deref() }
        fn authorize(&mut self, _: u64, handle: u64, physical: u64, length: u64, flags: u32, _: u64) -> u32 {
            self.calls.push(format!("authorize {handle:#x} {physical:#x} {length:#x} {flags:#x}"));
            self.authorize
        }
        fn range_is(&mut self, caching: Caching, _: u64, physical: u64, length: u64) -> u32 {
            self.calls.push(format!("{} {physical:#x} {length:#x}", match caching {
                Caching::Uncached => "uc",
                Caching::WriteCombining => "wc",
                Caching::WriteBack => "wb",
            }));
            self.proof
        }
    }

    /// Separately boxed records, as the kernel keeps them.
    struct World {
        context: Box<PagingCommitContext>,
        plan: Box<PagingEditPlan>,
        edit: Box<PagingEditContext>,
        target: Box<PagingInfo>,
        active: Box<PagingInfo>,
        cache: Box<CachePolicyInfo>,
        registry: Box<[u64; 5]>,
        handle: Box<[u64; 3]>,
    }

    fn addr<T>(r: &T) -> u64 {
        r as *const T as u64
    }

    impl World {
        fn new() -> Self {
            let mut w = Self {
                context: Box::default(),
                plan: Box::new(PagingEditPlan { physical_address: 0x10_0000, map_flags: PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX, ..Default::default() }),
                edit: Box::default(),
                target: Box::new(PagingInfo { root_physical: 0x5000, ..Default::default() }),
                active: Box::new(PagingInfo { flags: PAGING_FLAG_VALID, physical_address_bits: 39, ..Default::default() }),
                cache: Box::new(CachePolicyInfo { physical_address_bits: 39, ..Default::default() }),
                registry: Box::new([0; 5]),
                handle: Box::new([0; 3]),
            };
            w.edit.paging_info = addr(&*w.target);
            *w.context = PagingCommitContext {
                edit_context: addr(&*w.edit),
                active_paging_info: addr(&*w.active),
                serialization_lock: LOCK,
                flags: PAGING_COMMIT_CONTEXT_VALID,
                mmio_registry: addr(&*w.registry),
                cache_policy: addr(&*w.cache),
                ..Default::default()
            };
            w
        }

        fn run(&self, fake: &mut Fake) -> u32 {
            // SAFETY: every record is a live box.
            unsafe { validate(fake, addr(&*self.context), addr(&*self.plan)) }
        }
    }

    const CONTEXT: u32 = PAGING_ERROR_COMMIT_CONTEXT;
    const POLICY: u32 = PAGING_ERROR_COMMIT_POLICY;

    #[test]
    fn ordinary_wb_mapping_is_authorized_and_proven_wb() {
        let w = World::new();
        let mut fake = Fake::default();
        assert_eq!(w.run(&mut fake), 0);
        assert_eq!(fake.calls, vec!["authorize 0x0 0x100000 0x1000 0x5".to_string(), "wb 0x100000 0x1000".into()]);
    }

    #[test]
    fn claimed_mmio_requires_handle_and_uc_proof() {
        let mut w = World::new();
        w.context.mmio_handle = addr(&*w.handle);
        w.plan.map_flags = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_CACHE_MASK;
        let mut fake = Fake::default();
        assert_eq!(w.run(&mut fake), 0);
        assert_eq!(fake.calls[1], "uc 0x100000 0x1000");
        // The cache record may not alias the handle.
        w.context.cache_policy = addr(&*w.handle);
        assert_eq!(w.run(&mut Fake::default()), CONTEXT);
    }

    #[test]
    fn framebuffer_is_the_only_write_combining_mapping() {
        let mut w = World::new();
        w.plan.map_flags = FRAMEBUFFER_FLAGS;
        w.plan.owner_id = BOOT_MAP_OWNER_FRAMEBUFFER;
        w.edit.target_validator = VALIDATOR;
        w.edit.target_owner_id = BOOT_MAP_OWNER_FRAMEBUFFER;
        w.edit.target_cookie = 1;
        let mut fake = Fake::default();
        assert_eq!(w.run(&mut fake), 0);
        assert_eq!(fake.calls[1], "wc 0x100000 0x1000");
        let mutations: [fn(&mut World); 7] = [
            |w: &mut World| w.plan.map_flags |= PAGING_MAP_FLAG_PCD,
            |w: &mut World| w.plan.map_flags = PAGING_MAP_FLAG_PWT,
            |w: &mut World| w.plan.map_flags |= PAGING_MAP_FLAG_USER,
            |w: &mut World| w.plan.owner_id = 0,
            |w: &mut World| w.edit.target_validator = 0,
            |w: &mut World| w.edit.target_owner_id = 0,
            |w: &mut World| w.edit.target_cookie = 0,
        ];
        for mutate in mutations {
            let mut bad = World::new();
            bad.plan.map_flags = FRAMEBUFFER_FLAGS;
            bad.plan.owner_id = BOOT_MAP_OWNER_FRAMEBUFFER;
            bad.edit.target_validator = VALIDATOR;
            bad.edit.target_owner_id = BOOT_MAP_OWNER_FRAMEBUFFER;
            bad.edit.target_cookie = 1;
            mutate(&mut bad);
            assert_eq!(bad.run(&mut Fake::default()), POLICY);
        }
    }

    #[test]
    fn context_errors() {
        type Mutation = fn(&mut World);
        let mutations: [Mutation; 10] = [
            |w| w.context.flags = 0,
            |w| w.context.reserved = 1,
            |w| w.context.reserved2 = 1,
            |w| w.context.serialization_lock = 0,
            |w| w.context.mmio_registry = 0,
            |w| w.context.edit_context = 0,
            |w| w.context.cache_policy = 0,
            |w| w.context.active_paging_info = 0,
            |w| w.active.reserved = 1,
            |w| w.cache.physical_address_bits = 40,
        ];
        for mutate in mutations {
            let mut w = World::new();
            mutate(&mut w);
            assert_eq!(w.run(&mut Fake::default()), CONTEXT);
        }
        let w = World::new();
        assert_eq!(w.run(&mut Fake { owned: false, ..Fake::default() }), CONTEXT);
        let mut w = World::new();
        w.context.mmio_registry = addr(&*w.plan);
        assert_eq!(w.run(&mut Fake::default()), CONTEXT, "registry aliases the plan");
        // SAFETY: null and misaligned records are rejected unread.
        unsafe {
            assert_eq!(validate(&mut Fake::default(), 0, 8), CONTEXT);
            assert_eq!(validate(&mut Fake::default(), addr(&*w.context), addr(&*w.plan) + 4), CONTEXT);
        }
    }

    #[test]
    fn policy_errors() {
        let w = World::new();
        assert_eq!(w.run(&mut Fake { smp: false, ..Fake::default() }), POLICY);
        assert_eq!(w.run(&mut Fake { authorize: 3, ..Fake::default() }), POLICY);
        assert_eq!(w.run(&mut Fake { proof: 1, ..Fake::default() }), POLICY);
        assert_eq!(w.run(&mut Fake { roots: None, ..Fake::default() }), POLICY);
        let mut w = World::new();
        w.plan.physical_address |= 0x800;
        assert_eq!(w.run(&mut Fake::default()), POLICY);
        let mut w = World::new();
        w.plan.map_flags |= PAGING_MAP_FLAG_LARGE_2M;
        w.plan.physical_address = 0x30_1000;
        assert_eq!(w.run(&mut Fake::default()), POLICY);
        let mut w = World::new();
        w.plan.physical_address = (1 << 39) - 0x1000;
        assert_eq!(w.run(&mut Fake::default()), 0, "last page below MAXPHYADDR");
        w.plan.physical_address = 1 << 39;
        assert_eq!(w.run(&mut Fake::default()), POLICY);
        let mut w = World::new();
        w.plan.map_flags = PAGING_MAP_FLAG_PCD;
        assert_eq!(w.run(&mut Fake::default()), POLICY, "unclaimed non-WB cache selector");
    }

    #[test]
    fn retiring_registered_root_refuses_new_mappings() {
        let w = World::new();
        let other = PagingInfo { root_physical: 0x9000, ..Default::default() };
        let roots = |flags| vec![
            PagingRootDescriptor { paging_info: addr(&other), ..Default::default() },
            PagingRootDescriptor { paging_info: addr(&*w.target), flags, ..Default::default() },
        ];
        assert_eq!(w.run(&mut Fake { roots: Some(roots(0)), ..Fake::default() }), 0);
        assert_eq!(w.run(&mut Fake { roots: Some(roots(PAGING_ROOT_FLAG_RETIRING)), ..Fake::default() }), POLICY);
        let null_root = vec![PagingRootDescriptor::default()];
        assert_eq!(w.run(&mut Fake { roots: Some(null_root), ..Fake::default() }), POLICY);
    }
}
