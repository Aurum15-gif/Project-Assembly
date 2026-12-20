//! Bind a READY AP resource allocation to its request and validation context.
//!
//! `ap_trampoline_resources_bind(RDI=AP_TRAMPOLINE_RESOURCE_RECORD*,
//! RSI=AP_TRAMPOLINE_REQUEST*, RDX=AP_TRAMPOLINE_VALIDATE_CONTEXT*) -> EAX=1|0`
//! checks that the record, request, context, SIPI sequence, APIC record and
//! the allocator with its tables are pairwise disjoint and mutually
//! consistent, and that the allocator still assigns the record's stack and
//! CPU-local extents to their AP owners. It then installs the allocation in
//! the validation context and runs the complete root proof. If the proof
//! fails, or the lock, interrupt state or allocator generation changed
//! during it, the context's previous fields are restored. The caller holds
//! the BSP mutation lock with IF=0.

const STATE_READY: u32 = 2;
const RECORD_FLAG_VALID: u32 = 1;
const RECORD_SIZE: u64 = 96;
mod record {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const APIC_ID: u64 = 8;
    pub const LAUNCH_GENERATION: u64 = 16;
    pub const ALLOCATOR_INFO: u64 = 24;
    pub const ALLOCATOR_GENERATION: u64 = 32;
    pub const STACK_BASE: u64 = 40;
    pub const STACK_PAGE_COUNT: u64 = 48;
    pub const CPU_LOCAL_BASE: u64 = 56;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_BYTES: u64 = 72;
    pub const CPU_LOCAL_BYTES: u64 = 80;
    pub const RESERVED: u64 = 92;
}

const REQUEST_SIZE: u64 = 128;
mod request {
    pub const APIC_INFO: u64 = 16;
    pub const SEQUENCE: u64 = 24;
    pub const STACK_TOP: u64 = 40;
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const COOKIE: u64 = 96;
}

const CONTEXT_SIZE: u64 = 128;
const CONTEXT_VALID: u32 = 1;
mod context {
    pub const FLAGS: u64 = 56;
    pub const RESERVED: u64 = 60;
    pub const ALLOCATOR_INFO: u64 = 64;
    pub const EXPECTED_ALLOCATOR_GENERATION: u64 = 72;
    pub const STACK_SIZE: u64 = 80;
    pub const CPU_LOCAL_SIZE: u64 = 88;
    pub const STACK_PHYSICAL_BASE: u64 = 112;
    pub const CPU_LOCAL_PHYSICAL_BASE: u64 = 120;
}
/// The context fields bind installs, in save/restore order.
const BOUND_FIELDS: [u64; 6] = [
    context::ALLOCATOR_INFO,
    context::EXPECTED_ALLOCATOR_GENERATION,
    context::STACK_SIZE,
    context::CPU_LOCAL_SIZE,
    context::STACK_PHYSICAL_BASE,
    context::CPU_LOCAL_PHYSICAL_BASE,
];

const SEQUENCE_SIZE: u64 = 24;
const SEQUENCE_MODE: u64 = 0;
const SEQUENCE_DESTINATION_ID: u64 = 4;

const APIC_INFO_SIZE: u64 = 48;
const APIC_FLAGS: u64 = 0;
const APIC_MODE: u64 = 4;
const APIC_BSP_APIC_ID: u64 = 16;
const APIC_REQUIRED_FLAGS: u32 = 0x7; // VALID | ENABLED | BSP
const APIC_FLAG_MASK: u32 = 0x1F;
const APIC_MODE_XAPIC: u32 = 1;
const APIC_MODE_X2APIC: u32 = 2;

const ALLOCATOR_SIZE: u64 = 72;
const ALLOCATOR_FLAG_VALID: u32 = 1;
mod allocator {
    pub const FLAGS: u64 = 0;
    pub const FREE_RANGE_COUNT: u64 = 8;
    pub const FREE_RANGE_CAPACITY: u64 = 12;
    pub const OWNER_COUNT: u64 = 16;
    pub const OWNER_CAPACITY: u64 = 20;
    pub const FREE_RANGES_POINTER: u64 = 48;
    pub const OWNERS_POINTER: u64 = 56;
    pub const GENERATION: u64 = 64;
}
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;
const FREE_RANGE_SIZE: u64 = 16;
const OWNER_RANGE_SIZE: u64 = 24;

const PAGE: u64 = 4096;
const PAGE_SHIFT: u32 = 12;
const MIN_STACK_BYTES: u64 = 4096;
const MAX_STACK_BYTES: u64 = 65536;
const MAX_CPU_LOCAL_BYTES: u64 = 16384;
pub const PAGE_OWNER_AP_STACK: u32 = 6;
pub const PAGE_OWNER_AP_CPU_LOCAL: u32 = 7;

/// Kernel services bind depends on.
pub trait Platform {
    fn interrupts_enabled(&mut self) -> bool;
    fn lock_owned(&mut self) -> bool;
    /// `page_access_owner_contains`: zero when `owner` owns `[start, end)`.
    fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32;
    /// `ap_trampoline_validate_root`.
    fn validate_root(&mut self, request: u64) -> bool;
}

// SAFETY (all helpers): callers pass addresses inside records validated to
// be nonzero, aligned and non-wrapping, or guaranteed by the caller.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

fn ensure(condition: bool) -> Option<()> {
    condition.then_some(())
}

/// `[base, base+size)` for a nonzero, `align`-aligned, non-wrapping record.
fn span(base: u64, align: u64, size: u64) -> Option<(u64, u64)> {
    ensure(base != 0 && base & (align - 1) == 0)?;
    Some((base, base.checked_add(size)?))
}

fn disjoint(a: (u64, u64), others: &[(u64, u64)]) -> Option<()> {
    ensure(others.iter().all(|b| a.0 >= b.1 || b.0 >= a.1))
}

/// Bind the allocation. See the module documentation.
///
/// # Safety
/// Nonzero `rec` and `req` (16-byte aligned) and `ctx` (8-byte aligned) are
/// live records; the pointers they hold that pass the checks are live.
pub unsafe fn bind(rec: u64, req: u64, ctx: u64, platform: &mut impl Platform) -> bool {
    if rec == 0 || req == 0 || ctx == 0 || rec & 15 != 0 || req & 15 != 0 || ctx & 7 != 0 {
        return false;
    }
    // SAFETY: forwarded caller contract.
    unsafe { bind_checked(rec, req, ctx, platform) }.is_some()
}

unsafe fn bind_checked(rec: u64, req: u64, ctx: u64, platform: &mut impl Platform) -> Option<()> {
    // SAFETY: the three caller records are live; every other record is read
    // only after its pointer, alignment and extent are checked.
    unsafe {
        ensure(r32(rec + record::STATE) == STATE_READY)?;
        ensure(r32(rec + record::FLAGS) == RECORD_FLAG_VALID)?;
        ensure(r32(rec + record::RESERVED) == 0)?;
        let launch = r64(rec + record::LAUNCH_GENERATION);
        ensure(launch != 0)?;
        ensure(r64(req + request::COOKIE) == ctx)?;
        let request_span = span(req, 16, REQUEST_SIZE)?;
        let record_span = span(rec, 16, RECORD_SIZE)?;
        let context_span = span(ctx, 8, CONTEXT_SIZE)?;
        disjoint(record_span, &[request_span, context_span])?;
        disjoint(request_span, &[context_span])?;
        ensure(!platform.interrupts_enabled() && platform.lock_owned())?;
        ensure(r32(ctx + context::FLAGS) == CONTEXT_VALID && r32(ctx + context::RESERVED) == 0)?;
        ensure(r64(req + request::LAUNCH_GENERATION) == launch)?;

        let seq = r64(req + request::SEQUENCE);
        let sequence_span = span(seq, 4, SEQUENCE_SIZE)?;
        disjoint(sequence_span, &[record_span, request_span, context_span])?;
        let apic_id = r32(rec + record::APIC_ID);
        ensure(r32(seq + SEQUENCE_DESTINATION_ID) == apic_id)?;

        let apic = r64(req + request::APIC_INFO);
        let apic_span = span(apic, 8, APIC_INFO_SIZE)?;
        disjoint(apic_span, &[record_span, request_span, context_span, sequence_span])?;
        let apic_flags = r32(apic + APIC_FLAGS);
        ensure(apic_flags & APIC_REQUIRED_FLAGS == APIC_REQUIRED_FLAGS && apic_flags & !APIC_FLAG_MASK == 0)?;
        let mode = r32(apic + APIC_MODE);
        ensure(mode == APIC_MODE_XAPIC || mode == APIC_MODE_X2APIC)?;
        ensure(mode == r32(seq + SEQUENCE_MODE))?;
        ensure(r32(apic + APIC_BSP_APIC_ID) != apic_id)?;

        let info = r64(rec + record::ALLOCATOR_INFO);
        let allocator_span = span(info, 8, ALLOCATOR_SIZE)?;
        ensure(r32(info + allocator::FLAGS) == ALLOCATOR_FLAG_VALID)?;
        let free_capacity = r32(info + allocator::FREE_RANGE_CAPACITY);
        let free = r64(info + allocator::FREE_RANGES_POINTER);
        ensure(free != 0 && free & 7 == 0)?;
        ensure(free_capacity != 0 && free_capacity <= MAX_FREE_RANGES)?;
        ensure(free_capacity >= r32(info + allocator::FREE_RANGE_COUNT))?;
        let free_span = span(free, 8, u64::from(free_capacity) * FREE_RANGE_SIZE)?;
        let owners = r64(info + allocator::OWNERS_POINTER);
        ensure(owners != 0 && owners & 7 == 0)?;
        let owner_capacity = r32(info + allocator::OWNER_CAPACITY);
        ensure(owner_capacity != 0 && owner_capacity <= MAX_OWNERS)?;
        ensure(owner_capacity >= r32(info + allocator::OWNER_COUNT))?;
        let owners_span = span(owners, 8, u64::from(owner_capacity) * OWNER_RANGE_SIZE)?;
        let callers = [record_span, request_span, context_span, sequence_span, apic_span];
        disjoint(allocator_span, &callers)?;
        disjoint(free_span, &callers)?;
        disjoint(free_span, &[allocator_span])?;
        disjoint(owners_span, &callers)?;
        disjoint(owners_span, &[allocator_span, free_span])?;

        // The allocator may only have moved forward since the allocation.
        let generation = r64(info + allocator::GENERATION);
        let allocated_at = r64(rec + record::ALLOCATOR_GENERATION);
        ensure(generation != 0 && allocated_at != 0 && generation >= allocated_at)?;

        let stack_bytes = r64(rec + record::STACK_BYTES);
        ensure((MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&stack_bytes) && stack_bytes & (PAGE - 1) == 0)?;
        let stack_pages = stack_bytes >> PAGE_SHIFT;
        ensure(stack_pages == r64(rec + record::STACK_PAGE_COUNT))?;
        let stack_base = r64(rec + record::STACK_BASE);
        owned_extent(platform, info, stack_base, stack_pages, PAGE_OWNER_AP_STACK, generation)?;

        let cpu_bytes = r64(rec + record::CPU_LOCAL_BYTES);
        ensure(cpu_bytes != 0 && cpu_bytes <= MAX_CPU_LOCAL_BYTES)?;
        let cpu_local = r64(req + request::CPU_LOCAL);
        ensure(cpu_local != 0)?;
        let cpu_pages = (cpu_bytes + (cpu_local & (PAGE - 1)) + (PAGE - 1)) >> PAGE_SHIFT;
        ensure(cpu_pages == r64(rec + record::CPU_LOCAL_PAGE_COUNT))?;
        let cpu_base = r64(rec + record::CPU_LOCAL_BASE);
        owned_extent(platform, info, cpu_base, cpu_pages, PAGE_OWNER_AP_CPU_LOCAL, generation)?;

        let stack_top = r64(req + request::STACK_TOP);
        ensure(stack_top & (PAGE - 1) == 0 && stack_top >= stack_bytes)?;

        let saved = BOUND_FIELDS.map(|field| r64(ctx + field));
        let bound = [info, generation, stack_bytes, cpu_bytes, stack_base, cpu_base];
        for (field, value) in BOUND_FIELDS.iter().zip(bound) {
            w64(ctx + field, value);
        }
        let proven = platform.validate_root(req)
            && !platform.interrupts_enabled()
            && platform.lock_owned()
            && r64(info + allocator::GENERATION) == generation;
        if !proven {
            for (field, value) in BOUND_FIELDS.iter().zip(saved) {
                w64(ctx + field, value);
            }
            return None;
        }
    }
    Some(())
}

/// The page-aligned extent must belong to `owner`, with the allocator
/// generation unchanged by the query.
unsafe fn owned_extent(
    platform: &mut impl Platform, info: u64, base: u64, pages: u64, owner: u32, generation: u64,
) -> Option<()> {
    ensure(base != 0 && base & (PAGE - 1) == 0)?;
    let end = base.checked_add(pages << PAGE_SHIFT)?;
    ensure(platform.owner_contains(info, base, end, owner) == 0)?;
    // SAFETY: validated allocator record.
    ensure(unsafe { r64(info + allocator::GENERATION) } == generation)
}

#[cfg(not(test))]
mod kernel {
    use super::{bind, Platform};

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn page_access_owner_contains(allocator: u64, start: u64, end: u64, owner: u32) -> u32;
        fn ap_trampoline_validate_root(request: u64) -> u32;
    }

    struct Kernel;

    impl Platform for Kernel {
        fn interrupts_enabled(&mut self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
            flags & 0x200 != 0
        }
        fn lock_owned(&mut self) -> bool {
            // SAFETY: read-only lock query.
            unsafe { paging_global_lock_is_owned() != 0 }
        }
        fn owner_contains(&mut self, info: u64, start: u64, end: u64, owner: u32) -> u32 {
            // SAFETY: validated allocator record.
            unsafe { page_access_owner_contains(info, start, end, owner) }
        }
        fn validate_root(&mut self, request: u64) -> bool {
            // SAFETY: the request and its bound context are live.
            unsafe { ap_trampoline_validate_root(request) == 1 }
        }
    }

    /// See [`bind`].
    ///
    /// # Safety
    /// See [`bind`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_bind(record: u64, request: u64, context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { bind(record, request, context, &mut Kernel) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[repr(C, align(16))]
    struct World {
        record: [u64; 12],
        _pad: [u64; 4],
        request: [u64; 16],
        context: [u64; 16],
        sequence: [u64; 3],
        apic: [u64; 6],
        allocator: [u64; 9],
        free: [u64; 2],
        owners: [u64; 3 * 2],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn set64(slot: &mut [u64], offset: u64, value: u64) {
        slot[(offset / 8) as usize] = value;
    }
    fn get64(slot: &[u64], offset: u64) -> u64 {
        slot[(offset / 8) as usize]
    }

    const STACK_PHYS: u64 = 0x0300_0000;
    const CPU_PHYS: u64 = 0x0310_0000;

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                record: [0; 12],
                _pad: [0; 4],
                request: [0; 16],
                context: [0; 16],
                sequence: [0; 3],
                apic: [0; 6],
                allocator: [0; 9],
                free: [0; 2],
                owners: [0; 6],
            });
            let context = w.context.as_ptr() as u64;
            let sequence = w.sequence.as_ptr() as u64;
            let apic = w.apic.as_ptr() as u64;
            let allocator = w.allocator.as_ptr() as u64;
            let (free, owners) = (w.free.as_ptr() as u64, w.owners.as_ptr() as u64);

            let r = &mut w.record;
            set32(r, record::STATE, STATE_READY);
            set32(r, record::FLAGS, RECORD_FLAG_VALID);
            set32(r, record::APIC_ID, 2);
            set64(r, record::LAUNCH_GENERATION, 5);
            set64(r, record::ALLOCATOR_INFO, allocator);
            set64(r, record::ALLOCATOR_GENERATION, 42);
            set64(r, record::STACK_BASE, STACK_PHYS);
            set64(r, record::STACK_PAGE_COUNT, 4);
            set64(r, record::CPU_LOCAL_BASE, CPU_PHYS);
            set64(r, record::CPU_LOCAL_PAGE_COUNT, 2);
            set64(r, record::STACK_BYTES, 0x4000);
            set64(r, record::CPU_LOCAL_BYTES, 0x200);

            let q = &mut w.request;
            set64(q, request::APIC_INFO, apic);
            set64(q, request::SEQUENCE, sequence);
            set64(q, request::STACK_TOP, 0xFFFF_9000_0001_0000);
            set64(q, request::CPU_LOCAL, 0xFFFF_9100_0000_0F00);
            set64(q, request::LAUNCH_GENERATION, 5);
            set64(q, request::COOKIE, context);

            set32(&mut w.context, context::FLAGS, CONTEXT_VALID);
            for (index, field) in BOUND_FIELDS.iter().enumerate() {
                set64(&mut w.context, *field, 0xA0 + index as u64);
            }
            set32(&mut w.sequence, SEQUENCE_MODE, APIC_MODE_XAPIC);
            set32(&mut w.sequence, SEQUENCE_DESTINATION_ID, 2);
            set32(&mut w.apic, APIC_FLAGS, 0x17);
            set32(&mut w.apic, APIC_MODE, APIC_MODE_XAPIC);

            let a = &mut w.allocator;
            set32(a, allocator::FLAGS, ALLOCATOR_FLAG_VALID);
            set32(a, allocator::FREE_RANGE_COUNT, 1);
            set32(a, allocator::FREE_RANGE_CAPACITY, 1);
            set32(a, allocator::OWNER_COUNT, 2);
            set32(a, allocator::OWNER_CAPACITY, 2);
            set64(a, allocator::FREE_RANGES_POINTER, free);
            set64(a, allocator::OWNERS_POINTER, owners);
            set64(a, allocator::GENERATION, 43);
            w
        }
        fn run(&self, fake: &mut Fake) -> bool {
            let (rec, req, ctx) =
                (self.record.as_ptr() as u64, self.request.as_ptr() as u64, self.context.as_ptr() as u64);
            // SAFETY: the world holds live records.
            unsafe { bind(rec, req, ctx, fake) }
        }
    }

    struct Fake {
        context: u64,
        interrupts_after_root: bool,
        lose_lock_after_root: bool,
        root_ok: bool,
        foreign: Option<u32>,
        seen_during_root: Vec<u64>,
        owner_queries: Vec<(u64, u64, u32)>,
        rooted: bool,
    }

    impl Fake {
        fn new(world: &World) -> Self {
            Fake {
                context: world.context.as_ptr() as u64,
                interrupts_after_root: false,
                lose_lock_after_root: false,
                root_ok: true,
                foreign: None,
                seen_during_root: Vec::new(),
                owner_queries: Vec::new(),
                rooted: false,
            }
        }
    }

    impl Platform for Fake {
        fn interrupts_enabled(&mut self) -> bool {
            self.rooted && self.interrupts_after_root
        }
        fn lock_owned(&mut self) -> bool {
            !(self.rooted && self.lose_lock_after_root)
        }
        fn owner_contains(&mut self, _: u64, start: u64, end: u64, owner: u32) -> u32 {
            self.owner_queries.push((start, end, owner));
            u32::from(self.foreign == Some(owner))
        }
        fn validate_root(&mut self, _: u64) -> bool {
            self.rooted = true;
            // SAFETY: test context.
            self.seen_during_root = BOUND_FIELDS.iter().map(|f| unsafe { r64(self.context + f) }).collect();
            self.root_ok
        }
    }

    #[test]
    fn binds_allocation_into_context_and_keeps_it_on_success() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        assert!(world.run(&mut fake));
        let allocator = world.allocator.as_ptr() as u64;
        assert_eq!(fake.seen_during_root, [allocator, 43, 0x4000, 0x200, STACK_PHYS, CPU_PHYS]);
        assert_eq!(
            fake.owner_queries,
            [(STACK_PHYS, STACK_PHYS + 0x4000, PAGE_OWNER_AP_STACK), (CPU_PHYS, CPU_PHYS + 0x2000, PAGE_OWNER_AP_CPU_LOCAL)]
        );
        assert_eq!(get64(&world.context, context::STACK_PHYSICAL_BASE), STACK_PHYS);
    }

    #[test]
    fn failed_proof_restores_previous_context() {
        let check_restored = |world: &World| {
            for (index, field) in BOUND_FIELDS.iter().enumerate() {
                assert_eq!(get64(&world.context, *field), 0xA0 + index as u64);
            }
        };
        for setup in [
            (|f: &mut Fake| f.root_ok = false) as fn(&mut Fake),
            |f| f.interrupts_after_root = true,
            |f| f.lose_lock_after_root = true,
        ] {
            let world = World::new();
            let mut fake = Fake::new(&world);
            setup(&mut fake);
            assert!(!world.run(&mut fake));
            assert!(fake.rooted);
            check_restored(&world);
        }
    }

    #[test]
    fn rejects_inconsistent_inputs_before_touching_context() {
        let cases: [fn(&mut World); 14] = [
            |w| set32(&mut w.record, record::STATE, 1),
            |w| set64(&mut w.request, request::COOKIE, 0),
            |w| set64(&mut w.request, request::LAUNCH_GENERATION, 6),
            |w| set32(&mut w.sequence, SEQUENCE_DESTINATION_ID, 3),
            |w| set32(&mut w.apic, APIC_BSP_APIC_ID, 2),
            |w| set32(&mut w.apic, APIC_FLAGS, 0x13),
            |w| set32(&mut w.sequence, SEQUENCE_MODE, APIC_MODE_X2APIC),
            |w| { let r = w.record.as_ptr() as u64; set64(&mut w.request, request::SEQUENCE, r + 8) },
            |w| { let q = w.request.as_ptr() as u64; set64(&mut w.allocator, allocator::OWNERS_POINTER, q) },
            |w| set64(&mut w.allocator, allocator::GENERATION, 41),
            |w| set64(&mut w.record, record::STACK_PAGE_COUNT, 3),
            |w| set64(&mut w.record, record::CPU_LOCAL_PAGE_COUNT, 1),
            |w| set64(&mut w.request, request::STACK_TOP, 0x3000),
            |w| set32(&mut w.allocator, allocator::OWNER_COUNT, 3),
        ];
        for (index, edit) in cases.iter().enumerate() {
            let mut world = World::new();
            edit(&mut world);
            let mut fake = Fake::new(&world);
            assert!(!world.run(&mut fake), "case {index}");
            assert!(!fake.rooted, "case {index}");
            assert_eq!(get64(&world.context, context::ALLOCATOR_INFO), 0xA0, "case {index}");
        }
    }

    #[test]
    fn foreign_owner_or_unlocked_bind_is_rejected() {
        for owner in [PAGE_OWNER_AP_STACK, PAGE_OWNER_AP_CPU_LOCAL] {
            let world = World::new();
            let mut fake = Fake::new(&world);
            fake.foreign = Some(owner);
            assert!(!world.run(&mut fake));
            assert!(!fake.rooted);
        }
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.rooted = true;
        fake.lose_lock_after_root = true;
        assert!(!world.run(&mut fake));
        assert!(fake.owner_queries.is_empty());
    }
}
