//! Transactional physical stack and CPU-local reservation for one AP.
//!
//! `ap_trampoline_resources_allocate(RDI=AP_TRAMPOLINE_RESOURCE_RECORD*,
//! RSI=AP_TRAMPOLINE_REQUEST*) -> EAX=AP_TRAMPOLINE_RESOURCE_STATUS_*`
//! validates an EMPTY resource record, its request and the page allocator's
//! tables (all pairwise disjoint), then claims a first-fit contiguous stack
//! extent and a CPU-local extent from the checked allocator under the owned
//! global mutation lock with interrupts disabled. The record moves EMPTY ->
//! CLAIMING -> READY. If the CPU-local claim fails, the stack claim is rolled
//! back. An allocator generation that moves unexpectedly, or a rollback that
//! the allocator refuses, leaves the record in ROLLBACK_REQUIRED so recovery
//! can account for every page. No physical page is touched.

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_STATE: u32 = 2;
pub const STATUS_LOCK: u32 = 3;
pub const STATUS_CAPACITY: u32 = 4;
pub const STATUS_NO_SPACE: u32 = 5;
pub const STATUS_ROLLBACK: u32 = 6;
pub const STATUS_GENERATION: u32 = 7;
pub const STATUS_ALLOCATOR: u32 = 8;

pub const STATE_EMPTY: u32 = 0;
pub const STATE_CLAIMING: u32 = 1;
pub const STATE_READY: u32 = 2;
pub const STATE_ROLLBACK_REQUIRED: u32 = 3;
const RECORD_FLAG_VALID: u32 = 1;

const RECORD_SIZE: u64 = 96;
mod record {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const LAST_ERROR: u64 = 12;
    pub const LAUNCH_GENERATION: u64 = 16;
    pub const ALLOCATOR_INFO: u64 = 24;
    pub const ALLOCATOR_GENERATION: u64 = 32;
    pub const STACK_BASE: u64 = 40;
    pub const STACK_PAGE_COUNT: u64 = 48;
    pub const CPU_LOCAL_BASE: u64 = 56;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_BYTES: u64 = 72;
    pub const CPU_LOCAL_BYTES: u64 = 80;
    pub const ROLLBACK_ERROR: u64 = 88;
    pub const RESERVED: u64 = 92;
}

const REQUEST_SIZE: u64 = 128;
mod request {
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 104;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}

const ALLOCATOR_SIZE: u64 = 72;
const ALLOCATOR_FLAG_VALID: u32 = 1;
mod allocator {
    pub const FLAGS: u64 = 0;
    pub const LAST_ERROR: u64 = 4;
    pub const FREE_RANGE_COUNT: u64 = 8;
    pub const FREE_RANGE_CAPACITY: u64 = 12;
    pub const OWNER_COUNT: u64 = 16;
    pub const OWNER_CAPACITY: u64 = 20;
    pub const TOTAL_PAGES: u64 = 24;
    pub const FREE_PAGES: u64 = 32;
    pub const OWNED_PAGES: u64 = 40;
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

/// Kernel services the allocator transaction depends on.
pub trait Platform {
    fn interrupts_enabled(&mut self) -> bool;
    /// This CPU owns the global page-table mutation lock.
    fn lock_owned(&mut self) -> bool;
    /// SMP state permits physical reclamation and reuse.
    fn reclamation_allowed(&mut self) -> bool;
    /// `page_allocator_claim`: 1 on success.
    fn claim(&mut self, allocator: u64, base: u64, pages: u64, owner: u32) -> u32;
    /// `page_allocator_release`: 1 on success.
    fn release(&mut self, allocator: u64, base: u64, pages: u64, owner: u32) -> u32;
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
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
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

fn overlaps(a: u64, a_end: u64, b: u64, b_end: u64) -> bool {
    a < b_end && b < a_end
}

fn check(condition: bool, status: u32) -> Result<(), u32> {
    if condition {
        Ok(())
    } else {
        Err(status)
    }
}

/// The first free extent of at least `pages` pages, after revalidating the
/// whole free list (sorted, non-adjacent, aligned, non-wrapping, and summing
/// to `free_pages`, with `free + owned == total`).
pub enum Run {
    Found(u64),
    None,
    Corrupt,
}

/// # Safety
/// `info` is a live, aligned allocator record.
pub unsafe fn find_free_run(info: u64, pages: u64) -> Run {
    // SAFETY: forwarded caller contract; the free list bounds are checked.
    match unsafe { find_checked(info, pages) } {
        Some(0) => Run::None,
        Some(base) => Run::Found(base),
        None => Run::Corrupt,
    }
}

unsafe fn find_checked(info: u64, pages: u64) -> Option<u64> {
    if info == 0 || info & 7 != 0 || pages == 0 {
        return None;
    }
    // SAFETY: see `find_free_run`.
    unsafe {
        (r32(info + allocator::FLAGS) == ALLOCATOR_FLAG_VALID).then_some(())?;
        let count = r32(info + allocator::FREE_RANGE_COUNT);
        let capacity = r32(info + allocator::FREE_RANGE_CAPACITY);
        (count <= capacity && count <= MAX_FREE_RANGES && capacity <= MAX_FREE_RANGES).then_some(())?;
        let ranges = r64(info + allocator::FREE_RANGES_POINTER);
        (ranges != 0 && ranges & 7 == 0).then_some(())?;
        ranges.checked_add(u64::from(capacity) * FREE_RANGE_SIZE)?;
        let accounted = r64(info + allocator::FREE_PAGES).checked_add(r64(info + allocator::OWNED_PAGES))?;
        (accounted == r64(info + allocator::TOTAL_PAGES)).then_some(())?;

        let (mut found, mut total, mut previous_end) = (0u64, 0u64, 0u64);
        for index in 0..count {
            let entry = ranges + u64::from(index) * FREE_RANGE_SIZE;
            let base = r64(entry);
            let count = r64(entry + 8);
            (count != 0 && base != 0 && base & (PAGE - 1) == 0 && count >> 52 == 0).then_some(())?;
            let end = base.checked_add(count << PAGE_SHIFT)?;
            if index != 0 {
                (base > previous_end).then_some(())?;
            }
            previous_end = end;
            total = total.checked_add(count)?;
            if count >= pages && found == 0 {
                found = base;
            }
        }
        (total == r64(info + allocator::FREE_PAGES)).then_some(found)
    }
}

/// Run the allocation transaction. See the module documentation.
///
/// # Safety
/// Nonzero, 16-byte-aligned `rec` and `req` are live records; the allocator
/// and table pointers they hold that pass the checks are live.
pub unsafe fn allocate(rec: u64, req: u64, platform: &mut impl Platform) -> u32 {
    if rec == 0 || req == 0 || rec & 15 != 0 || req & 15 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    let prepared = unsafe { prepare(rec, req, platform) };
    match prepared {
        Err(status) => status,
        // SAFETY: the records were validated by `prepare`.
        Ok(plan) => unsafe { claim_both(rec, plan, platform) },
    }
}

#[derive(Clone, Copy)]
struct Plan {
    allocator: u64,
    stack_pages: u64,
    cpu_pages: u64,
    generation: u64,
}

/// Validation before any state change. Failures from the capacity,
/// generation and lock checks are also recorded in `last_error`.
unsafe fn prepare(rec: u64, req: u64, platform: &mut impl Platform) -> Result<Plan, u32> {
    // SAFETY: the record and request are live; everything else is checked
    // before it is read.
    unsafe {
        let req_end = req.checked_add(REQUEST_SIZE).ok_or(STATUS_INVALID)?;
        let rec_end = rec.checked_add(RECORD_SIZE).ok_or(STATUS_INVALID)?;
        check(!overlaps(rec, rec_end, req, req_end), STATUS_INVALID)?;
        let launch = r64(req + request::LAUNCH_GENERATION);
        check(launch != 0 && launch == r64(rec + record::LAUNCH_GENERATION), STATUS_INVALID)?;
        check(r32(req + request::FLAGS) == 0, STATUS_INVALID)?;
        check(r64(req + request::RESERVED) == 0 && r64(req + request::RESERVED2) == 0, STATUS_INVALID)?;
        let cpu_local = r64(req + request::CPU_LOCAL);
        let bits = r32(req + request::VIRTUAL_ADDRESS_BITS);
        check(canonical(cpu_local, bits), STATUS_INVALID)?;

        check(r32(rec + record::STATE) == STATE_EMPTY, STATUS_STATE)?;
        check(r32(rec + record::FLAGS) == RECORD_FLAG_VALID, STATUS_INVALID)?;
        check(r32(rec + record::LAST_ERROR) == 0, STATUS_INVALID)?;
        check(r32(rec + record::ROLLBACK_ERROR) == 0, STATUS_INVALID)?;
        check(r32(rec + record::RESERVED) == 0, STATUS_INVALID)?;
        check(r64(rec + record::LAUNCH_GENERATION) != 0, STATUS_INVALID)?;
        let leftovers = r64(rec + record::ALLOCATOR_GENERATION)
            | r64(rec + record::STACK_BASE)
            | r64(rec + record::STACK_PAGE_COUNT)
            | r64(rec + record::CPU_LOCAL_BASE)
            | r64(rec + record::CPU_LOCAL_PAGE_COUNT);
        check(leftovers == 0, STATUS_INVALID)?;

        let stack_bytes = r64(rec + record::STACK_BYTES);
        check(
            (MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&stack_bytes) && stack_bytes & (PAGE - 1) == 0,
            STATUS_INVALID,
        )?;
        let stack_pages = stack_bytes >> PAGE_SHIFT;
        let cpu_bytes = r64(rec + record::CPU_LOCAL_BYTES);
        check(cpu_bytes != 0 && cpu_bytes <= MAX_CPU_LOCAL_BYTES, STATUS_INVALID)?;
        let cpu_end = cpu_local.checked_add(cpu_bytes).ok_or(STATUS_INVALID)?;
        check(cpu_end != 0 && canonical(cpu_end - 1, bits), STATUS_INVALID)?;
        check(cpu_local != 0, STATUS_INVALID)?;
        let cpu_pages = (cpu_bytes + (cpu_local & (PAGE - 1)) + (PAGE - 1)) >> PAGE_SHIFT;

        let info = r64(rec + record::ALLOCATOR_INFO);
        check(info != 0 && info & 7 == 0, STATUS_INVALID)?;
        let info_end = info.checked_add(ALLOCATOR_SIZE).ok_or(STATUS_INVALID)?;
        check(r32(info + allocator::FLAGS) == ALLOCATOR_FLAG_VALID, STATUS_INVALID)?;

        let note = |status: u32| {
            // SAFETY: the record is live.
            unsafe { w32(rec + record::LAST_ERROR, status) };
            status
        };

        let free_capacity = r32(info + allocator::FREE_RANGE_CAPACITY);
        if free_capacity == 0 || free_capacity > MAX_FREE_RANGES {
            return Err(note(STATUS_CAPACITY));
        }
        check(r32(info + allocator::FREE_RANGE_COUNT) <= free_capacity, STATUS_INVALID)?;
        let free = r64(info + allocator::FREE_RANGES_POINTER);
        check(free != 0 && free & 7 == 0, STATUS_INVALID)?;
        let free_end = free.checked_add(u64::from(free_capacity) * FREE_RANGE_SIZE).ok_or(STATUS_INVALID)?;

        let owner_capacity = r32(info + allocator::OWNER_CAPACITY);
        if owner_capacity == 0 || owner_capacity > MAX_OWNERS {
            return Err(note(STATUS_CAPACITY));
        }
        let owners_used = r32(info + allocator::OWNER_COUNT);
        check(owners_used <= owner_capacity, STATUS_INVALID)?;
        // The stack and CPU-local claims may each need an owner record.
        if owners_used + 2 > owner_capacity {
            return Err(note(STATUS_CAPACITY));
        }
        let owners = r64(info + allocator::OWNERS_POINTER);
        check(owners != 0 && owners & 7 == 0, STATUS_INVALID)?;
        let owners_end = owners.checked_add(u64::from(owner_capacity) * OWNER_RANGE_SIZE).ok_or(STATUS_INVALID)?;

        let spans = [(rec, rec_end), (info, info_end), (free, free_end), (owners, owners_end), (req, req_end)];
        for (index, &(start, end)) in spans.iter().enumerate() {
            for &(other, other_end) in spans.iter().skip(index + 1) {
                check(!overlaps(start, end, other, other_end), STATUS_INVALID)?;
            }
        }

        let generation = r64(info + allocator::GENERATION);
        check(generation != 0, STATUS_INVALID)?;
        // Room for the two claims and a possible rollback.
        if generation >= u64::MAX - 2 {
            return Err(note(STATUS_GENERATION));
        }
        if platform.interrupts_enabled() || !platform.lock_owned() || !platform.reclamation_allowed() {
            return Err(note(STATUS_LOCK));
        }
        Ok(Plan { allocator: info, stack_pages, cpu_pages, generation })
    }
}

/// Publish a terminal record state after its fields are visible.
unsafe fn publish(rec: u64, state: u32) {
    fence();
    // SAFETY: the record is live.
    unsafe { w32(rec + record::STATE, state) };
}

unsafe fn claim_both(rec: u64, plan: Plan, platform: &mut impl Platform) -> u32 {
    let Plan { allocator: info, stack_pages, cpu_pages, generation } = plan;
    // SAFETY: `prepare` validated the record and the allocator tables.
    unsafe {
        w32(rec + record::STATE, STATE_CLAIMING);
        fence();
        let abandon = |status: u32| {
            // SAFETY: the record is live.
            unsafe {
                w32(rec + record::LAST_ERROR, status);
                publish(rec, STATE_EMPTY);
            }
            status
        };

        let stack = match find_free_run(info, stack_pages) {
            Run::Found(base) => base,
            Run::None => return abandon(STATUS_NO_SPACE),
            Run::Corrupt => return abandon(STATUS_INVALID),
        };
        if platform.claim(info, stack, stack_pages, PAGE_OWNER_AP_STACK) != 1 {
            return abandon(STATUS_ALLOCATOR);
        }
        w64(rec + record::STACK_BASE, stack);
        w64(rec + record::STACK_PAGE_COUNT, stack_pages);
        if r64(info + allocator::GENERATION) != generation + 1 {
            return needs_recovery(rec, info, STATUS_GENERATION);
        }

        let cpu = match find_free_run(info, cpu_pages) {
            Run::Found(base) => base,
            Run::None => return roll_back_stack(rec, plan, STATUS_NO_SPACE, platform),
            Run::Corrupt => return needs_recovery(rec, info, STATUS_INVALID),
        };
        if platform.claim(info, cpu, cpu_pages, PAGE_OWNER_AP_CPU_LOCAL) != 1 {
            return roll_back_stack(rec, plan, STATUS_ALLOCATOR, platform);
        }
        w64(rec + record::CPU_LOCAL_BASE, cpu);
        w64(rec + record::CPU_LOCAL_PAGE_COUNT, cpu_pages);
        let expected = generation + 2;
        if r64(info + allocator::GENERATION) != expected {
            return needs_recovery(rec, info, STATUS_GENERATION);
        }
        w64(rec + record::ALLOCATOR_GENERATION, expected);
        w32(rec + record::LAST_ERROR, 0);
        w32(rec + record::ROLLBACK_ERROR, 0);
        publish(rec, STATE_READY);
    }
    STATUS_OK
}

/// The allocator moved in a way the transaction cannot explain: record what
/// it holds and the generation it saw, and require recovery.
unsafe fn needs_recovery(rec: u64, info: u64, error: u32) -> u32 {
    // SAFETY: validated records.
    unsafe {
        w32(rec + record::LAST_ERROR, error);
        w64(rec + record::ALLOCATOR_GENERATION, r64(info + allocator::GENERATION));
        publish(rec, STATE_ROLLBACK_REQUIRED);
    }
    STATUS_ROLLBACK
}

/// Release the stack claim after the CPU-local claim failed with `error`.
unsafe fn roll_back_stack(rec: u64, plan: Plan, error: u32, platform: &mut impl Platform) -> u32 {
    let info = plan.allocator;
    // SAFETY: validated records.
    unsafe {
        w32(rec + record::LAST_ERROR, error);
        let base = r64(rec + record::STACK_BASE);
        let pages = r64(rec + record::STACK_PAGE_COUNT);
        if platform.release(info, base, pages, PAGE_OWNER_AP_STACK) != 1 {
            w32(rec + record::ROLLBACK_ERROR, r32(info + allocator::LAST_ERROR));
            w64(rec + record::ALLOCATOR_GENERATION, 0);
            w32(rec + record::LAST_ERROR, STATUS_ROLLBACK);
            publish(rec, STATE_ROLLBACK_REQUIRED);
            return STATUS_ROLLBACK;
        }
        let expected = plan.generation + 2;
        let observed = r64(info + allocator::GENERATION);
        w64(rec + record::STACK_BASE, 0);
        w64(rec + record::STACK_PAGE_COUNT, 0);
        w64(rec + record::ALLOCATOR_GENERATION, observed);
        if observed != expected {
            w32(rec + record::LAST_ERROR, STATUS_GENERATION);
            publish(rec, STATE_EMPTY);
            return STATUS_GENERATION;
        }
        w32(rec + record::ROLLBACK_ERROR, 0);
        publish(rec, STATE_EMPTY);
    }
    error
}

#[cfg(not(test))]
mod kernel {
    use super::{allocate, Platform};

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_reclamation_allowed() -> u32;
        fn page_allocator_claim(info: u64, base: u64, pages: u64, owner: u32) -> u32;
        fn page_allocator_release(info: u64, base: u64, pages: u64, owner: u32) -> u32;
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
        fn reclamation_allowed(&mut self) -> bool {
            // SAFETY: read-only SMP state query.
            unsafe { paging_smp_reclamation_allowed() != 0 }
        }
        fn claim(&mut self, info: u64, base: u64, pages: u64, owner: u32) -> u32 {
            // SAFETY: validated allocator under the owned mutation lock.
            unsafe { page_allocator_claim(info, base, pages, owner) }
        }
        fn release(&mut self, info: u64, base: u64, pages: u64, owner: u32) -> u32 {
            // SAFETY: validated allocator under the owned mutation lock.
            unsafe { page_allocator_release(info, base, pages, owner) }
        }
    }

    /// See [`allocate`].
    ///
    /// # Safety
    /// See [`allocate`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_allocate(record: u64, request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { allocate(record, request, &mut Kernel) }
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
        allocator: [u64; 9],
        free: [u64; 2 * 4],
        owners: [u64; 3 * 4],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn get32(slot: &[u64], offset: u64) -> u32 {
        (slot[(offset / 8) as usize] >> ((offset % 8) * 8)) as u32
    }
    fn get64(slot: &[u64], offset: u64) -> u64 {
        slot[(offset / 8) as usize]
    }
    fn set64(slot: &mut [u64], offset: u64, value: u64) {
        slot[(offset / 8) as usize] = value;
    }

    const CPU_LOCAL: u64 = 0xFFFF_9100_0000_0F00;

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                record: [0; 12],
                _pad: [0; 4],
                request: [0; 16],
                allocator: [0; 9],
                free: [0; 8],
                owners: [0; 12],
            });
            let (allocator, free, owners) = (w.allocator.as_ptr() as u64, w.free.as_ptr() as u64, w.owners.as_ptr() as u64);
            let r = &mut w.record;
            set32(r, record::FLAGS, RECORD_FLAG_VALID);
            set64(r, record::LAUNCH_GENERATION, 5);
            set64(r, record::ALLOCATOR_INFO, allocator);
            set64(r, record::STACK_BYTES, 0x4000);
            set64(r, record::CPU_LOCAL_BYTES, 0x200);
            let q = &mut w.request;
            set64(q, request::CPU_LOCAL, CPU_LOCAL);
            set64(q, request::LAUNCH_GENERATION, 5);
            set32(q, request::VIRTUAL_ADDRESS_BITS, 48);
            let a = &mut w.allocator;
            set32(a, allocator::FLAGS, ALLOCATOR_FLAG_VALID);
            set32(a, allocator::FREE_RANGE_COUNT, 2);
            set32(a, allocator::FREE_RANGE_CAPACITY, 4);
            set32(a, allocator::OWNER_COUNT, 1);
            set32(a, allocator::OWNER_CAPACITY, 4);
            set64(a, allocator::TOTAL_PAGES, 100);
            set64(a, allocator::FREE_PAGES, 2 + 10);
            set64(a, allocator::OWNED_PAGES, 88);
            set64(a, allocator::FREE_RANGES_POINTER, free);
            set64(a, allocator::OWNERS_POINTER, owners);
            set64(a, allocator::GENERATION, 40);
            // A 2-page run that is too small for the stack, then 10 pages.
            w.free[..4].copy_from_slice(&[0x10_0000, 2, 0x20_0000, 10]);
            w
        }
        fn rec(&self) -> u64 {
            self.record.as_ptr() as u64
        }
        fn req(&self) -> u64 {
            self.request.as_ptr() as u64
        }
    }

    /// A minimal allocator model: claims carve from the front of the free
    /// run that starts at `base`; releases append. Generation moves by one
    /// per successful operation unless told otherwise.
    struct Fake {
        allocator: u64,
        interrupts: bool,
        owned: bool,
        reclaim: bool,
        fail_claim: Option<u32>,
        fail_release: bool,
        generation_skew: u64,
        calls: Vec<(&'static str, u64, u64, u32)>,
    }

    impl Fake {
        fn new(world: &World) -> Self {
            Fake {
                allocator: world.allocator.as_ptr() as u64,
                interrupts: false,
                owned: true,
                reclaim: true,
                fail_claim: None,
                fail_release: false,
                generation_skew: 0,
                calls: Vec::new(),
            }
        }
        fn bump(&self, skew: u64) {
            let address = self.allocator + allocator::GENERATION;
            // SAFETY: test allocator record.
            unsafe { w64(address, r64(address) + 1 + skew) };
        }
    }

    impl Platform for Fake {
        fn interrupts_enabled(&mut self) -> bool {
            self.interrupts
        }
        fn lock_owned(&mut self) -> bool {
            self.owned
        }
        fn reclamation_allowed(&mut self) -> bool {
            self.reclaim
        }
        fn claim(&mut self, info: u64, base: u64, pages: u64, owner: u32) -> u32 {
            assert_eq!(info, self.allocator);
            self.calls.push(("claim", base, pages, owner));
            if self.fail_claim == Some(owner) {
                return 0;
            }
            // SAFETY: test allocator and free list.
            unsafe {
                let ranges = r64(info + allocator::FREE_RANGES_POINTER);
                let count = r32(info + allocator::FREE_RANGE_COUNT);
                for index in 0..u64::from(count) {
                    let entry = ranges + index * 16;
                    if r64(entry) == base {
                        w64(entry, base + pages * PAGE);
                        w64(entry + 8, r64(entry + 8) - pages);
                    }
                }
                w64(info + allocator::FREE_PAGES, r64(info + allocator::FREE_PAGES) - pages);
                w64(info + allocator::OWNED_PAGES, r64(info + allocator::OWNED_PAGES) + pages);
            }
            self.bump(self.generation_skew);
            1
        }
        fn release(&mut self, info: u64, base: u64, pages: u64, owner: u32) -> u32 {
            self.calls.push(("release", base, pages, owner));
            if self.fail_release {
                // SAFETY: test allocator record.
                unsafe { w32(info + allocator::LAST_ERROR, 9) };
                return 0;
            }
            self.bump(0);
            1
        }
    }

    fn run(world: &World, fake: &mut Fake) -> u32 {
        // SAFETY: the world holds live records.
        unsafe { allocate(world.rec(), world.req(), fake) }
    }

    #[test]
    fn claims_first_fit_stack_then_cpu_local() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        assert_eq!(run(&world, &mut fake), STATUS_OK);
        // Stack: 4 pages from the 10-page run. CPU-local: offset 0xF00 plus
        // 0x200 bytes spans two pages; the 2-page run fits first.
        assert_eq!(fake.calls, [("claim", 0x20_0000, 4, PAGE_OWNER_AP_STACK), ("claim", 0x10_0000, 2, PAGE_OWNER_AP_CPU_LOCAL)]);
        let r = &world.record;
        assert_eq!(get32(r, record::STATE), STATE_READY);
        assert_eq!(get64(r, record::STACK_BASE), 0x20_0000);
        assert_eq!(get64(r, record::STACK_PAGE_COUNT), 4);
        assert_eq!(get64(r, record::CPU_LOCAL_BASE), 0x10_0000);
        assert_eq!(get64(r, record::CPU_LOCAL_PAGE_COUNT), 2);
        assert_eq!(get64(r, record::ALLOCATOR_GENERATION), 42);
    }

    #[test]
    fn validation_failures_leave_record_untouched() {
        let cases: [(fn(&mut World), u32); 9] = [
            (|w| set64(&mut w.request, request::LAUNCH_GENERATION, 6), STATUS_INVALID),
            (|w| set32(&mut w.record, record::STATE, STATE_READY), STATUS_STATE),
            (|w| set64(&mut w.record, record::STACK_BASE, 1), STATUS_INVALID),
            (|w| set64(&mut w.record, record::STACK_BYTES, 0x1800), STATUS_INVALID),
            (|w| set64(&mut w.record, record::CPU_LOCAL_BYTES, 0x8000), STATUS_INVALID),
            (|w| set64(&mut w.request, request::CPU_LOCAL, 0x0000_8000_0000_0000), STATUS_INVALID),
            (|w| set64(&mut w.allocator, allocator::GENERATION, 0), STATUS_INVALID),
            (|w| { let a = w.request.as_ptr() as u64; set64(&mut w.allocator, allocator::OWNERS_POINTER, a) }, STATUS_INVALID),
            (|w| set32(&mut w.allocator, allocator::FREE_RANGE_COUNT, 5), STATUS_INVALID),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new();
            edit(&mut world);
            let mut fake = Fake::new(&world);
            assert_eq!(run(&world, &mut fake), *status, "case {index}");
            assert!(fake.calls.is_empty());
            assert_eq!(get32(&world.record, record::LAST_ERROR), 0, "case {index}");
            assert_ne!(get32(&world.record, record::STATE), STATE_CLAIMING);
        }
    }

    #[test]
    fn capacity_generation_and_lock_failures_record_last_error() {
        let cases: [(fn(&mut World, &mut Fake), u32); 6] = [
            (|w, _| set32(&mut w.allocator, allocator::OWNER_COUNT, 3), STATUS_CAPACITY),
            (|w, _| set32(&mut w.allocator, allocator::FREE_RANGE_CAPACITY, 2000), STATUS_CAPACITY),
            (|w, _| set64(&mut w.allocator, allocator::GENERATION, u64::MAX - 2), STATUS_GENERATION),
            (|_, f| f.interrupts = true, STATUS_LOCK),
            (|_, f| f.owned = false, STATUS_LOCK),
            (|_, f| f.reclaim = false, STATUS_LOCK),
        ];
        for (edit, status) in cases {
            let mut world = World::new();
            let mut fake = Fake::new(&world);
            edit(&mut world, &mut fake);
            assert_eq!(run(&world, &mut fake), status);
            assert_eq!(get32(&world.record, record::LAST_ERROR), status);
            assert_eq!(get32(&world.record, record::STATE), STATE_EMPTY);
            assert!(fake.calls.is_empty());
        }
    }

    #[test]
    fn no_space_and_corrupt_free_list_abandon_cleanly() {
        let mut world = World::new();
        set64(&mut world.record, record::STACK_BYTES, 0x10000);
        let mut fake = Fake::new(&world);
        assert_eq!(run(&world, &mut fake), STATUS_NO_SPACE);
        assert_eq!(get32(&world.record, record::STATE), STATE_EMPTY);
        assert_eq!(get32(&world.record, record::LAST_ERROR), STATUS_NO_SPACE);

        // Adjacent free runs must have been merged.
        let mut world = World::new();
        world.free[2] = 0x10_2000;
        let mut fake = Fake::new(&world);
        assert_eq!(run(&world, &mut fake), STATUS_INVALID);
        assert_eq!(get32(&world.record, record::LAST_ERROR), STATUS_INVALID);
        assert!(fake.calls.is_empty());

        // Free pages must match the list.
        let mut world = World::new();
        set64(&mut world.allocator, allocator::FREE_PAGES, 13);
        assert_eq!(run(&world, &mut Fake::new(&world)), STATUS_INVALID);
    }

    #[test]
    fn stack_claim_failure_is_reported_without_rollback() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.fail_claim = Some(PAGE_OWNER_AP_STACK);
        assert_eq!(run(&world, &mut fake), STATUS_ALLOCATOR);
        assert_eq!(get32(&world.record, record::STATE), STATE_EMPTY);
        assert_eq!(get64(&world.record, record::STACK_BASE), 0);
    }

    #[test]
    fn cpu_local_failure_rolls_back_the_stack() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.fail_claim = Some(PAGE_OWNER_AP_CPU_LOCAL);
        assert_eq!(run(&world, &mut fake), STATUS_ALLOCATOR);
        assert_eq!(fake.calls.last(), Some(&("release", 0x20_0000, 4, PAGE_OWNER_AP_STACK)));
        let r = &world.record;
        assert_eq!(get32(r, record::STATE), STATE_EMPTY);
        assert_eq!(get32(r, record::LAST_ERROR), STATUS_ALLOCATOR);
        assert_eq!(get64(r, record::STACK_BASE), 0);
        assert_eq!(get64(r, record::ALLOCATOR_GENERATION), 42);

        // CPU-local needs more pages than remain: roll back with NO_SPACE.
        let mut world = World::new();
        set64(&mut world.record, record::STACK_BYTES, 0x9000);
        set64(&mut world.record, record::CPU_LOCAL_BYTES, 0x3000);
        let mut fake = Fake::new(&world);
        assert_eq!(run(&world, &mut fake), STATUS_NO_SPACE);
        assert_eq!(get32(&world.record, record::STATE), STATE_EMPTY);
    }

    #[test]
    fn refused_rollback_and_generation_skew_require_recovery() {
        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.fail_claim = Some(PAGE_OWNER_AP_CPU_LOCAL);
        fake.fail_release = true;
        assert_eq!(run(&world, &mut fake), STATUS_ROLLBACK);
        let r = &world.record;
        assert_eq!(get32(r, record::STATE), STATE_ROLLBACK_REQUIRED);
        assert_eq!(get32(r, record::ROLLBACK_ERROR), 9);
        assert_eq!(get32(r, record::LAST_ERROR), STATUS_ROLLBACK);
        assert_eq!(get64(r, record::STACK_BASE), 0x20_0000);

        let world = World::new();
        let mut fake = Fake::new(&world);
        fake.generation_skew = 1;
        assert_eq!(run(&world, &mut fake), STATUS_ROLLBACK);
        let r = &world.record;
        assert_eq!(get32(r, record::STATE), STATE_ROLLBACK_REQUIRED);
        assert_eq!(get32(r, record::LAST_ERROR), STATUS_GENERATION);
        assert_eq!(get64(r, record::ALLOCATOR_GENERATION), 42);
        assert_eq!(fake.calls.len(), 1);
    }
}
