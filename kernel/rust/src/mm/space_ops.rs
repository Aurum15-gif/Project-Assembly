//! Paging-space ledger operations (ported from
//! `paging_space_register_verified`, `paging_space_unregister_unmapped` and
//! `paging_space_seal_for_activation` in `kernel/mm/paging_space.asm`).
//!
//! A ledger row is added only after every page of the request passes the
//! context's target validator and an independent walk of the inactive root
//! proves the exact 4-KiB, non-global, permission-matching translation. A row
//! is removed only after a walk proves every page absent. Sealing freezes the
//! ledger and marks the root ready for its first PCID-0 activation.

use super::records::{PagingInfo, PagingResult, PagingSpaceContext, PagingSpaceInfo, PagingSpaceMapping, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE, PAGING_SPACE_FLAG_RETIRING, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID};
use super::space_checks::{ERROR_CONTEXT, ERROR_NONE, ERROR_OWNER, ERROR_STALE};
use super::space_ledger::{canonical_range, ERROR_IF_ENABLED, ERROR_INPUT, ERROR_LEDGER, ERROR_LOCKED, MAP_FLAG_VALID, MAP_MASK, MAX_PAGES_PER_MAP};

pub const ERROR_MAPPING: u32 = 33;
pub const ERROR_NOT_ABSENT: u32 = 34;
pub const ERROR_CAPACITY: u32 = 35;
pub const ERROR_OVERFLOW: u32 = 36;
pub const ERROR_SEALED: u32 = 37;
pub const ERROR_RETIRING: u32 = 43;
pub const ERROR_GUARD: u32 = 44;

const SPACE_FLAG_SEALED: u32 = 1 << 1;
const SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
const FROZEN: u32 = SPACE_FLAG_SEALED | SPACE_FLAG_EVER_ACTIVATED;
const MAP_FLAG_WRITE: u32 = 1 << 0;
const MAP_FLAG_USER: u32 = 1 << 1;
const MAP_FLAG_NX: u32 = 1 << 2;
const WALK_NOT_PRESENT: u32 = 7;
const PAGE: u64 = 4096;
const ROW_SIZE: u64 = core::mem::size_of::<PagingSpaceMapping>() as u64;

/// `PAGING_SPACE_MAP_REQUEST` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapRequest {
    pub virtual_base: u64,
    pub physical_base: u64,
    pub page_count: u64,
    pub owner_id: u32,
    pub map_flags: u32,
}

const _: () = assert!(core::mem::size_of::<MapRequest>() == 32);

/// Arguments of one target-validator call, published for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetCall {
    pub validator: u64,
    pub physical: u64,
    pub owner: u32,
    pub map_flags: u32,
    pub cookie: u64,
}

/// Services the ledger operations call back into.
pub trait OpsPlatform {
    fn validate_pair(&mut self, info: u64, context: u64) -> u32;
    fn validate_ledger(&mut self, info: u64, context: u64) -> u32;
    fn check_snapshot(&mut self, info: u64) -> u32;
    fn interrupts_enabled(&self) -> bool;
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_is_owned(&mut self) -> bool;
    fn lock_release(&mut self);
    /// `paging_alias_guard_held_for_range(physical, length) == 1`.
    fn alias_guard_held(&mut self, physical: u64, length: u64) -> bool;
    /// `paging_guard_check_range` and `paging_aperture_check_range`: zero
    /// when `[va, va + length)` in `root` is free of reservations.
    fn reservations(&mut self, root: u64, va: u64, length: u64) -> u32;
    /// The context's target validator; the raw return value.
    fn target_valid(&mut self, call: TargetCall) -> u32;
    /// Publish a register-path validator call and its result.
    fn record_target_call(&mut self, call: TargetCall, result: u32);
    /// `paging_walk_virtual` of `info` through the checked resolver.
    fn walk(&mut self, info: u64, va: u64, context: u64, out: &mut PagingResult) -> u32;
}

/// # Safety
/// `address` names a readable, aligned `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { core::ptr::read(address as *const T) }
}

fn inputs_ok(info: u64, context: u64, request: u64) -> bool {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    aligned(info) && aligned(context) && aligned(request) && request.checked_add(32).is_some()
}

/// Outcome of a locked operation: the status and whether to record it.
struct Locked {
    owned: bool,
}

fn finish(p: &mut impl OpsPlatform, info: u64, lock: Locked, result: Result<(), u32>) -> u32 {
    let status = match result {
        Ok(()) => ERROR_NONE,
        Err(status) => {
            if lock.owned {
                // SAFETY: the validated space record.
                unsafe { (*(info as *mut PagingSpaceInfo)).last_error = status };
            }
            status
        }
    };
    if lock.owned {
        p.lock_release();
    }
    status
}

fn frozen_status(flags: u32, retiring_counts: bool) -> Option<u32> {
    let mask = if retiring_counts { FROZEN | PAGING_SPACE_FLAG_RETIRING } else { FROZEN };
    if flags & mask == 0 {
        None
    } else if retiring_counts && flags & PAGING_SPACE_FLAG_RETIRING != 0 {
        Some(ERROR_RETIRING)
    } else {
        Some(ERROR_SEALED)
    }
}

/// Add one verified mapping extent to the ledger.
///
/// # Safety
/// The three pointers name live records; the ledger storage is writable.
pub unsafe fn register_verified(p: &mut impl OpsPlatform, info: u64, context: u64, request: u64) -> u32 {
    if !inputs_ok(info, context, request) {
        return ERROR_INPUT;
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return status;
    }
    // SAFETY: the validated space record.
    if let Some(status) = frozen_status(unsafe { load::<PagingSpaceInfo>(info) }.flags, true) {
        return status;
    }
    if p.interrupts_enabled() {
        return ERROR_IF_ENABLED;
    }
    // SAFETY: the caller's request record.
    let r: MapRequest = unsafe { load(request) };
    let owned = if p.lock_try_acquire() {
        true
    } else {
        // Borrow a lock the BSP already holds only for an alias guard that
        // covers exactly this request's physical extent.
        let borrowed = p.lock_is_owned()
            && r.page_count != 0
            && r.page_count >> 52 == 0
            && p.alias_guard_held(r.physical_base, r.page_count << 12);
        if !borrowed {
            return ERROR_LOCKED;
        }
        false
    };
    // SAFETY: forwarded caller contract.
    let result = unsafe { register_locked(p, info, context, r) };
    finish(p, info, Locked { owned }, result)
}

unsafe fn register_locked(p: &mut impl OpsPlatform, info: u64, context: u64, r: MapRequest) -> Result<(), u32> {
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated space record.
    let space: PagingSpaceInfo = unsafe { load(info) };
    if let Some(status) = frozen_status(space.flags, true) {
        return Err(status);
    }
    let status = p.validate_ledger(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    let (count, capacity, rows) = (space.mapping_count, space.mapping_capacity, space.mappings_pointer);
    if capacity <= count {
        return Err(ERROR_CAPACITY);
    }
    if r.map_flags & !MAP_MASK != 0 || r.page_count == 0 {
        return Err(ERROR_INPUT);
    }
    if r.page_count > MAX_PAGES_PER_MAP {
        return Err(ERROR_CAPACITY);
    }
    if r.owner_id == 0 || r.virtual_base & 0xFFF != 0 || r.physical_base & 0xFFF != 0 {
        return Err(ERROR_INPUT);
    }
    let length = r.page_count << 12;
    let va_end = r.virtual_base.checked_add(length).ok_or(ERROR_OVERFLOW)?;
    let pa_end = r.physical_base.checked_add(length).ok_or(ERROR_OVERFLOW)?;
    // SAFETY: the validated context and its target paging record.
    let c: PagingSpaceContext = unsafe { load(context) };
    let target: PagingInfo = unsafe { load(c.target_paging_info) };
    if !canonical_range(r.virtual_base, length, target.virtual_address_bits) {
        return Err(ERROR_INPUT);
    }
    if (pa_end - 1) >> target.physical_address_bits != 0 {
        return Err(ERROR_OVERFLOW);
    }
    if p.reservations(target.root_physical, r.virtual_base, length) != 0 {
        return Err(ERROR_GUARD);
    }
    let mut insert = None;
    let mut previous_end = 0u64;
    for index in 0..count {
        // SAFETY: index < count validated rows.
        let row: PagingSpaceMapping = unsafe { load(rows + u64::from(index) * ROW_SIZE) };
        let end = (row.page_count << 12).checked_add(row.virtual_base).ok_or(ERROR_LEDGER)?;
        if row.virtual_base < previous_end {
            return Err(ERROR_LEDGER);
        }
        previous_end = end;
        if end <= r.virtual_base {
            continue;
        }
        if row.virtual_base < va_end {
            return Err(ERROR_MAPPING);
        }
        insert.get_or_insert(index);
    }
    let insert = insert.unwrap_or(count);
    if space.generation == u64::MAX {
        return Err(ERROR_OVERFLOW);
    }
    for page in 0..r.page_count {
        let (va, pa) = (r.virtual_base + page * PAGE, r.physical_base + page * PAGE);
        let call = TargetCall { validator: c.target_validator, physical: pa, owner: r.owner_id, map_flags: r.map_flags, cookie: c.target_cookie };
        let result = p.target_valid(call);
        p.record_target_call(call, result);
        if result != 1 {
            return Err(ERROR_OWNER);
        }
        let mut walk = PagingResult::default();
        if p.walk(c.target_paging_info, va, context, &mut walk) != 0 {
            return Err(ERROR_MAPPING);
        }
        let effective = walk.effective_flags & 0xFFFF_FFFF;
        let agrees = |flag: u32, bit: u64| (r.map_flags & flag != 0) == (effective & bit != 0);
        if walk.page_size != PAGE
            || walk.leaf_entry & (1 << 8) != 0
            || walk.physical_address != pa
            || effective & PAGING_RESULT_PRESENT == 0
            || !agrees(MAP_FLAG_WRITE, PAGING_RESULT_WRITABLE)
            || !agrees(MAP_FLAG_USER, PAGING_RESULT_USER)
            || !agrees(MAP_FLAG_NX, PAGING_RESULT_NO_EXECUTE)
        {
            return Err(ERROR_MAPPING);
        }
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    let status = p.check_snapshot(c.active_paging_info);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated space record.
    if let Some(status) = frozen_status(unsafe { load::<PagingSpaceInfo>(info) }.flags, true) {
        return Err(status);
    }
    // SAFETY: insert <= count < capacity rows of the validated ledger.
    unsafe {
        let base = rows as *mut PagingSpaceMapping;
        let mut slot = count as usize;
        while slot > insert as usize {
            base.add(slot).write(base.add(slot - 1).read());
            slot -= 1;
        }
        base.add(insert as usize).write(PagingSpaceMapping {
            virtual_base: r.virtual_base,
            physical_base: r.physical_base,
            page_count: r.page_count,
            owner_id: r.owner_id,
            map_flags: r.map_flags,
            flags: MAP_FLAG_VALID,
            reserved: 0,
        });
        let s = info as *mut PagingSpaceInfo;
        (*s).mapping_count += 1;
        (*s).generation += 1;
        (*s).last_error = ERROR_NONE;
    }
    Ok(())
}

/// Remove the ledger row exactly matching `request` once every page of it is
/// proven absent from the inactive root.
///
/// # Safety
/// As for [`register_verified`].
pub unsafe fn unregister_unmapped(p: &mut impl OpsPlatform, info: u64, context: u64, request: u64) -> u32 {
    if !inputs_ok(info, context, request) {
        return ERROR_INPUT;
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return status;
    }
    // SAFETY: the validated space record.
    if unsafe { load::<PagingSpaceInfo>(info) }.flags & FROZEN != 0 {
        return ERROR_SEALED;
    }
    if p.interrupts_enabled() {
        return ERROR_IF_ENABLED;
    }
    if !p.lock_try_acquire() {
        return ERROR_LOCKED;
    }
    // SAFETY: forwarded caller contract.
    let result = unsafe { unregister_locked(p, info, context, request) };
    finish(p, info, Locked { owned: true }, result)
}

unsafe fn unregister_locked(p: &mut impl OpsPlatform, info: u64, context: u64, request: u64) -> Result<(), u32> {
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated space record.
    let space: PagingSpaceInfo = unsafe { load(info) };
    if space.flags & FROZEN != 0 {
        return Err(ERROR_SEALED);
    }
    let status = p.validate_ledger(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the caller's request record.
    let r: MapRequest = unsafe { load(request) };
    let rows = space.mappings_pointer;
    let row_at = |index: u32| -> PagingSpaceMapping {
        // SAFETY: index < count validated rows.
        unsafe { load(rows + u64::from(index) * ROW_SIZE) }
    };
    let index = (0..space.mapping_count)
        .find(|&i| {
            let row = row_at(i);
            (row.virtual_base, row.physical_base, row.page_count, row.owner_id, row.map_flags)
                == (r.virtual_base, r.physical_base, r.page_count, r.owner_id, r.map_flags)
        })
        .ok_or(ERROR_MAPPING)?;
    if r.page_count == 0 || r.page_count > MAX_PAGES_PER_MAP || r.virtual_base & 0xFFF != 0 || r.physical_base & 0xFFF != 0 {
        return Err(ERROR_INPUT);
    }
    // SAFETY: the validated context.
    let c: PagingSpaceContext = unsafe { load(context) };
    for page in 0..r.page_count {
        let (va, pa) = (r.virtual_base.wrapping_add(page * PAGE), r.physical_base.wrapping_add(page * PAGE));
        let call = TargetCall { validator: c.target_validator, physical: pa, owner: r.owner_id, map_flags: r.map_flags, cookie: c.target_cookie };
        if p.target_valid(call) != 1 {
            return Err(ERROR_OWNER);
        }
        let mut walk = PagingResult::default();
        if p.walk(c.target_paging_info, va, context, &mut walk) != WALK_NOT_PRESENT {
            return Err(ERROR_NOT_ABSENT);
        }
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    let status = p.check_snapshot(c.active_paging_info);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated space record.
    let space: PagingSpaceInfo = unsafe { load(info) };
    if space.flags & FROZEN != 0 {
        return Err(ERROR_SEALED);
    }
    if space.generation == u64::MAX {
        return Err(ERROR_OVERFLOW);
    }
    // SAFETY: index < count rows of the validated ledger.
    unsafe {
        let base = rows as *mut PagingSpaceMapping;
        for slot in index as usize + 1..space.mapping_count as usize {
            base.add(slot - 1).write(base.add(slot).read());
        }
        let s = info as *mut PagingSpaceInfo;
        (*s).mapping_count -= 1;
        (*s).generation += 1;
        (*s).last_error = ERROR_NONE;
    }
    Ok(())
}

/// Seal the space at `generation` for its first activation.
///
/// # Safety
/// `info` and `context` name a live space pair.
pub unsafe fn seal_for_activation(p: &mut impl OpsPlatform, info: u64, context: u64, generation: u64) -> u32 {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    if !aligned(info) || !aligned(context) {
        return ERROR_INPUT;
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return status;
    }
    // SAFETY: the validated space record.
    let space: PagingSpaceInfo = unsafe { load(info) };
    if space.flags & (FROZEN | PAGING_SPACE_FLAG_RETIRING) != 0 {
        return ERROR_SEALED;
    }
    if space.generation != generation {
        return ERROR_STALE;
    }
    if p.interrupts_enabled() {
        return ERROR_IF_ENABLED;
    }
    if !p.lock_try_acquire() {
        return ERROR_LOCKED;
    }
    // SAFETY: forwarded caller contract.
    let result = unsafe { seal_locked(p, info, context, generation) };
    finish(p, info, Locked { owned: true }, result)
}

unsafe fn seal_locked(p: &mut impl OpsPlatform, info: u64, context: u64, generation: u64) -> Result<(), u32> {
    // SAFETY: the validated space record.
    if unsafe { load::<PagingSpaceInfo>(info) }.generation != generation {
        return Err(ERROR_STALE);
    }
    let status = p.validate_pair(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated context.
    let c: PagingSpaceContext = unsafe { load(context) };
    let status = p.check_snapshot(c.active_paging_info);
    if status != ERROR_NONE {
        return Err(status);
    }
    // SAFETY: the validated records.
    let (space, target, active): (PagingSpaceInfo, PagingInfo, PagingInfo) =
        unsafe { (load(info), load(c.target_paging_info), load(c.active_paging_info)) };
    if target.root_physical != space.root_physical
        || target.root_physical == active.root_physical
        || space.flags & PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED == 0
    {
        return Err(ERROR_CONTEXT);
    }
    let status = p.validate_ledger(info, context);
    if status != ERROR_NONE {
        return Err(status);
    }
    if space.activation_generation == u64::MAX {
        return Err(ERROR_OVERFLOW);
    }
    // SAFETY: the validated space record.
    unsafe {
        let s = info as *mut PagingSpaceInfo;
        (*s).activation_generation += 1;
        (*s).flags = PAGING_SPACE_FLAG_VALID | SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
        (*s).last_error = ERROR_NONE;
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use core::arch::naked_asm;

    use super::{OpsPlatform, TargetCall};
    use crate::mm::records::PagingResult;

    extern "sysv64" {
        static address_space_ledger_validator_seen: u64;
        static address_space_ledger_cookie_seen: u64;
        static address_space_ledger_pa_seen: u64;
        static address_space_ledger_owner_seen: u32;
        static address_space_ledger_flags_seen: u32;
        static address_space_ledger_return_seen: u32;
        fn paging_space_validate_pair(info: u64, context: u64) -> u32;
        fn paging_space_validate_ledger(info: u64, context: u64) -> u32;
        fn paging_space_check_active_snapshot(info: u64) -> u32;
        fn paging_space_checked_table_resolver(table: u64, context: u64) -> u64;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_is_owned() -> u32;
        fn paging_global_lock_release();
        fn paging_alias_guard_held_for_range(base: u64, length: u64) -> u32;
        fn paging_guard_check_range(root: u64, va: u64, length: u64) -> u32;
        fn paging_aperture_check_range(root: u64, va: u64, length: u64) -> u32;
        fn paging_walk_virtual(info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
    }

    type TargetValidator = unsafe extern "sysv64" fn(u64, u32, u32, u64) -> u32;

    macro_rules! address_of {
        ($symbol:ident) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    struct Kernel;

    impl OpsPlatform for Kernel {
        fn validate_pair(&mut self, info: u64, context: u64) -> u32 {
            // SAFETY: aligned caller records.
            unsafe { paging_space_validate_pair(info, context) }
        }
        fn validate_ledger(&mut self, info: u64, context: u64) -> u32 {
            // SAFETY: a validated space pair.
            unsafe { paging_space_validate_ledger(info, context) }
        }
        fn check_snapshot(&mut self, info: u64) -> u32 {
            // SAFETY: a validated paging record.
            unsafe { paging_space_check_active_snapshot(info) }
        }
        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }
        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging lock's ABI.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn lock_is_owned(&mut self) -> bool {
            // SAFETY: queries the lock owner.
            unsafe { paging_global_lock_is_owned() == 1 }
        }
        fn lock_release(&mut self) {
            // SAFETY: releases the lock this operation acquired.
            unsafe { paging_global_lock_release() }
        }
        fn alias_guard_held(&mut self, physical: u64, length: u64) -> bool {
            // SAFETY: read-only guard query under the held lock.
            unsafe { paging_alias_guard_held_for_range(physical, length) == 1 }
        }
        fn reservations(&mut self, root: u64, va: u64, length: u64) -> u32 {
            // SAFETY: read-only registry queries under the held lock.
            unsafe {
                match paging_guard_check_range(root, va, length) {
                    0 => paging_aperture_check_range(root, va, length),
                    status => status,
                }
            }
        }
        fn target_valid(&mut self, call: TargetCall) -> u32 {
            // SAFETY: the validated context's nonzero target validator.
            unsafe { core::mem::transmute::<u64, TargetValidator>(call.validator)(call.physical, call.owner, call.map_flags, call.cookie) }
        }
        fn record_target_call(&mut self, call: TargetCall, result: u32) {
            // SAFETY: BSP-only diagnostic words read by the startup failure path.
            unsafe {
                core::ptr::write_volatile(address_of!(address_space_ledger_validator_seen) as *mut u64, call.validator);
                core::ptr::write_volatile(address_of!(address_space_ledger_pa_seen) as *mut u64, call.physical);
                core::ptr::write_volatile(address_of!(address_space_ledger_owner_seen) as *mut u32, call.owner);
                core::ptr::write_volatile(address_of!(address_space_ledger_flags_seen) as *mut u32, call.map_flags);
                core::ptr::write_volatile(address_of!(address_space_ledger_cookie_seen) as *mut u64, call.cookie);
                core::ptr::write_volatile(address_of!(address_space_ledger_return_seen) as *mut u32, result);
            }
        }
        fn walk(&mut self, info: u64, va: u64, context: u64, out: &mut PagingResult) -> u32 {
            let resolver = address_of!(paging_space_checked_table_resolver);
            // SAFETY: the validated target record and checked resolver.
            unsafe { paging_walk_virtual(info, va, resolver, context, out) }
        }
    }

    unsafe extern "sysv64" fn register_body(info: u64, context: u64, request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::register_verified(&mut Kernel, info, context, request) }
    }

    unsafe extern "sysv64" fn unregister_body(info: u64, context: u64, request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::unregister_unmapped(&mut Kernel, info, context, request) }
    }

    unsafe extern "sysv64" fn seal_body(info: u64, context: u64, generation: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::seal_for_activation(&mut Kernel, info, context, generation) }
    }

    macro_rules! preserving_shim {
        ($body:ident) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI = context,
    /// RDX = `PAGING_SPACE_MAP_REQUEST*`; EAX = `PAGING_SPACE_ERROR_*`.
    /// Preserves every register except RAX.
    ///
    /// # Safety
    /// As for [`super::register_verified`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_register_verified(info: u64, context: u64, request: u64) -> u32 {
        preserving_shim!(register_body)
    }

    /// Kernel ABI (unchanged): as `paging_space_register_verified`.
    ///
    /// # Safety
    /// As for [`super::unregister_unmapped`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_unregister_unmapped(info: u64, context: u64, request: u64) -> u32 {
        preserving_shim!(unregister_body)
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI = context, RDX
    /// = expected generation; EAX = `PAGING_SPACE_ERROR_*`. Preserves every
    /// register except RAX.
    ///
    /// # Safety
    /// As for [`super::seal_for_activation`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_seal_for_activation(info: u64, context: u64, generation: u64) -> u32 {
        preserving_shim!(seal_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::records::PAGING_FLAG_VALID;

    #[derive(Default)]
    struct Fake {
        mapped: Vec<(u64, u64, u64)>,
        held: bool,
        busy: bool,
        owned_elsewhere: bool,
        guard: bool,
        reserved: bool,
        owner_bad: bool,
        calls: Vec<TargetCall>,
    }

    impl OpsPlatform for Fake {
        fn validate_pair(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn validate_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn check_snapshot(&mut self, _: u64) -> u32 {
            0
        }
        fn interrupts_enabled(&self) -> bool {
            false
        }
        fn lock_try_acquire(&mut self) -> bool {
            if self.busy {
                return false;
            }
            self.held = true;
            true
        }
        fn lock_is_owned(&mut self) -> bool {
            self.owned_elsewhere
        }
        fn lock_release(&mut self) {
            assert!(self.held);
            self.held = false;
        }
        fn alias_guard_held(&mut self, _: u64, _: u64) -> bool {
            self.guard
        }
        fn reservations(&mut self, _: u64, _: u64, _: u64) -> u32 {
            u32::from(self.reserved)
        }
        fn target_valid(&mut self, call: TargetCall) -> u32 {
            self.calls.push(call);
            u32::from(!self.owner_bad)
        }
        fn record_target_call(&mut self, _: TargetCall, _: u32) {}
        fn walk(&mut self, _: u64, va: u64, _: u64, out: &mut PagingResult) -> u32 {
            match self.mapped.iter().find(|m| m.0 == va) {
                Some(&(_, pa, flags)) => {
                    *out = PagingResult { physical_address: pa, page_size: PAGE, leaf_entry: pa | 1, effective_flags: flags };
                    0
                }
                None => WALK_NOT_PRESENT,
            }
        }
    }

    const RW_NX: u64 = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;

    struct World {
        target: Box<PagingInfo>,
        active: Box<PagingInfo>,
        context: Box<PagingSpaceContext>,
        rows: Vec<PagingSpaceMapping>,
        space: Box<PagingSpaceInfo>,
    }

    impl World {
        fn new() -> Self {
            let target = Box::new(PagingInfo { flags: PAGING_FLAG_VALID, root_physical: 0x9000, physical_address_bits: 39, virtual_address_bits: 48, level_count: 4, ..Default::default() });
            let active = Box::new(PagingInfo { root_physical: 0x1000, ..*target });
            let context = Box::new(PagingSpaceContext { target_paging_info: &*target as *const _ as u64, active_paging_info: &*active as *const _ as u64, target_validator: 3, target_cookie: 4, ..Default::default() });
            let rows = vec![PagingSpaceMapping::default(); 3];
            let space = Box::new(PagingSpaceInfo {
                flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
                root_physical: 0x9000,
                generation: 1,
                mapping_capacity: 3,
                mappings_pointer: rows.as_ptr() as u64,
                ..Default::default()
            });
            World { target, active, context, rows, space }
        }

        fn ids(&self) -> (u64, u64) {
            (&*self.space as *const _ as u64, &*self.context as *const _ as u64)
        }

        fn register(&self, p: &mut Fake, r: MapRequest) -> u32 {
            let (s, c) = self.ids();
            // SAFETY: test records.
            unsafe { register_verified(p, s, c, &r as *const _ as u64) }
        }

        fn unregister(&self, p: &mut Fake, r: MapRequest) -> u32 {
            let (s, c) = self.ids();
            // SAFETY: test records.
            unsafe { unregister_unmapped(p, s, c, &r as *const _ as u64) }
        }
    }

    fn request(va: u64, pa: u64, pages: u64) -> MapRequest {
        MapRequest { virtual_base: va, physical_base: pa, page_count: pages, owner_id: 5, map_flags: MAP_FLAG_WRITE | MAP_FLAG_NX }
    }

    fn map(p: &mut Fake, va: u64, pa: u64, pages: u64) {
        for i in 0..pages {
            p.mapped.push((va + i * PAGE, pa + i * PAGE, RW_NX));
        }
    }

    #[test]
    fn registers_sorted_verified_rows_and_removes_absent_ones() {
        let w = World::new();
        let mut p = Fake::default();
        map(&mut p, 0x50_0000, 0x20_0000, 2);
        map(&mut p, 0x40_0000, 0x30_0000, 1);
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 2)), ERROR_NONE);
        assert_eq!(w.register(&mut p, request(0x40_0000, 0x30_0000, 1)), ERROR_NONE);
        assert_eq!((w.rows[0].virtual_base, w.rows[1].virtual_base), (0x40_0000, 0x50_0000), "kept sorted");
        assert_eq!((w.space.mapping_count, w.space.generation), (2, 3));
        assert_eq!(p.calls.len(), 3);
        assert_eq!(w.register(&mut p, request(0x50_1000, 0x20_1000, 1)), ERROR_MAPPING, "overlaps a row");

        assert_eq!(w.unregister(&mut p, request(0x40_0000, 0x30_0000, 1)), ERROR_NOT_ABSENT);
        assert_eq!(w.space.last_error, ERROR_NOT_ABSENT);
        p.mapped.retain(|m| m.0 != 0x40_0000);
        assert_eq!(w.unregister(&mut p, request(0x40_0000, 0x30_0000, 1)), ERROR_NONE);
        assert_eq!((w.space.mapping_count, w.rows[0].virtual_base), (1, 0x50_0000));
        assert_eq!(w.unregister(&mut p, request(0x40_0000, 0x30_0000, 1)), ERROR_MAPPING);
        assert!(!p.held);
    }

    #[test]
    fn registration_verifies_every_page() {
        let w = World::new();
        let mut p = Fake::default();
        map(&mut p, 0x50_0000, 0x20_0000, 1);
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 2)), ERROR_MAPPING, "second page missing");
        p.mapped[0].2 = PAGING_RESULT_PRESENT | PAGING_RESULT_NO_EXECUTE;
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 1)), ERROR_MAPPING, "read-only leaf");
        assert_eq!(w.register(&mut Fake { owner_bad: true, ..Default::default() }, request(0x50_0000, 0x20_0000, 1)), ERROR_OWNER);
        assert_eq!(w.register(&mut Fake { reserved: true, ..Default::default() }, request(0x50_0000, 0x20_0000, 1)), ERROR_GUARD);
        assert_eq!(w.register(&mut p, request(0x50_0000, 1 << 39, 1)), ERROR_OVERFLOW);
        assert_eq!(w.space.mapping_count, 0);
    }

    #[test]
    fn a_held_lock_is_borrowed_only_under_a_matching_alias_guard() {
        let w = World::new();
        let mut p = Fake { busy: true, owned_elsewhere: true, ..Default::default() };
        map(&mut p, 0x50_0000, 0x20_0000, 1);
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 1)), ERROR_LOCKED);
        p.guard = true;
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 1)), ERROR_NONE);
        assert!(!p.held, "a borrowed lock is never released");
    }

    #[test]
    fn sealing_requires_the_expected_generation_and_freezes_the_ledger() {
        let w = World::new();
        let (s, c) = w.ids();
        let mut p = Fake::default();
        // SAFETY: test records.
        unsafe {
            assert_eq!(seal_for_activation(&mut p, s, c, 2), ERROR_STALE);
            assert_eq!(seal_for_activation(&mut p, s, c, 1), ERROR_NONE);
            assert_eq!(seal_for_activation(&mut p, s, c, 1), ERROR_SEALED);
        }
        assert_eq!((w.space.flags & SPACE_FLAG_SEALED, w.space.activation_generation), (SPACE_FLAG_SEALED, 1));
        map(&mut p, 0x50_0000, 0x20_0000, 1);
        assert_eq!(w.register(&mut p, request(0x50_0000, 0x20_0000, 1)), ERROR_SEALED);
        let _ = (&w.target, &w.active);
    }
}
