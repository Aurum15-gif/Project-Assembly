//! Read-only PAT and MTRR capture, snapshot verification and range checks.
//!
//! Compile-time assertions fix the layout.

use crate::cpu_info::CpuInfo;
use crate::mm::records::PagingInfo;
use core::mem::{offset_of, size_of};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachePolicyInfo {
    pub flags: u32,
    pub last_error: u32,
    pub physical_address_bits: u32,
    pub variable_count: u32,
    pub variable_capacity: u32,
    pub reserved0: u32,
    pub ranges_pointer: u64,
    pub pat_msr: u64,
    pub mtrr_cap: u64,
    pub mtrr_def_type: u64,
    pub fixed_mtrrs: [u64; 11],
    pub cr0_snapshot: u64,
}

const _: () = {
    assert!(size_of::<CachePolicyInfo>() == 152);
    assert!(offset_of!(CachePolicyInfo, physical_address_bits) == 8);
    assert!(offset_of!(CachePolicyInfo, ranges_pointer) == 24);
    assert!(offset_of!(CachePolicyInfo, pat_msr) == 32);
    assert!(offset_of!(CachePolicyInfo, fixed_mtrrs) == 56);
    assert!(offset_of!(CachePolicyInfo, cr0_snapshot) == 144);
};

const FIXED_ENABLED: u32 = 1 << 2;
const UC: u32 = 0;
const WC: u32 = 1;
const WT: u32 = 4;
const WB: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct MtrrRange {
    base: u64,
    end: u64,
    memory_type: u32,
    flags: u32,
}

const _: () = assert!(size_of::<MtrrRange>() == 24);

fn fixed_segment(policy: &CachePolicyInfo, address: u64) -> Option<(u32, u64)> {
    // Each fixed MSR packs eight types, least significant byte first.
    let (first, base, shift) = match address {
        0..=0x7ffff => (0, 0, 16),
        0x80000..=0xbffff => (1, 0x80000, 14),
        0xc0000..=0xfffff => (3, 0xc0000, 12),
        _ => return None,
    };
    let slot = (address - base) >> shift;
    let msr = policy.fixed_mtrrs.get(first + (slot >> 3) as usize)?;
    let kind = (msr >> ((slot & 7) * 8)) & 0xff;
    Some((kind as u32, base + ((slot + 1) << shift)))
}

fn variable_segment(default: u32, ranges: &[MtrrRange], address: u64) -> Option<(u32, u64)> {
    let mut boundary = u64::MAX;
    let mut found = None;
    for range in ranges.iter().filter(|r| r.flags == 1) {
        if address < range.base {
            boundary = boundary.min(range.base);
        } else if address < range.end {
            boundary = boundary.min(range.end);
            found = Some(match (found, range.memory_type) {
                (None, kind) => kind,
                (Some(previous), kind) if previous == kind => kind,
                (Some(UC), _) | (_, UC) => UC,
                (Some(WT), WB) | (Some(WB), WT) => WT,
                _ => return None,
            });
        }
    }
    Some((found.unwrap_or(default), boundary))
}

/// Resolve one segment of a validated snapshot. An undefined overlap returns
/// UINT32_MAX and leaves the caller's boundary untouched.
///
/// # Safety
/// The caller keeps the validated snapshot and its range table stable and
/// supplies a disjoint, writable, aligned boundary word.
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_type_at_segment(
    info: *const CachePolicyInfo, address: u64, next: *mut u64,
) -> u32 {
    if info.is_null() || !info.is_aligned() || next.is_null() || !next.is_aligned() {
        return u32::MAX;
    }
    // SAFETY: caller holds the aligned snapshot live across the range walk.
    let policy = unsafe { &*info };
    let segment = if policy.flags & FIXED_ENABLED != 0 && address < 0x100000 {
        fixed_segment(policy, address)
    } else {
        let count = policy.variable_count;
        let ptr = policy.ranges_pointer;
        let ranges: &[MtrrRange] = if count == 0 {
            &[]
        } else {
            if count > policy.variable_capacity || count > 32 || ptr == 0 || ptr & 7 != 0
                || ptr.checked_add(u64::from(count) * size_of::<MtrrRange>() as u64).is_none()
            {
                return u32::MAX;
            }
            // SAFETY: the caller validated the resident table. Rechecked the
            // count, alignment and nonwrapping byte extent before borrowing.
            unsafe { core::slice::from_raw_parts(ptr as *const MtrrRange, count as usize) }
        };
        variable_segment((policy.mtrr_def_type & 0xff) as u32, ranges, address)
    };
    let Some((kind, boundary)) = segment else { return u32::MAX };
    // SAFETY: the supplied boundary is writable and separate from the policy.
    unsafe { next.write(boundary) };
    kind
}

// Error values and policy flags.
const INPUT: u32 = 1;
const OVERFLOW: u32 = 5;
const MTRR: u32 = 8;
const LEDGER: u32 = 10;
const NOT_UC: u32 = 11;
const NOT_WC: u32 = 12;
const REQUIRED: u32 = 1 | (1 << 1) | (1 << 3);
const KNOWN: u32 = REQUIRED | FIXED_ENABLED | (1 << 4);
const PAGING: u64 = 1 << 31;
const CACHE_MODE: u64 = PAGING | (1 << 30) | (1 << 29);

fn physical_limit(policy: &CachePolicyInfo, read_cr0: impl FnOnce() -> u64) -> Result<u64, u32> {
    if policy.flags & REQUIRED != REQUIRED {
        return Err(MTRR);
    }
    if policy.flags & !KNOWN != 0 || policy.reserved0 != 0 {
        return Err(LEDGER);
    }
    let live = read_cr0() & CACHE_MODE;
    if live != PAGING || live != policy.cr0_snapshot & CACHE_MODE {
        return Err(LEDGER);
    }
    let bits = policy.physical_address_bits;
    if !(32..=52).contains(&bits) {
        return Err(LEDGER);
    }
    Ok(1u64 << bits)
}

fn prove_uc(
    policy: &CachePolicyInfo, base: u64, len: u64,
    read_cr0: impl FnOnce() -> u64, read_pat: impl FnOnce() -> u64,
) -> u32 {
    prove_entry(policy, base, len, (3, UC, NOT_UC), read_cr0, read_pat)
}

/// Check that this entry of the PAT has this type, or return the error.
fn prove_entry(
    policy: &CachePolicyInfo, base: u64, len: u64, (entry, kind, error): (u32, u32, u32),
    read_cr0: impl FnOnce() -> u64, read_pat: impl FnOnce() -> u64,
) -> u32 {
    if len == 0 || (base | len) & 4095 != 0 {
        return INPUT;
    }
    let limit = match physical_limit(policy, read_cr0) {
        Ok(limit) => limit,
        Err(status) => return status,
    };
    let Some(end) = base.checked_add(len) else { return OVERFLOW };
    if end > limit {
        return OVERFLOW;
    }
    // Compare the full PAT before trusting one of its entries.
    let pat = read_pat();
    if pat != policy.pat_msr || pat & 0xff != u64::from(WB) {
        return LEDGER;
    }
    if (pat >> (8 * entry)) & 0xff != u64::from(kind) {
        return error;
    }
    0
}

/// Check an aligned MMIO range against the captured and live PAT/CR0 state.
/// No memory in the physical interval is accessed.
///
/// # Safety
/// Caller runs at CPL0 on the PAT-capable target with a stable readable policy.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_range_is_uc(
    info: *const CachePolicyInfo, base: u64, len: u64,
) -> u32 {
    if info.is_null() || !info.is_aligned() || len == 0 || (base | len) & 4095 != 0 {
        return INPUT;
    }
    // SAFETY: the caller keeps the aligned snapshot live throughout the proof.
    let policy = unsafe { &*info };
    prove_uc(policy, base, len, live_cr0, live_pat)
}

/// The same for the frame buffer, whose pages select entry 1.
///
/// # Safety
/// As for `cache_policy_range_is_uc`.
#[cfg(not(test))]
pub unsafe fn cache_policy_range_is_wc(info: *const CachePolicyInfo, base: u64, len: u64) -> u32 {
    if info.is_null() || !info.is_aligned() {
        return INPUT;
    }
    // SAFETY: the caller keeps the aligned snapshot live throughout the proof.
    prove_entry(unsafe { &*info }, base, len, (1, WC, NOT_WC), live_cr0, live_pat)
}

/// The PAT with write combining in entry 1, which the frame buffer uses. The
/// other entries stay as the firmware set them.
const fn with_write_combining(pat: u64) -> u64 {
    pat & !0xff00 | (WC as u64) << 8
}

/// Let page tables ask for write combining with their PWT bit alone. The other
/// processors take the PAT over from the snapshot.
///
/// # Safety
/// Runs once at CPL0 with interrupts off, before the snapshot is captured and
/// while no page in use selects entry 1.
#[cfg(target_os = "none")]
pub unsafe fn enable_write_combining() {
    let pat = with_write_combining(live_pat());
    // SAFETY: the target has a PAT. Caches and translations are flushed around
    // the change, as the processor's manual asks for.
    unsafe {
        core::arch::asm!(
            "wbinvd", "wrmsr", "wbinvd", "mov {root}, cr3", "mov cr3, {root}",
            root = out(reg) _, in("ecx") 0x277, in("eax") pat as u32, in("edx") (pat >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(not(test))]
pub(crate) fn live_cr0() -> u64 {
    let value: u64;
    // SAFETY: CPL0 read of CR0 with no control state changes.
    unsafe { core::arch::asm!("mov {}, cr0", out(reg) value, options(nostack, preserves_flags)) };
    value
}

#[cfg(not(test))]
pub(crate) fn live_pat() -> u64 {
    // SAFETY: IA32_PAT is available on the target.
    unsafe { read_msr(0x277) }
}

#[cfg(not(test))]
unsafe fn read_msr(index: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: the caller selects a supported register and runs at CPL0.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") index, out("eax") low, out("edx") high,
                         options(nostack, preserves_flags));
    }
    (u64::from(high) << 32) | u64::from(low)
}

const NOT_WB: u32 = 9;
const WC_SUPPORTED: u32 = 1 << 4;

fn legal_pat(pat: u64) -> bool {
    pat.to_le_bytes().iter().all(|&b| matches!(b, 0 | 1 | 4..=7))
}

fn legal_mtrr(kind: u32, wc: bool) -> bool {
    matches!(kind, UC | WT | 5 | WB) || (kind == 1 && wc)
}

fn validate_ranges(
    policy: &CachePolicyInfo, ranges: &[MtrrRange], limit: u64,
) -> Result<(), u32> {
    let wc = policy.flags & WC_SUPPORTED != 0;
    if policy.flags & FIXED_ENABLED != 0 {
        for msr in &policy.fixed_mtrrs {
            if !msr.to_le_bytes().iter().all(|&kind| legal_mtrr(kind.into(), wc)) {
                return Err(LEDGER);
            }
        }
    }
    for range in ranges {
        if range.flags == 0 {
            continue;
        }
        let size = range.end.checked_sub(range.base).ok_or(LEDGER)?;
        if range.flags != 1 || range.base & 4095 != 0 || range.end > limit
            || !size.is_power_of_two() || range.base & size.wrapping_sub(1) != 0
            || !legal_mtrr(range.memory_type, wc)
        {
            return Err(LEDGER);
        }
    }
    Ok(())
}

fn prove_segments(
    policy: &CachePolicyInfo, ranges: &[MtrrRange], base: u64, length: u64, required: u32,
    limit: u64,
) -> Result<(), u32> {
    validate_ranges(policy, ranges, limit)?;
    let end = base.checked_add(length).ok_or(OVERFLOW)?;
    if end > limit {
        return Err(OVERFLOW);
    }
    let mut cursor = base;
    while cursor < end {
        let segment = if policy.flags & FIXED_ENABLED != 0 && cursor < 0x100000 {
            fixed_segment(policy, cursor)
        } else {
            variable_segment((policy.mtrr_def_type & 255) as u32, ranges, cursor)
        };
        let (kind, next) = segment.ok_or(NOT_WB)?;
        // Both public predicates historically use NOT_WB for type mismatch.
        if kind != required {
            return Err(NOT_WB);
        }
        if next <= cursor {
            return Err(LEDGER);
        }
        cursor = next;
    }
    Ok(())
}

unsafe fn prove_mtrr(
    policy: &CachePolicyInfo, base: u64, length: u64, required: u32,
    read_cr0: impl FnOnce() -> u64, read_pat: impl FnOnce() -> u64,
) -> Result<(), u32> {
    let limit = physical_limit(policy, read_cr0)?;
    // PAT permits WC regardless of MTRR_CAP.WC and permits UC-minus.
    if !legal_pat(policy.pat_msr) {
        return Err(LEDGER);
    }
    if policy.pat_msr & 255 != u64::from(WB) {
        return Err(NOT_WB);
    }
    if read_pat() != policy.pat_msr {
        return Err(LEDGER);
    }
    let def = policy.mtrr_def_type;
    let cap = policy.mtrr_cap;
    let fixed = policy.flags & FIXED_ENABLED != 0;
    let wc = policy.flags & WC_SUPPORTED != 0;
    if def & !0xcff != 0 || def & (1 << 11) == 0 || (def & (1 << 10) != 0) != fixed
        || (cap & (1 << 8) != 0) != fixed || (cap & (1 << 10) != 0) != wc
        || cap & 255 != u64::from(policy.variable_count) || !legal_mtrr((def & 255) as u32, wc)
    {
        return Err(LEDGER);
    }
    let ptr = policy.ranges_pointer;
    if policy.variable_count > policy.variable_capacity || policy.variable_count > 32
        || ptr == 0 || ptr & 7 != 0
    {
        return Err(LEDGER);
    }
    let storage = u64::from(policy.variable_capacity) * size_of::<MtrrRange>() as u64;
    let table_end = ptr.checked_add(storage).ok_or(LEDGER)?;
    let header = policy as *const CachePolicyInfo as u64;
    let header_end = header.checked_add(size_of::<CachePolicyInfo>() as u64).ok_or(LEDGER)?;
    if ptr < header_end && header < table_end {
        return Err(LEDGER);
    }
    // SAFETY: the caller keeps the table resident and initialized. Checked the
    // capacity, record count, alignment, address arithmetic and disjointness.
    let ranges = unsafe {
        core::slice::from_raw_parts(ptr as *const MtrrRange, policy.variable_count as usize)
    };
    prove_segments(policy, ranges, base, length, required, limit)
}

#[cfg(not(test))]
unsafe fn check_mtrr(info: *const CachePolicyInfo, base: u64, len: u64, kind: u32) -> u32 {
    if info.is_null() || !info.is_aligned() || len == 0 || (base | len) & 4095 != 0 {
        return INPUT;
    }
    // SAFETY: callers guarantee a resident policy, table and privileged CPU access.
    unsafe { prove_mtrr(&*info, base, len, kind, live_cr0, live_pat) }.err().unwrap_or(0)
}

/// # Safety
/// Caller runs at CPL0 with a stable readable policy and normalized range table.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_range_is_wb(
    info: *const CachePolicyInfo, base: u64, len: u64,
) -> u32 {
    // SAFETY: caller holds the snapshot stable throughout the walk.
    unsafe { check_mtrr(info, base, len, WB) }
}

/// # Safety
/// Caller runs at CPL0 with a stable readable policy and normalized range table.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_range_is_mtrr_uc(
    info: *const CachePolicyInfo, base: u64, len: u64,
) -> u32 {
    // SAFETY: caller holds the snapshot stable throughout the walk.
    unsafe { check_mtrr(info, base, len, UC) }
}

const CPU: u32 = 2;
const MSR: u32 = 6;
const PAT: u32 = 7;

fn fixed_register(index: usize) -> u32 {
    match index {
        0 => 0x250,
        1 | 2 => 0x257 + index as u32,
        _ => 0x268 + (index as u32 - 3),
    }
}

fn empty_range(row: &MtrrRange) -> bool {
    row.base == 0 && row.end == 0 && row.memory_type == 0 && row.flags == 0
}

fn verify_variable(
    row: &MtrrRange, base: u64, mask: u64, limit: u64, wc: bool,
) -> Result<(), u32> {
    const ENABLED: u64 = 1 << 11;
    if row.flags > 1 {
        return Err(LEDGER);
    }
    if (mask & ENABLED != 0) != (row.flags == 1) {
        return Err(MSR);
    }
    if row.flags == 0 {
        return if empty_range(row) { Ok(()) } else { Err(LEDGER) };
    }
    let pages = (limit - 1) & !4095;
    if base & !(pages | 255) != 0 || mask & !(pages | ENABLED) != 0 {
        return Err(MTRR);
    }
    let size = row.end.checked_sub(row.base).ok_or(LEDGER)?;
    if row.end > limit || size < 4096 || !size.is_power_of_two() || row.base & (size - 1) != 0 {
        return Err(LEDGER);
    }
    if !legal_mtrr(row.memory_type, wc) {
        return Err(MTRR);
    }
    if base != (row.base | u64::from(row.memory_type)) || mask != ((pages & !(size - 1)) | ENABLED) {
        return Err(MSR);
    }
    Ok(())
}

fn compare_snapshot(
    p: &CachePolicyInfo, rows: &[MtrrRange], cr0: u64, mut msr: impl FnMut(u32) -> u64,
) -> Result<(), u32> {
    if cr0 & CACHE_MODE != PAGING || p.cr0_snapshot & CACHE_MODE != PAGING {
        return Err(CPU);
    }
    if msr(0x277) != p.pat_msr {
        return Err(MSR);
    }
    if p.pat_msr & 255 != u64::from(WB) || !legal_pat(p.pat_msr) {
        return Err(PAT);
    }
    let cap = msr(0xfe);
    if cap != p.mtrr_cap {
        return Err(MSR);
    }
    let wc = p.flags & WC_SUPPORTED != 0;
    if cap & 255 != u64::from(p.variable_count) || (cap & (1 << 10) != 0) != wc {
        return Err(LEDGER);
    }
    let def = msr(0x2ff);
    if def != p.mtrr_def_type {
        return Err(MSR);
    }
    if def & !0xcff != 0 || def & (1 << 11) == 0 {
        return Err(MTRR);
    }
    let fixed = p.flags & FIXED_ENABLED != 0;
    if (def & (1 << 10) != 0) != fixed {
        return Err(LEDGER);
    }
    if (fixed && cap & (1 << 8) == 0) || !legal_mtrr((def & 255) as u32, wc) {
        return Err(MTRR);
    }
    for (i, &word) in p.fixed_mtrrs.iter().enumerate() {
        if fixed {
            if msr(fixed_register(i)) != word {
                return Err(MSR);
            }
            if !word.to_le_bytes().iter().all(|&b| legal_mtrr(b.into(), wc)) {
                return Err(MTRR);
            }
        } else if word != 0 {
            return Err(LEDGER);
        }
    }
    let limit = 1u64.checked_shl(p.physical_address_bits).ok_or(LEDGER)?;
    for (i, row) in rows.iter().enumerate() {
        if i < p.variable_count as usize {
            let index = 0x200 + 2 * i as u32;
            verify_variable(row, msr(index), msr(index + 1), limit, wc)?;
        } else if !empty_range(row) {
            return Err(LEDGER);
        }
    }
    Ok(())
}

unsafe fn verify_snapshot(
    p: &CachePolicyInfo, cr0: impl FnOnce() -> u64, msr: impl FnMut(u32) -> u64,
) -> Result<(), u32> {
    if p.flags & REQUIRED != REQUIRED || p.flags & !KNOWN != 0 || p.last_error != 0
        || p.reserved0 != 0 || !(32..=52).contains(&p.physical_address_bits)
        || !(1..=32).contains(&p.variable_capacity) || p.variable_count > p.variable_capacity
        || p.ranges_pointer == 0 || p.ranges_pointer & 7 != 0
    {
        return Err(LEDGER);
    }
    let start = p as *const CachePolicyInfo as u64;
    let end = start.checked_add(size_of::<CachePolicyInfo>() as u64).ok_or(OVERFLOW)?;
    let bytes = u64::from(p.variable_capacity) * size_of::<MtrrRange>() as u64;
    let table_end = p.ranges_pointer.checked_add(bytes).ok_or(OVERFLOW)?;
    if start < table_end && p.ranges_pointer < end {
        return Err(LEDGER);
    }
    // SAFETY: caller keeps all slots initialized. Layout and count checked above.
    let rows = unsafe {
        core::slice::from_raw_parts(p.ranges_pointer as *const MtrrRange, p.variable_capacity as usize)
    };
    compare_snapshot(p, rows, cr0(), msr)
}

/// # Safety
/// Caller runs at CPL0 with a readable, stable snapshot and backing table,
/// including initialized unused slots. PAT and MTRRs must be supported.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_verify_live_snapshot(info: *const CachePolicyInfo) -> u32 {
    if info.is_null() || !info.is_aligned() {
        return INPUT;
    }
    // SAFETY: the target supports these registers. Variable indices are bounded
    // by live MTRR_CAP and fixed registers are read only when supported.
    let read = |index: u32| unsafe { read_msr(index) };
    // SAFETY: caller keeps both records readable and stable for the complete check.
    unsafe { verify_snapshot(&*info, live_cr0, read) }.err().unwrap_or(0)
}

const PAGING_ERROR: u32 = 3;
const CAPACITY: u32 = 4;
const FEATURES: u64 = (1 << 2) | (1 << 18) | (1 << 19);

fn normalize(base_raw: u64, mask_raw: u64, limit: u64, wc: bool) -> Result<MtrrRange, u32> {
    if mask_raw & 0x800 == 0 {
        return Ok(MtrrRange::default());
    }
    let pages = (limit - 1) & !4095;
    if mask_raw & !(pages | 0x800) != 0 || base_raw & !(pages | 255) != 0 {
        return Err(MTRR);
    }
    let memory_type = (base_raw & 255) as u32;
    let base = base_raw & pages;
    let size = (!mask_raw & pages).checked_add(4096).ok_or(MTRR)?;
    if !legal_mtrr(memory_type, wc) || !size.is_power_of_two() || base & (size - 1) != 0
        || mask_raw & pages != pages & !(size - 1)
    {
        return Err(MTRR);
    }
    let end = base.checked_add(size).filter(|&end| end <= limit).ok_or(MTRR)?;
    Ok(MtrrRange { base, end, memory_type, flags: 1 })
}

fn capture_registers(
    p: &mut CachePolicyInfo, rows: &mut [MtrrRange], mut read: impl FnMut(u32) -> u64,
) -> Result<(), u32> {
    p.pat_msr = read(0x277);
    if !legal_pat(p.pat_msr) || p.pat_msr & 255 != u64::from(WB) {
        return Err(PAT);
    }
    p.mtrr_cap = read(0xfe);
    let count = (p.mtrr_cap & 255) as u32;
    if count > p.variable_capacity {
        return Err(CAPACITY);
    }
    p.variable_count = count;
    let wc = p.mtrr_cap & (1 << 10) != 0;
    let def = read(0x2ff);
    p.mtrr_def_type = def;
    if def & !0xcff != 0 || def & (1 << 11) == 0 || !legal_mtrr((def & 255) as u32, wc) {
        return Err(MTRR);
    }
    let fixed = def & (1 << 10) != 0;
    if fixed {
        if p.mtrr_cap & (1 << 8) == 0 {
            return Err(MTRR);
        }
        for (i, word) in p.fixed_mtrrs.iter_mut().enumerate() {
            *word = read(fixed_register(i));
            if !word.to_le_bytes().iter().all(|&b| legal_mtrr(b.into(), wc)) {
                return Err(MTRR);
            }
        }
    }
    let limit = 1u64.checked_shl(p.physical_address_bits).ok_or(CPU)?;
    for (i, row) in rows.iter_mut().take(count as usize).enumerate() {
        let index = 0x200 + 2 * i as u32;
        *row = normalize(read(index), read(index + 1), limit, wc)?;
    }
    p.flags = REQUIRED;
    if wc { p.flags |= WC_SUPPORTED; }
    if fixed { p.flags |= FIXED_ENABLED; }
    Ok(())
}

unsafe fn capture(
    cpu: u64, paging: u64, output: u64, storage: u64, capacity: u32,
    read_cr0: impl FnOnce() -> u64, read: impl FnMut(u32) -> u64,
) -> Result<(), u32> {
    let buffers = [
        (cpu, size_of::<CpuInfo>() as u64),
        (paging, size_of::<PagingInfo>() as u64),
        (output, size_of::<CachePolicyInfo>() as u64),
        (storage, u64::from(capacity) * size_of::<MtrrRange>() as u64),
    ];
    if buffers.iter().any(|&(ptr, _)| ptr == 0 || ptr & 7 != 0) {
        return Err(INPUT);
    }
    if !(1..=32).contains(&capacity) {
        return Err(CAPACITY);
    }
    for &(start, len) in &buffers {
        start.checked_add(len).ok_or(OVERFLOW)?;
    }
    for (i, &(start, len)) in buffers.iter().enumerate() {
        if buffers.iter().take(i).any(|&(other, bytes)| start < other + bytes && other < start + len) {
            return Err(INPUT);
        }
    }
    // SAFETY: caller supplies readable snapshots, checked for layout and overlap.
    let (cpu, paging) = unsafe { (&*(cpu as *const CpuInfo), &*(paging as *const PagingInfo)) };
    if cpu.features() & FEATURES != FEATURES {
        return Err(CPU);
    }
    if paging.flags & 1 == 0 {
        return Err(PAGING_ERROR);
    }
    let bits = u32::from(cpu.physical_address_bits);
    if !(32..=52).contains(&bits) {
        return Err(CPU);
    }
    if bits != paging.physical_address_bits {
        return Err(PAGING_ERROR);
    }
    let cr0 = read_cr0();
    if cr0 & CACHE_MODE != PAGING || paging.cr0 & CACHE_MODE != PAGING {
        return Err(PAGING_ERROR);
    }
    let p = output as *mut CachePolicyInfo;
    let slots = storage as *mut MtrrRange;
    // SAFETY: both disjoint outputs are writable and exclusively owned. Initialize
    // all bytes, including disabled and spare slots, before making references.
    let (policy, rows) = unsafe {
        p.write(CachePolicyInfo {
            physical_address_bits: bits, cr0_snapshot: cr0, ranges_pointer: storage,
            variable_capacity: capacity, ..CachePolicyInfo::default()
        });
        slots.write_bytes(0, capacity as usize);
        (&mut *p, core::slice::from_raw_parts_mut(slots, capacity as usize))
    };
    let result = capture_registers(policy, rows, read);
    policy.last_error = result.err().unwrap_or(0);
    result
}

/// # Safety
/// Caller supplies stable CPU and paging records and exclusive writable
/// output buffers. CPU features must describe the executing CPL0 processor.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn cache_policy_capture(
    cpu: u64, paging: u64, output: u64, storage: u64, capacity: u32,
) -> u32 {
    // SAFETY: capture checks CPU features, MTRR capabilities and slot bounds
    // before selecting any MSR on the caller's processor.
    let read = |index| unsafe { read_msr(index) };
    // SAFETY: buffers remain resident and stable under the caller's contract.
    unsafe { capture(cpu, paging, output, storage, capacity, live_cr0, read) }.err().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fixed_bytes_override_variable_ranges_up_to_one_mib() {
        let range = MtrrRange { base: 0, end: 0x200000, memory_type: WB, flags: 1 };
        let mut policy = CachePolicyInfo {
            flags: FIXED_ENABLED, variable_count: 1, variable_capacity: 1,
            ranges_pointer: &range as *const MtrrRange as u64, ..CachePolicyInfo::default()
        };
        for (i, word) in policy.fixed_mtrrs.iter_mut().enumerate() {
            for byte in 0..8 {
                *word |= ((i * 8 + byte) as u64) << (byte * 8);
            }
        }
        let mut boundary = 0;
        let mut cursor = 0;
        for slot in 0..88 {
            let size = match slot { 0..=7 => 65536, 8..=23 => 16384, _ => 4096 };
            for address in [cursor, cursor + size - 1] {
                // SAFETY: snapshot, range and separate output remain live.
                let kind = unsafe { cache_policy_type_at_segment(&policy, address, &mut boundary) };
                assert_eq!((kind, boundary), (slot, cursor + size));
            }
            cursor += size;
        }
        assert_eq!(cursor, 0x100000);
        // SAFETY: same live fixture at the first variable address.
        let kind = unsafe { cache_policy_type_at_segment(&policy, cursor, &mut boundary) };
        assert_eq!((kind, boundary), (WB, 0x200000));
    }

    #[test]
    fn variable_walk_stops_at_the_nearest_change_in_either_direction() {
        let outer = MtrrRange { base: 4096, end: 32768, memory_type: WB, flags: 1 };
        let inner = MtrrRange { base: 8192, end: 16384, memory_type: WT, flags: 1 };
        let uc = MtrrRange { base: 8192, end: 12288, memory_type: UC, flags: 1 };
        for ranges in [[outer, inner], [inner, outer]] {
            assert_eq!(variable_segment(UC, &ranges, 0), Some((UC, 4096)));
            assert_eq!(variable_segment(UC, &ranges, 4096), Some((WB, 8192)));
            assert_eq!(variable_segment(UC, &ranges, 8192), Some((WT, 16384)));
            assert_eq!(variable_segment(UC, &ranges, 16384), Some((WB, 32768)));
            assert_eq!(variable_segment(UC, &ranges, 32768), Some((UC, u64::MAX)));
        }
        assert_eq!(variable_segment(WB, &[outer, inner, uc], 8192), Some((UC, 12288)));
        let disabled = MtrrRange { flags: 0, ..uc };
        assert_eq!(variable_segment(WB, &[disabled], 0), Some((WB, u64::MAX)));
    }

    #[test]
    fn undefined_overlap_does_not_publish_a_boundary() {
        let wb = MtrrRange { base: 0, end: 8192, memory_type: WB, flags: 1 };
        let ranges = [wb, MtrrRange { memory_type: 1, ..wb }];
        let policy = CachePolicyInfo {
            variable_count: 2, variable_capacity: 2, ranges_pointer: ranges.as_ptr() as u64,
            ..CachePolicyInfo::default()
        };
        let mut boundary = 123;
        // SAFETY: the input table and separate output remain live.
        let kind = unsafe { cache_policy_type_at_segment(&policy, 0, &mut boundary) };
        assert_eq!((kind, boundary), (u32::MAX, 123));
    }
}

#[cfg(test)]
mod uc_tests {
    use super::*;

    fn snapshot() -> CachePolicyInfo {
        CachePolicyInfo {
            flags: REQUIRED, cr0_snapshot: PAGING, physical_address_bits: 36,
            pat_msr: 0x0007_0406_0007_0406, ..CachePolicyInfo::default()
        }
    }

    #[test]
    fn require_the_full_snapshot_and_strict_uc_at_index_three() {
        let mut p = snapshot();
        let check = |p: &CachePolicyInfo| prove_uc(p, 0, 4096, || PAGING, || p.pat_msr);
        assert_eq!(check(&p), 0);
        assert_eq!(prove_uc(&p, 0, 4096, || PAGING, || p.pat_msr ^ (1 << 56)), LEDGER);
        p.pat_msr |= 7 << 24; // UC- is not strict UC.
        assert_eq!(check(&p), NOT_UC);
        p.pat_msr &= !0xff;
        assert_eq!(check(&p), LEDGER);
    }

    #[test]
    fn only_entry_one_changes_for_write_combining() {
        assert_eq!(with_write_combining(0x0007_0406_0007_0406), 0x0007_0406_0007_0106);
        let mut p = snapshot();
        let check = |p: &CachePolicyInfo| {
            prove_entry(p, 0, 4096, (1, WC, NOT_WC), || PAGING, || p.pat_msr)
        };
        p.pat_msr = 0x0007_0406_0007_0406;
        assert_eq!(check(&p), NOT_WC);
        p.pat_msr = with_write_combining(p.pat_msr);
        assert_eq!(check(&p), 0);
        assert_eq!(prove_uc(&p, 0, 4096, || PAGING, || p.pat_msr), 0);
    }

    #[test]
    fn reject_stale_control_state_before_reading_the_msr() {
        let mut p = snapshot();
        for value in [0, PAGING | (1 << 29), PAGING | (1 << 30)] {
            assert_eq!(prove_uc(&p, 0, 4096, || value, || unreachable!()), LEDGER);
        }
        p.cr0_snapshot = 0;
        assert_eq!(prove_uc(&p, 0, 4096, || PAGING, || unreachable!()), LEDGER);
        p.flags = 0;
        assert_eq!(prove_uc(&p, 0, 4096, || unreachable!(), || unreachable!()), MTRR);
    }

    #[test]
    fn entire_nonempty_leaf_must_fit_the_physical_width() {
        let p = snapshot();
        let limit = 1u64 << 36;
        let check = |base, len| prove_uc(&p, base, len, || PAGING, || p.pat_msr);
        assert_eq!(check(limit - 4096, 4096), 0);
        assert_eq!(check(limit - 4096, 8192), OVERFLOW);
        assert_eq!(check(u64::MAX - 4095, 4096), OVERFLOW);
        assert_eq!(check(1, 4096), INPUT);
        assert_eq!(check(0, 0), INPUT);
        assert_eq!(check(0, 4095), INPUT);
    }
}

#[cfg(test)]
mod range_tests {
    use super::*;

    fn snapshot(ranges: &[MtrrRange]) -> CachePolicyInfo {
        CachePolicyInfo {
            flags: REQUIRED,
            cr0_snapshot: PAGING,
            physical_address_bits: 36,
            pat_msr: 0x0007_0406_0007_0106, // PAT WC is legal even without MTRR WC.
            variable_count: ranges.len() as u32,
            variable_capacity: ranges.len() as u32,
            ranges_pointer: ranges.as_ptr() as u64,
            mtrr_def_type: 0x806,
            mtrr_cap: ranges.len() as u64,
            ..CachePolicyInfo::default()
        }
    }

    #[test]
    fn check_every_segment_for_both_predicates() {
        let ranges = [MtrrRange { base: 8192, end: 16384, memory_type: UC, flags: 1 }];
        let p = snapshot(&ranges);
        // SAFETY: policy points into the live local range array.
        let check = |base, len, kind| unsafe {
            prove_mtrr(&p, base, len, kind, || PAGING, || p.pat_msr)
        };
        assert_eq!(check(0, 8192, WB), Ok(()));
        assert_eq!(check(0, 20480, WB), Err(NOT_WB));
        assert_eq!(check(8192, 8192, UC), Ok(()));
        assert_eq!(check(8192, 12288, UC), Err(NOT_WB));
        assert_eq!(check(16384, 4096, WB), Ok(()));
        assert_eq!(check(1 << 36, 4096, WB), Err(OVERFLOW));
    }

    #[test]
    fn reject_invalid_tables_outside_the_requested_leaf() {
        let mut ranges = [MtrrRange { base: 8192, end: 16384, memory_type: 1, flags: 1 }];
        let mut p = snapshot(&ranges);
        // SAFETY: the range array remains live and aliased layouts are rejected.
        let check = |p: &CachePolicyInfo| unsafe {
            prove_mtrr(p, 0, 4096, WB, || PAGING, || p.pat_msr)
        };
        assert_eq!(check(&p), Err(LEDGER));
        p.mtrr_cap |= 1 << 10;
        p.flags |= WC_SUPPORTED;
        assert_eq!(check(&p), Ok(()));
        ranges[0].end += 4096;
        p.ranges_pointer = ranges.as_ptr() as u64;
        assert_eq!(check(&p), Err(LEDGER));
        p.ranges_pointer = &p as *const CachePolicyInfo as u64;
        assert_eq!(check(&p), Err(LEDGER));
    }

    #[test]
    fn distinguish_stale_pat_invalid_encodings_and_wrong_type() {
        let mut p = snapshot(&[]);
        // SAFETY: the snapshot describes an empty table with a non-null aligned pointer.
        unsafe {
            assert_eq!(prove_mtrr(&p, 0, 4096, WB, || PAGING, || 0), Err(LEDGER));
            p.pat_msr = 0;
            assert_eq!(prove_mtrr(&p, 0, 4096, WB, || PAGING, || unreachable!()), Err(NOT_WB));
            p.pat_msr = 0x0206;
            assert_eq!(prove_mtrr(&p, 0, 4096, WB, || PAGING, || unreachable!()), Err(LEDGER));
        }
    }

    #[test]
    fn fixed_to_default_transition_rechecks_type() {
        let mut p = snapshot(&[]);
        p.flags |= FIXED_ENABLED;
        p.mtrr_cap = 1 << 8;
        p.mtrr_def_type = 0xc00;
        p.fixed_mtrrs.fill(0x0606_0606_0606_0606);
        // SAFETY: policy has a valid empty range table and inline fixed registers.
        unsafe {
            assert_eq!(prove_mtrr(&p, 0, 0x100000, WB, || PAGING, || p.pat_msr), Ok(()));
            assert_eq!(prove_mtrr(&p, 0xff000, 8192, WB, || PAGING, || p.pat_msr), Err(NOT_WB));
        }
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    const EMPTY: MtrrRange = MtrrRange { base: 0, end: 0, memory_type: 0, flags: 0 };

    fn policy(rows: &[MtrrRange]) -> CachePolicyInfo {
        CachePolicyInfo {
            flags: REQUIRED, cr0_snapshot: PAGING, physical_address_bits: 36,
            variable_count: 1, variable_capacity: rows.len() as u32,
            ranges_pointer: rows.as_ptr() as u64, pat_msr: 6,
            mtrr_cap: 1, mtrr_def_type: 0x806, ..CachePolicyInfo::default()
        }
    }

    #[test]
    fn verify_live_variable_pair_and_reject_dirty_tail() {
        let active = MtrrRange { base: 0x4000, end: 0x6000, memory_type: WB, flags: 1 };
        let rows = [active, EMPTY];
        let p = policy(&rows);
        let check = |p: &CachePolicyInfo, changed: u32| {
            let read = |index| {
                let word = match index {
                    0x277 => 6, 0xfe => 1, 0x2ff => 0x806,
                    0x200 => 0x4006, 0x201 => ((1u64 << 36) - 8192) | 0x800,
                    _ => panic!("unexpected register"),
                };
                if index == changed { word ^ 0x2000 } else { word }
            };
            // SAFETY: callers supply initialized local arrays covering capacity.
            unsafe { verify_snapshot(p, || PAGING, read) }
        };
        assert_eq!(check(&p, 0), Ok(()));
        for register in [0x277, 0xfe, 0x2ff, 0x200, 0x201] {
            assert_eq!(check(&p, register), Err(MSR));
        }
        let dirty = [active, active];
        assert_eq!(check(&policy(&dirty), 0), Err(LEDGER));
    }

    #[test]
    fn fixed_register_order_and_disabled_variable_slot() {
        let rows = [EMPTY];
        let mut p = policy(&rows);
        p.flags |= FIXED_ENABLED;
        p.mtrr_cap |= 1 << 8;
        p.mtrr_def_type |= 1 << 10;
        let mut observed = Vec::new();
        let read = |index| {
            observed.push(index);
            match index {
                0x277 => 6, 0xfe => 0x101, 0x2ff => 0xc06, _ => 0,
            }
        };
        // SAFETY: one initialized slot is resident and the reads are simulated.
        assert_eq!(unsafe { verify_snapshot(&p, || PAGING, read) }, Ok(()));
        assert_eq!(observed, [0x277, 0xfe, 0x2ff, 0x250, 0x258, 0x259, 0x268,
                             0x269, 0x26a, 0x26b, 0x26c, 0x26d, 0x26e, 0x26f, 0x200, 0x201]);
    }

    #[test]
    fn reject_bad_layout_before_register_reads() {
        let rows = [EMPTY];
        let mut p = policy(&rows);
        p.ranges_pointer = u64::MAX - 7;
        // SAFETY: malformed table layout is rejected before borrowing any row.
        let check = |p: &CachePolicyInfo| unsafe {
            verify_snapshot(p, || unreachable!(), |_| unreachable!())
        };
        assert_eq!(check(&p), Err(OVERFLOW));
        p.ranges_pointer = &p as *const CachePolicyInfo as u64;
        assert_eq!(check(&p), Err(LEDGER));
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    #[repr(align(8))]
    struct AlignedCpu(CpuInfo);

    fn cpu() -> AlignedCpu {
        AlignedCpu(CpuInfo {
            features_words: [FEATURES as u32, 0],
            physical_address_bits: 36, ..CpuInfo::default()
        })
    }

    fn paging() -> PagingInfo {
        PagingInfo { flags: 1, physical_address_bits: 36, cr0: PAGING, ..PagingInfo::default() }
    }

    fn registers(index: u32) -> u64 {
        match index {
            0x277 => 0x0007_0106, 0xfe => 2, 0x2ff => 0x806,
            0x200 => 0x4006, 0x201 => ((1 << 36) - 8192) | 0x800,
            0x202 => u64::MAX, 0x203 => 0,
            _ => panic!("unexpected MSR"),
        }
    }

    #[test]
    fn capture_and_revalidate_with_disabled_and_unused_slots() {
        let cpu = cpu();
        let paging = paging();
        let mut p = CachePolicyInfo::default();
        let mut rows = [MtrrRange { base: 9, end: 11, memory_type: 7, flags: 1 }; 3];
        // SAFETY: live aligned inputs and disjoint output buffers with three slots.
        unsafe {
            capture(&cpu.0 as *const _ as u64, &paging as *const _ as u64,
                    &mut p as *mut _ as u64, rows.as_mut_ptr() as u64, 3,
                    || PAGING, registers).unwrap();
            assert_eq!(p.flags, REQUIRED);
            assert_eq!(p.variable_count, 2);
            assert_eq!(p.variable_capacity, 3);
            assert_eq!((rows[0].base, rows[0].end, rows[0].memory_type), (0x4000, 0x6000, WB));
            assert!(empty_range(&rows[1]) && empty_range(&rows[2]));
            verify_snapshot(&p, || PAGING, registers).unwrap();
            prove_mtrr(&p, 0, 32768, WB, || PAGING, || p.pat_msr).unwrap();
        }
    }

    #[test]
    fn early_errors_leave_output_untouched_but_register_failures_clear_validity() {
        let mut cpu = cpu();
        let paging = paging();
        let mut p = CachePolicyInfo { flags: 99, ..CachePolicyInfo::default() };
        let mut row = MtrrRange::default();
        let output = &mut p as *mut _ as u64;
        let table = &mut row as *mut _ as u64;
        let page = &paging as *const _ as u64;
        // SAFETY: all buffers are live. Aliased storage must be rejected before any write.
        unsafe {
            let source = &cpu.0 as *const _ as u64;
            assert_eq!(capture(source, page, output, output, 1, || unreachable!(),
                               |_| unreachable!()), Err(INPUT));
            assert_eq!(capture(source, page, output, table, 1, || 0, |_| unreachable!()), Err(PAGING_ERROR));
            assert_eq!(p.flags, 99);
            assert_eq!(capture(source, page, output, table, 1, || PAGING, registers), Err(CAPACITY));
            assert_eq!((p.flags, p.last_error), (0, CAPACITY));
            cpu.0.features_words = [0; 2];
            assert_eq!(capture(&cpu.0 as *const _ as u64, page, output, table, 1,
                               || unreachable!(), |_| unreachable!()), Err(CPU));
            assert_eq!(p.last_error, CAPACITY);
        }
    }

    #[test]
    fn invalid_mtrr_encodings_and_noncontiguous_masks_fail_closed() {
        let limit = 1u64 << 36;
        let mask = (limit - 8192) | 0x800;
        for base in [0x4007, 0x4001, 0x5006, 0x4106, limit | 6] {
            assert!(matches!(normalize(base, mask, limit, false), Err(MTRR)));
        }
        assert!(normalize(0x4001, mask, limit, true).is_ok());
        assert!(matches!(normalize(0x4006, mask ^ 0x8000, limit, true), Err(MTRR)));
        assert!(matches!(normalize(0x4006, mask | 2, limit, true), Err(MTRR)));
    }
}
