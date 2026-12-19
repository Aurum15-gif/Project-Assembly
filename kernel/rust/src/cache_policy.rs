//! Cache-policy snapshot captured by `cache_policy_capture`
//! (kernel/mm/cache_policy.asm, still NASM).
//!
//! Mirrors `CACHE_POLICY_INFO` in include/cache_policy.inc; the compile-time
//! assertions fail the build if the layouts diverge.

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

#[cfg(not(test))]
extern "sysv64" {
    /// Read-only proof that `[base, base + length)` is effectively UC through
    /// PAT entry 3 under the captured policy and the live PAT/CR0 state.
    /// Returns 0 on proof, otherwise a `CACHE_POLICY_ERROR_*` code.
    pub fn cache_policy_range_is_uc(info: *const CachePolicyInfo, base: u64, length: u64) -> u32;
}

const FIXED_ENABLED: u32 = 1 << 2;
const UC: u32 = 0;
const WT: u32 = 4;
const WB: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy)]
struct MtrrRange {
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
