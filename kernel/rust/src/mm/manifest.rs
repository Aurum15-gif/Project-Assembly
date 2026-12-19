//! Lookup and integrity checks for the firmware page-table manifest.
//! The alias guard builds the table under the global mutation lock. A published
//! table is immutable until invalidation. Only its lock owner may inspect a rebuild.

const SLOTS: usize = 65536;
const MAX_TABLES: u32 = 32768;
const MASK: usize = SLOTS - 1;

/// Two integer eightbytes return in RAX and RDX under the SysV ABI.
#[repr(C)]
#[derive(Debug, Default, PartialEq)]
pub struct ManifestResult {
    pub success: u64,
    pub value: u64,
}

fn available(ready: u32, owned: impl FnOnce() -> u32) -> bool {
    ready == 1 || owned() == 1
}

struct Manifest<'a> {
    slots: &'a [u64; SLOTS],
    count: u32,
}

impl<'a> Manifest<'a> {
    fn new(slots: &'a [u64; SLOTS], count: u32, generation: u64) -> Option<Self> {
        if generation == 0 || !(1..=MAX_TABLES).contains(&count) {
            return None;
        }
        Some(Self { slots, count })
    }

    fn find(&self, page: u64) -> Option<u64> {
        if page == 0 || page & 4095 != 0 {
            return None;
        }
        let mut index = ((page >> 12) as usize).wrapping_mul(0x7f4a7c15) & MASK;
        for _ in 0..SLOTS {
            let entry = *self.slots.get(index)?;
            if entry == 0 {
                return None;
            }
            if entry == (page | 1) {
                return Some(index as u64);
            }
            index = (index + 1) & MASK;
        }
        None
    }

    fn validate(&self) -> Option<u64> {
        let mut fingerprint = 0xcbf29ce484222325u64;
        let mut count = 0;
        for (index, &entry) in self.slots.iter().enumerate() {
            fingerprint = (fingerprint ^ index as u64 ^ entry).wrapping_mul(0x100000001b3);
            if entry != 0 {
                // Reject duplicates and rows unreachable along their probe chain.
                if self.find(entry - 1)? != index as u64 {
                    return None;
                }
                count += 1;
                if count > MAX_TABLES {
                    return None;
                }
            }
        }
        (count == self.count).then_some(fingerprint)
    }
}

#[cfg(not(test))]
unsafe fn inspect(read: impl FnOnce(Manifest<'_>) -> Option<u64>) -> ManifestResult {
    extern "sysv64" {
        static paging_alias_manifest_ready: core::sync::atomic::AtomicU32;
        static mut paging_alias_manifest_generation: u64;
        static mut paging_alias_manifest_count: u32;
        static mut paging_alias_manifest_hash: [u64; SLOTS];
        fn paging_global_lock_is_owned() -> u32;
    }
    // External BSS references must be RIP-relative in the flat image.
    let ready: *const core::sync::atomic::AtomicU32;
    let generation: *const u64;
    let count: *const u32;
    let slots: *const [u64; SLOTS];
    // SAFETY: compute addresses only. The assembly symbols are aligned BSS objects.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]", "lea {}, [rip + {}]",
            "lea {}, [rip + {}]", "lea {}, [rip + {}]",
            out(reg) ready, sym paging_alias_manifest_ready,
            out(reg) generation, sym paging_alias_manifest_generation,
            out(reg) count, sym paging_alias_manifest_count,
            out(reg) slots, sym paging_alias_manifest_hash,
            options(nomem, nostack, preserves_flags),
        );
    }
    // SAFETY: the ready word is aligned and published with a single x86 store.
    let state = unsafe { (*ready).load(core::sync::atomic::Ordering::Acquire) };
    // SAFETY: the ownership helper only reads the calling CPU's lock state.
    if !available(state, || unsafe { paging_global_lock_is_owned() }) {
        return ManifestResult::default();
    }
    // SAFETY: the caller guarantees stability of published storage, or owns the
    // lock during a private rebuild. The table is a fixed, aligned BSS array.
    let manifest = unsafe { Manifest::new(&*slots, *count, *generation) };
    match manifest.and_then(read) {
        Some(value) => ManifestResult { success: 1, value },
        None => ManifestResult::default(),
    }
}

/// # Safety
/// Caller must prevent invalidation while reading the sealed manifest.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_manifest_find(page: u64) -> ManifestResult {
    // SAFETY: caller keeps the manifest stable for the lookup.
    unsafe { inspect(|m| m.find(page)) }
}

/// # Safety
/// Caller must hold the global mutation lock through validation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_manifest_validate() -> ManifestResult {
    // SAFETY: caller serializes all changes to the table.
    unsafe { inspect(|m| m.validate()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Box<[u64; SLOTS]> {
        vec![0u64; SLOTS].into_boxed_slice().try_into().unwrap()
    }

    #[test]
    fn unpublished_tables_require_exact_lock_ownership() {
        assert!(available(1, || panic!("published lookup queried the lock")));
        assert!(available(0, || 1));
        assert!(!available(0, || 0));
        assert!(!available(0, || 2));
        let slots = table();
        assert!(Manifest::new(&slots, 1, 0).is_none());
        assert!(Manifest::new(&slots, 0, 1).is_none());
        assert!(Manifest::new(&slots, MAX_TABLES + 1, 1).is_none());
    }

    #[test]
    fn collision_wraps_and_fingerprint_includes_empty_slots() {
        let mut slots = table();
        let page = (1u64..=65536).find(|p| (p * 0x7f4a7c15) & 65535 == 65535).unwrap() << 12;
        let other = page + (65536 << 12);
        slots[MASK] = page + 1;
        slots[0] = other + 1;
        let m = Manifest::new(&slots, 2, 1).unwrap();
        assert_eq!(m.find(page), Some(MASK as u64));
        assert_eq!(m.find(other), Some(0));
        assert_eq!(m.find(0), None);
        assert_eq!(m.find(page + 1), None);
        let expected = (0..65536u64).fold(14695981039346656037u64, |hash, i| {
            let key = match i { 0 => other + 1, 65535 => page + 1, _ => 0 };
            (hash ^ i ^ key).wrapping_mul(1099511628211)
        });
        assert_eq!(m.validate(), Some(expected));
        assert_eq!(Manifest::new(&slots, 1, 1).unwrap().validate(), None);
        slots[MASK] = 0;
        assert_eq!(Manifest::new(&slots, 1, 1).unwrap().validate(), None);
        slots[MASK] = other + 1;
        assert_eq!(Manifest::new(&slots, 2, 1).unwrap().validate(), None);
    }

    #[test]
    fn malformed_full_table_has_a_bounded_miss() {
        let mut slots = table();
        slots.fill(1);
        let m = Manifest::new(&slots, 1, 1).unwrap();
        assert_eq!(m.find(4096), None);
        assert_eq!(m.validate(), None);
    }
}
