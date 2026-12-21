//! Automatic and explicit ext4 snapshot atime, mtime and ctime updates.

use super::ext4_rows::{MAX_NODES, NODE_SIZE, NAMESPACE_NODES};

const TIMES_SIZE: u64 = 48;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const DIRTY_CTIME: u8 = 0x10;
const DIRTY_MTIME: u8 = 0x20;
pub const NAMESPACE_BYTES: usize =
    NAMESPACE_NODES as usize + MAX_NODES as usize * (NODE_SIZE as usize + TIMES_SIZE as usize);

#[cfg(not(test))]
extern "C" {
    static mut ext4_namespace: [u8; NAMESPACE_BYTES];
    static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES as usize];
    static mut kernel_user_snapshot_dirty: u8;
    static mut kernel_tsc_hz: u64;
    static mut kernel_tsc_base: u64;
    static mut kernel_boot_epoch_seconds: u64;
}

#[cfg(test)]
#[repr(align(8))]
struct TestNamespace([u8; NAMESPACE_BYTES]);

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_namespace: TestNamespace = TestNamespace([0; NAMESPACE_BYTES]);
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES as usize] = [0; MAX_NODES as usize];
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_snapshot_dirty: u8 = 2;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_tsc_hz: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_tsc_base: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_boot_epoch_seconds: u64 = 0;

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image symbol address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as $pointer
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn namespace_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_namespace, *mut u8)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn namespace_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the matching aligned namespace storage.
    unsafe { core::ptr::addr_of_mut!(ext4_namespace).cast::<u8>() }
}
#[cfg(test)]
#[inline]
fn namespace_pointer() -> *mut u8 {
    // SAFETY: unit tests own the aligned namespace backing object.
    unsafe { core::ptr::addr_of_mut!(ext4_namespace.0).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the matching fixed-size dirty-row table.
    unsafe { core::ptr::addr_of_mut!(ext4_snapshot_dirty_rows).cast::<u8>() }
}
#[cfg(test)]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    // SAFETY: unit tests own the dirty-row table.
    unsafe { core::ptr::addr_of_mut!(ext4_snapshot_dirty_rows).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn snapshot_dirty_pointer() -> *const u8 {
    kernel_symbol_pointer!(kernel_user_snapshot_dirty, *const u8)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn snapshot_dirty_pointer() -> *const u8 {
    // SAFETY: the host harness exports the matching snapshot-state byte.
    unsafe { core::ptr::addr_of!(kernel_user_snapshot_dirty) }
}
#[cfg(test)]
#[inline]
fn snapshot_dirty_pointer() -> *const u8 {
    // SAFETY: unit tests own this snapshot-state byte.
    unsafe { core::ptr::addr_of!(kernel_user_snapshot_dirty) }
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_tsc_hz, *const u64)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    // SAFETY: the BSP timekeeping module or host harness exports this counter.
    unsafe { core::ptr::addr_of!(kernel_tsc_hz) }
}
#[cfg(test)]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    // SAFETY: unit tests own this clock setting.
    unsafe { core::ptr::addr_of!(kernel_tsc_hz) }
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_tsc_base, *const u64)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    // SAFETY: the BSP timekeeping module or host harness exports this counter.
    unsafe { core::ptr::addr_of!(kernel_tsc_base) }
}
#[cfg(test)]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    // SAFETY: unit tests own this clock setting.
    unsafe { core::ptr::addr_of!(kernel_tsc_base) }
}

#[cfg(target_os = "none")]
#[inline]
fn boot_epoch_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_boot_epoch_seconds, *const u64)
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn boot_epoch_pointer() -> *const u64 {
    // SAFETY: the BSP timekeeping module or host harness exports this counter.
    unsafe { core::ptr::addr_of!(kernel_boot_epoch_seconds) }
}
#[cfg(test)]
#[inline]
fn boot_epoch_pointer() -> *const u64 {
    // SAFETY: unit tests own this clock setting.
    unsafe { core::ptr::addr_of!(kernel_boot_epoch_seconds) }
}

/// Convert the calibrated counter sample to Unix seconds and nanoseconds.
fn timestamp_from_counter(epoch: u64, hz: u64, base: u64, counter: u64) -> Option<(u64, u64)> {
    if epoch == 0 || hz == 0 {
        return None;
    }
    let elapsed = counter.checked_sub(base)?;
    let seconds = epoch.checked_add(elapsed / hz)?;
    let remainder = elapsed % hz;
    let scaled = u128::from(remainder).checked_mul(u128::from(NSEC_PER_SEC))?;
    let nanoseconds = (scaled / u128::from(hz)) as u64;
    Some((seconds, nanoseconds))
}

#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available on the x86-64 BSP and has no memory effects.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn realtime_now() -> Option<(u64, u64)> {
    // SAFETY: these are stable BSP-owned counters published by timekeeping.rs.
    let epoch = unsafe { core::ptr::read_volatile(boot_epoch_pointer()) };
    let hz = unsafe { core::ptr::read_volatile(tsc_hz_pointer()) };
    let base = unsafe { core::ptr::read_volatile(tsc_base_pointer()) };
    timestamp_from_counter(epoch, hz, base, read_tsc())
}

/// Find the parallel timestamp slot for a complete, aligned namespace row.
fn timestamp_slot(row: *mut u8) -> Option<(u64, u64)> {
    let namespace = namespace_pointer() as u64;
    let row = row as u64;
    if namespace == 0 || row == 0 {
        return None;
    }
    let nodes = namespace.checked_add(NAMESPACE_NODES)?;
    let node_bytes = u64::from(MAX_NODES).checked_mul(NODE_SIZE)?;
    let nodes_end = nodes.checked_add(node_bytes)?;
    let row_end = row.checked_add(NODE_SIZE)?;
    if row < nodes || row_end > nodes_end {
        return None;
    }
    let displacement = row.checked_sub(nodes)?;
    if displacement % NODE_SIZE != 0 {
        return None;
    }
    let index = displacement / NODE_SIZE;
    if index >= u64::from(MAX_NODES) {
        return None;
    }
    let namespace_end = namespace.checked_add(NAMESPACE_BYTES as u64)?;
    let times_offset = index.checked_mul(TIMES_SIZE)?;
    let times = nodes_end.checked_add(times_offset)?;
    let times_end = times.checked_add(TIMES_SIZE)?;
    if times_end > namespace_end {
        return None;
    }
    Some((times, index))
}

#[inline]
unsafe fn write_pair(slot: u64, offset: u64, seconds: u64, nanoseconds: u64) {
    // SAFETY: timestamp_slot checked the complete 48-byte slot before this call.
    unsafe {
        core::ptr::write_volatile((slot + offset) as *mut u64, seconds);
        core::ptr::write_volatile((slot + offset + 8) as *mut u64, nanoseconds);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestedTime {
    Now,
    Omit,
    Explicit(u64, u64),
}

fn persistent_times(state: u8, kind: u32, mode: u32) -> bool {
    state != 1 && match kind {
        1 | 7 => mode & 0o7000 == 0,
        2 => mode & 0o4000 == 0,
        _ => false,
    }
}

/// Apply an authorized update with a single clock sample and no fallible
/// operations between the first timestamp write and dirty-state publication.
///
/// # Safety
/// The caller exclusively owns a validated namespace timestamp slot and row.
unsafe fn commit_times(
    slot: u64, index: u64, times: [RequestedTime; 2], now: (u64, u64), persistent: bool,
) {
    for (offset, time) in [0, 16].into_iter().zip(times) {
        let (sec, nsec) = match time {
            RequestedTime::Now => now,
            RequestedTime::Omit => continue,
            RequestedTime::Explicit(sec, nsec) => (sec, nsec),
        };
        // SAFETY: offsets 0 and 16 are the first two pairs in the checked slot.
        unsafe { write_pair(slot, offset, sec, nsec) };
    }
    // SAFETY: the last pair is ctime. The checked slot index also bounds
    // the dirty map, and the BSP owns the writable snapshot state byte.
    unsafe {
        write_pair(slot, 32, now.0, now.1);
        if persistent {
            let flags = dirty_rows_pointer().add(index as usize);
            flags.write_volatile(flags.read_volatile() | 8);
        }
        snapshot_dirty_pointer().cast_mut().write_volatile(if persistent { 2 } else { 1 });
    }
}

/// # Safety
/// The caller owns the current process credentials and the mounted namespace.
/// Both-omit requests have already returned without resolving a path.
#[cfg(not(test))]
pub unsafe fn set_user_times(row: u64, times: [RequestedTime; 2]) -> i64 {
    use super::ext4_permissions::{ext4_node_permission, owner_or_fowner};
    use super::ext4_rows::{node, r32};
    let Some((slot, index)) = timestamp_slot(row as *mut u8) else {
        return -5;
    };
    // SAFETY: timestamp_slot requires an aligned and complete namespace row.
    let (uid, kind, mode) = unsafe {
        (r32(row + node::UID), r32(row + node::KIND), r32(row + node::MODE))
    };
    if !owner_or_fowner(uid) {
        if times != [RequestedTime::Now; 2] {
            return -1;
        }
        // SAFETY: the row remains pinned while the write permission is checked.
        let error = unsafe { ext4_node_permission(row as *const u8, 2, 0) };
        if error != 0 {
            return error;
        }
    }
    let Some(now) = realtime_now() else { return -22 };
    // SAFETY: the syscall has exclusive access to the mounted snapshot.
    let state = unsafe { snapshot_dirty_pointer().read_volatile() };
    // SAFETY: the slot and index came from timestamp_slot for this live row.
    unsafe { commit_times(slot, index, times, now, persistent_times(state, kind, mode)) };
    0
}

fn touch(row: *mut u8, kind: u32) {
    let Some((seconds, nanoseconds)) = realtime_now() else {
        return;
    };
    let Some((slot, index)) = timestamp_slot(row) else {
        return;
    };

    // 0: ctime; 1: mtime+ctime; 2: atime+mtime+ctime; 3: atime only.
    // SAFETY: the row slot is bounded by timestamp_slot.
    unsafe {
        if kind == 2 || kind == 3 {
            write_pair(slot, 0, seconds, nanoseconds);
        }
        if kind == 1 || kind == 2 {
            write_pair(slot, 16, seconds, nanoseconds);
        }
        if kind != 3 {
            write_pair(slot, 32, seconds, nanoseconds);
        }
    }

    if kind == 3 {
        return;
    }
    // Unsupported/volatile namespaces retain RAM timestamp changes but do not
    // acquire data-writeback dirty bits.
    // SAFETY: the BSP and host harness provide stable one-byte/128-byte arrays.
    let snapshot_state = unsafe { core::ptr::read_volatile(snapshot_dirty_pointer()) };
    if snapshot_state != 2 {
        return;
    }
    let dirty = dirty_rows_pointer() as u64;
    let Some(dirty_address) = dirty.checked_add(index) else {
        return;
    };
    // SAFETY: index is within the fixed 128-row dirty map.
    unsafe {
        let old = core::ptr::read_volatile(dirty_address as *const u8);
        let mask = if kind == 0 {
            DIRTY_CTIME
        } else {
            DIRTY_CTIME | DIRTY_MTIME
        };
        core::ptr::write_volatile(dirty_address as *mut u8, old | mask);
    }
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_ctime(row: *mut u8) {
    touch(row, 0);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_data_times(row: *mut u8) {
    touch(row, 1);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_new_times(row: *mut u8) {
    touch(row, 2);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_atime(row: *mut u8) {
    touch(row, 3);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_update_preserves_omitted_fields_and_prior_dirty_bits() {
        let mut record = [1u64, 2, 3, 4, 5, 6];
        let slot = record.as_mut_ptr() as u64;
        // SAFETY: this test alone owns the test-only dirty map and state,
        // and record is a complete aligned timestamp slot.
        unsafe {
            dirty_rows_pointer().write(0x20);
            commit_times(slot, 0, [RequestedTime::Omit, RequestedTime::Explicit(7, 8)],
                         (9, 10), true);
            assert_eq!(record, [1, 2, 7, 8, 9, 10]);
            assert_eq!(dirty_rows_pointer().read(), 0x28);
            assert_eq!(snapshot_dirty_pointer().read(), 2);
            commit_times(slot, 0, [RequestedTime::Now; 2], (11, 12), false);
            assert_eq!(record, [11, 12, 11, 12, 11, 12]);
            assert_eq!(snapshot_dirty_pointer().read(), 1);
            assert_eq!(dirty_rows_pointer().read(), 0x28);
        }
    }

    #[test]
    fn persistence_depends_on_snapshot_and_inode_mode() {
        assert!(persistent_times(0, 1, 0o100644));
        assert!(persistent_times(2, 7, 0o120777));
        assert!(persistent_times(2, 2, 0o043755));
        assert!(!persistent_times(1, 1, 0o100644));
        assert!(!persistent_times(0, 1, 0o101644));
        assert!(!persistent_times(2, 2, 0o044755));
        assert!(!persistent_times(2, 3, 0));
    }

    #[test]
    fn converts_tsc_samples_to_normalized_realtime() {
        assert_eq!(
            timestamp_from_counter(1_700_000_000, 2_000, 100, 3_100),
            Some((1_700_000_001, 500_000_000))
        );
        assert_eq!(timestamp_from_counter(0, 2_000, 0, 1), None);
        assert_eq!(timestamp_from_counter(1, 0, 0, 1), None);
        assert_eq!(timestamp_from_counter(1, 2, 4, 3), None);
        assert_eq!(timestamp_from_counter(u64::MAX, 1, 0, 1), None);
    }
}
