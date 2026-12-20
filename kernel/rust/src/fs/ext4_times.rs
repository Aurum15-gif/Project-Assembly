//! Realtime timestamp updates for the bounded ext4 snapshot.

use core::ptr;

pub const MAX_NODES: usize = super::ext4_rows::MAX_NODES as usize;
pub const NODE_SIZE: usize = super::ext4_rows::NODE_SIZE as usize;
pub const TIMES_PER_NODE: usize = 6;
pub const TIMES_SIZE: usize = TIMES_PER_NODE * core::mem::size_of::<u64>();
pub const NAMESPACE_NODES_OFFSET: usize = super::ext4_rows::NAMESPACE_NODES as usize;
pub const NAMESPACE_TIMES_OFFSET: usize =
    NAMESPACE_NODES_OFFSET + MAX_NODES * NODE_SIZE;
pub const NAMESPACE_BYTES: usize = NAMESPACE_TIMES_OFFSET + MAX_NODES * TIMES_SIZE;
pub const NSEC_PER_SEC: u64 = 1_000_000_000;

const MODE_CTIME: u32 = 0;
const MODE_DATA: u32 = 1;
const MODE_NEW: u32 = 2;
const MODE_ATIME: u32 = 3;
const DIRTY_CTIME: u8 = 1 << 4;
const DIRTY_MTIME: u8 = 1 << 5;

/// The host and NASM namespace backing have the same byte layout and alignment.
#[repr(align(8))]
pub struct AlignedNamespace(pub [u8; NAMESPACE_BYTES]);

const _: () = {
    assert!(NAMESPACE_NODES_OFFSET == 56);
    assert!(NAMESPACE_TIMES_OFFSET == 8_248);
    assert!(TIMES_SIZE == 48);
    assert!(NAMESPACE_BYTES == 14_392);
};

#[cfg(not(test))]
extern "C" {
    static mut ext4_namespace: AlignedNamespace;
    static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES];
    static mut kernel_user_snapshot_dirty: u8;
    static kernel_boot_epoch_seconds: u64;
    static kernel_tsc_hz: u64;
    static kernel_tsc_base: u64;
}

#[cfg(all(not(test), not(target_os = "none")))]
extern "C" {
    static kernel_ext4_test_tsc: u64;
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_namespace: AlignedNamespace = AlignedNamespace([0; NAMESPACE_BYTES]);
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES] = [0; MAX_NODES];
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_snapshot_dirty: u8 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static kernel_boot_epoch_seconds: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static kernel_tsc_hz: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static kernel_tsc_base: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static kernel_ext4_test_tsc: u64 = 0;

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $type:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains a fixed kernel BSS symbol address.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut $type
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn namespace_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_namespace, AlignedNamespace).cast::<u8>()
}
#[cfg(not(target_os = "none"))]
#[inline]
fn namespace_pointer() -> *mut u8 {
    // SAFETY: the host harness or unit tests provide the fixed namespace backing.
    unsafe { ptr::addr_of_mut!(ext4_namespace.0).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_snapshot_dirty_rows, [u8; MAX_NODES]).cast::<u8>()
}
#[cfg(not(target_os = "none"))]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    // SAFETY: the host harness or unit tests provide the fixed dirty-row table.
    unsafe { ptr::addr_of_mut!(ext4_snapshot_dirty_rows).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn snapshot_dirty_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_snapshot_dirty, u8)
}
#[cfg(not(target_os = "none"))]
#[inline]
fn snapshot_dirty_pointer() -> *mut u8 {
    // SAFETY: the host harness or unit tests provide the one-byte snapshot state.
    unsafe { ptr::addr_of_mut!(kernel_user_snapshot_dirty) }
}

#[cfg(target_os = "none")]
#[inline]
fn epoch_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_boot_epoch_seconds, u64).cast_const()
}
#[cfg(not(target_os = "none"))]
#[inline]
fn epoch_pointer() -> *const u64 {
    // SAFETY: the host harness or unit tests provide the exported epoch word.
    ptr::addr_of!(kernel_boot_epoch_seconds)
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_tsc_hz, u64).cast_const()
}
#[cfg(not(target_os = "none"))]
#[inline]
fn tsc_hz_pointer() -> *const u64 {
    // SAFETY: the host harness or unit tests provide the exported TSC rate.
    ptr::addr_of!(kernel_tsc_hz)
}

#[cfg(target_os = "none")]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_tsc_base, u64).cast_const()
}
#[cfg(not(target_os = "none"))]
#[inline]
fn tsc_base_pointer() -> *const u64 {
    // SAFETY: the host harness or unit tests provide the exported TSC base.
    ptr::addr_of!(kernel_tsc_base)
}

#[cfg(target_os = "none")]
#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC reads the BSP timebase and has no memory effects.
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

#[cfg(not(target_os = "none"))]
#[inline]
fn read_tsc() -> u64 {
    // Host tests set this deterministic sample instead of executing RDTSC.
    unsafe { ptr::read_volatile(ptr::addr_of!(kernel_ext4_test_tsc)) }
}

/// Convert a TSC sample into the same seconds/nanoseconds pair as the NASM path.
fn timestamp_sample(epoch: u64, hz: u64, base: u64, now: u64) -> Option<(u64, u64)> {
    if epoch == 0 || hz == 0 {
        return None;
    }
    let elapsed = now.checked_sub(base)?;
    let whole_seconds = elapsed / hz;
    let remainder = elapsed % hz;
    let seconds = epoch.checked_add(whole_seconds)?;
    let nanos = (u128::from(remainder) * u128::from(NSEC_PER_SEC)) / u128::from(hz);
    let nanoseconds = u64::try_from(nanos).ok()?;
    if nanoseconds >= NSEC_PER_SEC {
        return None;
    }
    Some((seconds, nanoseconds))
}

fn write_pair(fields: &mut [u64], offset: usize, seconds: u64, nanos: u64) -> bool {
    let Some(pair_end) = offset.checked_add(2) else {
        return false;
    };
    let Some(pair) = fields.get_mut(offset..pair_end) else {
        return false;
    };
    let Some((sec, remainder)) = pair.split_first_mut() else {
        return false;
    };
    let Some(ns) = remainder.first_mut() else {
        return false;
    };
    *sec = seconds;
    *ns = nanos;
    true
}

/// Apply one validated timestamp sample to a row's six-qword time record.
fn apply_timestamp(
    times: &mut [u64],
    dirty_rows: &mut [u8],
    row_index: usize,
    mode: u32,
    snapshot_dirty: u8,
    sample: (u64, u64),
) -> bool {
    if mode > MODE_ATIME || row_index >= MAX_NODES || sample.1 >= NSEC_PER_SEC {
        return false;
    }
    let Some(start) = row_index.checked_mul(TIMES_PER_NODE) else {
        return false;
    };
    let Some(end) = start.checked_add(TIMES_PER_NODE) else {
        return false;
    };
    let Some(fields) = times.get_mut(start..end) else {
        return false;
    };

    if mode == MODE_ATIME {
        return write_pair(fields, 0, sample.0, sample.1);
    }

    if !write_pair(fields, 4, sample.0, sample.1) {
        return false;
    }
    if mode >= MODE_DATA && !write_pair(fields, 2, sample.0, sample.1) {
        return false;
    }
    if mode == MODE_NEW && !write_pair(fields, 0, sample.0, sample.1) {
        return false;
    }

    if snapshot_dirty == 2 {
        let Some(dirty) = dirty_rows.get_mut(row_index) else {
            return false;
        };
        *dirty |= DIRTY_CTIME;
        if mode >= MODE_DATA {
            *dirty |= DIRTY_MTIME;
        }
    }
    true
}

fn touch_row(row: *mut u8, mode: u32) {
    if row.is_null() || mode > MODE_ATIME {
        return;
    }

    let namespace = namespace_pointer();
    if namespace.is_null() {
        return;
    }
    let Some(nodes_start) = (namespace as usize).checked_add(NAMESPACE_NODES_OFFSET) else {
        return;
    };
    let Some(nodes_end) = nodes_start.checked_add(MAX_NODES * NODE_SIZE) else {
        return;
    };
    let row_address = row as usize;
    if row_address < nodes_start || row_address >= nodes_end {
        return;
    }
    let offset = row_address - nodes_start;
    if offset % NODE_SIZE != 0 {
        return;
    }
    let row_index = offset / NODE_SIZE;

    // SAFETY: all scalar pointers address fixed BSS words supplied by the
    // kernel image or the dedicated host harness.
    let (epoch, hz, base, snapshot_dirty) = unsafe {
        (
            ptr::read_volatile(epoch_pointer()),
            ptr::read_volatile(tsc_hz_pointer()),
            ptr::read_volatile(tsc_base_pointer()),
            ptr::read_volatile(snapshot_dirty_pointer()),
        )
    };
    let Some(sample) = timestamp_sample(epoch, hz, base, read_tsc()) else {
        return;
    };

    // SAFETY: the namespace BSS owns MAX_NODES records; the times table is
    // contiguous after the fixed-size node table, and the dirty array has
    // one byte per row. The checked row arithmetic above proves the slot.
    unsafe {
        let times_start = namespace.add(NAMESPACE_TIMES_OFFSET).cast::<u64>();
        let times = core::slice::from_raw_parts_mut(times_start, MAX_NODES * TIMES_PER_NODE);
        let dirty_rows = core::slice::from_raw_parts_mut(dirty_rows_pointer(), MAX_NODES);
        let _ = apply_timestamp(times, dirty_rows, row_index, mode, snapshot_dirty, sample);
    }
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_ctime(row: *mut u8) {
    touch_row(row, MODE_CTIME);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_data_times(row: *mut u8) {
    touch_row(row, MODE_DATA);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_new_times(row: *mut u8) {
    touch_row(row, MODE_NEW);
}

#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_touch_atime(row: *mut u8) {
    touch_row(row, MODE_ATIME);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_sample_uses_elapsed_cycles_and_fractional_nanoseconds() {
        assert_eq!(
            timestamp_sample(1_700_000_000, 1_000, 500, 3_000),
            Some((1_700_000_002, 500_000_000))
        );
        assert_eq!(timestamp_sample(0, 1_000, 500, 1_500), None);
        assert_eq!(timestamp_sample(1, 0, 500, 1_500), None);
        assert_eq!(timestamp_sample(1, 1_000, 500, 499), None);
        assert_eq!(timestamp_sample(u64::MAX, 1, 0, 1), None);
    }

    #[test]
    fn ctime_and_data_modes_mark_only_the_persistent_fields() {
        let mut times = [0u64; MAX_NODES * TIMES_PER_NODE];
        let mut dirty = [0u8; MAX_NODES];
        let sample = (1_700_000_000, 123_456_789);

        assert!(apply_timestamp(&mut times, &mut dirty, 7, MODE_CTIME, 2, sample));
        let start = 7 * TIMES_PER_NODE;
        assert_eq!(times.get(start + 4..start + 6), Some(&[sample.0, sample.1][..]));
        assert_eq!(dirty.get(7), Some(&DIRTY_CTIME));

        assert!(apply_timestamp(&mut times, &mut dirty, 8, MODE_DATA, 2, sample));
        let start = 8 * TIMES_PER_NODE;
        assert_eq!(times.get(start + 2..start + 6), Some(&[sample.0, sample.1, sample.0, sample.1][..]));
        assert_eq!(dirty.get(8), Some(&(DIRTY_CTIME | DIRTY_MTIME)));
    }

    #[test]
    fn new_and_atime_modes_preserve_their_dirty_semantics() {
        let mut times = [0u64; MAX_NODES * TIMES_PER_NODE];
        let mut dirty = [0u8; MAX_NODES];
        let sample = (1_700_000_001, 999_000_000);

        assert!(apply_timestamp(&mut times, &mut dirty, 2, MODE_NEW, 2, sample));
        let start = 2 * TIMES_PER_NODE;
        assert_eq!(times.get(start..start + TIMES_PER_NODE), Some(&[
            sample.0, sample.1, sample.0, sample.1, sample.0, sample.1
        ][..]));
        assert_eq!(dirty.get(2), Some(&(DIRTY_CTIME | DIRTY_MTIME)));

        assert!(apply_timestamp(&mut times, &mut dirty, 3, MODE_ATIME, 2, sample));
        let start = 3 * TIMES_PER_NODE;
        assert_eq!(times.get(start..start + 2), Some(&[sample.0, sample.1][..]));
        assert_eq!(dirty.get(3), Some(&0));
    }

    #[test]
    fn only_file_data_snapshot_state_marks_persistent_dirty_rows() {
        let mut times = [0u64; MAX_NODES * TIMES_PER_NODE];
        let mut dirty = [0u8; MAX_NODES];
        let sample = (1_700_000_002, 42);
        assert!(apply_timestamp(&mut times, &mut dirty, 1, MODE_DATA, 1, sample));
        assert_eq!(dirty.get(1), Some(&0));
        assert!(!apply_timestamp(&mut times, &mut dirty, MAX_NODES, MODE_DATA, 2, sample));
    }
}
