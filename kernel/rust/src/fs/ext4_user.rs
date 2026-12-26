//! System-call adapters for the single BSP-owned ext4 snapshot. NVMe MMIO
//! is mapped only under the kernel root. A user buffer may be touched only
//! after the process root has been restored.

use super::ext4_growth::{
    ext4_materialize_row, ext4_snapshot_resize, has_backing, make_room, mark_range, published_row, CACHE_BYTES,
};
use super::ext4_times::seconds_now;
use super::ext4_parts;
use super::ext4_writeback as writeback;
pub(crate) use super::patience::Patience;
use super::ext4_lookup::discover_missing_row;
use super::ext4_rows::{
    dirty, ext4_read_original_range, mark_row, namespace_find, node, r32, r64, row_index, row_size, LONGEST_FILE, MAX_NODES,
    FOLLOWED_MAPPING, PRIVATE_MAPPING_PIN, SHARED_MAPPING_PIN, SHARED_MAPPING_WRITABLE, NAMESPACE_BLOCK_SIZE,
    NAMESPACE_COUNT, NAMESPACE_NODES, NODE_SIZE, KIND_DIRECTORY,
};
use crate::storage::{ext4_namespace, ext4_snapshot_capacities};
#[cfg(target_os = "none")]
use crate::mm::user_memory::kernel::{current_root, set_root};
#[cfg(not(target_os = "none"))]
use crate::host::ext4_roots::{current_root, set_root};
use crate::elf64::process_map::ProcessState;

extern "sysv64" {
    static mut kernel_elf64_process_state: ProcessState;
    fn kernel_halt() -> !;
}

/// The interrupt handler of the timer switches in the same way.
///
/// # Safety
/// The BSP owns the live process, with interrupts disabled. The operation can
/// use only kernel-mapped storage. It must not retain aliases to user data.
pub(super) unsafe fn with_kernel_root<T>(operation: impl FnOnce() -> T) -> T {
    let state = address!(kernel_elf64_process_state, *const ProcessState);
    // SAFETY: a program was running, so the loader has filled in the kernel's
    // root. It maps this code, its stack and its data at the same addresses as
    // the program's root, which is put back.
    unsafe {
        let kernel_root = core::ptr::addr_of!((*state).kernel_root_physical).read_volatile();
        if kernel_root == 0 {
            kernel_halt();
        }
        let own_root = current_root();
        set_root(kernel_root);
        let result = operation();
        set_root(own_root);
        result
    }
}

/// # Safety
/// The BSP is on the process root and holds the pinned snapshot stable.
pub unsafe extern "sysv64" fn ext4_user_materialize_row(row: u64) -> i64 {
    // SAFETY: check row membership before the fast path reads its data field.
    if !unsafe { published_row(row) } {
        return -5;
    }
    // SAFETY: this complete published row is stable for the whole syscall.
    if unsafe { r64(row + node::DATA) } != 0 {
        return 0;
    }
    const ENOSPC: i64 = -28;
    let status = if let Some(index) = ext4_parts::index(row) {
        // SAFETY: the row is published, and the caller serializes the namespace.
        unsafe { ext4_parts::gather(row, index) }
    } else {
        // SAFETY: the fill uses only the kernel-owned row, arena and I/O callbacks.
        let fill = || unsafe { with_kernel_root(|| ext4_materialize_row(row)) };
        // SAFETY: the caller uses no contents of other files.
        unsafe { make_room(row, || Some(fill()).filter(|&status| status != ENOSPC)) }.unwrap_or(ENOSPC)
    };
    #[cfg(target_os = "none")]
    if status == 0 {
        // SAFETY: the row is published.
        unsafe { show_contents(row) };
    }
    status
}

/// Let the mappings that read this file from the disk so far use its contents in memory.
///
/// # Safety
/// As for `is_mapped`.
#[cfg(target_os = "none")]
unsafe fn show_contents(row: u64) {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return };
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: row_index bounds the index of the per-row pin table.
    unsafe {
        let pin = pins.add(index);
        let flags = pin.read_volatile();
        if flags & FOLLOWED_MAPPING != 0 {
            crate::process::kernel::show_contents(index as u16);
            if !crate::process::kernel::maps_file_of(index as u16) {
                pin.write_volatile(flags & !FOLLOWED_MAPPING);
            }
        }
    }
}

/// Whether shared mappings read the pages of this row's file one by one.
pub(super) fn is_followed(index: usize) -> bool {
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *const u8);
    // SAFETY: just bounded to the table.
    index < MAX_NODES as usize && unsafe { pins.add(index).read_volatile() } & FOLLOWED_MAPPING != 0
}

/// These pages of a file in parts have changed. Mappings that have read them do so again.
pub(super) fn read_again(row: u64, pages: core::ops::Range<u64>) {
    #[cfg(target_os = "none")]
    {
        let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
        if let Some(index) = row_index(nodes, row).filter(|&index| is_followed(index)) {
            crate::process::kernel::read_again(index as u16, pages);
            if !crate::process::kernel::maps_file_of(index as u16) {
                let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
                // SAFETY: row_index bounds the index of the table.
                unsafe {
                    let pin = pins.add(index);
                    pin.write_volatile(pin.read_volatile() & !FOLLOWED_MAPPING);
                }
            }
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = (row, pages);
}

/// Get a file ready for changes that make it this long. If only parts of it are in memory
/// then, the result is its index.
///
/// # Safety
/// As for `ext4_user_materialize_row`.
unsafe fn in_parts(row: u64, size: u64) -> Option<usize> {
    if let Some(index) = ext4_parts::index(row) {
        return Some(index);
    }
    // SAFETY: the row is published.
    let (old, is_whole) = unsafe { (row_size(row), r64(row + node::DATA) != 0) };
    // What is in memory as a whole can stay that way as long as it does not grow.
    let is_long = (!is_whole || size > old) && size.max(old) > ext4_parts::longest_whole();
    // SAFETY: forwarded caller contract.
    (is_long && unsafe { ext4_parts::begin(row) }).then(|| ext4_parts::index(row)).flatten()
}

/// Write to a long file, of which only parts are in memory. `None` for any other one.
/// Returns how many bytes there was room for.
///
/// # Safety
/// The caller pins the published row of a regular file, and `buffer` is readable for
/// `count` bytes, with an end within `LONGEST_FILE`.
pub(crate) unsafe fn write_parts(row: u64, offset: u64, count: u64, buffer: u64) -> Option<i64> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let index = in_parts(row, offset + count)?;
        Some(ext4_parts::write(row, index, offset, count, buffer))
    }
}

/// Let the disk take some of the changes to long files first, if they are many. Others run
/// meanwhile, and this returns true: the system call is made again.
///
/// # Safety
/// As for `save_a_little`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn wait_for_room() -> bool {
    if !ext4_parts::is_pressed() {
        return false;
    }
    let end = crate::process::kernel::time() + super::ext4_times::ticks_per_second() / 4000;
    while crate::process::kernel::time() < end && ext4_parts::is_pressed() {
        // SAFETY: forwarded caller contract.
        unsafe { save_a_little() };
    }
    crate::process::kernel::call_again();
    true
}

/// Whether a shared mapping of this file can read its pages from the disk one by one.
///
/// # Safety
/// The row is published.
#[cfg(target_os = "none")]
pub(crate) unsafe fn can_be_followed(row: u64) -> bool {
    let namespace = address!(ext4_namespace, *const u8) as u64;
    // SAFETY: the header of the live namespace, and the caller's contract.
    unsafe { r64(row + node::DATA) == 0 && r32(namespace + NAMESPACE_BLOCK_SIZE) == 4096 }
}

/// The frame with this page of a file, if its contents are in memory.
#[cfg(target_os = "none")]
pub(crate) fn contents_frame(file: u16, page: u64) -> Option<u64> {
    const PAGE: u64 = 4096;
    let row = mapping_row(file)?;
    // SAFETY: `mapping_row` has checked the row, whose index bounds that of its capacity.
    unsafe {
        let data = r64(row + node::DATA);
        let reserved = address!(ext4_snapshot_capacities, *const u32).add(file.into()).read();
        let end = row_size(row).max(reserved.into()).next_multiple_of(PAGE);
        if data == 0 || page >= end / PAGE || !has_backing(row) {
            return None;
        }
        crate::mm::user_memory::kernel::physical(data + page * PAGE).filter(|frame| frame % PAGE == 0)
    }
}

/// Resolve a regular file's page-aligned snapshot range to its physical frames.
/// A zero return indicates that the layout or backing cannot be shared.
pub unsafe extern "sysv64" fn ext4_user_shared_mapping(
    row: u64, offset: u64, length: u64,
) -> u64 {
    const PAGE: u64 = 4096;
    const FRAME_END: u64 = 1u64 << 52;
    if length == 0 || offset & (PAGE - 1) != 0 || length & (PAGE - 1) != 0 {
        return 0;
    }
    // SAFETY: validate the published row before reading any row field.
    if !unsafe { published_row(row) } {
        return 0;
    }
    let namespace = address!(ext4_namespace, *const u8) as u64;
    // SAFETY: the live namespace header and published row are stable for this
    // serialized syscall.
    let (kind, size, data, block_size) = unsafe {
        (
            r32(row + node::KIND),
            row_size(row),
            r64(row + node::DATA),
            r32(namespace + NAMESPACE_BLOCK_SIZE),
        )
    };
    if kind != 1 || block_size != PAGE as u32 || data == 0
        || data & (PAGE - 1) != 0 || offset >= size
        || !unsafe { has_backing(row) }
    {
        return 0;
    }
    let Some(file_end) = size.checked_add(PAGE - 1).map(|end| end & !(PAGE - 1)) else {
        return 0;
    };
    let Some(request_end) = offset.checked_add(length) else {
        return 0;
    };
    if request_end > file_end {
        return 0;
    }
    let Some(alias) = data.checked_add(offset) else {
        return 0;
    };
    // This uses only the direct-map offset, not the currently borrowed
    // AddressSpace or frame pool held by mmap while it installs the PTEs.
    let Some(physical) = crate::mm::user_memory::kernel::physical(alias) else {
        return 0;
    };
    let Some(physical_end) = physical.checked_add(length) else {
        return 0;
    };
    if physical == 0 || physical & (PAGE - 1) != 0 || physical_end > FRAME_END {
        return 0;
    }
    physical
}

/// Note that a program has written these bytes of a regular file.
///
/// # Safety
/// The caller holds the published row, with its contents in memory, and
/// serializes the namespace.
pub unsafe extern "sysv64" fn ext4_user_mark_data_dirty(row: u64, offset: usize, length: usize) -> i64 {
    // SAFETY: reject stale or out-of-table pointers first.
    unsafe {
        if !published_row(row) {
            return -5;
        }
        mark_range(row, offset, length);
    }
    0
}

/// One set of pins per ext4 row whose file was ever mapped.
#[no_mangle]
pub static mut EXT4_SHARED_MAPPING_PINS: [u8; MAX_NODES as usize] = [0; MAX_NODES as usize];

/// Without page tables, every file that was mapped still counts as mapped.
#[cfg(not(target_os = "none"))]
fn maps_file(_start: u64, _end: u64) -> bool {
    true
}
#[cfg(target_os = "none")]
use crate::process::kernel::maps_file;

/// No program changes what it has mapped until this system call ends.
pub(super) fn hold() {
    #[cfg(target_os = "none")]
    crate::process::processors::kernel::pause_all();
}

/// The contents of a file have moved, by the addresses at which the kernel sees them.
/// Every process that has them mapped goes on seeing them.
pub(super) fn follow(old: u64, new: u64, length: u64) {
    #[cfg(target_os = "none")]
    {
        use crate::mm::user_memory::kernel::physical;
        if let (Some(old), Some(new)) = (physical(old), physical(new)) {
            crate::process::kernel::move_mappings(old..old + length, new);
        }
    }
    #[cfg(not(target_os = "none"))]
    let _ = (old, new, length);
}

/// The number of a file that exists only in memory, by its row. The system calls
/// find its contents by this instead of in the row.
///
/// # Safety
/// The caller serializes the namespace.
#[cfg(target_os = "none")]
pub(crate) unsafe fn memory_file(row: u64) -> Option<u16> {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let index = row_index(nodes, row)? as u16;
    memory_files::size(index).map(|_| index)
}

#[cfg(target_os = "none")]
use crate::mm::user_memory::memory_files::{kernel as memory_files, LARGEST};

/// Make the new, empty file or directory of a row one that exists only in memory.
///
/// # Safety
/// As for `memory_file`.
pub(super) unsafe fn keep_in_memory(row: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe { super::ext4_memory::keep(row) };
    #[cfg(target_os = "none")]
    {
        const REGULAR: u32 = 1;
        let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
        let Some(index) = row_index(nodes, row) else { return };
        // SAFETY: a published row. Only files have pages of their own.
        if unsafe { r32(row + node::KIND) } == REGULAR {
            crate::mm::user_memory::kernel::with_current(|space| space.pool.open_memory_file(index as u16));
        }
    }
}

/// Free what a file in memory has, as nobody can use this row's file any more.
pub(super) fn forget_memory_file(index: usize) {
    #[cfg(target_os = "none")]
    {
        crate::mm::user_memory::kernel::with_current(|space| space.close_memory_file(index as u16));
        memory_files::free_closed();
    }
    #[cfg(not(target_os = "none"))]
    let _ = index;
}

/// This row's file has lost a name.
///
/// # Safety
/// As for `closed`.
pub(super) unsafe fn lost_name(row: u64) {
    // SAFETY: system calls run one at a time.
    unsafe { address!(NEXT_LOOK, *mut u64).write(0) };
    #[cfg(target_os = "none")]
    // SAFETY: guaranteed by the caller.
    unsafe {
        closed(row)
    }
    #[cfg(not(target_os = "none"))]
    let _ = row;
}

/// A descriptor of this row's file is closed.
///
/// # Safety
/// The caller serializes the namespace and the descriptor table.
#[cfg(target_os = "none")]
pub(crate) unsafe fn closed(row: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        if let Some(index) = memory_file(row) {
            if r32(row + node::NLINK) == 0 && !super::ext4_rows::is_open(row) {
                forget_memory_file(index.into());
            }
        }
    }
}

/// Whether a process still has this row's file mapped for sharing. Only files
/// with a pin were mapped at some time.
///
/// # Safety
/// The caller serializes the namespace, and the row is one of its table.
pub(super) unsafe fn is_mapped_shared(row: u64) -> bool {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return false };
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *const u8);
    // SAFETY: row_index bounds the index of both tables, and a file that is
    // mapped for sharing keeps its size, so the row describes all the memory
    // that was mapped.
    unsafe {
        if pins.add(index).read_volatile() & SHARED_MAPPING_PIN == 0 {
            return false;
        }
        let reserved = address!(ext4_snapshot_capacities, *const u32).add(index).read();
        let size = row_size(row).max(reserved.into());
        crate::mm::user_memory::kernel::physical(r64(row + node::DATA))
            .map_or(true, |start| maps_file(start, start + size))
    }
}

/// Whether this row's file is mapped in a way that the records of the processes do not
/// tell.
///
/// # Safety
/// As for `is_mapped`.
pub(super) unsafe fn is_mapped_unrecorded(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    if unsafe { is_mapped_shared(row) } {
        return true;
    }
    #[cfg(target_os = "none")]
    {
        let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
        row_index(nodes, row).is_some_and(|index| crate::mm::user_memory::kernel::waits_for(index as u16))
    }
    #[cfg(not(target_os = "none"))]
    false
}

/// Whether a process still has this row's file mapped in any way. The file may
/// have neither a name nor a descriptor any more.
///
/// # Safety
/// As for `is_mapped_shared`.
pub(super) unsafe fn is_mapped(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    if unsafe { is_mapped_shared(row) } {
        return true;
    }
    #[cfg(target_os = "none")]
    {
        let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
        let Some(index) = row_index(nodes, row) else { return false };
        if crate::mm::user_memory::kernel::waits_for(index as u16) {
            return true;
        }
        // SAFETY: guaranteed by the caller.
        if unsafe { memory_file(row) }.is_some() {
            return crate::process::kernel::maps_file_of(index as u16);
        }
        let pins = address!(EXT4_SHARED_MAPPING_PINS, *const u8);
        // SAFETY: row_index bounds the index of the per-row pin table.
        return unsafe { pins.add(index).read_volatile() } & PRIVATE_MAPPING_PIN != 0
            && crate::process::kernel::maps_file_of(index as u16);
    }
    #[cfg(not(target_os = "none"))]
    false
}

/// Whether a process maps this row's file and some mapping could write to it.
///
/// # Safety
/// As for [`is_mapped`].
#[cfg(target_os = "none")]
pub(crate) unsafe fn is_mapped_writable(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    if let Some(file) = unsafe { memory_file(row) } {
        return crate::mm::user_memory::kernel::with_current(|space| space.is_memory_file_written(file));
    }
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return false };
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *const u8);
    // SAFETY: row_index bounds the index; the rest is the caller's contract.
    unsafe {
        pins.add(index).read_volatile() & SHARED_MAPPING_WRITABLE != 0 && is_mapped_shared(row)
    }
}

/// The seals of each row's file, as `syscall::seals` defines them.
pub static mut EXT4_SEALS: [u8; MAX_NODES as usize] = [0; MAX_NODES as usize];
const SEAL_SHRINK: u8 = 2;
const SEAL_GROW: u8 = 4;

/// # Safety
/// The caller serializes the namespace.
pub(crate) unsafe fn seals(row: u64) -> u8 {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return 0 };
    // SAFETY: row_index bounds the index.
    unsafe { address!(EXT4_SEALS, *const u8).add(index).read_volatile() }
}

/// # Safety
/// The caller serializes the namespace.
pub unsafe extern "sysv64" fn ext4_user_seals(row: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    u32::from(unsafe { seals(row) })
}

/// # Safety
/// The caller serializes the namespace.
pub(crate) unsafe fn set_seals(row: u64, seals: u8) {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    if let Some(index) = row_index(nodes, row) {
        // SAFETY: row_index bounds the index.
        unsafe { address!(EXT4_SEALS, *mut u8).add(index).write_volatile(seals) }
    }
}

/// Pin a row for a private file mapping. The process VMA tables determine
/// when this pin can stop protecting the row from reuse.
///
/// # Safety
/// The caller owns a pinned regular-file descriptor and serializes the namespace.
pub unsafe extern "sysv64" fn ext4_user_mark_private_mapping(row: u64) -> i64 {
    if !unsafe { published_row(row) } {
        return -5;
    }
    let namespace = address!(ext4_namespace, *const u8) as u64;
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return -5;
    };
    let Some(index) = row_index(nodes, row) else {
        return -5;
    };
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: row_index bounds the index to the fixed per-row pin table.
    unsafe {
        let slot = pins.add(index);
        slot.write_volatile(slot.read_volatile() | PRIVATE_MAPPING_PIN);
    }
    0
}

/// Pin a row for a shared mapping that reads the file from the disk.
///
/// # Safety
/// As for `ext4_user_mark_private_mapping`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn mark_followed_mapping(row: u64) -> i64 {
    let nodes = address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return -5 };
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: row_index bounds the index to the fixed per-row pin table.
    unsafe {
        let pin = pins.add(index);
        pin.write_volatile(pin.read_volatile() | SHARED_MAPPING_PIN | PRIVATE_MAPPING_PIN | FOLLOWED_MAPPING);
    }
    0
}

/// Stable compact identifier for a pinned ext4 row while a private VMA exists.
#[cfg(target_os = "none")]
pub(crate) fn mapping_index(row: u64) -> Option<u16> {
    // SAFETY: the descriptor pins the row for mmap, and the namespace is serialized.
    if !unsafe { published_row(row) } {
        return None;
    }
    let namespace = address!(ext4_namespace, *const u8) as u64;
    let nodes = namespace.checked_add(NAMESPACE_NODES)?;
    let index = row_index(nodes, row)?;
    u16::try_from(index).ok()
}

/// Reconstitute a row pointer from a private VMA's stable namespace index.
#[cfg(target_os = "none")]
pub(crate) fn mapping_row(index: u16) -> Option<u64> {
    if u32::from(index) >= MAX_NODES {
        return None;
    }
    let namespace = address!(ext4_namespace, *const u8) as u64;
    let count = unsafe { r32(namespace + NAMESPACE_COUNT) };
    if u32::from(index) >= count {
        return None;
    }
    let row = namespace
        .checked_add(NAMESPACE_NODES)?
        .checked_add(u64::from(index).checked_mul(NODE_SIZE)?)?;
    // SAFETY: the row remains pinned by the VMA until its mapping record is removed.
    unsafe { published_row(row) }.then_some(row)
}

/// Pin an ext4 row for MAP_SHARED. Writable mappings also record that the
/// row must be marked dirty before every later sync.
pub unsafe extern "sysv64" fn ext4_user_mark_shared_mapping(
    row: u64, writable: u64,
) -> i64 {
    // SAFETY: reject stale or out-of-table pointers before deriving the slot.
    if !unsafe { published_row(row) } {
        return -5;
    }
    let namespace = address!(ext4_namespace, *const u8) as u64;
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return -5;
    };
    let Some(index) = row_index(nodes, row) else {
        return -5;
    };

    if writable != 0 {
        // SAFETY: the row is published.
        unsafe { mark_row(row, dirty::DATA | dirty::SHARED_MAPPING) };
    }

    let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: index is bounded by row_index to the fixed shared-map pin table.
    // A row may have multiple shared mappings; preserve writable status once
    // any descriptor has requested a writable mapping.
    unsafe {
        let slot = pins.add(index);
        let mut flags = slot.read_volatile() | SHARED_MAPPING_PIN;
        if writable != 0 {
            flags |= SHARED_MAPPING_WRITABLE;
        }
        slot.write_volatile(flags);
    }
    0
}

/// # Safety
/// The caller owns a pinned regular-file row in the current process and
/// serializes snapshot mutation. Even a shrink needs the original bytes.
pub unsafe extern "sysv64" fn ext4_user_resize_file(row: u64, size: usize) -> i64 {
    // SAFETY: the row stays pinned throughout this syscall.
    let old = match unsafe { ext4_user_regular_file_size(row) } {
        size if size >= 0 => size as usize,
        error => return error,
    };
    if old == size {
        return 0;
    }
    let sealed = if size < old { SEAL_SHRINK } else { SEAL_GROW };
    // SAFETY: as above.
    if unsafe { seals(row) } & sealed != 0 {
        return -1; // EPERM
    }
    #[cfg(target_os = "none")]
    // SAFETY: as above.
    if let Some(file) = unsafe { memory_file(row) } {
        if size as u64 > LARGEST {
            return -27; // EFBIG
        }
        crate::mm::user_memory::kernel::with_current(|space| space.resize_memory_file(file, size as u64));
        super::ext4_times::ext4_snapshot_touch_data_times(row as *mut u8);
        return 0;
    }
    if size as u64 > LONGEST_FILE {
        return -27; // EFBIG
    }
    // SAFETY: as above.
    unsafe {
        if let Some(index) = in_parts(row, size as u64) {
            return ext4_parts::resize(row, index, size as u64);
        }
    }
    if size > CACHE_BYTES {
        return -28;
    }
    // SAFETY: the BSP serializes access to the validated row, its shared-map
    // pin table, and the snapshot's allocation metadata.
    unsafe {
        let status = ext4_user_materialize_row(row);
        if status != 0 {
            return status;
        }
        ext4_snapshot_resize(row, size)
    }
}

pub(super) const PAGE_BYTES: usize = 4096;

#[repr(C, align(4096))]
pub(super) struct BouncePage(pub(super) [u8; PAGE_BYTES]);

// Only the serialized BSP read path owns this supervisor page.
static mut READ_BOUNCE: BouncePage = BouncePage([0; PAGE_BYTES]);

/// Programs can write to these files without a system call, so their contents
/// may have changed since the last save.
///
/// # Safety
/// The caller serializes the namespace, on a process's page tables.
unsafe fn mark_mapped_files() {
    let namespace = address!(ext4_namespace, *const u8) as u64;
    let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: the index bounds both tables.
    unsafe {
        for index in 0..r32(namespace + NAMESPACE_COUNT).min(MAX_NODES) as usize {
            let row = namespace + NAMESPACE_NODES + index as u64 * NODE_SIZE;
            let pin = pins.add(index);
            // A deleted file is not saved.
            if pin.read_volatile() & SHARED_MAPPING_WRITABLE == 0 || r32(row + node::NLINK) == 0 {
                continue;
            }
            mark_row(row, dirty::DATA | dirty::SHARED_MAPPING);
            if !is_mapped_shared(row) {
                pin.write_volatile(pin.read_volatile() & !SHARED_MAPPING_WRITABLE);
            }
        }
    }
}

/// Do a few disk transfers for a save.
///
/// # Safety
/// As for `mark_mapped_files`, with no reference into the namespace.
pub(crate) unsafe fn save_a_little() {
    // SAFETY: forwarded caller contract.
    unsafe {
        let held = writeback::held();
        with_kernel_root(|| writeback::step(&held, seconds_now()));
    }
}

/// Save all changes so far. Nothing else runs meanwhile.
///
/// # Safety
/// As for `save_a_little`.
pub(super) unsafe fn save_everything() -> i64 {
    let target = writeback::target();
    loop {
        if let Some(outcome) = writeback::outcome(target) {
            return outcome;
        }
        // SAFETY: forwarded caller contract.
        unsafe { save_a_little() };
    }
}

/// When `has_space` may look again.
static mut NEXT_LOOK: u64 = 0;

/// Whether the disk has room for more. If the last save found it full, another one tells
/// whether that has changed. This happens at most once a second, and when something was
/// deleted.
///
/// # Safety
/// As for `save_a_little`.
pub(super) unsafe fn has_space() -> bool {
    if !writeback::is_full() {
        return true;
    }
    // SAFETY: system calls run one at a time and alone use the word.
    unsafe {
        let look = address!(NEXT_LOOK, *mut u64);
        let now = core::arch::x86_64::_rdtsc();
        if now < look.read() {
            return false;
        }
        let saved = save_everything() == 0;
        look.write(core::arch::x86_64::_rdtsc() + crate::syscall::clock_entry::clock_snapshot().1);
        saved
    }
}

/// The body of `fsync` and the like: save all changes so far, or report why
/// this cannot be done.
///
/// # Safety
/// As for `save_a_little`.
#[cfg(not(target_os = "none"))]
pub(crate) unsafe fn synchronize() -> i64 {
    // SAFETY: forwarded caller contract.
    unsafe {
        mark_mapped_files();
        save_everything()
    }
}

/// As above, but others run between the steps. The system call is then made
/// again, and what it returns now does not count.
///
/// # Safety
/// As for `save_a_little`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn synchronize() -> i64 {
    // SAFETY: forwarded caller contract. The word belongs to the running
    // thread, and is zero when it makes the call for the first time.
    unsafe {
        let target = crate::process::kernel::wait_word();
        if *target == 0 {
            mark_mapped_files();
            *target = writeback::target();
        }
        if let Some(outcome) = writeback::outcome(*target) {
            return outcome;
        }
        // Others wait no longer than this for a program that saves.
        let end = crate::process::kernel::time() + super::ext4_times::ticks_per_second() / 4000;
        while crate::process::kernel::time() < end && writeback::outcome(*target).is_none() {
            save_a_little();
        }
    }
    crate::process::kernel::call_again();
    0
}

/// Save all changes and make the disk ready for the power to go. Says whether
/// everything was saved.
///
/// # Safety
/// As for `save_a_little`. No file can be used afterwards.
#[cfg(target_os = "none")]
pub(crate) unsafe fn close_disk() -> bool {
    // SAFETY: forwarded caller contract.
    unsafe {
        mark_mapped_files();
        let saved = save_everything() == 0;
        with_kernel_root(|| crate::bus::nvme::kernel::shut_down());
        saved
    }
}

/// When the next thing is due, in ticks of the processor's clock.
#[cfg(target_os = "none")]
struct Schedule {
    /// When the oldest change that is not on the disk was seen, or zero.
    changed: u64,
    step: u64,
    look: u64,
}
#[cfg(target_os = "none")]
static mut SCHEDULE: Schedule = Schedule { changed: 0, step: 0, look: 0 };

/// Save changes that are some seconds old. A step takes about a tenth of a
/// millisecond. It runs while all programs wait, or else 500 times a second
/// once the changes are old.
///
/// # Safety
/// As for `save_a_little`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn save_in_background(now: u64, idle: bool) {
    const YOUNG: u64 = 5;
    const OLD: u64 = 30;
    // SAFETY: this function runs one call at a time and alone uses the record.
    let schedule = unsafe { &mut *address!(SCHEDULE, *mut Schedule) };
    let second = super::ext4_times::ticks_per_second();
    if second == 0 || writeback::refusal().is_some() {
        return;
    }
    if now >= schedule.look {
        schedule.look = now + OLD * second;
        // SAFETY: forwarded caller contract.
        unsafe {
            mark_mapped_files();
            writeback::look_for_orphans();
        }
    }
    if !writeback::is_busy() {
        if !writeback::has_changes() {
            schedule.changed = 0;
            return;
        }
        if schedule.changed == 0 {
            schedule.changed = now;
        }
        let age = now.saturating_sub(schedule.changed);
        let wait = if idle && !writeback::is_full() { YOUNG } else { OLD };
        if age < wait * second {
            return;
        }
    }
    if idle || now >= schedule.step {
        // SAFETY: forwarded caller contract.
        unsafe { save_a_little() };
        schedule.step = now + second / 500;
        if !writeback::is_busy() {
            schedule.changed = 0;
        }
    }
}

/// Read a pinned file for read or pread64. A failed read after progress
/// returns the completed prefix. The caller owns offset and atime updates.
///
/// Return a pinned regular-file row's bounded logical size.
///
/// # Safety
/// The caller holds a live open description that pins this namespace row.
pub unsafe extern "sysv64" fn ext4_user_regular_file_size(row: u64) -> i64 {
    // SAFETY: validate namespace membership before reading the row fields.
    if !unsafe { published_row(row) } {
        return -5;
    }
    let Some(kind_address) = row.checked_add(node::KIND) else {
        return -5;
    };
    // SAFETY: published_row validates the complete fixed-size node record.
    let kind = unsafe { r32(kind_address) };
    if kind != 1 {
        return -5;
    }
    #[cfg(target_os = "none")]
    // SAFETY: as above.
    if let Some((size, _)) = unsafe { memory_file(row) }.and_then(memory_files::size) {
        return size as i64;
    }
    // SAFETY: as above.
    unsafe { row_size(row) as i64 }
}

/// # Safety
/// The caller has validated the writable destination under the process
/// root and clipped the count to the file. The BSP owns the namespace,
/// mounted backing ranges and bounce page throughout this syscall.
pub unsafe extern "sysv64" fn ext4_user_read_range(
    row: u64, offset: u64, count: u64, destination: u64,
) -> i64 {
    // SAFETY: forwarded caller contract.
    unsafe { read_range(row, offset, count, destination, 0, Patience::Wait) }.unwrap_or(-5)
}

/// As `ext4_user_read_range`, for a system call that has not done anything yet.
/// If the disk takes long, others run, and the call is made again. What this
/// returns then does not count.
///
/// # Safety
/// As for `ext4_user_read_range`.
pub unsafe extern "sysv64" fn ext4_user_read_for_call(
    row: u64, offset: u64, count: u64, destination: u64,
) -> i64 {
    #[cfg(target_os = "none")]
    {
        // Another thread can move the position meanwhile.
        let (word, place) = (crate::process::kernel::wait_word(), crate::process::kernel::place_word());
        let done = if *place == offset { *word } else { 0 };
        // SAFETY: forwarded caller contract.
        match unsafe { read_range(row, offset, count, destination, done, Patience::Retry) } {
            Ok(read) => read,
            Err(done) => {
                (*word, *place) = (done, offset);
                crate::process::kernel::wait_for_disk();
                -11 // EAGAIN
            }
        }
    }
    #[cfg(not(target_os = "none"))]
    // SAFETY: forwarded caller contract.
    unsafe { ext4_user_read_range(row, offset, count, destination) }
}

/// Take what the disk has read for the programs.
#[cfg(target_os = "none")]
pub(crate) fn poll_reads() {
    // SAFETY: the BSP owns the live process, and only the queue is used.
    unsafe { with_kernel_root(|| crate::bus::nvme::kernel::poll()) }
}

/// How many blocks to read ahead beyond what is wanted.
#[cfg(target_os = "none")]
const AHEAD: u64 = 16;

/// Read up to a page of a file into `bounce`, or give up. What follows up to
/// `end` is on its way to the cache then. The whole call began at `start`.
///
/// # Safety
/// As for `ext4_user_read_range`; `bounce` is a page of the kernel.
#[cfg(target_os = "none")]
unsafe fn read_piece(
    (ns, row, bounce): (u64, u64, u64), at: u64, count: u64, end: u64, start: u64, patience: Patience,
) -> Option<i64> {
    use crate::bus::nvme::kernel as disk;
    use crate::process::kernel::{disk_attempts, need_block, time};
    use crate::process::processors::kernel::is_wanted;
    // After so many, blocks that share a slot of the cache displace each other.
    const MOST_ATTEMPTS: u32 = 32;
    let second = super::ext4_times::ticks_per_second();
    // Those who wait do so for each piece.
    let start = if patience == Patience::Wait { time() } else { start };
    let late = match patience {
        Patience::Wait => 5 * second,
        Patience::Retry => second / 4000,
        Patience::Never => 0,
    };
    // Nobody waits for the kernel longer than needed because this one waits for the disk.
    let is_late = || time().wrapping_sub(start) >= late || patience == Patience::Retry && is_wanted();
    let mut own_attempts = 0;
    let attempts = if patience == Patience::Retry { disk_attempts() } else { &mut own_attempts };
    // SAFETY: only kernel records and the bounce page are used.
    let read = |at, count| unsafe { ext4_read_original_range(ns, row, at, count, bounce) };
    let operation = || {
        loop {
            let (result, missed) = disk::without_waiting(|| read(at, count));
            let Some(missed) = missed else {
                *attempts = 0;
                return Some(result);
            };
            if patience == Patience::Never {
                disk::announce();
                return None;
            }
            if missed.began {
                let mut next = (at & !(PAGE_BYTES as u64 - 1)) + PAGE_BYTES as u64;
                for _ in 1..crate::bus::nvme::READS {
                    if next >= end {
                        break;
                    }
                    disk::without_waiting(|| read(next, 1));
                    next += PAGE_BYTES as u64;
                }
            }
            disk::announce();
            *attempts += u32::from(missed.began);
            if *attempts > MOST_ATTEMPTS || patience == Patience::Wait && is_late() {
                *attempts = 0;
                return Some(read(at, count));
            }
            if is_late() {
                need_block(missed.block);
                return None;
            }
            // SAFETY: this runs on the kernel root.
            unsafe { disk::wait_for(missed, is_late) };
        }
    };
    // SAFETY: as above.
    unsafe { with_kernel_root(operation) }
}

/// Read a range of a file of which `done` bytes are there already. Returns how
/// many are there in the end, or as an error how many are if it gives up.
///
/// # Safety
/// As for `ext4_user_read_range`.
#[cfg_attr(not(target_os = "none"), allow(unused_variables))]
pub(crate) unsafe fn read_range(
    row: u64, offset: u64, count: u64, destination: u64, mut done: u64, patience: Patience,
) -> Result<i64, u64> {
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: the namespace header is live. Reject out-of-table addresses
    // before dereferencing the row or switching paging roots.
    if !unsafe { published_row(row) } {
        return Ok(-5);
    }
    #[cfg(target_os = "none")]
    // SAFETY: the row is published, and the caller owns the destination.
    unsafe {
        if let Some((file, (size, _))) = memory_file(row).and_then(|file| Some((file, memory_files::size(file)?))) {
            return Ok(memory_files::read(file, offset, count.min(size.saturating_sub(offset)), destination));
        }
    }
    // SAFETY: the pinned row contains the complete size and data fields.
    let (size, data) = unsafe { (row_size(row), r64(row + node::DATA)) };
    let length = count.min(size.saturating_sub(offset));
    if length == 0 {
        return Ok(0);
    }
    if destination == 0 || destination.checked_add(length).is_none() {
        return Ok(-5);
    }

    // What is in memory may be newer than the disk.
    if data != 0 {
        if data.checked_add(size).is_none() {
            return Ok(-5);
        }
        // SAFETY: length is clipped to the pinned file. Its direct alias
        // is mapped under the process root and disjoint from user memory.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (data + offset) as *const u8, destination as *mut u8, length as usize,
            );
        }
        return Ok(length as i64);
    }

    let ns = address!(ext4_namespace, *const u8) as u64;
    let bounce = address!(READ_BOUNCE, *mut u8);
    // SAFETY: a field of the live namespace.
    #[cfg(target_os = "none")]
    let has_pages = unsafe { r32(ns + NAMESPACE_BLOCK_SIZE) } == PAGE_BYTES as u32;
    #[cfg(target_os = "none")]
    let start = crate::process::kernel::time();
    // The file can have become shorter since.
    done = done.min(length);
    while done < length {
        let request = (length - done).min(PAGE_BYTES as u64);
        let mut request = request;
        if let Some(index) = ext4_parts::index(row) {
            let at = offset + done;
            request = request.min(PAGE_BYTES as u64 - at % PAGE_BYTES as u64);
            let to = (destination + done) as *mut u8;
            let is_here = match ext4_parts::source(index, at) {
                ext4_parts::Source::Memory(from) => {
                    // SAFETY: the request is within the destination and one page of the file.
                    unsafe { core::ptr::copy_nonoverlapping(from as *const u8, to, request as usize) };
                    true
                }
                ext4_parts::Source::Zero => {
                    // SAFETY: as above.
                    unsafe { core::ptr::write_bytes(to, 0, request as usize) };
                    true
                }
                ext4_parts::Source::Disk => false,
            };
            if is_here {
                done += request;
                continue;
            }
        }
        // SAFETY: only the pinned kernel records and the private bounce page
        // cross into this operation. Offset + done is bounded by the row size.
        #[cfg(target_os = "none")]
        let result = {
            let at = offset + done;
            let end = (offset + length).max(at + AHEAD * PAGE_BYTES as u64).min(size);
            if has_pages {
                // SAFETY: as above.
                match unsafe { read_piece((ns, row, bounce as u64), at, request, end, start, patience) } {
                    Some(result) => result,
                    None => return Err(done),
                }
            } else {
                // SAFETY: as above.
                unsafe { with_kernel_root(|| ext4_read_original_range(ns, row, at, request, bounce as u64)) }
            }
        };
        #[cfg(not(target_os = "none"))]
        // SAFETY: as above.
        let result = unsafe {
            with_kernel_root(|| ext4_read_original_range(ns, row, offset + done, request, bounce as u64))
        };
        if result < 0 || result as u64 > request {
            return Ok(if done == 0 { -5 } else { done as i64 });
        }
        if result == 0 {
            break;
        }
        // SAFETY: the process root is active again. The checked positive
        // result fits both the page and the remaining user destination.
        unsafe {
            core::ptr::copy_nonoverlapping(bounce, (destination + done) as *mut u8, result as usize);
        }
        done += result as u64;
        if (result as u64) < request {
            break;
        }
    }
    Ok(done as i64)
}

/// Find a rename participant by inode. Directories have one parent.
/// Hard-linked regular files and symlinks can have several.
///
/// # Safety
/// The BSP holds the containing directory pinned on the process root
/// and serializes changes to the mounted namespace.
pub(super) unsafe fn find_row(parent: u64, inode: u32) -> u64 {
    let ns = address!(ext4_namespace, *const u8) as u64;
    // SAFETY: namespace_find returns only complete, published rows.
    let row = unsafe { namespace_find(ns, inode) };
    if row != 0 {
        // SAFETY: this row remains resident until the next syscall boundary.
        if unsafe { r32(row + node::KIND) == KIND_DIRECTORY && r64(row + node::PARENT) != parent } {
            return 0;
        }
        return row;
    }
    // SAFETY: only resident kernel storage crosses the root switch.
    unsafe { with_kernel_root(|| discover_missing_row(ns, parent, inode)) }
}
