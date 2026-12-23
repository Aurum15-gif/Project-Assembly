//! System-call adapters for the single BSP-owned ext4 snapshot. NVMe MMIO
//! is mapped only under the kernel root. A user buffer may be touched only
//! after the process root has been restored.

use super::ext4_growth::{
    ext4_materialize_row, ext4_snapshot_resize, has_backing, make_room, mark_range, published_row, CACHE_BYTES,
};
use super::ext4_times::seconds_now;
use super::ext4_writeback as writeback;
pub(crate) use super::patience::Patience;
use super::ext4_lookup::{discover_missing_row, ext4_namespace_lookup, PRIVATE_DEMAND_FLAGS};
use super::ext4_rows::{
    dirty, ext4_namespace, ext4_namespace_sparse, ext4_read_original_range, kernel_symbol_pointer,
    mark_row, namespace_find, node, r32, r64, row_index, MAX_NODES, PRIVATE_MAPPING_PIN, SHARED_MAPPING_PIN, SHARED_MAPPING_WRITABLE,
    NAMESPACE_BLOCK_SIZE, NAMESPACE_COUNT, NAMESPACE_NODES, NODE_SIZE, KIND_DIRECTORY,
};
#[cfg(target_os = "none")]
use crate::{elf64::process_map::ProcessState, mm::records::{PagingRootSetInfo, PagingSpaceInfo}};
#[cfg(not(target_os = "none"))]
use super::{process_map::ProcessState, records::{PagingRootSetInfo, PagingSpaceInfo}};

extern "sysv64" {
    static mut kernel_elf64_process_state: ProcessState;
    static mut inactive_root_smoke_space_info: PagingSpaceInfo;
    fn paging_root_set_switch_active_root(
        set: u64, root: u64, generation: u64, target: u64, current: u64,
    ) -> u32;
    fn kernel_halt() -> !;
}

/// # Safety
/// The BSP owns the live process and both registered address spaces, with
/// interrupts disabled. The operation can use only kernel-mapped storage.
/// It must return on the kernel root without retaining aliases to user data.
pub(super) unsafe fn with_kernel_root<T>(operation: impl FnOnce() -> T) -> T {
    let state = kernel_symbol_pointer!(kernel_elf64_process_state, *const ProcessState);
    let kernel = kernel_symbol_pointer!(inactive_root_smoke_space_info, *mut PagingSpaceInfo) as u64;
    // SAFETY: read only the resident process record. Do not borrow either
    // paging-space descriptor across a call that changes its lifecycle.
    let (set, kernel_root, user_root, user) = unsafe {
        ((*state).root_set, (*state).kernel_root_physical, (*state).root_physical, (*state).space_info)
    };
    if set == 0 || set & 7 != 0 || user == 0 || user_root == 0 || kernel_root == 0 {
        // SAFETY: an unavailable return root is fatal before any I/O.
        unsafe { kernel_halt() }
    }
    let switch = |root, target, current| {
        // SAFETY: the BSP owns this root set. Activation changes its
        // generation, so read it anew for each direction of the handoff.
        unsafe {
            let generation = core::ptr::addr_of!((*(set as *const PagingRootSetInfo)).generation)
                .read_volatile();
            if paging_root_set_switch_active_root(set, root, generation, target, current) != 0 {
                kernel_halt();
            }
        }
    };
    // Only the first process's root is registered with the paging code. Every
    // other root has the same kernel mappings, so pass through that one.
    #[cfg(target_os = "none")]
    let own_root = crate::mm::user_memory::kernel::current_root();
    #[cfg(target_os = "none")]
    // SAFETY: the first process's root stays valid while any process exists.
    unsafe { crate::mm::user_memory::kernel::set_root(user_root) };
    switch(kernel_root, kernel, user);
    let result = operation();
    switch(user_root, user, kernel);
    #[cfg(target_os = "none")]
    // SAFETY: the root that was active before.
    unsafe { crate::mm::user_memory::kernel::set_root(own_root) };
    result
}

/// # Safety
/// The BSP is on the process root and holds the pinned snapshot stable.
#[no_mangle]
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
    // SAFETY: the fill uses only the kernel-owned row, arena and I/O callbacks.
    let fill = || unsafe { with_kernel_root(|| ext4_materialize_row(row)) };
    // SAFETY: the caller uses no contents of other files.
    unsafe { make_room(row, || Some(fill()).filter(|&status| status != ENOSPC)) }.unwrap_or(ENOSPC)
}

/// Resolve a regular file's page-aligned snapshot range to its physical frames.
/// A zero return indicates that the layout or backing cannot be shared.
#[no_mangle]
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
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: the live namespace header and published row are stable for this
    // serialized syscall.
    let (kind, size, data, block_size) = unsafe {
        (
            r32(row + node::KIND),
            u64::from(r32(row + node::SIZE)),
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
#[no_mangle]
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

/// Whether a process still has this row's file mapped for sharing. Only files
/// with a pin, which were mapped at some time, need the slow look at all page
/// tables.
///
/// # Safety
/// The caller serializes the namespace, and the row is one of its table.
#[cfg(not(test))]
unsafe fn is_mapped_shared(row: u64) -> bool {
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return false };
    let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *const u8);
    // SAFETY: row_index bounds the index of both tables, and a file that is
    // mapped for sharing keeps its size, so the row describes all the memory
    // that was mapped.
    unsafe {
        if pins.add(index).read_volatile() & SHARED_MAPPING_PIN == 0 {
            return false;
        }
        let size = u64::from(r32(row + node::SIZE));
        crate::mm::user_memory::kernel::physical(r64(row + node::DATA))
            .map_or(true, |start| maps_file(start, start + size))
    }
}

/// Whether a process still has this row's file mapped in any way. The file may
/// have neither a name nor a descriptor any more.
///
/// # Safety
/// As for `is_mapped_shared`.
#[cfg(not(test))]
pub(super) unsafe fn is_mapped(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    if unsafe { is_mapped_shared(row) } {
        return true;
    }
    #[cfg(target_os = "none")]
    {
        let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
        let Some(index) = row_index(nodes, row) else { return false };
        if crate::mm::user_memory::kernel::waits_for(index as u16) {
            return true;
        }
        let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *const u8);
        // SAFETY: row_index bounds the index of the per-row pin table.
        return unsafe { pins.add(index).read_volatile() } & PRIVATE_MAPPING_PIN != 0
            && crate::process::kernel::maps_private_file(index as u16);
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
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return false };
    let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *const u8);
    // SAFETY: row_index bounds the index; the rest is the caller's contract.
    unsafe {
        pins.add(index).read_volatile() & SHARED_MAPPING_WRITABLE != 0 && is_mapped_shared(row)
    }
}

/// The seals of each row's file, as `syscall::seals` defines them.
#[no_mangle]
pub static mut EXT4_SEALS: [u8; MAX_NODES as usize] = [0; MAX_NODES as usize];
const SEAL_SHRINK: u8 = 2;
const SEAL_GROW: u8 = 4;

/// # Safety
/// The caller serializes the namespace.
pub(crate) unsafe fn seals(row: u64) -> u8 {
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return 0 };
    // SAFETY: row_index bounds the index.
    unsafe { kernel_symbol_pointer!(EXT4_SEALS, *const u8).add(index).read_volatile() }
}

/// # Safety
/// The caller serializes the namespace.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_seals(row: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    u32::from(unsafe { seals(row) })
}

/// # Safety
/// The caller serializes the namespace.
pub(crate) unsafe fn set_seals(row: u64, seals: u8) {
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    if let Some(index) = row_index(nodes, row) {
        // SAFETY: row_index bounds the index.
        unsafe { kernel_symbol_pointer!(EXT4_SEALS, *mut u8).add(index).write_volatile(seals) }
    }
}

/// Pin a row for a private file mapping. The process VMA tables determine
/// when this pin can stop protecting the row from reuse.
///
/// # Safety
/// The caller owns a pinned regular-file descriptor and serializes the namespace.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_mark_private_mapping(row: u64) -> i64 {
    if !unsafe { published_row(row) } {
        return -5;
    }
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return -5;
    };
    let Some(index) = row_index(nodes, row) else {
        return -5;
    };
    let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8);
    // SAFETY: row_index bounds the index to the fixed per-row pin table.
    unsafe {
        let slot = pins.add(index);
        slot.write_volatile(slot.read_volatile() | PRIVATE_MAPPING_PIN);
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
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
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
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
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
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_mark_shared_mapping(
    row: u64, writable: u64,
) -> i64 {
    // SAFETY: reject stale or out-of-table pointers before deriving the slot.
    if !unsafe { published_row(row) } {
        return -5;
    }
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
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

    let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8);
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
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_resize_file(row: u64, size: usize) -> i64 {
    if size > CACHE_BYTES {
        return -28;
    }
    // SAFETY: the namespace header is live and the candidate is range checked.
    if !unsafe { published_row(row) } {
        return -5;
    }
    // SAFETY: the checked row stays pinned throughout this syscall.
    let old = unsafe { r32(row + node::SIZE) as usize };
    if old == size {
        return 0;
    }
    let sealed = if size < old { SEAL_SHRINK } else { SEAL_GROW };
    // SAFETY: as above.
    if unsafe { seals(row) } & sealed != 0 {
        return -1; // EPERM
    }
    // SAFETY: the BSP serializes access to the validated row, its shared-map
    // pin table, and the snapshot's allocation metadata.
    unsafe {
        if is_mapped_shared(row) {
            return -16; // EBUSY: the mapping would lose its connection to the file.
        }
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
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8);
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
    let schedule = unsafe { &mut *kernel_symbol_pointer!(SCHEDULE, *mut Schedule) };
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
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_regular_file_size(row: u64) -> i64 {
    // SAFETY: validate namespace membership before reading the row fields.
    if !unsafe { published_row(row) } {
        return -5;
    }
    let Some(kind_address) = row.checked_add(node::KIND) else {
        return -5;
    };
    let Some(size_address) = row.checked_add(node::SIZE) else {
        return -5;
    };
    // SAFETY: published_row validates the complete fixed-size node record.
    let kind = unsafe { r32(kind_address) };
    if kind != 1 {
        return -5;
    }
    // SAFETY: node::SIZE is the bounded 32-bit logical length field.
    i64::from(unsafe { r32(size_address) })
}

/// # Safety
/// The caller has validated the writable destination under the process
/// root and clipped the count to the file. The BSP owns the namespace,
/// mounted backing ranges and bounce page throughout this syscall.
#[no_mangle]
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
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_read_for_call(
    row: u64, offset: u64, count: u64, destination: u64,
) -> i64 {
    #[cfg(target_os = "none")]
    {
        // Sizes of files have 32 bits. The word keeps what has been read, and
        // from where, as another thread can move the position.
        let word = crate::process::kernel::wait_word();
        let done = if *word >> 32 == offset { *word & 0xFFFF_FFFF } else { 0 };
        // SAFETY: forwarded caller contract.
        match unsafe { read_range(row, offset, count, destination, done, Patience::Retry) } {
            Ok(read) => read,
            Err(done) => {
                *word = offset << 32 | done;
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
    let is_late = || time().wrapping_sub(start) >= late;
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
    // SAFETY: the pinned row contains the complete size and data fields.
    let (size, data) = unsafe { (u64::from(r32(row + node::SIZE)), r64(row + node::DATA)) };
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

    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let bounce = kernel_symbol_pointer!(READ_BOUNCE, *mut u8);
    // SAFETY: a field of the live namespace.
    #[cfg(target_os = "none")]
    let has_pages = unsafe { r32(ns + NAMESPACE_BLOCK_SIZE) } == PAGE_BYTES as u32;
    #[cfg(target_os = "none")]
    let start = crate::process::kernel::time();
    // The file can have become shorter since.
    done = done.min(length);
    while done < length {
        let request = (length - done).min(PAGE_BYTES as u64);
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

/// # Safety
/// The BSP holds the mount stable for this syscall.
pub(super) unsafe fn sparse_mount() -> bool {
    let flag = kernel_symbol_pointer!(ext4_namespace_sparse, *const u8);
    // SAFETY: this is a resident, one-byte mount flag.
    unsafe { flag.read_volatile() != 0 }
}

/// Find a rename participant by inode. Directories have one parent.
/// Hard-linked regular files and symlinks can have several.
///
/// # Safety
/// The BSP holds the containing directory pinned on the process root
/// and serializes changes to the mounted namespace.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_find_row(parent: u64, inode: u32) -> u64 {
    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: namespace_find returns only complete, published rows.
    let row = unsafe { namespace_find(ns, inode) };
    if row != 0 {
        // SAFETY: this row remains resident until the next syscall boundary.
        if unsafe { r32(row + node::KIND) == KIND_DIRECTORY && r64(row + node::PARENT) != parent } {
            return 0;
        }
        return row;
    }
    // SAFETY: a miss on an eager mount needs no I/O. For sparse mounts
    // all three attempts share a single kernel-root interval.
    unsafe {
        if !sparse_mount() {
            return 0;
        }
        with_kernel_root(|| discover_missing_row(ns, parent, inode, true))
    }
}

/// Resolve a kernel-owned basename for creation or removal without
/// following the final symlink or invoking a user search callback.
///
/// # Safety
/// The caller pins the namespace and start directory on the process
/// root. The NUL-terminated name, two PATH_MAX halves and output qword
/// are disjoint, live kernel buffers. The caller passes zero flags.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_private_lookup(
    namespace: u64, start: u64, path: u64, _flags: u32, scratch: u64, output: u64,
) -> u32 {
    // SAFETY: the mount and private buffers remain stable. Neither path
    // requests a permission callback, so supply an explicit null argument.
    if !unsafe { sparse_mount() } {
        // SAFETY: the complete eager namespace needs no kernel-root I/O.
        return unsafe { ext4_namespace_lookup(namespace, start, path, 0, scratch, output, 0) };
    }
    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: only resident kernel storage crosses the root switch.
    unsafe {
        with_kernel_root(|| {
            ext4_namespace_lookup(ns, start, path, PRIVATE_DEMAND_FLAGS, scratch, output, 0)
        })
    }
}
