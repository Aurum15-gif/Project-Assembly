//! The kernel's tables, reset for one test at a time.

use project_rust_host_harness as kernel;
use std::sync::{Mutex, MutexGuard, PoisonError};

use kernel::fd_table::{self, EVENTFD_SIZE, EXT4_FD_SIZE, PIPE_SIZE};
use kernel::plan::{LoadPlan, LoadSegment, PLAN_FLAG_VALID};
pub use kernel::plan::{PF_R, PF_W};
pub use kernel::{nr, IrqFrame};

pub const EPERM: i64 = -1;
pub const ENOENT: i64 = -2;
pub const ESRCH: i64 = -3;
pub const E2BIG: i64 = -7;
pub const ENOEXEC: i64 = -8;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const ENOMEM: i64 = -12;
pub const EIO: i64 = -5;
pub const EACCES: i64 = -13;
pub const EFAULT: i64 = -14;
pub const EBUSY: i64 = -16;
pub const EEXIST: i64 = -17;
pub const EXDEV: i64 = -18;
pub const ENODEV: i64 = -19;
pub const ENOTDIR: i64 = -20;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const ENFILE: i64 = -23;
pub const EMFILE: i64 = -24;
pub const ENOTTY: i64 = -25;
pub const ENOSPC: i64 = -28;
pub const ESPIPE: i64 = -29;
pub const EMLINK: i64 = -31;
pub const ENAMETOOLONG: i64 = -36;
pub const ENOSYS: i64 = -38;
pub const ENOTEMPTY: i64 = -39;
pub const EOVERFLOW: i64 = -75;
pub const ENOTSOCK: i64 = -88;
pub const EPROTONOSUPPORT: i64 = -93;
pub const ESOCKTNOSUPPORT: i64 = -94;
pub const EOPNOTSUPP: i64 = -95;
pub const EAFNOSUPPORT: i64 = -97;
pub const ENOTCONN: i64 = -107;
pub const ETIMEDOUT: i64 = -110;
pub const ESTALE: i64 = -116;

const COMPLETED: u32 = 1;
const EXIT: u32 = 2;

/// Row of the first regular file. Lower rows belong to directories.
pub const FILE_ROW: usize = 4;

extern "C" {
    /// Not zero for the blocks of memory for files that were given back.
    pub static mut ext4_snapshot_free_blocks: [u8; 1 << 18];
    static mut EXT4_CHANGED_PAGES: [u8; 1 << 16];
    static mut EXT4_LAST_INODE: u32;
    static mut EXT4_RECLAIM_PAUSE: u32;
}

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Zero a table of the kernel.
macro_rules! clear {
    ($($table:path),+ $(,)?) => {
        // SAFETY: the tables hold integers only, and the machine's lock is held.
        $(unsafe { (&raw mut $table).write_bytes(0, 1) };)+
    };
}

/// Check a list of system calls: `calls!(machine; EBADF => FSYNC(9); …)`.
macro_rules! calls {
    ($machine:expr; $($result:expr => $name:ident($($argument:expr),* $(,)?);)+) => {{
        $(
            assert_eq!(
                $machine.call(crate::machine::nr::$name, &[$($argument as u64),*]),
                $result as i64,
                "{}", stringify!($name($($argument),*)),
            );
        )+
    }};
}
pub(crate) use calls;

/// The address of a value, as a program would pass it.
pub fn at<T: ?Sized>(value: &mut T) -> u64 {
    (value as *mut T).cast::<u8>() as u64
}

/// Memory that the program and the kernel both change.
pub struct Shared<T>(Box<core::cell::UnsafeCell<T>>);

impl<T: Copy> Shared<T> {
    pub fn new(value: T) -> Self {
        Self(Box::new(core::cell::UnsafeCell::new(value)))
    }

    pub fn at(&self) -> u64 {
        self.0.get() as u64
    }

    pub fn get(&self) -> T {
        // SAFETY: the kernel only writes during a call.
        unsafe { self.0.get().read_volatile() }
    }

    pub fn set(&self, value: T) {
        // SAFETY: as above, and nobody holds a reference.
        unsafe { self.0.get().write_volatile(value) };
    }

    pub fn change(&self, change: impl FnOnce(&mut T)) {
        let mut value = self.get();
        change(&mut value);
        self.set(value);
    }
}

/// Set what the stand-ins for the hardware and other modules answer:
/// `set!(paging_guard_host_lock_available = 0; …)`.
macro_rules! set {
    ($($name:ident = $value:expr;)+) => {{
        #[allow(unused_imports)]
        use project_rust_host_harness::{allocator_mapping::*, aperture_registry::*, ext4_disk::*, guard_registry::*, paging_smp_lock::*, *};
        // SAFETY: the machine's lock is held.
        $(unsafe { (&raw mut $name).write_volatile($value) };)+
    }};
}
pub(crate) use set;

/// Read one of the variables that [`set`] sets, or that a stand-in filled in.
macro_rules! seen {
    ($name:ident) => {{
        #[allow(unused_imports)]
        use project_rust_host_harness::{allocator_mapping::*, aperture_registry::*, ext4_disk::*, guard_registry::*, paging_smp_lock::*, *};
        // SAFETY: the machine's lock is held.
        unsafe { (&raw const $name).read_volatile() }
    }};
}
pub(crate) use seen;

/// Paging as the kernel finds it: nothing mapped, the lock free.
fn reset_paging() {
    let lock = &kernel::paging_smp_lock::paging_smp_host_mutation_lock.0;
    lock.store(0, std::sync::atomic::Ordering::SeqCst);
    clear!(
        kernel::guard_registry::paging_guard_registry_state,
        kernel::guard_registry::paging_guard_registry_count,
        kernel::guard_registry::paging_guard_registry_generation,
        kernel::guard_registry::paging_guard_registry_rows,
        kernel::aperture_registry::paging_aperture_registry_state,
        kernel::aperture_registry::paging_aperture_registry_count,
        kernel::aperture_registry::paging_aperture_token_counter,
        kernel::aperture_registry::paging_aperture_registry_rows,
        kernel::paging_alias_manifest_hash,
    );
    set! {
        paging_smp_host_interrupts_enabled = 0;
        paging_smp_host_apic_id = 0;
        paging_guard_host_lock_available = 1;
        paging_guard_host_lock_owned = 0;
        paging_guard_host_pair_status = 0;
        paging_guard_host_ledger_status = 0;
        paging_guard_host_walk_present_va = 0;
        paging_guard_host_walk_present_pa = 0x9000;
        paging_aperture_host_if_enabled = 0;
        paging_aperture_host_root_set_status = 1;
        paging_aperture_host_manifest_success = 1;
        paging_aperture_host_manifest_fingerprint = 0x1234_5678;
        paging_aperture_host_manifest_find_success = 1;
        paging_aperture_host_manifest_find_slot = 5;
        paging_alias_manifest_generation = 7;
        paging_alias_manifest_count = 8;
        page_allocator_host_reclamation_allowed = 1;
        page_allocator_host_walk_status = 0;
        page_allocator_host_walk_any_present = 0;
        page_allocator_host_walk_page_size = 4096;
        page_allocator_host_walk_leaf_entry = 1;
        page_allocator_host_walk_effective_flags = 0b0011;
        page_allocator_host_cache_policy_status = 0;
        page_allocator_host_direct_plan_status = 0;
        page_allocator_host_root_register_status = 0;
        page_allocator_host_root_unregister_status = 0;
        page_allocator_host_root_validate_result = 1;
        page_allocator_host_mapping_target_info = 0;
        page_allocator_host_mapping_leaf_count = 0;
        page_allocator_host_mapping_plan_status = 0;
        page_allocator_host_mapping_unmap_status = 0;
        page_allocator_host_mapping_plan_calls = 0;
        page_allocator_host_mapping_commit_calls = 0;
        page_allocator_host_mapping_register_calls = 0;
        page_allocator_host_mapping_unmap_calls = 0;
        page_allocator_host_mapping_table_fail_after = u32::MAX;
        page_allocator_inactive_mapping_data_base = 0;
    }
}

/// An entry of the array that `readv` and `writev` take.
pub type Vector = [u64; 2];

/// All kernel state that these tests use. Nothing else runs while it lives.
pub struct Machine {
    _alone: MutexGuard<'static, ()>,
}

impl Machine {
    pub fn new() -> Self {
        // A failed test leaves nothing behind that the next reset would miss.
        let alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        clear!(kernel::kernel_user_fd_xor, kernel::kernel_user_fd_high);
        kernel::process_reset::kernel_user_process_reset();
        kernel::terminal::kernel_user_terminal_reset();
        kernel::rseq::kernel_user_rseq_reset();
        kernel::personality::kernel_user_personality_reset();
        clear!(
            kernel::kernel_user_fd_xor,
            kernel::kernel_user_fd_high,
            kernel::kernel_user_pipes,
            kernel::kernel_user_pipe_rings,
            kernel::kernel_user_eventfds,
            kernel::kernel_user_ext4_files,
            kernel::ext4_namespace,
            kernel::ext4_snapshot_dirty_rows,
            kernel::ext4_snapshot_capacities,
            kernel::ext4_reclaim_protected,
            kernel::ext4_user::EXT4_SHARED_MAPPING_PINS,
            kernel::ext4_user::EXT4_SEALS,
            kernel::ext4_rows::EXT4_FREE_ROWS,
            kernel::ext4_writeback_failed,
            kernel::ext4_path::ext4_root_mode,
            kernel::ext4_disk::ext4_host_disk,
            kernel::kernel_user_cwd_node,
            ext4_snapshot_free_blocks,
            EXT4_CHANGED_PAGES,
            EXT4_LAST_INODE,
            EXT4_RECLAIM_PAUSE,
            kernel::kernel_elf64_test_plan,
            kernel::kernel_user_image_segments,
            kernel::kernel_user_heap_base,
            kernel::kernel_user_heap_limit,
            kernel::brk::kernel_user_current_break,
            kernel::kernel_user_write_count,
            kernel::kernel_user_host_serial_len,
            kernel::kernel_user_test_effective_caps,
            kernel::kernel_user_test_permitted_caps,
            kernel::user_capabilities::kernel_user_cap_inheritable,
            kernel::kernel_user_ids,
            kernel::kernel_user_fsids,
            kernel::kernel_user_groups,
            kernel::kernel_user_group_count,
            kernel::kernel_tsc_hz,
            kernel::kernel_tsc_base,
            kernel::kernel_boot_epoch_seconds,
            kernel::clock_entry::kernel_user_timezone,
            kernel::umask::kernel_user_umask_xor,
        );
        // SAFETY: the lock is held. Two means that changed rows are listed.
        unsafe { kernel::kernel_user_snapshot_dirty = 2 };
        reset_paging();
        Self { _alone: alone }
    }

    /// The program's memory: address, length and access of each range.
    pub fn map(&self, ranges: &[(u64, usize, u32)]) {
        let mut plan = LoadPlan { segment_count: ranges.len() as u32, flags: PLAN_FLAG_VALID, ..LoadPlan::default() };
        for (segment, &(address, length, flags)) in plan.segments.iter_mut().zip(ranges) {
            *segment = LoadSegment { virtual_address: address, memory_size: length as u64, flags, ..LoadSegment::default() };
        }
        // SAFETY: the lock is held.
        unsafe { kernel::kernel_elf64_test_plan = plan };
    }

    /// A system call. `Err` is the status with which it ended the program.
    pub fn try_call(&self, number: u64, arguments: &[u64]) -> Result<i64, u64> {
        let argument = |index: usize| arguments.get(index).copied().unwrap_or(0);
        let mut frame = IrqFrame {
            rax: number,
            rdi: argument(0),
            rsi: argument(1),
            rdx: argument(2),
            r10: argument(3),
            r8: argument(4),
            r9: argument(5),
            ..IrqFrame::default()
        };
        match kernel::dispatch::kernel_user_dispatch(&mut frame) {
            COMPLETED => Ok(frame.rax as i64),
            EXIT => Err(frame.rdi),
            other => panic!("system call {number} was left with {other}"),
        }
    }

    pub fn call(&self, number: u64, arguments: &[u64]) -> i64 {
        self.try_call(number, arguments).expect("the program ended")
    }

    /// The capabilities that the program may use, by number.
    pub fn allow(&self, capabilities: &[u32]) {
        let set = capabilities.iter().fold(0, |set, number| set | 1 << number);
        // SAFETY: the lock is held.
        unsafe { kernel::kernel_user_test_effective_caps = set };
    }

    /// The clock: ticks in a second, and the time at which it was zero.
    pub fn set_clock(&self, hertz: u64, epoch: u64) {
        // SAFETY: the lock is held.
        unsafe {
            kernel::kernel_tsc_hz = hertz;
            kernel::kernel_boot_epoch_seconds = epoch;
        }
    }

    pub fn epoch(&self) -> u64 {
        // SAFETY: the lock is held.
        unsafe { kernel::kernel_boot_epoch_seconds }
    }

    pub fn descriptor(&self, fd: u64) -> u32 {
        fd_table::kernel_user_fd_state_impl(fd)
    }

    pub fn set_descriptor(&self, fd: u64, state: u32) {
        fd_table::kernel_user_fd_store_impl(fd, state);
    }

    pub fn pipe(&self, index: usize) -> &mut [u8] {
        row(&raw mut kernel::kernel_user_pipes, index, PIPE_SIZE)
    }

    pub fn ring(&self, index: usize) -> &mut [u8] {
        row(&raw mut kernel::kernel_user_pipe_rings, index, fd_table::PIPE_CAPACITY as usize)
    }

    pub fn eventfd(&self, index: usize) -> &mut [u8] {
        row(&raw mut kernel::kernel_user_eventfds, index, EVENTFD_SIZE)
    }

    /// The open file behind the descriptors of [`FILE_ROW`].
    pub fn open_file(&self) -> &mut [u8] {
        self.open_row(FILE_ROW)
    }

    pub fn open_row(&self, index: usize) -> &mut [u8] {
        row(&raw mut kernel::kernel_user_ext4_files, index, EXT4_FD_SIZE)
    }

    /// Open a regular file with these contents, already in memory, as `fd`.
    pub fn install_file(&self, fd: u64, contents: &mut [u8], offset: u64, flags: u32) {
        const HEADER: usize = 56;
        const NODE: usize = 64;
        let namespace = row(&raw mut kernel::ext4_namespace, 0, HEADER + (FILE_ROW + 1) * NODE);
        put(namespace, 48, FILE_ROW as u32 + 1);
        let node = &mut namespace[HEADER + FILE_ROW * NODE..];
        put(node, 20, contents.len() as u32);
        put(node, 32, at(contents));
        put(node, 56, 1u32);
        let node = at(node);
        let file = self.open_file();
        put(file, 0, offset);
        put(file, fd_table::EXT4_FD_IN_USE_OFFSET, 1u32);
        put(file, fd_table::EXT4_FD_FLAGS_OFFSET, flags);
        put(file, 24, node);
        self.set_descriptor(fd, fd_table::FD_EXT4_READ | FILE_ROW as u32);
    }

    /// What the program printed on the terminal.
    pub fn printed(&self) -> Vec<u8> {
        // SAFETY: the lock is held.
        let length = unsafe { kernel::kernel_user_host_serial_len };
        row(&raw mut kernel::kernel_user_host_serial_bytes, 0, length).to_vec()
    }

    /// How many system calls wrote to the terminal.
    pub fn terminal_writes(&self) -> u64 {
        // SAFETY: the lock is held.
        unsafe { kernel::kernel_user_write_count }
    }
}

/// One row of a table. A test keeps one borrow of a table at a time.
fn row<'a, T>(table: *mut T, index: usize, size: usize) -> &'a mut [u8] {
    assert!((index + 1) * size <= size_of::<T>());
    // SAFETY: the row is inside the table, and only `Machine`, which holds
    // the lock, calls this.
    unsafe { core::slice::from_raw_parts_mut(table.cast::<u8>().add(index * size), size) }
}

/// An integer inside a table.
pub trait Field: Copy {
    fn load(bytes: &[u8]) -> Self;
    fn store(self, bytes: &mut [u8]);
}

macro_rules! field {
    ($($kind:ty),+) => {
        $(impl Field for $kind {
            fn load(bytes: &[u8]) -> Self {
                Self::from_le_bytes(bytes[..size_of::<Self>()].try_into().unwrap())
            }
            fn store(self, bytes: &mut [u8]) {
                bytes[..size_of::<Self>()].copy_from_slice(&self.to_le_bytes());
            }
        })+
    };
}
field!(u16, u32, u64);

pub fn get<T: Field>(table: &[u8], offset: usize) -> T {
    T::load(&table[offset..])
}

pub fn put<T: Field>(table: &mut [u8], offset: usize, value: T) {
    value.store(&mut table[offset..]);
}
