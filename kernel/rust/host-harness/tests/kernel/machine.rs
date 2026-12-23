//! The kernel's tables, reset for one test at a time.

use project_rust_host_harness as kernel;
use std::sync::{Mutex, MutexGuard, PoisonError};

use kernel::fd_table::{self, EVENTFD_SIZE, EXT4_FD_SIZE, PIPE_SIZE};
use kernel::plan::{LoadPlan, LoadSegment, PLAN_FLAG_VALID};
pub use kernel::plan::{PF_R, PF_W};
pub use kernel::{nr, IrqFrame};

pub const EPERM: i64 = -1;
pub const ESRCH: i64 = -3;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const EFAULT: i64 = -14;
pub const EISDIR: i64 = -21;
pub const EINVAL: i64 = -22;
pub const ENFILE: i64 = -23;
pub const EMFILE: i64 = -24;
pub const ESPIPE: i64 = -29;
pub const EOVERFLOW: i64 = -75;
pub const EOPNOTSUPP: i64 = -95;

const COMPLETED: u32 = 1;
const EXIT: u32 = 2;

/// Row of the first regular file. Lower rows belong to directories.
pub const FILE_ROW: usize = 4;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Zero a table of the kernel.
macro_rules! clear {
    ($($table:path),+ $(,)?) => {
        // SAFETY: the tables hold integers only, and the machine's lock is held.
        $(unsafe { (&raw mut $table).write_bytes(0, 1) };)+
    };
}

/// The address of a value, as a program would pass it.
pub fn at<T: ?Sized>(value: &mut T) -> u64 {
    (value as *mut T).cast::<u8>() as u64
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
        clear!(
            kernel::kernel_user_fd_xor,
            kernel::kernel_user_fd_high,
            kernel::kernel_user_pipes,
            kernel::kernel_user_pipe_rings,
            kernel::kernel_user_eventfds,
            kernel::kernel_user_ext4_files,
            kernel::ext4_namespace,
            kernel::ext4_snapshot_dirty_rows,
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
        );
        // SAFETY: the lock is held. Two means that changed rows are listed.
        unsafe { kernel::kernel_user_snapshot_dirty = 2 };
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
        row(&raw mut kernel::kernel_user_ext4_files, FILE_ROW, EXT4_FD_SIZE)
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
field!(u32, u64);

pub fn get<T: Field>(table: &[u8], offset: usize) -> T {
    T::load(&table[offset..])
}

pub fn put<T: Field>(table: &mut [u8], offset: usize, value: T) {
    value.store(&mut table[offset..]);
}
