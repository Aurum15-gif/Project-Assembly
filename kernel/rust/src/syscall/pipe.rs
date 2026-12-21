//! Linux pipe(2) and pipe2(2) resource creation.

use super::{fd_table, plan_query::kernel_user_range_writable};

const SYS_PIPE: u64 = 22;
const SYS_PIPE2: u64 = 293;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EMFILE: i64 = -24;
const ERRNO_ENFILE: i64 = -23;

const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;
const FD_CLOEXEC_STATE: u32 = 0x80;
const ALLOWED_FLAGS: u32 = O_NONBLOCK | O_CLOEXEC;

const PIPE_HEAD_OFFSET: usize = 4096;
const PIPE_COUNT_OFFSET: usize = 4100;
const PIPE_READERS_OFFSET: usize = 4104;
const PIPE_WRITERS_OFFSET: usize = 4105;
const PIPE_FLAGS_OFFSET: usize = 4106;
const PIPE_IN_USE_OFFSET: usize = 4107;
const PIPE_NONBLOCK_READ_FLAG: u8 = 1;
const PIPE_NONBLOCK_WRITE_FLAG: u8 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PipeFlags {
    close_on_exec: bool,
    nonblocking: bool,
}

impl PipeFlags {
    fn from_syscall(syscall: u64, raw_flags: u32) -> Result<Self, i64> {
        match syscall {
            SYS_PIPE => Ok(Self::default()),
            SYS_PIPE2 => {
                if raw_flags & !ALLOWED_FLAGS != 0 {
                    return Err(ERRNO_EINVAL);
                }
                Ok(Self {
                    close_on_exec: raw_flags & O_CLOEXEC != 0,
                    nonblocking: raw_flags & O_NONBLOCK != 0,
                })
            }
            _ => Err(ERRNO_EINVAL),
        }
    }

    const fn resource_bits(self) -> u8 {
        if self.nonblocking {
            PIPE_NONBLOCK_READ_FLAG | PIPE_NONBLOCK_WRITE_FLAG
        } else {
            0
        }
    }

    const fn descriptor_bits(self, index: usize) -> (u32, u32) {
        let common = if self.close_on_exec {
            FD_CLOEXEC_STATE
        } else {
            0
        };
        (
            fd_table::FD_PIPE_READ | index as u32 | common,
            fd_table::FD_PIPE_WRITE | index as u32 | common,
        )
    }
}

/// Allocate both descriptors and one pipe resource in Linux error-precedence order.
fn create_with_hooks<F, S, I, A, T, W>(
    output_writable: bool,
    flags: PipeFlags,
    mut lowest_free: F,
    mut free_slot: S,
    mut initialize: I,
    mut acquire: A,
    mut store: T,
    mut write_output: W,
) -> i64
where
    F: FnMut(u64) -> Option<u64>,
    S: FnMut() -> Option<usize>,
    I: FnMut(usize, u8),
    A: FnMut(u64, u32),
    T: FnMut(u64, u32),
    W: FnMut(u64, u64),
{
    if !output_writable {
        return ERRNO_EFAULT;
    }

    let Some(read_fd) = lowest_free(0) else {
        return ERRNO_EMFILE;
    };
    let Some(next_minimum) = read_fd.checked_add(1) else {
        return ERRNO_EMFILE;
    };
    let Some(write_fd) = lowest_free(next_minimum) else {
        return ERRNO_EMFILE;
    };
    let Some(index) = free_slot() else {
        return ERRNO_ENFILE;
    };
    if index >= fd_table::PIPE_COUNT {
        return ERRNO_ENFILE;
    }

    let (read_state, write_state) = flags.descriptor_bits(index);
    initialize(index, flags.resource_bits());
    acquire(read_fd, read_state);
    store(read_fd, read_state);
    acquire(write_fd, write_state);
    store(write_fd, write_state);
    write_output(read_fd, write_fd);
    0
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];
}

#[cfg(target_os = "none")]
#[inline]
fn pipes_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the kernel-owned pipe array without
    // introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_pipes,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn pipes_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the same fixed pipe array.
    unsafe { core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>() }
}

#[cfg(not(test))]
fn free_pipe_slot() -> Option<usize> {
    let base = pipes_pointer();
    for index in 0..fd_table::PIPE_COUNT {
        let Some(offset) = index
            .checked_mul(fd_table::PIPE_SIZE)
            .and_then(|value| value.checked_add(PIPE_IN_USE_OFFSET))
        else {
            return None;
        };
        // SAFETY: offset selects the in-use byte inside a fixed pipe row.
        if unsafe { core::ptr::read_volatile(base.add(offset)) } == 0 {
            return Some(index);
        }
    }
    None
}

#[cfg(not(test))]
fn initialize_pipe(index: usize, flags: u8) {
    let base = pipes_pointer();
    let Some(offset) = index.checked_mul(fd_table::PIPE_SIZE) else {
        return;
    };
    // SAFETY: the selected row is within the fixed pipe table; syscall entry
    // serializes resource allocation and all offsets are inside PIPE_SIZE.
    unsafe {
        let row = base.add(offset);
        core::ptr::write_volatile(row.add(PIPE_IN_USE_OFFSET), 1);
        core::ptr::write_volatile(row.add(PIPE_HEAD_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(PIPE_COUNT_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(PIPE_READERS_OFFSET), 0);
        core::ptr::write_volatile(row.add(PIPE_WRITERS_OFFSET), 0);
        core::ptr::write_volatile(row.add(PIPE_FLAGS_OFFSET), flags);
    }
}

/// Linux pipe(fds) / pipe2(fds, flags).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_pipe(
    output: u64,
    raw_flags: u64,
    syscall: u64,
) -> i64 {
    let flags = match PipeFlags::from_syscall(syscall, raw_flags as u32) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    let Some(second_output) = output.checked_add(4) else {
        return ERRNO_EFAULT;
    };
    let output_writable = kernel_user_range_writable(output, 8) != 0;
    create_with_hooks(
        output_writable,
        flags,
        |minimum| {
            let fd = fd_table::kernel_user_fd_lowest_free_impl(minimum);
            if fd == u64::MAX { None } else { Some(fd) }
        },
        free_pipe_slot,
        initialize_pipe,
        |fd, state| fd_table::kernel_user_fd_acquire_impl(fd, state),
        |fd, state| fd_table::kernel_user_fd_store_impl(fd, state),
        |read_fd, write_fd| {
            // SAFETY: the complete eight-byte output range was validated above.
            unsafe {
                core::ptr::write_unaligned(output as *mut u32, read_fd as u32);
                core::ptr::write_unaligned(second_output as *mut u32, write_fd as u32);
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_ignores_the_unused_second_argument_and_pipe2_validates_flags() {
        assert_eq!(PipeFlags::from_syscall(SYS_PIPE, u32::MAX), Ok(PipeFlags::default()));
        assert_eq!(PipeFlags::from_syscall(SYS_PIPE2, 0), Ok(PipeFlags::default()));
        assert_eq!(
            PipeFlags::from_syscall(SYS_PIPE2, O_NONBLOCK | O_CLOEXEC),
            Ok(PipeFlags { close_on_exec: true, nonblocking: true })
        );
        assert_eq!(PipeFlags::from_syscall(SYS_PIPE2, 1), Err(ERRNO_EINVAL));
        assert_eq!(PipeFlags::from_syscall(SYS_PIPE2, u32::MAX), Err(ERRNO_EINVAL));
        assert_eq!(PipeFlags::from_syscall(0, 0), Err(ERRNO_EINVAL));
    }

    #[test]
    fn resource_and_descriptor_flags_are_encoded_independently() {
        let ordinary = PipeFlags::default();
        assert_eq!(ordinary.resource_bits(), 0);
        assert_eq!(
            ordinary.descriptor_bits(3),
            (fd_table::FD_PIPE_READ | 3, fd_table::FD_PIPE_WRITE | 3)
        );

        let flagged = PipeFlags { close_on_exec: true, nonblocking: true };
        assert_eq!(
            flagged.resource_bits(),
            PIPE_NONBLOCK_READ_FLAG | PIPE_NONBLOCK_WRITE_FLAG
        );
        assert_eq!(
            flagged.descriptor_bits(5),
            (
                fd_table::FD_PIPE_READ | 5 | FD_CLOEXEC_STATE,
                fd_table::FD_PIPE_WRITE | 5 | FD_CLOEXEC_STATE
            )
        );
    }

    #[test]
    fn invalid_output_precedes_descriptor_and_resource_allocation() {
        let mut descriptor_queries = 0;
        let mut resource_queries = 0;
        let result = create_with_hooks(
            false,
            PipeFlags::default(),
            |_| { descriptor_queries += 1; Some(3) },
            || { resource_queries += 1; Some(0) },
            |_, _| {},
            |_, _| {},
            |_, _| {},
            |_, _| {},
        );
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(descriptor_queries, 0);
        assert_eq!(resource_queries, 0);
    }

    #[test]
    fn descriptor_exhaustion_precedes_pipe_slot_exhaustion() {
        let mut calls = 0;
        let mut resource_queries = 0;
        let result = create_with_hooks(
            true,
            PipeFlags::default(),
            |_| { calls += 1; None },
            || { resource_queries += 1; Some(0) },
            |_, _| {},
            |_, _| {},
            |_, _| {},
            |_, _| {},
        );
        assert_eq!(result, ERRNO_EMFILE);
        assert_eq!(calls, 1);
        assert_eq!(resource_queries, 0);
    }

    #[test]
    fn second_descriptor_exhaustion_precedes_pipe_slot_exhaustion() {
        let mut calls = 0;
        let mut resource_queries = 0;
        let result = create_with_hooks(
            true,
            PipeFlags::default(),
            |_| {
                calls += 1;
                if calls == 1 { Some(4) } else { None }
            },
            || { resource_queries += 1; Some(0) },
            |_, _| {},
            |_, _| {},
            |_, _| {},
            |_, _| {},
        );
        assert_eq!(result, ERRNO_EMFILE);
        assert_eq!(calls, 2);
        assert_eq!(resource_queries, 0);
    }

    #[test]
    fn pipe_slot_exhaustion_returns_enfile_without_publishing_descriptors() {
        let mut acquired = 0;
        let mut stored = 0;
        let mut written = 0;
        let result = create_with_hooks(
            true,
            PipeFlags::default(),
            |minimum| if minimum == 0 { Some(2) } else { Some(minimum) },
            || None,
            |_, _| {},
            |_, _| acquired += 1,
            |_, _| stored += 1,
            |_, _| written += 1,
        );
        assert_eq!(result, ERRNO_ENFILE);
        assert_eq!((acquired, stored, written), (0, 0, 0));
    }

    #[test]
    fn successful_pipe_creation_initializes_resource_before_publishing_descriptors() {
        let mut initialized = None;
        let mut acquired = Vec::new();
        let mut stored = Vec::new();
        let mut output = None;
        let flags = PipeFlags { close_on_exec: true, nonblocking: true };
        let result = create_with_hooks(
            true,
            flags,
            |minimum| if minimum == 0 { Some(2) } else { Some(minimum) },
            || Some(3),
            |index, resource_flags| initialized = Some((index, resource_flags)),
            |fd, state| acquired.push((fd, state)),
            |fd, state| stored.push((fd, state)),
            |read_fd, write_fd| output = Some((read_fd, write_fd)),
        );
        let (read_state, write_state) = flags.descriptor_bits(3);
        assert_eq!(result, 0);
        assert_eq!(
            initialized,
            Some((3, PIPE_NONBLOCK_READ_FLAG | PIPE_NONBLOCK_WRITE_FLAG))
        );
        assert_eq!(acquired, vec![(2, read_state), (3, write_state)]);
        assert_eq!(stored, vec![(2, read_state), (3, write_state)]);
        assert_eq!(output, Some((2, 3)));
    }
}

