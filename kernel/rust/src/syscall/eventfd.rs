//! Linux eventfd(2) and eventfd2(2) resource creation.

use super::{fd_table, plan_query::{kernel_user_range_readable, kernel_user_range_writable}};

const SYS_EVENTFD: u64 = 284;
const SYS_EVENTFD2: u64 = 290;

const ERRNO_EINVAL: i64 = -22;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EMFILE: i64 = -24;
const ERRNO_ENFILE: i64 = -23;

const EFD_SEMAPHORE: u32 = 1;
const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;
const FD_CLOEXEC_STATE: u32 = 0x80;
const EVENTFD_ALLOWED_FLAGS: u32 = EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EventfdFlags {
    close_on_exec: bool,
    semaphore: bool,
    nonblocking: bool,
}

fn eventfd_flags(syscall: u64, raw_flags: u32) -> Result<EventfdFlags, i64> {
    match syscall {
        SYS_EVENTFD => Ok(EventfdFlags::default()),
        SYS_EVENTFD2 => {
            if raw_flags & !EVENTFD_ALLOWED_FLAGS != 0 {
                return Err(ERRNO_EINVAL);
            }
            Ok(EventfdFlags {
                close_on_exec: raw_flags & O_CLOEXEC != 0,
                semaphore: raw_flags & EFD_SEMAPHORE != 0,
                nonblocking: raw_flags & O_NONBLOCK != 0,
            })
        }
        _ => Err(ERRNO_EINVAL),
    }
}

impl EventfdFlags {
    const fn resource_bits(self) -> u8 {
        (if self.semaphore {
            fd_table::EVENTFD_SEMAPHORE_FLAG
        } else {
            0
        }) | (if self.nonblocking {
            fd_table::EVENTFD_NONBLOCK_FLAG
        } else {
            0
        })
    }

    const fn descriptor_bits(self, index: usize) -> u32 {
        fd_table::FD_EVENTFD
            | index as u32
            | if self.close_on_exec {
                FD_CLOEXEC_STATE
            } else {
                0
            }
    }
}

/// Allocate an eventfd using injected descriptor and resource-table operations.
fn create_with_hooks<F, S, I, A, T>(
    initial_value: u64,
    flags: EventfdFlags,
    mut lowest_free: F,
    mut free_slot: S,
    mut initialize: I,
    mut acquire: A,
    mut store: T,
) -> i64
where
    F: FnMut() -> Option<u64>,
    S: FnMut() -> Option<usize>,
    I: FnMut(usize, u32, u8),
    A: FnMut(u64, u32),
    T: FnMut(u64, u32),
{
    // Preserve EMFILE-before-ENFILE precedence.
    let Some(fd) = lowest_free() else {
        return ERRNO_EMFILE;
    };
    let Some(index) = free_slot() else {
        return ERRNO_ENFILE;
    };
    if index >= fd_table::EVENTFD_COUNT {
        return ERRNO_ENFILE;
    }

    let descriptor_state = flags.descriptor_bits(index);
    initialize(index, initial_value as u32, flags.resource_bits());
    acquire(fd, descriptor_state);
    store(fd, descriptor_state);
    fd as i64
}

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_eventfds:
        [u8; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE];
}

#[cfg(target_os = "none")]
#[inline]
fn eventfds_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the kernel-owned eventfd table without
    // introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_eventfds,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn eventfds_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the same fixed eventfd table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>() }
}

#[cfg(not(test))]
fn free_eventfd_slot() -> Option<usize> {
    let base = eventfds_pointer();
    for index in 0..fd_table::EVENTFD_COUNT {
        let Some(offset) = index
            .checked_mul(fd_table::EVENTFD_SIZE)
            .and_then(|value| value.checked_add(fd_table::EVENTFD_IN_USE_OFFSET))
        else {
            return None;
        };
        // SAFETY: offset selects the in-use byte inside one fixed eventfd row.
        if unsafe { core::ptr::read_volatile(base.add(offset)) } == 0 {
            return Some(index);
        }
    }
    None
}

#[cfg(not(test))]
fn initialize_eventfd(index: usize, initial_value: u32, flags: u8) {
    let base = eventfds_pointer();
    let Some(offset) = index.checked_mul(fd_table::EVENTFD_SIZE) else {
        return;
    };
    // SAFETY: the selected slot is in range and each field lies within its
    // fixed 16-byte eventfd row. The syscalls are serialized in this model.
    unsafe {
        let row = base.add(offset);
        core::ptr::write_unaligned(row.cast::<u64>(), u64::from(initial_value));
        core::ptr::write_volatile(
            row.add(fd_table::EVENTFD_REFS_OFFSET).cast::<u32>(),
            0,
        );
        core::ptr::write_volatile(row.add(fd_table::EVENTFD_IN_USE_OFFSET), 1);
        core::ptr::write_volatile(row.add(fd_table::EVENTFD_FLAGS_OFFSET), flags);
    }
}

/// Linux eventfd(initval) / eventfd2(initval, flags).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_eventfd(
    initial_value: u64,
    raw_flags: u64,
    syscall: u64,
) -> i64 {
    let flags = match eventfd_flags(syscall, raw_flags as u32) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    create_with_hooks(
        initial_value,
        flags,
        || {
            let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
            if fd == u64::MAX { None } else { Some(fd) }
        },
        free_eventfd_slot,
        initialize_eventfd,
        |fd, state| fd_table::kernel_user_fd_acquire_impl(fd, state),
        |fd, state| fd_table::kernel_user_fd_store_impl(fd, state),
    )
}


/// Validate the fixed-width eventfd read/write buffer size.
fn eventfd_io_count(count: u64) -> Result<(), i64> {
    if count < 8 { Err(ERRNO_EINVAL) } else { Ok(()) }
}

/// Return the value consumed and the counter that remains after eventfd read.
fn eventfd_read_value(counter: u64, flags: u8) -> Result<(u64, u64), i64> {
    if counter == 0 {
        return Err(ERRNO_EAGAIN);
    }
    let value = if flags & fd_table::EVENTFD_SEMAPHORE_FLAG != 0 {
        1
    } else {
        counter
    };
    Ok((value, counter - value))
}

/// Compute the counter after eventfd write, preserving the reserved all-ones value.
fn eventfd_write_value(counter: u64, value: u64) -> Result<u64, i64> {
    if value == u64::MAX {
        return Err(ERRNO_EINVAL);
    }
    let maximum = u64::MAX - 1;
    if counter > maximum || value > maximum - counter {
        return Err(ERRNO_EAGAIN);
    }
    Ok(counter + value)
}

#[cfg(not(test))]
fn eventfd_index(fd: u64) -> Result<usize, i64> {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & 0x7f;
    if kind & fd_table::FD_EVENTFD == 0 {
        return Err(ERRNO_EBADF);
    }
    let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
    if index >= fd_table::EVENTFD_COUNT {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

#[cfg(not(test))]
fn eventfd_row(index: usize) -> Result<*mut u8, i64> {
    if index >= fd_table::EVENTFD_COUNT {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EVENTFD_SIZE) else {
        return Err(ERRNO_EBADF);
    };
    // SAFETY: index is bounded by the fixed eight-row eventfd table.
    Ok(unsafe { eventfds_pointer().add(offset) })
}

/// Linux read(eventfd): validate the output range before inspecting the counter.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_eventfd_read(
    fd: u64,
    buffer: u64,
    count: u64,
) -> i64 {
    let index = match eventfd_index(fd) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if let Err(error) = eventfd_io_count(count) {
        return error;
    }
    if kernel_user_range_writable(buffer, 8) == 0 {
        return ERRNO_EFAULT;
    }
    let row = match eventfd_row(index) {
        Ok(row) => row,
        Err(error) => return error,
    };
    // SAFETY: the row is a pinned eventfd slot selected by a live descriptor.
    let (in_use, counter, flags) = unsafe {
        (
            core::ptr::read_volatile(row.add(fd_table::EVENTFD_IN_USE_OFFSET)) == 1,
            core::ptr::read_volatile(row.cast::<u64>()),
            core::ptr::read_volatile(row.add(fd_table::EVENTFD_FLAGS_OFFSET)),
        )
    };
    if !in_use {
        return ERRNO_EBADF;
    }
    let (value, remaining) = match eventfd_read_value(counter, flags) {
        Ok(value) => value,
        Err(error) => return error,
    };
    // SAFETY: the complete eight-byte user output range was checked above.
    unsafe {
        core::ptr::write_unaligned(buffer as *mut u64, value);
        core::ptr::write_volatile(row.cast::<u64>(), remaining);
    }
    8
}

/// Linux write(eventfd): validate the input range before reading the new counter value.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_eventfd_write(
    fd: u64,
    buffer: u64,
    count: u64,
) -> i64 {
    let index = match eventfd_index(fd) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if let Err(error) = eventfd_io_count(count) {
        return error;
    }
    if kernel_user_range_readable(buffer, 8) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the complete eight-byte user input range was checked above.
    let value = unsafe { core::ptr::read_unaligned(buffer as *const u64) };
    let row = match eventfd_row(index) {
        Ok(row) => row,
        Err(error) => return error,
    };
    // SAFETY: the row is a pinned eventfd slot selected by a live descriptor.
    let (in_use, counter) = unsafe {
        (
            core::ptr::read_volatile(row.add(fd_table::EVENTFD_IN_USE_OFFSET)) == 1,
            core::ptr::read_volatile(row.cast::<u64>()),
        )
    };
    if !in_use {
        return ERRNO_EBADF;
    }
    let next = match eventfd_write_value(counter, value) {
        Ok(next) => next,
        Err(error) => return error,
    };
    // SAFETY: counter is the first aligned u64 in this eventfd row.
    unsafe { core::ptr::write_volatile(row.cast::<u64>(), next) };
    8
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn eventfd_io_requires_an_eight_byte_buffer() {
        assert_eq!(eventfd_io_count(0), Err(ERRNO_EINVAL));
        assert_eq!(eventfd_io_count(7), Err(ERRNO_EINVAL));
        assert_eq!(eventfd_io_count(8), Ok(()));
        assert_eq!(eventfd_io_count(u64::MAX), Ok(()));
    }

    #[test]
    fn eventfd_read_drains_the_counter_or_consumes_one_in_semaphore_mode() {
        assert_eq!(eventfd_read_value(0, 0), Err(ERRNO_EAGAIN));
        assert_eq!(eventfd_read_value(9, 0), Ok((9, 0)));
        assert_eq!(
            eventfd_read_value(9, fd_table::EVENTFD_SEMAPHORE_FLAG),
            Ok((1, 8))
        );
    }

    #[test]
    fn eventfd_write_rejects_reserved_all_ones_and_counter_overflow() {
        assert_eq!(eventfd_write_value(0, u64::MAX), Err(ERRNO_EINVAL));
        assert_eq!(eventfd_write_value(u64::MAX - 1, 1), Err(ERRNO_EAGAIN));
        assert_eq!(eventfd_write_value(10, u64::MAX - 11), Ok(u64::MAX - 1));
        assert_eq!(eventfd_write_value(10, 7), Ok(17));
    }

    #[test]
    fn eventfd_ignores_the_unused_second_argument() {
        assert_eq!(eventfd_flags(SYS_EVENTFD, u32::MAX), Ok(EventfdFlags::default()));
        assert_eq!(eventfd_flags(SYS_EVENTFD2, 0), Ok(EventfdFlags::default()));
    }

    #[test]
    fn eventfd2_accepts_only_linux_eventfd_flags() {
        let flags = EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC;
        assert_eq!(
            eventfd_flags(SYS_EVENTFD2, flags),
            Ok(EventfdFlags {
                close_on_exec: true,
                semaphore: true,
                nonblocking: true,
            })
        );
        assert_eq!(eventfd_flags(SYS_EVENTFD2, 2), Err(ERRNO_EINVAL));
        assert_eq!(eventfd_flags(SYS_EVENTFD2, 0x400), Err(ERRNO_EINVAL));
        assert_eq!(eventfd_flags(0, 0), Err(ERRNO_EINVAL));
    }

    #[test]
    fn eventfd_flags_map_to_resource_and_descriptor_bits() {
        let flags = EventfdFlags {
            close_on_exec: true,
            semaphore: true,
            nonblocking: true,
        };
        assert_eq!(
            flags.resource_bits(),
            fd_table::EVENTFD_SEMAPHORE_FLAG | fd_table::EVENTFD_NONBLOCK_FLAG
        );
        assert_eq!(
            flags.descriptor_bits(5),
            fd_table::FD_EVENTFD | 5 | FD_CLOEXEC_STATE
        );
    }

    #[test]
    fn descriptor_exhaustion_precedes_eventfd_slot_exhaustion() {
        let mut slot_queries = 0;
        let mut initializations = 0;
        let result = create_with_hooks(
            0,
            EventfdFlags::default(),
            || None,
            || {
                slot_queries += 1;
                Some(0)
            },
            |_, _, _| initializations += 1,
            |_, _| {},
            |_, _| {},
        );
        assert_eq!(result, ERRNO_EMFILE);
        assert_eq!(slot_queries, 0);
        assert_eq!(initializations, 0);
    }

    #[test]
    fn eventfd_slot_exhaustion_returns_enfile_without_publishing_fd() {
        let mut acquired = 0;
        let mut stored = 0;
        let result = create_with_hooks(
            0,
            EventfdFlags::default(),
            || Some(7),
            || None,
            |_, _, _| {},
            |_, _| acquired += 1,
            |_, _| stored += 1,
        );
        assert_eq!(result, ERRNO_ENFILE);
        assert_eq!(acquired, 0);
        assert_eq!(stored, 0);
    }

    #[test]
    fn eventfd_creation_initializes_resource_then_acquires_and_stores_it() {
        let mut observed = None;
        let mut acquired = None;
        let mut stored = None;
        let flags = EventfdFlags {
            close_on_exec: true,
            semaphore: false,
            nonblocking: true,
        };
        let result = create_with_hooks(
            u64::MAX,
            flags,
            || Some(9),
            || Some(3),
            |index, counter, resource_flags| {
                observed = Some((index, counter, resource_flags));
            },
            |fd, state| acquired = Some((fd, state)),
            |fd, state| stored = Some((fd, state)),
        );
        let state = fd_table::FD_EVENTFD | 3 | FD_CLOEXEC_STATE;
        assert_eq!(result, 9);
        assert_eq!(
            observed,
            Some((3, u32::MAX, fd_table::EVENTFD_NONBLOCK_FLAG))
        );
        assert_eq!(acquired, Some((9, state)));
        assert_eq!(stored, Some((9, state)));
    }
}

