//! Linux eventfd creation and counter I/O for the single-task kernel model.

use super::fd_table;

#[cfg(not(test))]
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

const EINVAL: i64 = -22;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EBADF: i64 = -9;
const EMFILE: i64 = -24;
const ENFILE: i64 = -23;
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const FD_CLOEXEC_STATE: u32 = 0x80;
const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;
const EFD_SEMAPHORE: u32 = 1;
const ALLOWED_FLAGS: u32 = O_NONBLOCK | O_CLOEXEC | EFD_SEMAPHORE;
const COUNTER_BYTES: u64 = 8;
const MAX_COUNTER: u64 = u64::MAX - 1;

#[repr(C)]
struct EventFdRow {
    counter: u64,
    references: u32,
    flags: u8,
    in_use: u8,
    reserved: [u8; 2],
}

const _: [(); fd_table::EVENTFD_SIZE] = [(); core::mem::size_of::<EventFdRow>()];

fn encode_eventfd_flags(flags: u32) -> Result<u8, i64> {
    if flags & !ALLOWED_FLAGS != 0 {
        return Err(EINVAL);
    }
    let mut encoded = 0;
    if flags & EFD_SEMAPHORE != 0 {
        encoded |= fd_table::EVENTFD_SEMAPHORE_FLAG;
    }
    if flags & O_NONBLOCK != 0 {
        encoded |= fd_table::EVENTFD_NONBLOCK_FLAG;
    }
    Ok(encoded)
}

fn descriptor_state(index: usize, flags: u32) -> Option<u32> {
    if index >= fd_table::EVENTFD_COUNT {
        return None;
    }
    let mut state = fd_table::FD_EVENTFD | fd_table::object_bits(index);
    if flags & O_CLOEXEC != 0 {
        state |= FD_CLOEXEC_STATE;
    }
    Some(state)
}

fn first_unused_slot(mut is_in_use: impl FnMut(usize) -> bool) -> Option<usize> {
    let mut index = 0;
    while index < fd_table::EVENTFD_COUNT {
        if !is_in_use(index) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn take_counter(counter: u64, flags: u8) -> Result<(u64, u64), i64> {
    if counter == 0 {
        return Err(EAGAIN);
    }
    let value = if flags & fd_table::EVENTFD_SEMAPHORE_FLAG != 0 { 1 } else { counter };
    Ok((value, counter - value))
}

fn add_to_counter(counter: u64, value: u64) -> Result<u64, i64> {
    if value == u64::MAX {
        return Err(EINVAL);
    }
    if counter > MAX_COUNTER || value > MAX_COUNTER - counter {
        return Err(EAGAIN);
    }
    Ok(counter + value)
}

/// Initialize one eventfd resource row.
///
/// # Safety
/// row must point to one writable, aligned row in the fixed eventfd table.
unsafe fn initialize_row(row: *mut EventFdRow, initial: u64, flags: u8) {
    // SAFETY: the caller guarantees a complete, aligned resource row.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*row).counter), initial);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*row).references), 0);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*row).flags), flags);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*row).in_use), 1);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*row).reserved), [0; 2]);
    }
}

/// Linux eventfd/eventfd2 creation. The init value is an unsigned 32-bit value.
fn create_eventfd(initial: u64, flags: u32) -> i64 {
    let encoded_flags = match encode_eventfd_flags(flags) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let descriptor = fd_table::kernel_user_fd_lowest_free_impl(0);
    if descriptor == u64::MAX || descriptor >= fd_table::NOFILE_LIMIT as u64 {
        return EMFILE;
    }
    let base = fd_table::eventfds_pointer().cast::<EventFdRow>();
    let slot = first_unused_slot(|index| {
        // SAFETY: first_unused_slot supplies only indices below EVENTFD_COUNT.
        let row = unsafe { base.add(index) };
        // SAFETY: the selected index addresses the in-use byte of a fixed row.
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*row).in_use)) != 0 }
    });
    let Some(index) = slot else { return ENFILE; };
    let Some(state) = descriptor_state(index, flags) else { return ENFILE; };
    // SAFETY: index was bounded by first_unused_slot and selected as unused.
    let row = unsafe { base.add(index) };
    // SAFETY: row points into the fixed eventfd table and is writable.
    unsafe { initialize_row(row, initial, encoded_flags) };
    fd_table::kernel_user_fd_acquire_impl(descriptor, state);
    fd_table::kernel_user_fd_store_impl(descriptor, state);
    descriptor as i64
}

/// Consume one eventfd counter and write its value to the supplied user buffer.
///
/// # Safety
/// counter must be an aligned writable u64. When writable accepts the
/// destination, that address must be writable for eight bytes.
unsafe fn read_counter_to_user(
    counter: *mut u64,
    flags: u8,
    destination: u64,
    count: u64,
    writable: impl FnOnce(u64, u64) -> bool,
) -> i64 {
    if count < COUNTER_BYTES { return EINVAL; }
    if !writable(destination, COUNTER_BYTES) { return EFAULT; }
    // SAFETY: the caller guarantees a valid, aligned eventfd counter.
    let current = unsafe { core::ptr::read_volatile(counter) };
    let (value, remaining) = match take_counter(current, flags) {
        Ok(result) => result,
        Err(error) => return error,
    };
    // SAFETY: the counter is valid and the validator accepted the full output
    // span before the unaligned user store.
    unsafe {
        core::ptr::write_volatile(counter, remaining);
        core::ptr::write_unaligned(destination as *mut u64, value);
    }
    8
}

/// Add the user-supplied value to an eventfd counter.
///
/// # Safety
/// counter must be an aligned readable/writable u64. When readable accepts
/// the source, that address must be readable for eight bytes.
unsafe fn write_counter_from_user(
    counter: *mut u64,
    source: u64,
    count: u64,
    readable: impl FnOnce(u64, u64) -> bool,
) -> i64 {
    if count < COUNTER_BYTES { return EINVAL; }
    if !readable(source, COUNTER_BYTES) { return EFAULT; }
    // SAFETY: the source validator accepted the complete eight-byte user span.
    let value = unsafe { core::ptr::read_unaligned(source as *const u64) };
    // SAFETY: the caller guarantees a valid, aligned eventfd counter.
    let current = unsafe { core::ptr::read_volatile(counter) };
    let updated = match add_to_counter(current, value) {
        Ok(updated) => updated,
        Err(error) => return error,
    };
    // SAFETY: the caller guarantees a valid, aligned eventfd counter.
    unsafe { core::ptr::write_volatile(counter, updated) };
    8
}

#[cfg(not(test))]
fn descriptor_row(fd: u64) -> Result<*mut EventFdRow, i64> {
    let state = fd_table::kernel_user_fd_state_impl(fd);
    let kind = state & FD_TYPE_MASK;
    if state == 0
        || kind & fd_table::FD_EVENTFD == 0
        || kind & !(fd_table::FD_EVENTFD | fd_table::object_bits(usize::MAX)) != 0
    {
        return Err(EBADF);
    }
    let index = fd_table::object_index(kind);
    if index >= fd_table::EVENTFD_COUNT { return Err(EBADF); }
    let base = fd_table::eventfds_pointer().cast::<EventFdRow>();
    // SAFETY: the index check bounds the pointer within the fixed resource table.
    let row = unsafe { base.add(index) };
    // SAFETY: the selected row is in the fixed eventfd table.
    let in_use = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*row).in_use)) };
    if in_use != 1 { return Err(EBADF); }
    Ok(row)
}

/// SysV adapter for eventfd/eventfd2 creation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_eventfd_compat(
    frame: *mut super::IrqFrame,
    flags: u32,
) -> u32 {
    if frame.is_null() { return 0; }
    // SAFETY: the dispatcher passes the current writable interrupt frame.
    let frame = unsafe { &mut *frame };
    frame.rax = create_eventfd(u64::from(frame.rdi as u32), flags) as u64;
    0
}

/// SysV adapter for the assembly read syscall handler.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_eventfd_read_compat(
    frame: *mut super::IrqFrame,
) -> u32 {
    if frame.is_null() { return 0; }
    // SAFETY: the dispatcher passes the current writable interrupt frame.
    let frame = unsafe { &mut *frame };
    let result = match descriptor_row(u64::from(frame.rdi as u32)) {
        Ok(row) => {
            // SAFETY: descriptor_row returns a valid, aligned eventfd row.
            let flags = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*row).flags)) };
            // SAFETY: serialized syscall entry keeps the row valid; the user
            // range helper validates the complete destination before copying.
            unsafe {
                read_counter_to_user(
                    core::ptr::addr_of_mut!((*row).counter),
                    flags,
                    frame.rsi,
                    frame.rdx,
                    |address, length| kernel_user_range_writable(address, length) != 0,
                )
            }
        }
        Err(error) => error,
    };
    if result > 0 {
        super::epoll::note(fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32)));
    }
    frame.rax = fd_table::wait_if_blocking(frame.rdi, result) as u64;
    0
}

/// SysV adapter for the assembly write syscall handler.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_eventfd_write_compat(
    frame: *mut super::IrqFrame,
) -> u32 {
    if frame.is_null() { return 0; }
    // SAFETY: the dispatcher passes the current writable interrupt frame.
    let frame = unsafe { &mut *frame };
    let result = match descriptor_row(u64::from(frame.rdi as u32)) {
        Ok(row) => {
            // SAFETY: serialized syscall entry keeps the row valid; the user
            // range helper validates the complete source before copying.
            unsafe {
                write_counter_from_user(
                    core::ptr::addr_of_mut!((*row).counter),
                    frame.rsi,
                    frame.rdx,
                    |address, length| kernel_user_range_readable(address, length) != 0,
                )
            }
        }
        Err(error) => error,
    };
    if result > 0 {
        super::epoll::note(fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32)));
    }
    frame.rax = fd_table::wait_if_blocking(frame.rdi, result) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_flags_and_descriptor_state_preserve_linux_bits() {
        assert_eq!(encode_eventfd_flags(0), Ok(0));
        assert_eq!(
            encode_eventfd_flags(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC),
            Ok(fd_table::EVENTFD_SEMAPHORE_FLAG | fd_table::EVENTFD_NONBLOCK_FLAG)
        );
        assert_eq!(encode_eventfd_flags(2), Err(EINVAL));
        assert_eq!(encode_eventfd_flags(0x10), Err(EINVAL));
        assert_eq!(descriptor_state(0, 0), Some(fd_table::FD_EVENTFD));
        assert_eq!(
            descriptor_state(7, O_CLOEXEC),
            Some(fd_table::FD_EVENTFD | 7 | FD_CLOEXEC_STATE)
        );
        assert_eq!(descriptor_state(fd_table::EVENTFD_COUNT, 0), None);
    }

    #[test]
    fn eventfd_creation_selects_the_first_unused_resource_row() {
        assert_eq!(first_unused_slot(|_| false), Some(0));
        assert_eq!(first_unused_slot(|index| index < 5), Some(5));
        assert_eq!(first_unused_slot(|_| true), None);
        let mut row = EventFdRow {
            counter: 0,
            references: 9,
            flags: u8::MAX,
            in_use: 0,
            reserved: [u8::MAX; 2],
        };
        let flags = encode_eventfd_flags(EFD_SEMAPHORE | O_NONBLOCK).unwrap();
        // SAFETY: row is a complete, aligned local EventFdRow.
        unsafe { initialize_row(&mut row, 0x1234, flags) };
        assert_eq!(row.counter, 0x1234);
        assert_eq!(row.references, 0);
        assert_eq!(
            row.flags,
            fd_table::EVENTFD_SEMAPHORE_FLAG | fd_table::EVENTFD_NONBLOCK_FLAG
        );
        assert_eq!(row.in_use, 1);
        assert_eq!(row.reserved, [0; 2]);
    }

    #[test]
    fn reads_drain_the_counter_or_decrement_one_in_semaphore_mode() {
        assert_eq!(take_counter(0, 0), Err(EAGAIN));
        assert_eq!(take_counter(17, 0), Ok((17, 0)));
        assert_eq!(
            take_counter(17, fd_table::EVENTFD_SEMAPHORE_FLAG),
            Ok((1, 16))
        );
    }

    #[test]
    fn writes_reject_invalid_values_and_counter_overflow() {
        assert_eq!(add_to_counter(0, 0), Ok(0));
        assert_eq!(add_to_counter(11, 7), Ok(18));
        assert_eq!(add_to_counter(0, u64::MAX), Err(EINVAL));
        assert_eq!(add_to_counter(MAX_COUNTER, 1), Err(EAGAIN));
        assert_eq!(add_to_counter(MAX_COUNTER + 1, 0), Err(EAGAIN));
    }

    #[test]
    fn counter_io_helpers_validate_user_ranges_before_mutating_state() {
        let mut counter = 12u64;
        let mut destination = [0u8; 8];
        let destination_address = destination.as_mut_ptr() as u64;
        // SAFETY: counter and destination are valid; the validator accepts
        // only this exact eight-byte destination span.
        let result = unsafe {
            read_counter_to_user(
                &mut counter, 0, destination_address, 8,
                |address, length| address == destination_address && length == 8,
            )
        };
        assert_eq!(result, 8);
        assert_eq!(counter, 0);
        assert_eq!(u64::from_ne_bytes(destination), 12);

        counter = 5;
        assert_eq!(
            unsafe { read_counter_to_user(&mut counter, 0, destination_address, 7, |_, _| true) },
            EINVAL
        );
        assert_eq!(counter, 5);
        assert_eq!(
            unsafe { read_counter_to_user(&mut counter, 0, destination_address, 8, |_, _| false) },
            EFAULT
        );
        assert_eq!(counter, 5);
        assert_eq!(
            unsafe { read_counter_to_user(&mut counter, 0, destination_address, 8, |_, _| true) },
            8
        );
        assert_eq!(u64::from_ne_bytes(destination), 5);
        assert_eq!(counter, 0);
    }

    #[test]
    fn counter_write_helper_checks_source_and_overflow_before_storing() {
        let mut counter = 7u64;
        let input = 23u64.to_ne_bytes();
        let source_address = input.as_ptr() as u64;
        // SAFETY: counter and input are valid; the validator accepts only this
        // exact eight-byte source span.
        let result = unsafe {
            write_counter_from_user(
                &mut counter, source_address, 8,
                |address, length| address == source_address && length == 8,
            )
        };
        assert_eq!(result, 8);
        assert_eq!(counter, 30);
        assert_eq!(
            unsafe { write_counter_from_user(&mut counter, source_address, 7, |_, _| true) },
            EINVAL
        );
        assert_eq!(counter, 30);
        assert_eq!(
            unsafe { write_counter_from_user(&mut counter, source_address, 8, |_, _| false) },
            EFAULT
        );
        assert_eq!(counter, 30);

        let invalid = u64::MAX.to_ne_bytes();
        assert_eq!(
            unsafe {
                write_counter_from_user(&mut counter, invalid.as_ptr() as u64, 8, |_, _| true)
            },
            EINVAL
        );
        assert_eq!(counter, 30);

        counter = MAX_COUNTER;
        let one = 1u64.to_ne_bytes();
        assert_eq!(
            unsafe { write_counter_from_user(&mut counter, one.as_ptr() as u64, 8, |_, _| true) },
            EAGAIN
        );
        assert_eq!(counter, MAX_COUNTER);
    }

    #[test]
    fn semaphore_read_helper_returns_one_and_keeps_the_remaining_count() {
        let mut counter = 3u64;
        let mut destination = [0u8; 8];
        let destination_address = destination.as_mut_ptr() as u64;
        // SAFETY: counter and destination are valid and the closure validates
        // the destination's complete eight-byte span.
        let result = unsafe {
            read_counter_to_user(
                &mut counter,
                fd_table::EVENTFD_SEMAPHORE_FLAG,
                destination_address,
                8,
                |address, length| address == destination_address && length == 8,
            )
        };
        assert_eq!(result, 8);
        assert_eq!(u64::from_ne_bytes(destination), 1);
        assert_eq!(counter, 2);
    }
}
