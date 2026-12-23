//! What descriptors share, and which kinds a call accepts.

use crate::machine::*;
use kernel::fd_table::*;
use project_rust_kernel::host as kernel;

const FD: u64 = 1000;
/// The upper half of a descriptor does not count.
const WIDE: u64 = 1u64 << 32 | FD;

const FILE: u32 = FD_EXT4_READ | FILE_ROW as u32;
const TERMINAL: u32 = FD_CONSOLE as u32;

fn directory() -> u32 {
    FD_EXT4_DIR | directory_bits(3)
}

#[test]
fn the_terminal_is_open_at_first() {
    let machine = Machine::new();
    assert_eq!([0, 1, 2, 3].map(|fd| machine.descriptor(fd)), [1, 1, 1, 0]);
    for fd in [1024, u64::MAX] {
        machine.set_descriptor(fd, 1);
        assert_eq!(machine.descriptor(fd), 0);
        calls! { machine; EBADF => FCNTL(fd, 1); }
    }
    calls! { machine; 3 => DUP(0); 0 => CLOSE(1); 1 => DUP(0); EBADF => CLOSE(1023); }
}

#[test]
fn an_object_is_freed_with_its_last_descriptor() {
    let machine = Machine::new();
    machine.open_file()[EXT4_FD_IN_USE_OFFSET] = 1;
    machine.open_file()[EXT4_FD_REFS_OFFSET] = 1;
    machine.set_descriptor(20, FILE);
    calls! { machine; 21 => DUP2(20, 21); 0 => CLOSE(20); }
    assert_eq!([machine.open_file()[EXT4_FD_REFS_OFFSET], machine.open_file()[EXT4_FD_IN_USE_OFFSET]], [1, 1]);
    calls! { machine; 0 => CLOSE(21); }
    assert_eq!([machine.open_file()[EXT4_FD_REFS_OFFSET], machine.open_file()[EXT4_FD_IN_USE_OFFSET]], [0, 0]);

    let row = directory_row_of(3);
    machine.open_row(row)[EXT4_FD_IN_USE_OFFSET] = 1;
    machine.open_row(row)[EXT4_FD_REFS_OFFSET] = 1;
    machine.set_descriptor(22, directory());
    calls! { machine; 0 => CLOSE(22); }
    assert_eq!([machine.open_row(row)[EXT4_FD_REFS_OFFSET], machine.open_row(row)[EXT4_FD_IN_USE_OFFSET]], [0, 0]);

    calls! { machine; 3 => EVENTFD(0); }
    assert_eq!([machine.eventfd(0)[EVENTFD_REFS_OFFSET], machine.eventfd(0)[EVENTFD_IN_USE_OFFSET]], [1, 1]);
    calls! { machine; 0 => CLOSE(3); }
    assert_eq!([machine.eventfd(0)[EVENTFD_REFS_OFFSET], machine.eventfd(0)[EVENTFD_IN_USE_OFFSET]], [0, 0]);
}

#[test]
fn a_new_program_starts_with_the_terminal_only() {
    let machine = Machine::new();
    machine.open_file()[EXT4_FD_IN_USE_OFFSET] = 1;
    machine.open_file()[EXT4_FD_REFS_OFFSET] = 1;
    machine.set_descriptor(40, TERMINAL | 0x80);
    machine.set_descriptor(41, FILE);
    // SAFETY: the machine is held.
    unsafe {
        (&raw mut kernel::kernel_user_process_state_host).write_bytes(0xA5, 1);
        kernel::kernel_user_exit_status = 42;
        kernel::kernel_user_exit_count = 1;
        kernel::kernel_user_write_count = 2;
    }
    kernel::process_reset::kernel_user_process_reset();
    assert_eq!([0, 1, 2, 3, 40, 41].map(|fd| machine.descriptor(fd)), [1, 1, 1, 0, 0, 0]);
    assert_eq!(*machine.open_file(), [0; EXT4_FD_SIZE]);
    // SAFETY: the machine is held.
    unsafe {
        assert_eq!(
            (kernel::kernel_user_exit_status, kernel::kernel_user_exit_count, kernel::kernel_user_write_count),
            (0, 0, 0),
        );
        assert!((&raw const kernel::kernel_user_process_state_host).read().iter().all(|&byte| byte == 0));
    }
}

#[test]
fn close_on_exec_is_the_only_flag_of_a_descriptor() {
    const GET: u64 = 1;
    const SET: u64 = 2;
    let machine = Machine::new();
    for state in [FILE, directory()] {
        machine.set_descriptor(FD, state);
        calls! { machine; 0 => FCNTL(FD, GET); 0 => FCNTL(WIDE, SET, 0x101); 1 => FCNTL(WIDE, GET); }
        assert_eq!(machine.descriptor(FD), state | 0x80);
        calls! { machine; 0 => FCNTL(FD, SET, 0x100); 0 => FCNTL(FD, GET); }
        assert_eq!(machine.descriptor(FD), state);
    }
    machine.set_descriptor(FD, 0);
    calls! { machine; EBADF => FCNTL(FD, GET); EBADF => FCNTL(FD, SET, 1); EBADF => FCNTL(1024, SET, 1); }
}

#[test]
fn only_files_and_directories_can_be_saved() {
    let machine = Machine::new();
    // Low numbers of other objects must not be taken for directories.
    let others = (0..8).flat_map(|index| [FD_PIPE_READ | index, FD_PIPE_WRITE | index, FD_EVENTFD | index]);
    for state in others.chain([TERMINAL]) {
        machine.set_descriptor(FD, state | 0x80);
        assert_eq!(kernel::sync::kernel_user_fsync_validate(WIDE), EINVAL, "{state:x}");
        assert_eq!(kernel::sync::kernel_user_syncfs_validate(WIDE), 0);
        calls! { machine; EINVAL => FSYNC(FD); EINVAL => FDATASYNC(WIDE); }
    }
    for state in [FILE, directory()] {
        machine.set_descriptor(FD, state | 0x80);
        assert_eq!(kernel::sync::kernel_user_fsync_validate(WIDE), 0);
        assert_eq!(kernel::sync::kernel_user_syncfs_validate(WIDE), 0);
    }
    machine.set_descriptor(FD, 0);
    calls! { machine; EBADF => FSYNC(FD); EBADF => SYNCFS(FD); }
}

#[test]
fn locks_of_whole_files() {
    const SHARED: u64 = 1;
    const EXCLUSIVE: u64 = 2;
    const NO_WAIT: u64 = 4;
    const UNLOCK: u64 = 8;
    let machine = Machine::new();
    calls! { machine; EBADF => FLOCK(FD, 0); }
    machine.set_descriptor(FD, TERMINAL);
    for operation in [SHARED, EXCLUSIVE, UNLOCK] {
        calls! { machine; 0 => FLOCK(FD, operation); 0 => FLOCK(WIDE, 1u64 << 32 | operation | NO_WAIT); }
    }
    for operation in [0, NO_WAIT, SHARED | EXCLUSIVE, SHARED | UNLOCK, 16, 0xFFFF_FFFF] {
        calls! { machine; EINVAL => FLOCK(FD, operation); }
    }
}

#[test]
fn advice_about_reading() {
    let machine = Machine::new();
    for (state, advise, read_ahead) in [
        (0, EBADF, EBADF),
        (FILE, 0, 0),
        (directory(), 0, EINVAL),
        (FD_PIPE_READ, ESPIPE, EINVAL),
        (FD_PIPE_WRITE, ESPIPE, EBADF),
        (FD_EVENTFD, EINVAL, EINVAL),
        (TERMINAL, EINVAL, EINVAL),
    ] {
        machine.set_descriptor(FD, state);
        calls! { machine; advise => FADVISE64(WIDE, 0, 4096, 0); read_ahead => READAHEAD(WIDE, 0, 4096); }
    }
    machine.set_descriptor(FD, FILE);
    for advice in 0..6 {
        calls! { machine; 0 => FADVISE64(FD, 0, 0, 1u64 << 32 | advice); }
    }
    calls! { machine;
        EINVAL => FADVISE64(FD, 0, 0, 6);
        EINVAL => FADVISE64(FD, -1i64, 0, 0);
        EINVAL => FADVISE64(FD, 0, -1i64, 0);
        EINVAL => READAHEAD(FD, -1i64, 0);
        EINVAL => READAHEAD(FD, 0, -1i64);
    }
}
