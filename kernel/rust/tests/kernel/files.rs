//! `read`, `write`, `pread64`, `pwrite64` and `lseek` on the terminal and on
//! regular files, and the errors of the wrong kind of descriptor.

use crate::machine::*;
use project_rust_kernel::host as kernel;
use project_rust_kernel::host::fd_table::*;

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

#[test]
fn terminal_input_is_at_its_end_after_the_buffer_is_checked() {
    let machine = Machine::new();
    let mut output = [0u8; 8];
    let address = at(&mut output);
    machine.map(&[(address, 8, PF_W)]);
    assert_eq!(machine.call(nr::READ, &[0, 0, 0]), 0);
    assert_eq!(machine.call(nr::READ, &[0, 0, 1]), EFAULT);
    assert_eq!(machine.call(nr::READ, &[0, address, 1]), 0);
}

#[test]
fn one_write_prints_at_most_a_page() {
    let machine = Machine::new();
    let mut text = [b'x'; 4096 + 16];
    let address = at(&mut text);
    machine.map(&[(address, 4096, PF_R)]);
    assert_eq!(machine.call(nr::WRITE, &[1, 0, 0]), 0);
    assert_eq!(machine.call(nr::WRITE, &[1, address, 4097]), 4096);
    assert_eq!(machine.printed(), [b'x'; 4096]);
    assert_eq!(machine.call(nr::WRITE, &[1, 0, 1]), EFAULT);
    assert_eq!(machine.terminal_writes(), 1);
}

#[test]
fn only_calls_without_a_position_move_the_file_offset() {
    let machine = Machine::new();
    let mut contents = *b"abcdefgh";
    let mut buffer = *b"XY-";
    let address = at(&mut buffer);
    machine.map(&[(address, 3, PF_R | PF_W)]);
    machine.install_file(32, &mut contents, 2, 2);
    let offset = |machine: &Machine| get::<u64>(machine.open_file(), 0);

    assert_eq!(machine.call(nr::WRITE, &[32, address, 2]), 2);
    assert_eq!((&contents, offset(&machine)), (b"abXYefgh", 4));
    // The save to disk learns about the changed file.
    // SAFETY: the machine is ours alone.
    unsafe {
        assert_eq!({ kernel::kernel_user_snapshot_dirty }, 2);
        assert_eq!(kernel::ext4_snapshot_dirty_rows[FILE_ROW] & 1, 1);
    }
    assert_eq!(machine.call(nr::PWRITE64, &[32, address, 1, 1]), 1);
    assert_eq!((&contents, offset(&machine)), (b"aXXYefgh", 4));
    assert_eq!(machine.call(nr::PREAD64, &[32, address, 3, 5]), 3);
    assert_eq!((&buffer, offset(&machine)), (b"fgh", 4));
    assert_eq!(machine.call(nr::READ, &[32, address, 2]), 2);
    assert_eq!((&buffer, offset(&machine)), (b"efh", 6));
}

#[test]
fn seeking_counts_from_the_start_the_offset_or_the_end() {
    let machine = Machine::new();
    let mut contents = [0u8; 100];
    machine.install_file(900, &mut contents, 0, 0);
    let seek = |offset: i64, whence: u64| machine.call(nr::LSEEK, &[900, offset as u64, whence]);
    assert_eq!(seek(7, SEEK_SET), 7);
    assert_eq!(seek(-2, SEEK_CUR), 5);
    assert_eq!(seek(-3, SEEK_END), 97);
    // Only the low half of the last argument counts.
    assert_eq!(seek(5, 1 << 32 | SEEK_SET), 5);
    assert_eq!(seek(-101, SEEK_END), EINVAL);
    assert_eq!(seek(0, 3), EINVAL);
    put(machine.open_file(), 0, i64::MAX as u64);
    assert_eq!(seek(1, SEEK_CUR), EOVERFLOW);
    put(machine.open_file(), EXT4_FD_IN_USE_OFFSET, 0u32);
    assert_eq!(seek(0, SEEK_SET), EBADF);
}

#[test]
fn each_kind_of_descriptor_has_its_own_error() {
    const NO_POSITION: u64 = u64::MAX;
    let machine = Machine::new();
    machine.pipe(1)[PIPE_READERS_OFFSET] = 1;
    machine.eventfd(1)[EVENTFD_IN_USE_OFFSET] = 1;
    let kinds = [
        // State, then the results of read, write, pread64, pwrite64 and lseek.
        (0, [EBADF, EBADF, EBADF, EBADF, EBADF]),
        (FD_PIPE_READ | 1, [0, EBADF, ESPIPE, ESPIPE, ESPIPE]),
        (FD_PIPE_WRITE | 1, [EBADF, 0, ESPIPE, ESPIPE, ESPIPE]),
        (FD_EVENTFD | 1, [EINVAL, EINVAL, ESPIPE, ESPIPE, ESPIPE]),
    ];
    for (state, [read, write, pread, pwrite, seek]) in kinds {
        machine.set_descriptor(90, state);
        assert_eq!(machine.call(nr::READ, &[90, 0, 0]), read, "read {state:#x}");
        assert_eq!(machine.call(nr::WRITE, &[90, 0, 0]), write, "write {state:#x}");
        assert_eq!(machine.call(nr::PREAD64, &[90, 0, 0, 0]), pread, "pread64 {state:#x}");
        assert_eq!(machine.call(nr::PWRITE64, &[90, 0, 0, 0]), pwrite, "pwrite64 {state:#x}");
        assert_eq!(machine.call(nr::LSEEK, &[90, 0, 0]), seek, "lseek {state:#x}");
        // A negative position is refused before the descriptor is looked at.
        assert_eq!(machine.call(nr::PREAD64, &[90, 0, 0, NO_POSITION]), EINVAL);
        assert_eq!(machine.call(nr::PWRITE64, &[90, 0, 0, NO_POSITION]), EINVAL);
    }
    machine.set_descriptor(90, FD_EXT4_DIR);
    assert_eq!(machine.call(nr::READ, &[90, 0, 0]), EISDIR);
    assert_eq!(machine.call(nr::PREAD64, &[90, 0, 0, 0]), EISDIR);
    assert_eq!(machine.call(nr::WRITE, &[90, 0, 0]), EBADF);
    assert_eq!(machine.call(nr::PWRITE64, &[90, 0, 0, 0]), EBADF);
    // The first rows of open files belong to directories.
    machine.set_descriptor(90, FD_EXT4_READ);
    assert_eq!(machine.call(nr::READ, &[90, 0, 0]), EBADF);
}
