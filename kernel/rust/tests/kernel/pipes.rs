//! `pipe2`, and `read` and `write` on pipes and event counters.

use crate::machine::*;
use project_rust_kernel::host::fd_table::*;

const O_NONBLOCK: u64 = 0x800;
const O_CLOEXEC: u64 = 0x80000;
const FD_CLOEXEC: u32 = 0x80;
const PIPE_HEAD_OFFSET: usize = 0;

fn no_pipe_exists(machine: &Machine) -> bool {
    (0..PIPE_COUNT).all(|index| machine.pipe(index)[PIPE_IN_USE_OFFSET] == 0)
}

#[test]
fn a_pipe_takes_two_descriptors_and_each_flag_its_own_bits() {
    for (flags, descriptor, pipe) in [
        (0, 0, 0),
        (O_CLOEXEC, FD_CLOEXEC, 0),
        (O_NONBLOCK, 0, 3),
        (O_CLOEXEC | O_NONBLOCK, FD_CLOEXEC, 3),
    ] {
        let machine = Machine::new();
        let mut fds = [0u32; 2];
        let address = at(&mut fds);
        machine.map(&[(address, 8, PF_W)]);
        assert_eq!(machine.call(nr::PIPE2, &[address, flags]), 0);
        assert_eq!(fds, [3, 4]);
        assert_eq!(machine.descriptor(3), FD_PIPE_READ | descriptor);
        assert_eq!(machine.descriptor(4), FD_PIPE_WRITE | descriptor);
        let row = machine.pipe(0);
        assert_eq!(get::<u32>(row, PIPE_COUNT_OFFSET), 0);
        assert_eq!((row[PIPE_READERS_OFFSET], row[PIPE_WRITERS_OFFSET]), (1, 1));
        assert_eq!((row[PIPE_FLAGS_OFFSET], row[PIPE_IN_USE_OFFSET]), (pipe, 1));
    }
}

#[test]
fn a_pipe_takes_the_first_free_place() {
    let machine = Machine::new();
    for index in 0..6 {
        machine.pipe(index)[PIPE_IN_USE_OFFSET] = 1;
    }
    let mut fds = [0u32; 2];
    let address = at(&mut fds);
    machine.map(&[(address, 8, PF_W)]);
    assert_eq!(machine.call(nr::PIPE, &[address]), 0);
    assert_eq!(fds, [3, 4]);
    assert_eq!((machine.descriptor(3), machine.descriptor(4)), (FD_PIPE_READ | 6, FD_PIPE_WRITE | 6));
    assert_eq!(machine.pipe(6)[PIPE_IN_USE_OFFSET], 1);
}

#[test]
fn a_refused_pipe_leaves_nothing_behind() {
    let machine = Machine::new();
    let mut fds = [0u32; 2];
    let address = at(&mut fds);
    // The flags are checked before the address.
    assert_eq!(machine.call(nr::PIPE2, &[0, 1]), EINVAL);
    assert_eq!(machine.call(nr::PIPE2, &[0, 0]), EFAULT);
    assert!(no_pipe_exists(&machine));
    machine.map(&[(address, 8, PF_W)]);
    // One free descriptor is not enough.
    for fd in 4..NOFILE_LIMIT as u64 {
        machine.set_descriptor(fd, 1);
    }
    assert_eq!(machine.call(nr::PIPE2, &[address, 0]), EMFILE);
    assert!(no_pipe_exists(&machine));
    machine.set_descriptor(4, 0);
    for index in 0..PIPE_COUNT {
        machine.pipe(index)[PIPE_IN_USE_OFFSET] = 1;
    }
    assert_eq!(machine.call(nr::PIPE2, &[address, 0]), ENFILE);
    assert_eq!((machine.descriptor(3), machine.descriptor(4)), (0, 0));
}

#[test]
fn bytes_pass_through_a_pipe_across_the_end_of_its_ring() {
    let machine = Machine::new();
    let mut fds = [0u32; 2];
    let mut data = *b"data";
    let mut output = [0u8; 8];
    let (fds_at, data_at, output_at) = (at(&mut fds), at(&mut data), at(&mut output));
    machine.map(&[(fds_at, 8, PF_W), (data_at, 4, PF_R), (output_at, 8, PF_W)]);
    assert_eq!(machine.call(nr::PIPE2, &[fds_at, O_NONBLOCK]), 0);
    put(machine.pipe(0), PIPE_HEAD_OFFSET, PIPE_CAPACITY - 2);
    assert_eq!(machine.call(nr::WRITE, &[4, data_at, 4]), 4);
    assert_eq!(&machine.ring(0)[PIPE_CAPACITY as usize - 2..], b"da");
    assert_eq!(&machine.ring(0)[..2], b"ta");
    assert_eq!(get::<u32>(machine.pipe(0), PIPE_COUNT_OFFSET), 4);
    assert_eq!(machine.call(nr::READ, &[3, output_at, 8]), 4);
    assert_eq!(&output, b"data\0\0\0\0");
    assert_eq!(get::<u32>(machine.pipe(0), PIPE_HEAD_OFFSET), 2);
    assert_eq!(get::<u32>(machine.pipe(0), PIPE_COUNT_OFFSET), 0);
    // Empty: a program can still write, or nobody can any more.
    assert_eq!(machine.call(nr::READ, &[3, 0, 1]), EAGAIN);
    machine.pipe(0)[PIPE_WRITERS_OFFSET] = 0;
    assert_eq!(machine.call(nr::READ, &[3, 0, 1]), 0);
}

#[test]
fn a_pipe_of_messages_keeps_every_write_apart() {
    const O_DIRECT: u64 = 0x4000;
    const FIONREAD: u64 = 0x541b;
    const BUF: usize = PIPE_BUF as usize;
    let machine = Machine::new();
    let mut fds = [0u32; 2];
    let mut data: Vec<u8> = (0..BUF * 17).map(|place| (place / BUF * 7 + place) as u8).collect();
    let mut output = vec![0u8; BUF * 17];
    let mut parts = [0u64; 4];
    let (fds_at, data_at, output_at) = (at(&mut fds), data.as_mut_ptr() as u64, output.as_mut_ptr() as u64);
    let parts_at = at(&mut parts);
    machine.map(&[
        (fds_at, 8, PF_W), (data_at, data.len(), PF_R), (output_at, output.len(), PF_W), (parts_at, 32, PF_R),
    ]);
    assert_eq!(machine.call(nr::PIPE2, &[fds_at, O_NONBLOCK | O_DIRECT]), 0);
    for fd in [3, 4] {
        assert_eq!(machine.call(nr::FCNTL, &[fd, u64::from(F_GETFL)]) as u64 & !1, O_NONBLOCK | O_DIRECT);
    }
    let write = |bytes: usize| machine.call(nr::WRITE, &[4, data_at, bytes as u64]);
    let read = |bytes: usize| machine.call(nr::READ, &[3, output_at, bytes as u64]);
    let waiting = || {
        assert_eq!(machine.call(nr::IOCTL, &[3, FIONREAD, output_at]), 0);
        // SAFETY: the buffer is longer than this and not borrowed now.
        unsafe { (output_at as *const u32).read_unaligned() }
    };

    // Two short messages do not become one, and a read does not find the rest of one.
    assert_eq!((write(3), write(5), waiting()), (3, 5, 8));
    assert_eq!((read(100), read(2), read(100)), (3, 2, EAGAIN));
    // A long write becomes several.
    assert_eq!((write(BUF + 9), waiting()), (BUF as i64 + 9, BUF as u32 + 9));
    assert_eq!((read(BUF * 2), read(BUF * 2)), (BUF as i64, 9));
    assert_eq!(output[..9], data[BUF..BUF + 9]);
    // Several buffers give one message and take one.
    parts = [data_at, 2, data_at + 10, 3];
    assert_eq!(machine.call(nr::WRITEV, &[4, parts_at, 2]), 5);
    assert_eq!(write(7), 7);
    parts = [output_at, 4, output_at + 20, 50];
    assert_eq!(machine.call(nr::READV, &[3, parts_at, 2]), 5);
    assert_eq!((&output[..4], output[20]), (&[data[0], data[1], data[10], data[11]][..], data[12]));
    assert_eq!((read(0), read(100)), (0, 7));
    // Sixteen fit, however short they are, and they go around the end of the ring.
    for length in 1..=16 {
        assert_eq!(write(length), length as i64);
    }
    assert_eq!((write(1), waiting()), (EAGAIN, 136));
    for length in 1..=16 {
        assert_eq!(read(BUF), length);
    }
    assert_eq!((write(BUF * 17), write(1)), (BUF as i64 * 16, EAGAIN));
    for number in 0..16 {
        assert_eq!(read(BUF * 2), BUF as i64);
        assert_eq!(output[..BUF], data[number * BUF..][..BUF]);
    }
    assert_eq!(read(1), EAGAIN);
}

#[test]
fn an_event_counter_adds_and_gives_back_its_value() {
    let machine = Machine::new();
    let mut value = 7u64;
    let address = at(&mut value);
    machine.map(&[(address, 8, PF_R | PF_W)]);
    machine.set_descriptor(32, FD_EVENTFD);
    machine.eventfd(0)[EVENTFD_IN_USE_OFFSET] = 1;
    put(machine.eventfd(0), 0, 2u64);
    assert_eq!(machine.call(nr::WRITE, &[32, address, 8]), 8);
    assert_eq!(get::<u64>(machine.eventfd(0), 0), 9);
    assert_eq!(machine.call(nr::READ, &[32, address, 8]), 8);
    assert_eq!((value, get::<u64>(machine.eventfd(0), 0)), (9, 0));
    assert_eq!(machine.call(nr::READ, &[32, address, 8]), EAGAIN);
    assert_eq!(machine.call(nr::READ, &[32, address, 7]), EINVAL);

    // A semaphore gives one at a time.
    machine.set_descriptor(33, FD_EVENTFD | 1);
    machine.eventfd(1)[EVENTFD_IN_USE_OFFSET] = 1;
    machine.eventfd(1)[EVENTFD_FLAGS_OFFSET] = EVENTFD_SEMAPHORE_FLAG;
    put(machine.eventfd(1), 0, 3u64);
    assert_eq!(machine.call(nr::READ, &[33, address, 8]), 8);
    assert_eq!((value, get::<u64>(machine.eventfd(1), 0)), (1, 2));
}
