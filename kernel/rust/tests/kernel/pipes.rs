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
fn every_pipe_has_the_same_size() {
    const SET: u64 = 1031;
    const GET: u64 = 1032;
    let machine = Machine::new();
    machine.pipe(0)[PIPE_IN_USE_OFFSET] = 1;
    machine.set_descriptor(3, FD_PIPE_READ);
    machine.set_descriptor(4, FD_PIPE_WRITE);
    calls! { machine;
        65536 => FCNTL(3, GET);
        65536 => FCNTL(4, GET);
        65536 => FCNTL(4, SET, 65536);
        65536 => FCNTL(4, SET, 4096);
        EPERM => FCNTL(4, SET, 65537);
        EINVAL => FCNTL(4, SET, 0);
        EINVAL => FCNTL(4, SET, u64::MAX);
        EBADF => FCNTL(1, GET);
        EBADF => FCNTL(9, SET, 4096);
    }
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

mod named {
    use super::*;
    use crate::disk::FILE;
    use crate::mount::Mount;

    const FIFO: u32 = 5;
    const ENXIO: i64 = -6;
    const O_RDONLY: u64 = 0;
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_DIRECTORY: u64 = 0o200000;
    const O_PATH: u64 = 0x200000;
    const POLLIN: u16 = 1;
    const POLLOUT: u16 = 4;
    const POLLERR: u16 = 8;
    const POLLHUP: u16 = 16;

    /// A mounted disk with the named pipe `/pipe`.
    fn with_pipe() -> Mount {
        let mount = Mount::small();
        calls!(mount; 0 => MKNOD(mount.text("pipe"), 0o010640););
        mount
    }

    fn poll(mount: &Mount, fd: u64) -> u16 {
        let events = u64::from(POLLIN | POLLOUT) << 32;
        let record = mount.words(&[fd | events]);
        mount.call(nr::POLL, &[record, 1, 0]);
        u16::from_le_bytes(mount.read(record + 6, 2).try_into().unwrap())
    }

    #[test]
    fn a_new_one_is_a_file_with_its_type_and_mode() {
        let mount = with_pipe();
        let file = mount.file(12);
        assert_eq!((file.mode, file.kind, file.links, file.size), (0o010640, FIFO, 1, 0));
        calls!(mount;
            EEXIST => MKNOD(mount.text("pipe"), 0o010640);
            EEXIST => MKNOD(mount.text("child"), 0o100640);
            ENOENT => MKNOD(mount.text("new/"), 0o010640);
            0 => MKNODAT(-100i64, mount.text("file"), 0o600);
        );
        assert_eq!((mount.file(13).mode, mount.file(13).kind), (0o100600, FILE));
        mount.become_user(1, 1);
        calls!(mount;
            EACCES => OPEN(mount.text("pipe"), O_NONBLOCK);
            EACCES => MKNOD(mount.text("other"), 0o010640);
        );
    }

    #[test]
    fn whoever_opens_it_gets_the_same_pipe() {
        let mount = with_pipe();
        let path = mount.text("/pipe");
        let data = mount.text("some data");
        let room = mount.room(16);
        // Nobody would read what this one writes.
        calls!(mount;
            ENXIO => OPEN(path, O_WRONLY | O_NONBLOCK);
            ENOTDIR => OPEN(path, O_DIRECTORY | O_NONBLOCK);
            EINVAL => OPEN(path, 3 | O_NONBLOCK);
        );
        let reader = mount.open("/pipe", O_RDONLY | O_NONBLOCK);
        // Until someone comes, the reader is not told that everyone has left.
        assert_eq!(poll(&mount, reader), 0);
        calls!(mount; 0 => READ(reader, room, 16););
        let writer = mount.open("/pipe", O_WRONLY | O_NONBLOCK);
        assert_eq!((poll(&mount, reader), poll(&mount, writer)), (0, POLLOUT));
        calls!(mount;
            EAGAIN => READ(reader, room, 16);
            9 => WRITE(writer, data, 9);
            EBADF => WRITE(reader, data, 9);
            EBADF => READ(writer, room, 16);
        );
        assert_eq!(poll(&mount, reader), POLLIN);
        calls!(mount; 9 => READ(reader, room, 16););
        assert_eq!(mount.read(room, 9), b"some data");
        let parts = mount.words(&[data, 4, data + 5, 4]);
        let rooms = mount.words(&[room, 3, room + 8, 8]);
        calls!(mount; 8 => WRITEV(writer, parts, 2); 8 => READV(reader, rooms, 2););
        assert_eq!((mount.read(room, 3), mount.read(room + 8, 5)), (b"som".to_vec(), b"edata".to_vec()));
        calls!(mount; 0 => CLOSE(writer););
        assert_eq!(poll(&mount, reader), POLLHUP);
        calls!(mount; 0 => READ(reader, room, 16););
        let writer = mount.open("/pipe", O_WRONLY);
        calls!(mount; 0 => CLOSE(reader););
        assert_eq!(poll(&mount, writer), POLLOUT | POLLERR);
        calls!(mount; 0 => CLOSE(writer); ENXIO => OPEN(path, O_WRONLY | O_NONBLOCK););
    }

    #[test]
    fn data_goes_between_pipes_and_files_without_the_program() {
        const O_CREAT: u64 = 0x40;
        const O_APPEND: u64 = 0x400;
        const O_DIRECT: u64 = 0x4000;
        let mount = with_pipe();
        let ends = |flags: u64| {
            let ends = mount.room(8);
            assert_eq!(mount.call(nr::PIPE2, &[ends, flags]), 0);
            let ends = mount.read(ends, 8);
            [0, 4].map(|at| u64::from(u32::from_le_bytes(ends[at..at + 4].try_into().unwrap())))
        };
        let ([from, to], [other_from, other_to]) = (ends(0), ends(0));
        let source = mount.open("child", O_RDONLY);
        let target = mount.call(nr::OPEN, &[mount.text("copy"), O_RDWR | O_CREAT, 0o644]) as u64;
        let end = mount.open("copy", O_WRONLY | O_APPEND);
        let (room, offset) = (mount.room(32), mount.words(&[1]));
        let offset_now = || u64::from_le_bytes(mount.read(offset, 8).try_into().unwrap());

        // The file has "hello". Its position moves, or the one in memory.
        calls!(mount;
            EAGAIN => SPLICE(from, 0, target, 0, 9, 0);
            5 => SPLICE(source, 0, to, 0, 9, 0);
            0 => SPLICE(source, 0, to, 0, 9, 0);
            3 => SPLICE(source, offset, to, 0, 3, 0);
        );
        assert_eq!(offset_now(), 4);
        // `tee` leaves everything where it is.
        calls!(mount;
            8 => TEE(from, other_to, 100, 0);
            8 => READ(other_from, room, 32);
        );
        assert_eq!(mount.read(room, 8), b"helloell");
        calls!(mount;
            2 => SPLICE(from, 0, other_to, 0, 2, 0);
            2 => SPLICE(from, 0, target, 0, 2, 0);
            4 => SPLICE(from, 0, target, offset, 100, 0);
            2 => LSEEK(target, 0, 1);
            8 => PREAD64(target, room, 32, 0);
            2 => READ(other_from, room + 16, 16);
        );
        assert_eq!((offset_now(), mount.read(room, 8), mount.read(room + 16, 2)), (8, b"ll\0\0oell".to_vec(), b"he".to_vec()));

        calls!(mount;
            0 => SPLICE(from, 0, from, 0, 0, 99);
            EINVAL => SPLICE(from, 0, target, 0, 1, 16);
            EBADF => SPLICE(to, 0, target, 0, 1, 0);
            EBADF => SPLICE(source, 0, from, 0, 1, 0);
            EBADF => SPLICE(from, 0, source, 0, 1, 0);
            EBADF => SPLICE(from, 0, 99, 0, 1, 0);
            ESPIPE => SPLICE(from, offset, target, 0, 1, 0);
            ESPIPE => SPLICE(source, 0, to, offset, 1, 0);
            EINVAL => SPLICE(source, 0, target, 0, 1, 0);
            EINVAL => SPLICE(from, 0, to, 0, 1, 0);
            EINVAL => SPLICE(from, 0, end, 0, 1, 0);
            EFAULT => SPLICE(source, u64::MAX - 1, to, 0, 1, 0);
            EINVAL => TEE(from, target, 1, 0);
            EINVAL => TEE(from, to, 1, 0);
            EBADF => TEE(to, other_to, 1, 0);
        );
        // A full pipe takes nothing, and one with a little room takes that much.
        let part = mount.room(1024);
        for number in 0..64 {
            let length = if number == 63 { 1021 } else { 1024 };
            assert_eq!(mount.call(nr::WRITE, &[to, part, length]), length as i64);
        }
        calls!(mount;
            0 => LSEEK(source, 0, 0);
            3 => SPLICE(source, 0, to, 0, 5, 0);
            EAGAIN => SPLICE(source, 0, to, 0, 5, 2);
            3 => LSEEK(source, 0, 1);
        );
        for _ in 0..64 {
            assert_eq!(mount.call(nr::READ, &[from, part, 1024]), 1024);
        }
        assert_eq!(mount.read(part + 1021, 3), b"hel");
        // The rest of a message stays a message.
        let [message_from, message_to] = ends(O_DIRECT);
        calls!(mount;
            5 => WRITE(message_to, mount.text("first"), 5);
            6 => WRITE(message_to, mount.text("second"), 6);
            2 => SPLICE(message_from, 0, other_to, 0, 2, 0);
            3 => READ(message_from, room, 32);
        );
        assert_eq!(mount.read(room, 3), b"rst");
        // The last writer leaves.
        calls!(mount;
            6 => SPLICE(message_from, 0, other_to, 0, 100, 0);
            0 => CLOSE(message_to);
            0 => SPLICE(message_from, 0, other_to, 0, 100, 0);
            8 => READ(other_from, room, 32);
        );
        assert_eq!(mount.read(room, 8), b"fisecond");
        // Named pipes are pipes too.
        let named = mount.open("/pipe", O_RDWR | O_NONBLOCK);
        calls!(mount;
            2 => SPLICE(source, 0, named, 0, 100, 0);
            EINVAL => SPLICE(named, 0, named, 0, 1, 0);
            2 => SPLICE(named, 0, other_to, 0, 100, 0);
            2 => READ(other_from, room, 32);
        );
        assert_eq!(mount.read(room, 2), b"lo");
    }

    #[test]
    fn one_descriptor_can_have_both_ends() {
        let mount = with_pipe();
        let both = mount.open("/pipe", O_RDWR);
        let (data, room) = (mount.text("abc"), mount.room(8));
        assert_eq!(poll(&mount, both), POLLOUT);
        calls!(mount; 3 => WRITE(both, data, 3););
        assert_eq!(poll(&mount, both), POLLIN | POLLOUT);
        // A copy keeps the pipe when the first one is closed, also without the name.
        let copy = mount.call(nr::DUP, &[both]) as u64;
        calls!(mount;
            0 => CLOSE(both);
            0 => UNLINK(mount.text("/pipe"));
            3 => READ(copy, room, 8);
            EAGAIN => READ(copy, room, 0x10);
        );
    }

    #[test]
    fn it_has_no_position_and_no_contents_of_a_file() {
        let mount = with_pipe();
        let pipe = mount.open("/pipe", O_RDWR | O_NONBLOCK);
        let file = mount.open("/child", O_RDONLY);
        let room = mount.room(8);
        calls!(mount;
            ESPIPE => LSEEK(pipe, 0, 0);
            ESPIPE => PREAD64(pipe, room, 8, 0);
            ESPIPE => PWRITE64(pipe, room, 8, 0);
            EINVAL => FTRUNCATE(pipe, 0);
            EINVAL => TRUNCATE(mount.text("/pipe"), 0);
            EINVAL => FSYNC(pipe);
            EINVAL => COPY_FILE_RANGE(file, 0, pipe, 0, 1, 0);
            ENODEV => MMAP(0, 4096, 1, 2, pipe, 0);
        );
        // One that is only named has no pipe at all.
        let named = mount.open("/pipe", O_PATH);
        calls!(mount; EBADF => READ(named, room, 8); 0 => LSEEK(file, 0, 0););
    }

    #[test]
    fn epoll_tells_when_something_arrives() {
        const ADD: u64 = 1;
        let mount = with_pipe();
        let pipe = mount.open("/pipe", O_RDWR | O_NONBLOCK);
        let epoll = mount.call(nr::EPOLL_CREATE1, &[0]) as u64;
        let event = mount.words(&[u64::from(POLLIN) | 7 << 32, 0]);
        let found = mount.room(12);
        calls!(mount;
            0 => EPOLL_CTL(epoll, ADD, pipe, event);
            0 => EPOLL_WAIT(epoll, found, 1, 0);
            2 => WRITE(pipe, mount.text("ab"), 2);
            1 => EPOLL_WAIT(epoll, found, 1, 0);
            0 => CLOSE(pipe);
            0 => EPOLL_WAIT(epoll, found, 1, 0);
        );
        assert_eq!(mount.read(found, 5), [POLLIN as u8, 0, 0, 0, 7]);
    }
}
