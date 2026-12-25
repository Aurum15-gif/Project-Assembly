//! `readv`, `writev` and their forms with a position.

use crate::machine::*;
use project_rust_kernel::host::fd_table::*;

const RING: usize = PIPE_CAPACITY as usize;
const ANY_OFFSET: u64 = u64::MAX;

/// The program's buffers with their array of vectors. `None` is an empty
/// vector with a bad address.
struct Output {
    buffers: Vec<Vec<u8>>,
    vectors: Vec<Vector>,
}

impl Output {
    fn new(machine: &Machine, parts: &[Option<&[u8]>], unreadable: Option<usize>) -> Self {
        let mut output = Self { buffers: Vec::new(), vectors: Vec::new() };
        let mut ranges = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            let mut buffer = part.unwrap_or_default().to_vec();
            let address = if part.is_some() { at(&mut buffer[..]) } else { 1 };
            output.vectors.push([address, buffer.len() as u64]);
            if part.is_some() && unreadable != Some(index) {
                ranges.push((address, buffer.len(), PF_R));
            }
            output.buffers.push(buffer);
        }
        ranges.push((output.address(), size_of_val(&output.vectors[..]), PF_R));
        machine.map(&ranges);
        output
    }

    fn address(&mut self) -> u64 {
        at(&mut self.vectors[..])
    }

    fn write(&mut self, machine: &Machine, fd: u64) -> Result<i64, u64> {
        machine.try_call(nr::WRITEV, &[fd, self.address(), self.vectors.len() as u64])
    }
}

/// The writing end of pipe 2 as descriptor 30.
fn install_pipe(machine: &Machine, readers: u8, head: u32, queued: u32) {
    machine.set_descriptor(30, FD_PIPE_WRITE | 2);
    let row = machine.pipe(2);
    row[PIPE_IN_USE_OFFSET] = 1;
    row[PIPE_READERS_OFFSET] = readers;
    put(row, 0, head);
    put(row, PIPE_COUNT_OFFSET, queued);
}

fn queued(machine: &Machine) -> u32 {
    get(machine.pipe(2), PIPE_COUNT_OFFSET)
}

#[test]
fn vectors_are_printed_in_order_by_one_write() {
    let machine = Machine::new();
    let mut output = Output::new(&machine, &[Some(b"alpha"), None, Some(b"beta")], None);
    assert_eq!(output.write(&machine, 1), Ok(9));
    assert_eq!(machine.printed(), b"alphabeta");
    assert_eq!(machine.terminal_writes(), 1);
    // Without a position, pwritev2 is writev.
    let arguments = [1, output.address(), 3, ANY_OFFSET, ANY_OFFSET, 0];
    assert_eq!(machine.call(nr::PWRITEV2, &arguments), 9);
    assert_eq!(machine.printed(), b"alphabetaalphabeta");
}

#[test]
fn empty_and_refused_vectors_print_nothing() {
    let machine = Machine::new();
    assert_eq!(machine.call(nr::WRITEV, &[90, 0, 0]), EBADF);
    machine.set_descriptor(91, FD_EVENTFD | 1);
    assert_eq!(machine.call(nr::WRITEV, &[91, 0, 0]), EINVAL);
    assert_eq!(machine.call(nr::WRITEV, &[1, 0, 0]), 0);
    assert_eq!(machine.call(nr::WRITEV, &[1, 0, 1]), EFAULT);
    assert_eq!(machine.call(nr::WRITEV, &[1, 0, 1024]), EFAULT);
    assert_eq!(machine.call(nr::WRITEV, &[1, 0, 1025]), EINVAL);
    assert_eq!(Output::new(&machine, &[None, None], None).write(&machine, 1), Ok(0));
    // The last buffer is checked before the first one is printed.
    let mut output = Output::new(&machine, &[Some(b"first"), Some(b"unreadable")], Some(1));
    assert_eq!(output.write(&machine, 1), Ok(EFAULT));
    assert_eq!((machine.printed().len(), machine.terminal_writes()), (0, 0));
}

#[test]
fn vectors_fill_a_pipe_across_the_end_of_its_ring() {
    let machine = Machine::new();
    install_pipe(&machine, 1, PIPE_CAPACITY - 2, 0);
    let mut output = Output::new(&machine, &[Some(b"abc"), None, Some(b"de")], None);
    assert_eq!(output.write(&machine, 30), Ok(5));
    assert_eq!(&machine.ring(2)[RING - 2..], b"ab");
    assert_eq!(&machine.ring(2)[..3], b"cde");
    assert_eq!((queued(&machine), machine.terminal_writes()), (5, 0));
}

#[test]
fn small_writes_are_whole_and_large_ones_may_be_short() {
    let machine = Machine::new();
    install_pipe(&machine, 1, 0, PIPE_CAPACITY - 6);
    let mut small = Output::new(&machine, &[Some(b"123456"), Some(b"7890")], None);
    assert_eq!(small.write(&machine, 30), Ok(EAGAIN));
    assert_eq!(queued(&machine), PIPE_CAPACITY - 6);
    assert!(machine.ring(2).iter().all(|&byte| byte == 0));

    let mut long = b"def".to_vec();
    long.resize(PIPE_BUF as usize, b'x');
    let mut large = Output::new(&machine, &[Some(b"abc"), Some(&long)], None);
    assert_eq!(large.write(&machine, 30), Ok(6));
    assert_eq!(&machine.ring(2)[RING - 6..], b"abcdef");
    assert_eq!(queued(&machine), PIPE_CAPACITY);
}

#[test]
fn a_pipe_without_readers_ends_the_program_unless_a_buffer_is_bad() {
    const SIGPIPE: u64 = 13;
    let machine = Machine::new();
    install_pipe(&machine, 0, 0, 0);
    let mut bad = Output::new(&machine, &[Some(b"valid"), Some(b"bad")], Some(1));
    assert_eq!(bad.write(&machine, 30), Ok(EFAULT));
    let mut good = Output::new(&machine, &[Some(b"pipe")], None);
    assert_eq!(good.write(&machine, 30), Err(128 + SIGPIPE));
    assert_eq!(queued(&machine), 0);
}

#[test]
fn reading_without_a_position_fills_the_vectors_from_a_pipe() {
    let machine = Machine::new();
    let head = RING - 3;
    machine.set_descriptor(31, FD_PIPE_READ | 2);
    machine.ring(2)[head..].copy_from_slice(b"rus");
    machine.ring(2)[..3].copy_from_slice(b"t!!");
    let row = machine.pipe(2);
    row[PIPE_IN_USE_OFFSET] = 1;
    row[PIPE_WRITERS_OFFSET] = 1;
    put(row, 0, head as u32);
    put(row, PIPE_COUNT_OFFSET, 6u32);

    let (mut first, mut second) = ([0u8; 4], [0u8; 4]);
    let mut vectors: [Vector; 2] = [[at(&mut first), 4], [at(&mut second), 4]];
    let address = at(&mut vectors);
    machine.map(&[(address, 32, PF_R), (vectors[0][0], 4, PF_W), (vectors[1][0], 4, PF_W)]);
    assert_eq!(machine.call(nr::PREADV2, &[31, address, 2, ANY_OFFSET, ANY_OFFSET, 0]), 6);
    assert_eq!((&first, &second), (b"rust", b"!!\0\0"));
    assert_eq!((get::<u32>(machine.pipe(2), 0), queued(&machine)), (3, 0));
}

#[test]
fn a_position_needs_a_descriptor_that_has_one() {
    let machine = Machine::new();
    // Unknown flags come first, then the position, then the descriptor.
    for call in [nr::PREADV2, nr::PWRITEV2] {
        assert_eq!(machine.call(call, &[90, 0, 0, ANY_OFFSET, ANY_OFFSET, 0x80]), EOPNOTSUPP);
    }
    for call in [nr::PREADV, nr::PWRITEV] {
        assert_eq!(machine.call(call, &[90, 0, 0, u64::MAX]), EINVAL);
        assert_eq!(machine.call(call, &[90]), EBADF);
    }
    for (state, [read, write]) in [
        (FD_EXT4_READ, [EBADF, EBADF]),
        (FD_PIPE_READ | 1, [ESPIPE, ESPIPE]),
        (FD_PIPE_WRITE | 1, [ESPIPE, ESPIPE]),
        (FD_EVENTFD | 1, [ESPIPE, ESPIPE]),
        (FD_EXT4_DIR, [EISDIR, EBADF]),
    ] {
        machine.set_descriptor(91, state);
        for (calls, error) in [([nr::PREADV, nr::PREADV2], read), ([nr::PWRITEV, nr::PWRITEV2], write)] {
            for call in calls {
                assert_eq!(machine.call(call, &[91]), error, "{call} {state:#x}");
            }
        }
    }
}

#[test]
fn vectors_with_a_position_leave_that_of_the_file() {
    const POSITION: u64 = 2;
    let machine = Machine::new();
    let mut contents = *b"abcdefgh";
    let (mut first, mut second) = (*b"XY", *b"Z--");
    let mut vectors: [Vector; 3] = [[at(&mut first), 2], [1, 0], [at(&mut second), 1]];
    let address = at(&mut vectors);
    machine.map(&[(address, 48, PF_R), (vectors[0][0], 2, PF_R | PF_W), (vectors[2][0], 3, PF_R | PF_W)]);
    machine.install_file(32, &mut contents, POSITION, 2);
    let position = |machine: &Machine| get::<u64>(machine.open_file(), 0);

    assert_eq!(machine.call(nr::PWRITEV, &[32, address, 3, 4]), 3);
    assert_eq!((&contents, position(&machine)), (b"abcdXYZh", POSITION));
    vectors[2][1] = 3;
    assert_eq!(machine.call(nr::PREADV, &[32, address, 3, 0]), 5);
    assert_eq!((&first, &second, position(&machine)), (b"ab", b"cdX", POSITION));
    // The end of the file cuts the second buffer short.
    assert_eq!(machine.call(nr::PREADV2, &[32, address, 3, 5, 0, 0]), 3);
    assert_eq!((&first, &second), (b"YZ", b"hdX"));
    assert_eq!(machine.call(nr::PREADV, &[32, address, 3, 8]), 0);
    // With the position -1 it is that of the file, which moves.
    assert_eq!(machine.call(nr::PREADV2, &[32, address, 3, ANY_OFFSET, ANY_OFFSET, 0]), 5);
    assert_eq!((&first, &second, position(&machine)), (b"cd", b"XYZ", POSITION + 5));

    // Nothing is written if one of the buffers is bad.
    vectors[2] = [1, 1];
    assert_eq!(machine.call(nr::PWRITEV, &[32, address, 3, 0]), EFAULT);
    assert_eq!(machine.call(nr::PREADV, &[32, 0, 1, 0]), EFAULT);
    assert_eq!(machine.call(nr::PREADV, &[32, address, 1025, 0]), EINVAL);
    assert_eq!(machine.call(nr::PWRITEV, &[32, address, 1025, 0]), EINVAL);
    assert_eq!((&contents, machine.call(nr::PWRITEV, &[32, address, 0, 0])), (b"abcdXYZh", 0));
    for (access, refused, allowed) in [(0, nr::PWRITEV, nr::PREADV), (1, nr::PREADV, nr::PWRITEV)] {
        put(machine.open_file(), EXT4_FD_FLAGS_OFFSET, access as u32);
        assert_eq!(machine.call(refused, &[32, address, 0, 0]), EBADF);
        assert_eq!(machine.call(allowed, &[32, address, 0, 0]), 0);
    }
}
