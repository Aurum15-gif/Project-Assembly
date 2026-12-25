//! `splice` and `tee`: data goes from a pipe to another open file or back, and never
//! through the program's memory.
//!
//! Both move what is there at once, at most 64 KiB, as Linux may do too. What the other
//! side does not take stays in the pipe.

use super::pipe_io::{self, PipeDisposition};
use super::send_file::{self, done_before, file, go_to, is_waiting, keep, place, position, write_piece, Place, PIECE};
use super::{event_files, fd_table, nr, plan_query, read, read_ext4, sockets, IrqFrame};

const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;

/// Do not wait for a pipe.
const NONBLOCK: u32 = 2;
/// The others are hints.
const FLAGS: u32 = 15;

/// One side of the call.
#[derive(Clone, Copy)]
enum Side {
    Pipe(usize),
    /// A file with positions.
    File(Place),
    Stream,
}

fn source(fd: u64, offset: u64) -> Result<Side, i64> {
    let (state, flags) = file(fd)?;
    if let Some(pipe) = pipe_io::pipe_of(fd, fd_table::FD_PIPE_READ) {
        return Ok(Side::Pipe(pipe?));
    }
    let system_file = event_files::system_file(state);
    if flags & send_file::O_ACCMODE == 1 || matches!(system_file, Some((_, true))) {
        return Err(EBADF);
    }
    if send_file::is_regular(state) || system_file.is_some() {
        return place(offset).map(Side::File);
    }
    let is_stream = sockets::is_socket(fd) || fd_table::device_index(state).is_some() || fd_table::is_terminal(state);
    if is_stream && offset == 0 { Ok(Side::Stream) } else { Err(EINVAL) }
}

fn target(fd: u64, offset: u64) -> Result<Side, i64> {
    let (state, flags) = file(fd)?;
    if let Some(pipe) = pipe_io::pipe_of(fd, fd_table::FD_PIPE_WRITE) {
        return Ok(Side::Pipe(pipe?));
    }
    if send_file::is_regular(state) {
        return match flags {
            _ if flags & send_file::O_ACCMODE == 0 => Err(EBADF),
            _ if flags & send_file::O_APPEND != 0 => Err(EINVAL),
            _ => place(offset).map(Side::File),
        };
    }
    let is_stream = sockets::is_socket(fd) || fd_table::device_index(state).is_some() || fd_table::is_terminal(state);
    if is_stream && offset == 0 { Ok(Side::Stream) } else { Err(EINVAL) }
}

/// How much fits into the pipe behind `fd`. An error may be the end of the program.
fn room_in(fd: u64, pipe: usize, flags: u32) -> Result<u64, Result<i64, u64>> {
    if pipe_io::users(pipe)[0] == 0 {
        return Err(match pipe_io::broken_pipe() {
            PipeDisposition::Return(error) => Ok(error),
            PipeDisposition::Exit(status) => Err(status),
        });
    }
    match pipe_io::free_bytes(pipe) {
        0 => Err(Ok(fd_table::finish_write(fd, 0, 1, EAGAIN, flags & NONBLOCK == 0))),
        free => Ok(free),
    }
}

/// Copy the next bytes of a pipe, which stay in it.
fn peek(fd: u64, pipe: usize, room: u64, most: u64, flags: u32) -> i64 {
    match pipe_io::peek(pipe, room, most) {
        Err(EAGAIN) if flags & NONBLOCK == 0 => fd_table::wait_to_read(fd, EAGAIN),
        result => result.unwrap_or_else(|error| error),
    }
}

/// Read from something that is no pipe, as the program's own call would.
fn read(fd: u64, side: Side, at: u64, room: u64, most: u64) -> i64 {
    let mut call = IrqFrame { rax: nr::READ, rdi: fd, rsi: room, rdx: most, r10: at, ..IrqFrame::default() };
    plan_query::with_lent(room, PIECE as u64, || {
        if matches!(side, Side::File(_)) {
            return read_ext4::kernel_user_pread64(&mut call);
        }
        if sockets::is_socket(fd) {
            sockets::read_or_write(&mut call);
            return call.rax as i64;
        }
        read::kernel_user_read(&mut call)
    })
}

/// Move up to `count` bytes, or copy them if they are to stay in the first pipe.
fn pass([from, to]: [u64; 2], [source, target]: [Side; 2], count: u64, flags: u32, stay: bool) -> Result<i64, u64> {
    let room = send_file::room();
    let mut most = count.min(PIECE as u64);
    if let Side::Pipe(pipe) = target {
        match room_in(to, pipe, flags) {
            Ok(free) => most = most.min(free),
            Err(result) => return result,
        }
    }
    let at = |fd, side| if let Side::File(place) = side { position(fd, place) } else { Ok(0) };
    let [start, end] = match (at(from, source), at(to, target)) {
        (Ok(start), Ok(end)) => [start, end],
        (Err(error), _) | (_, Err(error)) => return Ok(error),
    };
    let found = match source {
        Side::Pipe(pipe) => peek(from, pipe, room, most, flags),
        _ => read(from, source, start, room, most),
    };
    if found <= 0 || is_waiting() {
        return Ok(found);
    }
    let explicit = matches!(target, Side::File(Place::At(_))).then_some(end);
    send_file::forget_wait();
    let written = plan_query::with_lent(room, PIECE as u64, || write_piece(to, room, found as u64, explicit))?;
    if written <= 0 {
        return Ok(written);
    }
    match source {
        Side::Pipe(pipe) if !stay => pipe_io::take_away(pipe, written as u32),
        Side::File(place) => go_to(from, place, start + written as u64),
        _ => {}
    }
    if let (Side::File(place), Some(end)) = (target, explicit) {
        go_to(to, place, end + written as u64);
    }
    // If a socket took only a part, the program's own `write` would wait now. This call
    // is made again and then ends with what is done.
    keep(written as u64);
    Ok(written)
}

fn splice(frame: &IrqFrame) -> Result<i64, u64> {
    let fds @ [from, to] = [frame.rdi, frame.rdx].map(|fd| u64::from(fd as u32));
    let (offsets, count, flags) = ([frame.rsi, frame.r10], frame.r8, frame.r9 as u32);
    if count == 0 {
        return Ok(0);
    }
    if flags & !FLAGS != 0 {
        return Ok(EINVAL);
    }
    let sides = match (source(from, offsets[0]), target(to, offsets[1])) {
        (Err(EBADF), _) | (_, Err(EBADF)) => return Ok(EBADF),
        (Ok(Side::Pipe(_)), _) if offsets[0] != 0 => return Ok(ESPIPE),
        (_, Ok(Side::Pipe(_))) if offsets[1] != 0 => return Ok(ESPIPE),
        (Err(error), _) | (_, Err(error)) => return Ok(error),
        (Ok(from), Ok(to)) => [from, to],
    };
    match sides {
        [Side::Pipe(from), Side::Pipe(to)] if from == to => Ok(EINVAL),
        [Side::Pipe(_), _] | [_, Side::Pipe(_)] => pass(fds, sides, count, flags, false),
        _ => Ok(EINVAL),
    }
}

fn tee(frame: &IrqFrame) -> Result<i64, u64> {
    let fds @ [from, to] = [frame.rdi, frame.rsi].map(|fd| u64::from(fd as u32));
    let (count, flags) = (frame.rdx, frame.r10 as u32);
    if flags & !FLAGS != 0 {
        return Ok(EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    match [source(from, 0), target(to, 0)] {
        [Err(EBADF), _] | [_, Err(EBADF)] => Ok(EBADF),
        [Ok(one @ Side::Pipe(from)), Ok(other @ Side::Pipe(to))] if from != to => {
            pass(fds, [one, other], count, flags, true)
        }
        _ => Ok(EINVAL),
    }
}

/// `splice(in, offset, out, offset, count, flags)` and `tee(in, out, count, flags)`.
pub(super) fn call(frame: &mut IrqFrame) -> u32 {
    let result = match done_before() {
        0 if frame.rax == nr::SPLICE => splice(frame),
        0 => tee(frame),
        done => Ok(done as i64),
    };
    send_file::finish(frame, result)
}
