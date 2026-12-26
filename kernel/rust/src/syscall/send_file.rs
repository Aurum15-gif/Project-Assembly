//! `sendfile` and `copy_file_range`: data goes from an open file to another one or
//! to a socket, and never through the program's memory.

use super::{event_files, fd_table, lseek, nr, plan_query, read_ext4, write, IrqFrame};

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EXDEV: i64 = -18;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;

const COMPLETED: u32 = super::dispatch::COMPLETED;
const EXIT: u32 = super::dispatch::EXIT;
pub(super) const O_ACCMODE: i64 = 3;
pub(super) const O_APPEND: i64 = fd_table::O_APPEND as i64;
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;

/// One piece on its way.
pub(super) const PIECE: usize = 0x1_0000;
/// After this much others may run before the call goes on.
const TURN: u64 = 0x10_0000;

#[repr(C, align(16))]
struct Room([u8; PIECE]);

/// Only used during one system call.
static mut ROOM: Room = Room([0; PIECE]);

/// Where a side of the copy is.
#[derive(Clone, Copy)]
pub(super) enum Place {
    /// The position of the open file, which moves on.
    Own,
    /// A position in the program's memory, which moves on instead.
    At(u64),
    /// A pipe or socket.
    Stream,
}

/// The state of an open file and its flags.
pub(super) fn file(fd: u64) -> Result<(u32, i64), i64> {
    match fd_table::kernel_user_fd_state_impl(fd) {
        0 => Err(EBADF),
        state => Ok((state, fd_table::get_status_flags(fd))),
    }
}

pub(super) fn place(address: u64) -> Result<Place, i64> {
    if address == 0 {
        Ok(Place::Own)
    } else if plan_query::kernel_user_range_writable(address, 8) == 0 {
        Err(EFAULT)
    } else {
        Ok(Place::At(address))
    }
}

pub(super) fn position(fd: u64, place: Place) -> Result<u64, i64> {
    let position = match place {
        Place::Stream => 0,
        // SAFETY: `place` checked the address, and user memory may be unaligned.
        Place::At(address) => unsafe { (address as *const i64).read_unaligned() },
        Place::Own => lseek::kernel_user_lseek(fd, 0, SEEK_CUR),
    };
    match (position, place) {
        (0.., _) => Ok(position as u64),
        (_, Place::Own) => Err(position),
        _ => Err(EINVAL),
    }
}

pub(super) fn go_to(fd: u64, place: Place, position: u64) {
    match place {
        Place::Stream => {}
        // SAFETY: as in `position`. The call cannot have changed the program's memory.
        Place::At(address) => unsafe { (address as *mut u64).write_unaligned(position) },
        Place::Own => {
            lseek::kernel_user_lseek(fd, position, SEEK_SET);
        }
    }
}

/// How much the call did before it was made again.
pub(super) fn done_before() -> u64 {
    #[cfg(target_os = "none")]
    return *crate::process::kernel::done_word();
    #[cfg(not(target_os = "none"))]
    0
}

pub(super) fn is_waiting() -> bool {
    #[cfg(target_os = "none")]
    return crate::process::kernel::is_waiting();
    #[cfg(not(target_os = "none"))]
    false
}

/// Keep how much is done. The word that reading and writing use starts anew.
pub(super) fn keep(done: u64) {
    #[cfg(target_os = "none")]
    {
        *crate::process::kernel::done_word() = done;
        *crate::process::kernel::wait_word() = 0;
        // Someone may wait for these bytes.
        crate::process::kernel::note_change();
    }
    let _ = done;
}

/// The next part of the call uses this word anew.
pub(super) fn forget_wait() {
    #[cfg(target_os = "none")]
    {
        *crate::process::kernel::wait_word() = 0;
    }
}

/// Where a piece is on its way, for one system call.
pub(super) fn room() -> u64 {
    address!(ROOM)
}

/// Let others run, and then go on with this call.
fn take_turns() -> bool {
    #[cfg(target_os = "none")]
    crate::process::kernel::call_again();
    cfg!(target_os = "none")
}

/// Write a piece as the program's own call would. An error may be the end of the
/// program, with its status.
pub(super) fn write_piece(to: u64, room: u64, count: u64, at: Option<u64>) -> Result<i64, u64> {
    if let Some(at) = at {
        return Ok(write::kernel_user_pwrite64(to, room, count, at));
    }
    if let Some(disk) = event_files::disk(fd_table::kernel_user_fd_state_impl(to)) {
        return Ok(super::disk_device::write(disk, room, count));
    }
    let mut call = IrqFrame { rax: nr::WRITE, rdi: to, rsi: room, rdx: count, ..IrqFrame::default() };
    let outcome = if super::sockets::is_socket(to) {
        super::sockets::read_or_write(&mut call)
    } else {
        write::kernel_user_write(&mut call)
    };
    if outcome == EXIT { Err(call.rdi) } else { Ok(call.rax as i64) }
}

/// Copy up to `count` bytes. The positions follow after every piece, so that the call
/// can be made again at any time.
fn copy([from, to]: [u64; 2], [source, target]: [Place; 2], count: u64) -> Result<i64, u64> {
    let room = room();
    let mut done = done_before();
    let turn = done.saturating_add(TURN);
    let end = |done: u64, result: i64| Ok(if done != 0 { done as i64 } else { result });
    while done < count {
        if done >= turn && take_turns() {
            break;
        }
        let at = match (position(from, source), position(to, target)) {
            (Ok(from), Ok(to)) => [from, to],
            (Err(error), _) | (_, Err(error)) => return end(done, error),
        };
        let wanted = (count - done).min(PIECE as u64);
        let mut call = IrqFrame { rdi: from, rsi: room, rdx: wanted, r10: at[0], ..IrqFrame::default() };
        let read = plan_query::with_lent(room, PIECE as u64, || read_ext4::kernel_user_pread64(&mut call));
        if is_waiting() || read <= 0 {
            return end(done, read);
        }
        let explicit = matches!(target, Place::At(_)).then_some(at[1]);
        forget_wait();
        let written = plan_query::with_lent(room, PIECE as u64, || write_piece(to, room, read as u64, explicit))?;
        if written > 0 {
            done += written as u64;
            go_to(from, source, at[0] + written as u64);
            if explicit.is_some() {
                go_to(to, target, at[1] + written as u64);
            }
        }
        keep(done);
        if written < read || is_waiting() {
            return end(done, written);
        }
    }
    end(done, 0)
}

pub(super) fn is_regular(state: u32) -> bool {
    state & fd_table::FD_EXT4_READ != 0
}

fn send_file(frame: &IrqFrame) -> Result<([u64; 2], [Place; 2]), i64> {
    let [to, from] = [frame.rdi, frame.rsi].map(|fd| u64::from(fd as u32));
    let source = place(frame.rdx)?;
    let (state, flags) = file(from)?;
    let system_file = event_files::system_file(state);
    if flags & O_ACCMODE == 1 || matches!(system_file, Some((_, true))) {
        return Err(EBADF);
    }
    if !is_regular(state) && system_file.is_none() {
        return Err(EINVAL);
    }
    position(from, source)?;
    let (state, flags) = file(to)?;
    if !super::sockets::is_socket(to) && flags & O_ACCMODE == 0 && fd_table::device_index(state).is_none() {
        return Err(EBADF);
    }
    if flags & O_APPEND != 0 {
        return Err(EINVAL);
    }
    Ok(([from, to], [source, Place::Stream]))
}

fn copy_range(frame: &IrqFrame) -> Result<([u64; 2], [Place; 2]), i64> {
    let fds @ [from, to] = [frame.rdi, frame.rdx].map(|fd| u64::from(fd as u32));
    if frame.r9 as u32 != 0 {
        return Err(EINVAL);
    }
    let files = [file(from)?, file(to)?];
    let places = [place(frame.rsi)?, place(frame.r10)?];
    for (state, _) in files {
        if is_regular(state) {
            continue;
        }
        if state & fd_table::FD_EXT4_DIR != 0 {
            return Err(EISDIR);
        }
        return Err(if event_files::system_file(state).is_some() { EXDEV } else { EINVAL });
    }
    let [(source, reading), (target, writing)] = files;
    if reading & O_ACCMODE == 1 || writing & O_ACCMODE == 0 || writing & O_APPEND != 0 {
        return Err(EBADF);
    }
    let start = [position(from, places[0])?, position(to, places[1])?];
    let nodes = [read_ext4::node_of(source)?, read_ext4::node_of(target)?];
    if nodes[0] == nodes[1] {
        let left = read_ext4::size_of(nodes[0])?.saturating_sub(start[0]);
        if start[0].abs_diff(start[1]) < left.min(frame.r8.saturating_sub(done_before())) {
            return Err(EINVAL);
        }
    }
    Ok((fds, places))
}

/// `sendfile(out, in, offset, count)` and
/// `copy_file_range(in, offset, out, offset, count, flags)`.
pub(super) fn call(frame: &mut IrqFrame) -> u32 {
    const MOST: u64 = 0x7fff_f000;
    let (parts, count) =
        if frame.rax == nr::SENDFILE { (send_file(frame), frame.r10) } else { (copy_range(frame), frame.r8) };
    let result = match parts {
        Ok((fds, places)) => copy(fds, places, count.min(MOST)),
        Err(error) => Ok(error),
    };
    finish(frame, result)
}

/// Return this to the program, or end it with this status.
pub(super) fn finish(frame: &mut IrqFrame, result: Result<i64, u64>) -> u32 {
    match result {
        Ok(result) => {
            frame.rax = result as u64;
            COMPLETED
        }
        Err(status) => {
            frame.rdi = status;
            EXIT
        }
    }
}
