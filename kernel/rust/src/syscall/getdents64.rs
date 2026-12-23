//! Linux getdents64(2) over validated ext4 directory streams.

#[cfg(not(test))]
use super::{
    devices, event_files, ext4_directory, ext4_stream, ext4_times, fd_table, plan_query::kernel_user_range_writable,
    system_files, IrqFrame,
};

#[cfg(not(test))]
const ERRNO_EFAULT: i64 = -14;
#[cfg(not(test))]
const ERRNO_EIO: i64 = -5;
#[cfg(not(test))]
const ERRNO_EBADF: i64 = -9;
#[cfg(not(test))]
const ERRNO_ENOTDIR: i64 = -20;
#[cfg(not(test))]
const ERRNO_EINVAL: i64 = -22;

#[cfg(not(test))]
const DIR_NODE_OFFSET: usize = 0;
#[cfg(not(test))]
const DIR_POSITION_OFFSET: usize = 24;

const DT_UNKNOWN: u8 = 0;
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_BLK: u8 = 6;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;

#[cfg(all(not(test), not(target_os = "none")))]
const COMPLETED: u32 = 1;

/// Linux dirent64 size: 19-byte header, name bytes, NUL, then 8-byte padding.
fn linux_dirent64_length(name_length: u16) -> Option<u16> {
    let unaligned = usize::from(name_length).checked_add(20)?;
    let aligned = unaligned.checked_add(7)? & !7;
    u16::try_from(aligned).ok()
}

/// Translate ext4's directory file_type into Linux DT_* values.
const fn linux_dtype(file_type: u8, has_filetype: bool) -> u8 {
    if !has_filetype {
        return DT_UNKNOWN;
    }
    match file_type {
        1 => DT_REG,
        2 => DT_DIR,
        3 => DT_CHR,
        4 => DT_BLK,
        5 => DT_FIFO,
        6 => DT_SOCK,
        7 => DT_LNK,
        _ => DT_UNKNOWN,
    }
}

/// The ext4 validator restricts the high name-length byte of every live
/// legacy record to zero. The low byte therefore works for both formats.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    inode: u32,
    span: u16,
    name_len: u8,
    file_type: u8,
}

const _: () = assert!(core::mem::size_of::<Header>() == 8);

impl Header {
    fn next(self, position: u64, size: u64) -> Option<u64> {
        if self.span < 8 + u16::from(self.name_len) || self.span & 3 != 0 {
            return None;
        }
        let next = position.checked_add(u64::from(self.span))?;
        (next <= size).then_some(next)
    }
}

#[cfg(not(test))]
struct Directory {
    node: u64,
    size: u64,
    has_filetype: bool,
}

#[cfg(not(test))]
impl Directory {
    /// The returned address expires at the next access to the stream.
    fn entry(&self, position: u64) -> Result<(Header, *const u8), i64> {
        // SAFETY: the validated walk pins this node. Positions come from
        // either the initial validated cookie or a checked record length.
        let record = unsafe { ext4_stream::record(self.node, position) } as *const u8;
        if record.is_null() {
            return Err(ERRNO_EIO);
        }
        // SAFETY: the stream guarantees a readable eight-byte record header.
        let header = unsafe { record.cast::<Header>().read_unaligned() };
        Ok((header, record))
    }

    fn next_visible(&self, mut position: u64) -> Result<u64, i64> {
        while position < self.size {
            let (header, _) = self.entry(position)?;
            if header.inode != 0 {
                break;
            }
            position = header.next(position, self.size).ok_or(ERRNO_EIO)?;
        }
        Ok(position)
    }

    /// Return the next shared cookie and number of complete bytes emitted.
    /// A deleted record consumes its source span without touching user memory.
    fn emit(&self, position: u64, output: u64, remaining: u64) -> Result<(u64, u64), i64> {
        let (header, _) = self.entry(position)?;
        let next = header.next(position, self.size).ok_or(ERRNO_EIO)?;
        if header.inode == 0 {
            return Ok((next, 0));
        }
        let name_len = u16::from(header.name_len);
        let length = linux_dirent64_length(name_len).ok_or(ERRNO_EIO)?;
        let bytes = u64::from(length);
        if remaining < bytes {
            return Err(ERRNO_EINVAL);
        }
        if kernel_user_range_writable(output, bytes) == 0 {
            return Err(ERRNO_EFAULT);
        }

        // Looking past deleted entries may refill the single disk bounce
        // page. Reacquire the current record and verify its header before
        // publishing any part of the already-sized output record.
        let cookie = self.next_visible(next)?;
        let (current, record) = self.entry(position)?;
        if current != header {
            return Err(ERRNO_EIO);
        }
        let dtype = linux_dtype(header.file_type, self.has_filetype);
        let dest = output as *mut u8;
        let name_bytes = usize::from(name_len);
        // SAFETY: the full, possibly unaligned output record is writable
        // under the process root. The validated name fits in the current
        // record, disjoint from user memory, until the next stream access.
        unsafe {
            dest.cast::<u64>().write_unaligned(u64::from(header.inode));
            dest.add(8).cast::<u64>().write_unaligned(cookie);
            dest.add(16).cast::<u16>().write_unaligned(length);
            dest.add(18).write(dtype);
            core::ptr::copy_nonoverlapping(record.add(8), dest.add(19), name_bytes);
            let end = 19 + name_bytes;
            core::ptr::write_bytes(dest.add(end), 0, usize::from(length) - end);
        }
        Ok((cookie, bytes))
    }
}

/// Positions in the disk's `/dev` from here on are those of the device files,
/// which follow the disk's own entries.
#[cfg(not(test))]
pub(super) const DEVICES_START: u64 = 1 << 40;

/// List a directory of device files from a position. Returns the new position
/// and the number of bytes, or the error if there are none.
#[cfg(not(test))]
fn list_devices(
    node: &'static devices::Node, on_disk: bool, position: u64, output: u64, room: u64,
) -> (u64, Result<u64, i64>) {
    let base = if on_disk { DEVICES_START } else { 0 };
    // The disk's directory has already told `.` and `..`.
    let start = if on_disk { position.max(DEVICES_START + 2) } else { position };
    list(start, output, room, |position| {
        let entry = node.entry(usize::try_from(position.checked_sub(base)?).ok()?)?;
        Some(match entry {
            devices::Entry::Here(node, name) if !on_disk || !is_on_disk(name) => {
                Some((node.inode(), if node.is_directory() { DT_DIR } else { DT_CHR }, name))
            }
            _ => None,
        })
    })
}

/// List a directory of `/sys` from a position, as `list_devices`.
#[cfg(not(test))]
fn list_system_files(directory: usize, position: u64, output: u64, room: u64) -> (u64, Result<u64, i64>) {
    list(position, output, room, |position| {
        let entry = system_files::entry(directory, position)?;
        Some(entry.map(|(row, name)| {
            let kind = match system_files::mode(row) >> 12 {
                0o12 => DT_LNK,
                0o10 => DT_REG,
                _ => DT_DIR,
            };
            (system_files::inode(row), kind, name)
        }))
    })
}

/// Store the entries from a position. `entry` tells the inode, type and name of
/// the one at a position, or that nothing is shown there, or that it is the end.
#[cfg(not(test))]
fn list<Name: AsRef<[u8]>>(
    mut position: u64, output: u64, room: u64,
    entry: impl Fn(u64) -> Option<Option<(u32, u8, Name)>>,
) -> (u64, Result<u64, i64>) {
    let mut written = 0;
    while let Some(shown) = entry(position) {
        if let Some((inode, kind, name)) = shown {
            let address = output.wrapping_add(written);
            match store_entry(address, room - written, inode, position + 1, kind, name.as_ref()) {
                Ok(bytes) => written += bytes,
                Err(error) => return (position, if written == 0 { Err(error) } else { Ok(written) }),
            }
        }
        position += 1;
    }
    (position, Ok(written))
}

/// Whether the disk's `/dev` has an entry with this name.
#[cfg(not(test))]
fn is_on_disk(name: &[u8]) -> bool {
    const PREFIX: &[u8] = b"/dev/";
    let mut path = [0; 24];
    let length = PREFIX.len() + name.len();
    for (slot, byte) in path.iter_mut().zip(PREFIX.iter().chain(name)) {
        *slot = *byte;
    }
    path.get(..length).is_some_and(|path| devices::disk_file(path).is_some())
}

#[cfg(not(test))]
fn store_entry(
    address: u64, room: u64, inode: u32, next: u64, kind: u8, name: &[u8],
) -> Result<u64, i64> {
    let length = linux_dirent64_length(name.len() as u16).ok_or(ERRNO_EIO)?;
    if room < u64::from(length) {
        return Err(ERRNO_EINVAL);
    }
    if kernel_user_range_writable(address, u64::from(length)) == 0 {
        return Err(ERRNO_EFAULT);
    }
    let dest = address as *mut u8;
    // SAFETY: the whole record was just checked, and it has room for the name
    // and at least one NUL.
    unsafe {
        core::ptr::write_bytes(dest, 0, usize::from(length));
        dest.cast::<u64>().write_unaligned(u64::from(inode));
        dest.add(8).cast::<u64>().write_unaligned(next);
        dest.add(16).cast::<u16>().write_unaligned(length);
        dest.add(18).write(kind);
        core::ptr::copy_nonoverlapping(name.as_ptr(), dest.add(19), name.len());
    }
    Ok(u64::from(length))
}

#[cfg(not(test))]
pub fn kernel_user_getdents64(frame: &IrqFrame) -> i64 {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32));
    let room = u64::from(frame.rdx as u32);
    if let Some((row, only_path)) = event_files::system_file(state) {
        if only_path {
            return ERRNO_EBADF;
        }
        if system_files::mode(row) >> 12 != 0o4 {
            return ERRNO_ENOTDIR;
        }
        let Some(position) = event_files::directory_position(state) else { return ERRNO_EIO };
        let (next, result) = list_system_files(row, *position, frame.rsi, room);
        *position = next;
        return result.map_or_else(|error| error, |bytes| bytes as i64);
    }
    if let Some(position) = event_files::directory_position(state) {
        let Some(node) = devices::of_descriptor(state) else { return ERRNO_EIO };
        let (next, result) = list_devices(node, false, *position, frame.rsi, room);
        *position = next;
        return result.map_or_else(|error| error, |bytes| bytes as i64);
    }
    let row = match fd_table::directory_description(frame.rdi as u32) {
        Ok(row) => row,
        Err(error) => return error,
    };
    if fd_table::get_status_flags(u64::from(frame.rdi as u32)) & i64::from(super::open::O_PATH) != 0 {
        return ERRNO_EBADF;
    }
    // SAFETY: the descriptor table bounds the row. Its shared cookie and
    // pinned node remain stable throughout this serialized syscall.
    let (node, mut position) = unsafe {
        (
            row.add(DIR_NODE_OFFSET).cast::<u64>().read_unaligned(),
            row.add(DIR_POSITION_OFFSET).cast::<u64>().read_unaligned(),
        )
    };
    // SAFETY: the namespace is stable and the helper checks row membership.
    let Some((links, size)) = (unsafe { ext4_stream::directory_metadata(node) }) else {
        return ERRNO_EIO;
    };
    if links == 0 {
        return 0;
    }
    // SAFETY: the process root is active and the caller owns the BSP walk.
    if position < DEVICES_START
        && unsafe { ext4_stream::ext4_user_validate_directory(position, node) } != 0
    {
        return ERRNO_EIO;
    }
    let directory = Directory {
        node,
        size,
        has_filetype: ext4_directory::ext4_directory_has_filetype(),
    };
    let count = u64::from(frame.rdx as u32);
    let mut written = 0;
    let mut result = 0;
    while position < size {
        // Each successful emit validated the previous output span, including
        // its end, and advanced written by no more than the remaining count.
        match directory.emit(position, frame.rsi + written, count - written) {
            Ok((next, bytes)) => {
                position = next;
                written += bytes;
            }
            Err(ERRNO_EIO) if written == 0 => return ERRNO_EIO,
            Err(error) => {
                // EFAULT and EINVAL consume leading deleted entries but
                // leave the first live entry pending. A prefix wins over
                // any subsequent failure, including I/O errors.
                result = error;
                break;
            }
        }
    }
    if position >= size && result == 0 && devices::disk_file(b"/dev") == Some(node) {
        if let Some(root) = devices::root() {
            let start = position.max(DEVICES_START);
            let (next, listed) = list_devices(root, true, start, frame.rsi + written, count - written);
            position = next;
            match listed {
                Ok(bytes) => written += bytes,
                Err(error) => result = error,
            }
        }
    }
    // SAFETY: the same bounded description is still pinned at commit time.
    unsafe { row.add(DIR_POSITION_OFFSET).cast::<u64>().write_unaligned(position) };
    if written != 0 {
        ext4_times::ext4_snapshot_touch_atime(node as *mut u8);
        // SAFETY: the description pins its row.
        unsafe { super::inotify::about(node, super::inotify::ACCESS) };
        return written as i64;
    }
    result
}

/// Native adapter that exercises the production Rust syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_getdents64_host(fd: u64, buffer: u64, count: u64) -> i64 {
    let mut frame = IrqFrame {
        rax: super::nr::GETDENTS64,
        rdi: fd,
        rsi: buffer,
        rdx: count,
        ..IrqFrame::default()
    };
    if super::dispatch::kernel_user_dispatch(&mut frame) != COMPLETED {
        return -38;
    }
    frame.rax as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_dirent64_records_include_nul_and_align_to_eight_bytes() {
        assert_eq!(linux_dirent64_length(0), Some(24));
        assert_eq!(linux_dirent64_length(1), Some(24));
        assert_eq!(linux_dirent64_length(4), Some(24));
        assert_eq!(linux_dirent64_length(5), Some(32));
        assert_eq!(linux_dirent64_length(255), Some(280));
    }

    #[test]
    fn source_steps_are_bounded_and_always_advance() {
        let header = Header { inode: 5, span: 12, name_len: 4, file_type: 1 };
        assert_eq!(header.next(12, 24), Some(24));
        assert_eq!(header.next(12, 23), None);
        assert_eq!(header.next(u64::MAX - 3, u64::MAX), None);
        for span in [0, 8, 13] {
            assert_eq!(Header { span, ..header }.next(0, 1024), None);
        }
    }

    #[test]
    fn ext4_file_types_match_linux_dt_values() {
        assert_eq!(linux_dtype(1, true), DT_REG);
        assert_eq!(linux_dtype(2, true), DT_DIR);
        assert_eq!(linux_dtype(3, true), DT_CHR);
        assert_eq!(linux_dtype(4, true), DT_BLK);
        assert_eq!(linux_dtype(5, true), DT_FIFO);
        assert_eq!(linux_dtype(6, true), DT_SOCK);
        assert_eq!(linux_dtype(7, true), DT_LNK);
        assert_eq!(linux_dtype(8, true), DT_UNKNOWN);
        assert_eq!(linux_dtype(2, false), DT_UNKNOWN);
    }
}
