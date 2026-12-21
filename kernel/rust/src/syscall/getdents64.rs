//! Linux getdents64(2) over validated ext4 directory streams.

#[cfg(not(test))]
use super::{
    ext4_directory, ext4_stream, ext4_times, fd_table, plan_query::kernel_user_range_writable,
    IrqFrame,
};

#[cfg(not(test))]
const ERRNO_EBADF: i64 = -9;
#[cfg(not(test))]
const ERRNO_EFAULT: i64 = -14;
#[cfg(not(test))]
const ERRNO_EIO: i64 = -5;
#[cfg(not(test))]
const ERRNO_EINVAL: i64 = -22;
#[cfg(not(test))]
const ERRNO_ENOTDIR: i64 = -20;

#[cfg(not(test))]
const FD_TYPE_MASK: u32 = 0x7f;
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

/// Return the pinned directory descriptor row after Linux type validation.
#[cfg(not(test))]
fn directory_descriptor_row(fd: u64) -> Result<*mut u8, i64> {
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    // The directory bit overlaps descriptor slot bits on other resource types.
    if kind & fd_table::FD_EXT4_READ != 0
        || kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        || kind & fd_table::FD_EXT4_DIR == 0
    {
        return Err(ERRNO_ENOTDIR);
    }
    let index = (kind & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize;
    let Some(row) = fd_table::ext4_descriptor_row(index) else {
        return Err(ERRNO_EBADF);
    };
    // SAFETY: ext4_descriptor_row bounds the complete descriptor row.
    let in_use = unsafe {
        core::ptr::read_unaligned(row.add(fd_table::EXT4_FD_IN_USE_OFFSET).cast::<u32>())
    };
    if in_use != 1 {
        return Err(ERRNO_EBADF);
    }
    Ok(row)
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

#[cfg(not(test))]
pub fn kernel_user_getdents64(frame: &IrqFrame) -> i64 {
    let row = match directory_descriptor_row(u64::from(frame.rdi as u32)) {
        Ok(row) => row,
        Err(error) => return error,
    };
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
    if unsafe { ext4_stream::ext4_user_validate_directory(position, node) } != 0 {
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
    // SAFETY: the same bounded description is still pinned at commit time.
    unsafe { row.add(DIR_POSITION_OFFSET).cast::<u64>().write_unaligned(position) };
    if written != 0 {
        ext4_times::ext4_snapshot_touch_atime(node as *mut u8);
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
