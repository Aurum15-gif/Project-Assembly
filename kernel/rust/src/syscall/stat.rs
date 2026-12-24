//! Linux x86-64 stat, lstat, fstat, newfstatat and statx.

use super::{
    ext4_path::{metadata_target, AT_FDCWD},
    devices, event_files, ext4_rows, fd_table, nr, own_files, system_files,
    plan_query::{kernel_user_range_readable, kernel_user_range_writable},
    IrqFrame,
};
use crate::namespaces::{shown, Kind};
use core::mem::{offset_of, size_of};

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_NO_AUTOMOUNT: u32 = 0x800;
const AT_EMPTY_PATH: u32 = 0x1000;
const AT_STATX_SYNC_TYPE: u32 = 0x6000;
const STATX_RESERVED: u32 = 0x8000_0000;
const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_MOUNT: u32 = 0x1000;

// Every byte, including ABI padding, is an initialized integer field. The
// statx timestamp's upper nanosecond word is reserved and stays zero.
#[repr(C)]
#[derive(Default)]
struct Stat {
    dev: u64,
    inode: u64,
    nlink: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    pad: u32,
    rdev: u64,
    size: u64,
    block_size: u64,
    blocks: u64,
    atime: [u64; 2],
    mtime: [u64; 2],
    ctime: [u64; 2],
    reserved: [u64; 3],
}

#[repr(C)]
#[derive(Default)]
struct Statx {
    mask: u32,
    block_size: u32,
    attributes: u64,
    nlink: u32,
    uid: u32,
    gid: u32,
    mode: u16,
    pad: u16,
    inode: u64,
    size: u64,
    blocks: u64,
    attributes_mask: u64,
    atime: [u64; 2],
    btime: [u64; 2],
    ctime: [u64; 2],
    mtime: [u64; 2],
    rdev_major: u32,
    rdev_minor: u32,
    dev_major: u32,
    dev_minor: u32,
    mount: u64,
    remaining: [u32; 26],
}

const _: () = {
    assert!(size_of::<Stat>() == 144);
    assert!(offset_of!(Stat, rdev) == 40);
    assert!(offset_of!(Stat, atime) == 72);
    assert!(size_of::<Statx>() == 256);
    assert!(offset_of!(Statx, mode) == 28);
    assert!(offset_of!(Statx, atime) == 64);
    assert!(offset_of!(Statx, rdev_major) == 128);
    assert!(offset_of!(Statx, mount) == 144);
};

impl Stat {
    fn from_inode(row: u64) -> Result<Self, i64> {
        // SAFETY: the serialized path or descriptor lookup pins this row.
        // The metadata reader also checks the slot before dereferencing it.
        let info = unsafe { ext4_rows::metadata(row) }.ok_or(EIO)?;
        let [atime, mtime, ctime] = info.times;
        Ok(Self {
            inode: u64::from(info.inode),
            nlink: u64::from(info.nlink),
            mode: info.mode,
            uid: info.uid,
            gid: info.gid,
            size: info.size,
            block_size: u64::from(info.block_size),
            blocks: info.blocks,
            atime,
            mtime,
            ctime,
            ..Self::default()
        })
    }

    fn device(node: &devices::Node) -> Self {
        let devices::Attributes { uid, gid, .. } = node.attributes();
        Self {
            inode: u64::from(node.inode()), mode: node.mode(), uid, gid, rdev: node.number(), block_size: 4096, nlink: 1,
            ..Self::default()
        }
    }

    fn system_file(row: usize) -> Self {
        let (uid, gid) = system_files::owner(row);
        Self {
            // Programs see by the other device number that something is mounted.
            dev: system_files::file_system(row), uid, gid, inode: u64::from(system_files::inode(row)), mode: system_files::mode(row),
            size: system_files::size(row), block_size: 4096, nlink: system_files::links(row), ..Self::default()
        }
    }

    fn special(state: u32) -> Self {
        if let Some((row, _)) = event_files::system_file(state) {
            return Self::system_file(row);
        }
        if let Some(node) = devices::of_descriptor(state) {
            return Self::device(node);
        }
        // Sockets and pipes can have the same number, but not on the same device.
        const SOCKETS: u64 = 3;
        const PIPES: u64 = 4;
        let number = u64::from(fd_table::object_number(state));
        let (mode, dev, inode) = if state & fd_table::FD_SOCKET != 0 {
            (0o140777, SOCKETS, number)
        } else if state & fd_table::FD_EVENTFD != 0 {
            (0o600, 0, 0)
        } else {
            (0o010600, PIPES, number)
        };
        Self { mode, dev, inode, block_size: 4096, nlink: 1, ..Self::default() }
    }

    /// With the numbers that the program has for the user and group.
    fn shown(self) -> Self {
        Self { uid: shown(Kind::User, self.uid), gid: shown(Kind::Group, self.gid), ..self }
    }

    fn extended(self) -> Statx {
        Statx {
            mask: STATX_BASIC_STATS | STATX_MOUNT,
            block_size: self.block_size as u32,
            nlink: self.nlink as u32,
            uid: self.uid,
            gid: self.gid,
            mode: self.mode as u16,
            inode: self.inode,
            size: self.size,
            blocks: self.blocks,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            rdev_major: (self.rdev >> 8) as u32,
            rdev_minor: self.rdev as u32 & 0xff,
            dev_minor: self.dev as u32,
            // Each mounted file system has another device number.
            mount: self.dev + 1,
            ..Statx::default()
        }
    }
}

enum Target {
    Path { dirfd: i32, path: u64, follow: bool },
    Descriptor(i32),
    Cwd,
}

fn at_target(dirfd: i32, path: u64, flags: u32, mask: u32, extended: bool) -> Result<Target, i64> {
    let mut valid = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;
    if extended {
        if flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE || mask & STATX_RESERVED != 0 {
            return Err(EINVAL);
        }
        valid |= AT_STATX_SYNC_TYPE;
    }
    if flags & !valid != 0 {
        return Err(EINVAL);
    }

    // Only newfstatat accepts a null pointer in place of the empty string.
    if extended || path != 0 || flags & AT_EMPTY_PATH == 0 {
        if path == 0 || kernel_user_range_readable(path, 1) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: that single byte is readable under the stable process root.
        if unsafe { (path as *const u8).read_volatile() } != 0 {
            return Ok(Target::Path { dirfd, path, follow: flags & AT_SYMLINK_NOFOLLOW == 0 });
        }
    }
    if flags & AT_EMPTY_PATH == 0 {
        return Err(ENOENT);
    }
    Ok(if dirfd == AT_FDCWD { Target::Cwd } else { Target::Descriptor(dirfd) })
}

fn check_output(output: u64, extended: bool) -> Result<(), i64> {
    let size = if extended { size_of::<Statx>() } else { size_of::<Stat>() };
    if output == 0 || kernel_user_range_writable(output, size as u64) == 0 {
        return Err(EFAULT);
    }
    Ok(())
}

fn query(frame: &IrqFrame) -> Result<(), i64> {
    let extended = frame.rax == nr::STATX;
    let (target, output) = match frame.rax {
        nr::STAT | nr::LSTAT => (
            Target::Path { dirfd: AT_FDCWD, path: frame.rdi, follow: frame.rax == nr::STAT },
            frame.rsi,
        ),
        nr::FSTAT => (Target::Descriptor(frame.rdi as i32), frame.rsi),
        nr::NEWFSTATAT => (
            at_target(frame.rdi as i32, frame.rsi, frame.r10 as u32, 0, false)?,
            frame.rdx,
        ),
        nr::STATX => (
            at_target(frame.rdi as i32, frame.rsi, frame.rdx as u32, frame.r10 as u32, true)?,
            frame.r8,
        ),
        _ => return Err(EINVAL),
    };

    let of_target = |target| {
        check_output(output, extended)?;
        Ok::<Stat, i64>(match target {
            own_files::Target::Device(node) => Stat::device(node),
            own_files::Target::System(row) => Stat::system_file(row),
            own_files::Target::Disk(row) => Stat::from_inode(row)?,
            own_files::Target::Unnamed(state) => Stat::special(state),
        })
    };
    let record = match target {
        Target::Path { dirfd, path, follow } => {
            if path == 0 {
                return Err(EFAULT);
            }
            if let Some(found) = own_files::lookup(dirfd, path).filter(|_| follow) {
                of_target(found?)?
            } else if let Some(node) = devices::lookup(dirfd, path) {
                check_output(output, extended)?;
                Stat::device(node)
            } else if let Some(found) = system_files::lookup(dirfd, path, follow) {
                let row = found?;
                check_output(output, extended)?;
                Stat::system_file(row)
            } else {
                // SAFETY: resolve the entire user pathname before any output.
                // The snapshot adapter restores the process root before returning.
                match unsafe { metadata_target(dirfd, path, false, follow) } {
                    Err(ENOENT) if follow => {
                        of_target(own_files::behind_link(dirfd, path).unwrap_or(Err(ENOENT))?)?
                    }
                    found => of_target(own_files::Target::Disk(found?.ok_or(EIO)?))?,
                }
            }
        }
        Target::Descriptor(fd) => {
            // Check the descriptor number before the buffer and the underlying
            // description after it, matching the original error ordering.
            let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
            if state == 0 {
                return Err(EBADF);
            }
            check_output(output, extended)?;
            // SAFETY: syscall entry keeps the selected open description live.
            match unsafe { metadata_target(fd, 0, false, false) }? {
                Some(row) => Stat::from_inode(row)?,
                None => Stat::special(state),
            }
        }
        Target::Cwd => of_target(super::places::current().target()?)?,
    }.shown();
    // SAFETY: each branch validated this exact layout on the process root.
    // The entire record is initialized and user alignment is unrestricted.
    unsafe {
        if extended {
            (output as *mut Statx).write_unaligned(record.extended());
        } else {
            (output as *mut Stat).write_unaligned(record);
        }
    }
    Ok(())
}

pub(super) fn read_from_frame(frame: &IrqFrame) -> i64 {
    match query(frame) {
        Ok(()) => 0,
        Err(error) => error,
    }
}
