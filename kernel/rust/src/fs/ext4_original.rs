//! On-disk reads for unbacked ("original") ext4 snapshot directories.
//!
//! * `ext4_original_directory_block(RDI=namespace, RSI=directory row,
//!   EDX=logical block, RCX=private 4 KiB page, R8=block-relative cookie)
//!   -> EAX=0 valid, 1 bad geometry/I/O/records, 2 invalid cookie` re-reads
//!   the inode, checks it is still the same-sized directory, copies the block
//!   (holes are never exposed as bytes) and validates its records.
//! * `ext4_original_canonical_entry(RDI=namespace, RSI=child row,
//!   RDX=aligned bounce page) -> RAX=record|0` reads only the parent block
//!   that holds the child's canonical record.
//! * `ext4_original_directory_validate(RDI=namespace, RSI=directory row,
//!   RDX=absolute cookie) -> EAX=0|1|2` validates every block, so corruption
//!   anywhere outranks an invalid cookie, as for the RAM validator.
//! * `ext4_original_directory_lookup(RDI=namespace, RSI=directory row,
//!   RDX=name, ECX=length) -> RAX=inode|0|negative` streams the on-disk
//!   directory through the shared scratch page.
//! * `ext4_original_symlink_target(RDI=namespace, RSI=symlink row,
//!   RDX=private 4 KiB page) -> EAX=0 valid, 4 I/O failure, 6 malformed`
//!   copies an inline or block target, requires it to be NUL-free and zeroes
//!   the rest of the page.

const KIND_DIRECTORY: u32 = 2;
const PAGE_MASK: u64 = 4095;
const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const INODE_MODE: u64 = 0x00;
const INODE_SIZE_LO: u64 = 0x04;
const INODE_SIZE_HI: u64 = 0x6C;
const INODE_BLOCKS_LO: u64 = 0x1C;
const INODE_BLOCKS_HI: u64 = 0x74;
const INODE_BLOCK: u64 = 0x28;
const S_IFLNK: u16 = 0xA000;
const KIND_SYMLINK: u32 = 7;
const INLINE_SYMLINK_MAX: u32 = 60;
const EIO: i64 = -5;
pub const SYMLINK_VALID: u32 = 0;
pub const SYMLINK_IO: u32 = 4;
pub const SYMLINK_MALFORMED: u32 = 6;

pub const BLOCK_VALID: u32 = 0;
pub const BLOCK_BAD: u32 = 1;
pub const BLOCK_BAD_COOKIE: u32 = 2;

mod node {
    pub const INODE: u64 = 0;
    pub const SIZE: u64 = 20;
    pub const PARENT: u64 = 40;
    pub const ENTRY_COOKIE: u64 = 48;
    pub const KIND: u64 = 56;
}
mod namespace {
    pub const BLOCK_SIZE: u64 = 16;
    pub const INODE_COUNT: u64 = 20;
    pub const HAS_FILETYPE: u64 = 24;
    pub const READ_INODE: u64 = 32;
    pub const COPY_BLOCK: u64 = 40;
}

/// The namespace's inode reader, block copier and record validator.
pub trait Platform {
    /// `read_inode(EDI=inode) -> RAX=inode record|0`.
    fn read_inode(&mut self, callback: u64, inode: u32) -> u64;
    /// `copy_block(RDI=inode record, ESI=logical block, RDX=page) -> EAX=0|error`.
    fn copy_block(&mut self, callback: u64, inode: u64, block: u32, page: u64) -> u32;
    /// `ext4_validate_directory` over one block.
    fn validate(&mut self, page: u64, block_size: u32, inode_count: u32, has_filetype: u32, cookie: u64) -> u32;
    /// The shared 4 KiB original-data scratch page.
    fn scratch(&mut self) -> u64;
    /// `ext4_directory_stream_lookup(RDI=inode record, RSI=name, EDX=length,
    /// RCX=EXT4_DIRECTORY_STREAM*) -> RAX=inode|0|negative`.
    fn stream_lookup(&mut self, inode: u64, name: u64, length: u32, stream: &DirectoryStream) -> i64;
}

/// `EXT4_DIRECTORY_STREAM`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectoryStream {
    pub block_size: u32,
    pub inode_count: u32,
    pub has_filetype: u32,
    pub reserved: u32,
    pub read_block: u64,
    pub scratch: u64,
}
const _: () = assert!(core::mem::size_of::<DirectoryStream>() == 32);

// SAFETY (all helpers): callers pass addresses inside live records.
unsafe fn r16(address: u64) -> u16 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}
unsafe fn r8(address: u64) -> u8 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}

/// Re-read the row's inode through the namespace and require it to still
/// have `kind`'s type bits (when given) and exactly the row's size.
unsafe fn reread_inode(namespace: u64, row: u64, mode: Option<u16>, platform: &mut impl Platform) -> Option<u64> {
    // SAFETY: live namespace and row; the record comes from the reader.
    unsafe {
        let read_inode = r64(namespace + namespace::READ_INODE);
        (read_inode != 0).then_some(())?;
        let inode = r32(row + node::INODE);
        (inode != 0 && inode <= r32(namespace + namespace::INODE_COUNT)).then_some(())?;
        let record = platform.read_inode(read_inode, inode);
        (record != 0).then_some(())?;
        if let Some(mode) = mode {
            (r16(record + INODE_MODE) & S_IFMT == mode).then_some(())?;
        }
        let size = r32(row + node::SIZE);
        (r32(record + INODE_SIZE_HI) == 0 && r32(record + INODE_SIZE_LO) == size).then_some(record)
    }
}

/// A power-of-two block size between 1 and 4 KiB.
fn block_size(namespace: u64) -> Option<u32> {
    // SAFETY: live namespace.
    let size = unsafe { r32(namespace + namespace::BLOCK_SIZE) };
    ((1024..=4096).contains(&size) && size.is_power_of_two()).then_some(size)
}

/// See the module documentation.
///
/// # Safety
/// `namespace` and `row` are live; the namespace's callbacks honor their
/// contracts; a nonzero, page-aligned `page` is a writable 4 KiB page.
pub unsafe fn directory_block(
    namespace: u64, row: u64, block: u32, page: u64, cookie: u64, platform: &mut impl Platform,
) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { block_checked(namespace, row, block, page, cookie, platform) }.unwrap_or(BLOCK_BAD)
}

unsafe fn block_checked(
    namespace: u64, row: u64, block: u32, page: u64, cookie: u64, platform: &mut impl Platform,
) -> Option<u32> {
    (page != 0 && page & PAGE_MASK == 0).then_some(())?;
    // SAFETY: live namespace and row; the inode record comes from the
    // namespace's reader.
    unsafe {
        (r32(row + node::KIND) == KIND_DIRECTORY).then_some(())?;
        let size_unit = block_size(namespace)?;
        let size = r32(row + node::SIZE);
        (size != 0 && size & (size_unit - 1) == 0).then_some(())?;
        (u64::from(block) * u64::from(size_unit) < u64::from(size)).then_some(())?;
        let read_inode = r64(namespace + namespace::READ_INODE);
        let copy_block = r64(namespace + namespace::COPY_BLOCK);
        (read_inode != 0 && copy_block != 0).then_some(())?;
        let inode_count = r32(namespace + namespace::INODE_COUNT);
        let inode = r32(row + node::INODE);
        (inode != 0 && inode <= inode_count).then_some(())?;
        let record = platform.read_inode(read_inode, inode);
        (record != 0).then_some(())?;
        (r16(record + INODE_MODE) & S_IFMT == S_IFDIR).then_some(())?;
        (r32(record + INODE_SIZE_HI) == 0 && r32(record + INODE_SIZE_LO) == size).then_some(())?;
        (platform.copy_block(copy_block, record, block, page) == 0).then_some(())?;
        let has_filetype = r32(namespace + namespace::HAS_FILETYPE);
        Some(platform.validate(page, size_unit, inode_count, has_filetype, cookie))
    }
}

/// See the module documentation.
///
/// # Safety
/// As for [`directory_block`]; `row`'s nonzero parent is a live row.
pub unsafe fn canonical_entry(namespace: u64, row: u64, page: u64, platform: &mut impl Platform) -> u64 {
    // SAFETY: forwarded caller contract.
    unsafe { canonical_checked(namespace, row, page, platform) }.unwrap_or(0)
}

unsafe fn canonical_checked(namespace: u64, row: u64, page: u64, platform: &mut impl Platform) -> Option<u64> {
    // SAFETY: live rows; the record is read inside the validated page.
    unsafe {
        let parent = r64(row + node::PARENT);
        (parent != 0 && r32(parent + node::KIND) == KIND_DIRECTORY).then_some(())?;
        let offset = r64(row + node::ENTRY_COOKIE).checked_sub(1)?;
        (offset & 3 == 0 && offset < u64::from(r32(parent + node::SIZE))).then_some(())?;
        let size_unit = block_size(namespace)?;
        let within = offset as u32 & (size_unit - 1);
        let block = offset as u32 >> size_unit.trailing_zeros();
        let status = directory_block(namespace, parent, block, page, u64::from(within), platform);
        (status == BLOCK_VALID).then_some(())?;
        let record = page + u64::from(within);
        let inode = r32(row + node::INODE);
        (inode != 0 && r32(record) == inode).then_some(record)
    }
}

/// See the module documentation.
///
/// # Safety
/// As for [`directory_block`], with the shared scratch page.
pub unsafe fn directory_validate(namespace: u64, row: u64, cookie: u64, platform: &mut impl Platform) -> u32 {
    let Some(size_unit) = block_size(namespace) else {
        return BLOCK_BAD;
    };
    // SAFETY: live row.
    let size = u64::from(unsafe { r32(row + node::SIZE) });
    if size == 0 || size & u64::from(size_unit - 1) != 0 {
        return BLOCK_BAD;
    }
    // End of directory is a valid cookie.
    let mut result = if cookie == size { BLOCK_VALID } else { BLOCK_BAD_COOKIE };
    let scratch = platform.scratch();
    let mut block = 0u32;
    while u64::from(block) * u64::from(size_unit) < size {
        let start = u64::from(block) * u64::from(size_unit);
        let within = cookie.checked_sub(start).filter(|&offset| offset < u64::from(size_unit));
        // SAFETY: forwarded caller contract.
        let status =
            unsafe { directory_block(namespace, row, block, scratch, within.unwrap_or(0), platform) };
        if status == BLOCK_BAD {
            return BLOCK_BAD;
        }
        if within.is_some() {
            result = status;
        }
        block += 1;
    }
    result
}

/// See the module documentation.
///
/// # Safety
/// As for [`directory_block`]; `name` is readable for `length` bytes.
pub unsafe fn directory_lookup(namespace: u64, row: u64, name: u64, length: u32, platform: &mut impl Platform) -> i64 {
    // SAFETY: forwarded caller contract.
    unsafe {
        if r32(row + node::KIND) != KIND_DIRECTORY {
            return EIO;
        }
        let Some(record) = reread_inode(namespace, row, None, platform) else {
            return EIO;
        };
        let stream = DirectoryStream {
            block_size: r32(namespace + namespace::BLOCK_SIZE),
            inode_count: r32(namespace + namespace::INODE_COUNT),
            has_filetype: r32(namespace + namespace::HAS_FILETYPE),
            reserved: 0,
            read_block: r64(namespace + namespace::COPY_BLOCK),
            scratch: platform.scratch(),
        };
        platform.stream_lookup(record, name, length, &stream)
    }
}

/// See the module documentation.
///
/// # Safety
/// As for [`directory_block`].
pub unsafe fn symlink_target(namespace: u64, row: u64, page: u64, platform: &mut impl Platform) -> u32 {
    if page == 0 || page & PAGE_MASK != 0 {
        return SYMLINK_MALFORMED;
    }
    // SAFETY: forwarded caller contract; every copy stays inside the page.
    unsafe {
        if r32(row + node::KIND) != KIND_SYMLINK {
            return SYMLINK_MALFORMED;
        }
        let Some(size_unit) = block_size(namespace) else {
            return SYMLINK_MALFORMED;
        };
        let size = r32(row + node::SIZE);
        if size == 0 || size >= 4096 || r64(namespace + namespace::READ_INODE) == 0 {
            return SYMLINK_MALFORMED;
        }
        let inode = r32(row + node::INODE);
        if inode == 0 || inode > r32(namespace + namespace::INODE_COUNT) {
            return SYMLINK_MALFORMED;
        }
        let record = platform.read_inode(r64(namespace + namespace::READ_INODE), inode);
        if record == 0 {
            return SYMLINK_IO;
        }
        if r16(record + INODE_MODE) & S_IFMT != S_IFLNK
            || r32(record + INODE_SIZE_HI) != 0
            || r32(record + INODE_SIZE_LO) != size
        {
            return SYMLINK_MALFORMED;
        }
        let blocks = r32(record + INODE_BLOCKS_LO) | u32::from(r16(record + INODE_BLOCKS_HI));
        if blocks == 0 {
            // Fast symlink: the target lives in i_block.
            if size > INLINE_SYMLINK_MAX {
                return SYMLINK_MALFORMED;
            }
            core::ptr::copy_nonoverlapping((record + INODE_BLOCK) as *const u8, page as *mut u8, size as usize);
        } else {
            let copy_block = r64(namespace + namespace::COPY_BLOCK);
            if copy_block == 0 {
                return SYMLINK_MALFORMED;
            }
            let mut block = 0u32;
            while block * size_unit < size {
                let destination = page + u64::from(block * size_unit);
                if platform.copy_block(copy_block, record, block, destination) != 0 {
                    return SYMLINK_IO;
                }
                block += 1;
            }
        }
        if (0..u64::from(size)).any(|offset| r8(page + offset) == 0) {
            return SYMLINK_MALFORMED;
        }
        // Do not expose bytes beyond the target to later consumers.
        core::ptr::write_bytes((page + u64::from(size)) as *mut u8, 0, (4096 - size) as usize);
    }
    SYMLINK_VALID
}

#[cfg(not(test))]
pub(super) use kernel::{
    ext4_original_canonical_entry, ext4_original_directory_block,
    ext4_original_directory_validate, ext4_original_symlink_target,
};

#[cfg(not(test))]
mod kernel {
    use super::{
        canonical_entry, directory_block, directory_lookup, directory_validate, symlink_target, DirectoryStream,
        Platform,
    };


    // The BSP serializes original-directory and symlink reads through this
    // private page. Keeping the storage in Rust removes the namespace NASM BSS.
    #[cfg(target_os = "none")]
    #[repr(C, align(4096))]
    struct KernelScratch(core::cell::UnsafeCell<[u8; 4096]>);
    // SAFETY: ext4 original-data operations are serialized on the BSP.
    #[cfg(target_os = "none")]
    unsafe impl Sync for KernelScratch {}
    #[cfg(target_os = "none")]
    static KERNEL_SCRATCH: KernelScratch =
        KernelScratch(core::cell::UnsafeCell::new([0; 4096]));

    /// Host builds (the test harness) use a private page instead of the
    /// kernel's shared scratch, so the archive links without the NASM data.
    #[cfg(not(target_os = "none"))]
    #[repr(C, align(4096))]
    struct HostScratch(core::cell::UnsafeCell<[u8; 4096]>);
    // SAFETY: host tests are single-threaded per namespace.
    #[cfg(not(target_os = "none"))]
    unsafe impl Sync for HostScratch {}
    #[cfg(not(target_os = "none"))]
    static HOST_SCRATCH: HostScratch = HostScratch(core::cell::UnsafeCell::new([0; 4096]));

    type ReadInode = unsafe extern "sysv64" fn(u32) -> u64;
    type CopyBlock = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    struct Kernel;

    impl Platform for Kernel {
        fn read_inode(&mut self, callback: u64, inode: u32) -> u64 {
            // SAFETY: the namespace's nonzero inode reader.
            unsafe { core::mem::transmute::<usize, ReadInode>(callback as usize)(inode) }
        }
        fn copy_block(&mut self, callback: u64, inode: u64, block: u32, page: u64) -> u32 {
            // SAFETY: the namespace's nonzero block copier into a private page.
            unsafe { core::mem::transmute::<usize, CopyBlock>(callback as usize)(inode, block, page) }
        }
        fn validate(&mut self, page: u64, block_size: u32, inode_count: u32, has_filetype: u32, cookie: u64) -> u32 {
            // SAFETY: a readable page of `block_size` copied bytes.
            unsafe {
                super::super::ext4_directory::ext4_validate_directory(
                    page as *const u8,
                    u64::from(block_size),
                    block_size,
                    inode_count,
                    has_filetype,
                    cookie,
                )
            }
        }
        #[cfg(target_os = "none")]
        fn scratch(&mut self) -> u64 {
            let address: u64;
            // SAFETY: computes the address of the aligned Rust BSS page; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym KERNEL_SCRATCH,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }
        #[cfg(not(target_os = "none"))]
        fn scratch(&mut self) -> u64 {
            HOST_SCRATCH.0.get() as u64
        }
        fn stream_lookup(&mut self, inode: u64, name: u64, length: u32, stream: &DirectoryStream) -> i64 {
            // SAFETY: a re-validated directory inode and a complete stream.
            unsafe {
                super::super::ext4_directory::ext4_directory_stream_lookup(
                    inode as *const u8,
                    name as *const u8,
                    length,
                    (stream as *const DirectoryStream).cast(),
                )
            }
        }
    }

    /// See [`directory_block`].
    ///
    /// # Safety
    /// See [`directory_block`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_original_directory_block(
        namespace: u64, row: u64, block: u32, page: u64, cookie: u64,
    ) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { directory_block(namespace, row, block, page, cookie, &mut Kernel) }
    }

    /// See [`canonical_entry`].
    ///
    /// # Safety
    /// See [`canonical_entry`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_original_canonical_entry(namespace: u64, row: u64, page: u64) -> u64 {
        // SAFETY: forwarded caller contract.
        unsafe { canonical_entry(namespace, row, page, &mut Kernel) }
    }

    /// See [`directory_lookup`].
    ///
    /// # Safety
    /// See [`directory_lookup`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_original_directory_lookup(namespace: u64, row: u64, name: u64, length: u32) -> i64 {
        // SAFETY: forwarded caller contract.
        unsafe { directory_lookup(namespace, row, name, length, &mut Kernel) }
    }

    /// See [`symlink_target`].
    ///
    /// # Safety
    /// See [`symlink_target`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_original_symlink_target(namespace: u64, row: u64, page: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { symlink_target(namespace, row, page, &mut Kernel) }
    }

    /// See [`directory_validate`].
    ///
    /// # Safety
    /// See [`directory_validate`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_original_directory_validate(namespace: u64, row: u64, cookie: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { directory_validate(namespace, row, cookie, &mut Kernel) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const READ: u64 = 0x10;
    const COPY: u64 = 0x20;

    #[repr(C, align(4096))]
    struct Page([u8; 4096]);

    struct Fake {
        inode: [u8; 256],
        reads: Vec<u32>,
        copies: Vec<u32>,
        validations: Vec<(u32, u64)>,
        statuses: Vec<u32>,
        copy_fails: Option<u32>,
        scratch: Box<Page>,
        child_inode_at: Option<(u64, u32)>,
        streams: Vec<DirectoryStream>,
    }

    impl Fake {
        fn new(size: u32) -> Self {
            let mut inode = [0u8; 256];
            inode[0..2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
            inode[4..8].copy_from_slice(&size.to_le_bytes());
            Fake {
                inode,
                reads: Vec::new(),
                copies: Vec::new(),
                validations: Vec::new(),
                statuses: Vec::new(),
                copy_fails: None,
                scratch: Box::new(Page([0; 4096])),
                child_inode_at: None,
                streams: Vec::new(),
            }
        }
    }

    impl Platform for Fake {
        fn read_inode(&mut self, callback: u64, inode: u32) -> u64 {
            assert_eq!(callback, READ);
            self.reads.push(inode);
            self.inode.as_ptr() as u64
        }
        fn copy_block(&mut self, callback: u64, _: u64, block: u32, page: u64) -> u32 {
            assert_eq!(callback, COPY);
            self.copies.push(block);
            // SAFETY: the test page is 4 KiB.
            unsafe { core::ptr::write_bytes(page as *mut u8, b'x', 1024) };
            if let Some((offset, inode)) = self.child_inode_at {
                // SAFETY: the test page is 4 KiB.
                unsafe { core::ptr::write_unaligned((page + offset) as *mut u32, inode) };
            }
            u32::from(self.copy_fails == Some(block))
        }
        fn validate(&mut self, _: u64, block_size: u32, _: u32, _: u32, cookie: u64) -> u32 {
            assert_eq!(block_size, 1024);
            self.validations.push((self.copies.len() as u32 - 1, cookie));
            if self.statuses.is_empty() { 0 } else { self.statuses.remove(0) }
        }
        fn scratch(&mut self) -> u64 {
            self.scratch.0.as_ptr() as u64
        }
        fn stream_lookup(&mut self, _: u64, _: u64, length: u32, stream: &DirectoryStream) -> i64 {
            self.streams.push(*stream);
            i64::from(length) + 100
        }
    }

    fn namespace() -> [u64; 6] {
        let mut ns = [0u64; 6];
        ns[2] = 1024 | (100u64 << 32); // block size, inode count
        ns[3] = 1; // has_filetype
        ns[4] = READ;
        ns[5] = COPY;
        ns
    }

    fn row(inode: u32, size: u32, parent: u64, cookie: u64, kind: u32) -> [u64; 8] {
        let mut r = [0u64; 8];
        r[0] = u64::from(inode);
        r[2] = u64::from(size) << 32;
        r[5] = parent;
        r[6] = cookie;
        r[7] = u64::from(kind);
        r
    }

    fn addr(slot: &[u64]) -> u64 {
        slot.as_ptr() as u64
    }

    #[test]
    fn block_reads_checks_inode_and_validates() {
        let ns = namespace();
        let dir = row(12, 3072, 0, 0, KIND_DIRECTORY);
        let page = Box::new(Page([0; 4096]));
        let p = page.0.as_ptr() as u64;
        let mut fake = Fake::new(3072);
        // SAFETY: live test records.
        unsafe {
            assert_eq!(directory_block(addr(&ns), addr(&dir), 2, p, 8, &mut fake), BLOCK_VALID);
            assert_eq!(fake.reads, [12]);
            assert_eq!(fake.validations, [(0, 8)]);
            assert_eq!(directory_block(addr(&ns), addr(&dir), 3, p, 0, &mut fake), BLOCK_BAD);
            assert_eq!(directory_block(addr(&ns), addr(&dir), 0, p + 8, 0, &mut fake), BLOCK_BAD);
            let file = row(12, 3072, 0, 0, 1);
            assert_eq!(directory_block(addr(&ns), addr(&file), 0, p, 0, &mut fake), BLOCK_BAD);
            let odd = row(12, 3000, 0, 0, KIND_DIRECTORY);
            assert_eq!(directory_block(addr(&ns), addr(&odd), 0, p, 0, &mut fake), BLOCK_BAD);
            let beyond = row(101, 3072, 0, 0, KIND_DIRECTORY);
            assert_eq!(directory_block(addr(&ns), addr(&beyond), 0, p, 0, &mut fake), BLOCK_BAD);
        }
        // The inode must still be a directory of the row's size.
        let mut fake = Fake::new(4096);
        // SAFETY: live test records.
        assert_eq!(unsafe { directory_block(addr(&ns), addr(&dir), 0, p, 0, &mut fake) }, BLOCK_BAD);
        let mut fake = Fake::new(3072);
        fake.inode[1] = 0x80; // regular file
        // SAFETY: live test records.
        assert_eq!(unsafe { directory_block(addr(&ns), addr(&dir), 0, p, 0, &mut fake) }, BLOCK_BAD);
        let mut fake = Fake::new(3072);
        fake.copy_fails = Some(0);
        // SAFETY: live test records.
        assert_eq!(unsafe { directory_block(addr(&ns), addr(&dir), 0, p, 0, &mut fake) }, BLOCK_BAD);
        assert!(fake.validations.is_empty());
    }

    #[test]
    fn canonical_entry_reads_only_the_owning_block() {
        let ns = namespace();
        let parent = row(2, 3072, 0, 0, KIND_DIRECTORY);
        // Cookie 1024 + 24 + 1: block 1, offset 24.
        let child = row(17, 0, addr(&parent), 1024 + 24 + 1, 1);
        let page = Box::new(Page([0; 4096]));
        let p = page.0.as_ptr() as u64;
        let mut fake = Fake::new(3072);
        fake.child_inode_at = Some((24, 17));
        // SAFETY: live test records.
        assert_eq!(unsafe { canonical_entry(addr(&ns), addr(&child), p, &mut fake) }, p + 24);
        assert_eq!(fake.copies, [1]);
        assert_eq!(fake.validations, [(0, 24)]);

        fake.child_inode_at = Some((24, 18));
        // SAFETY: live test records.
        assert_eq!(unsafe { canonical_entry(addr(&ns), addr(&child), p, &mut fake) }, 0);
        let past = row(17, 0, addr(&parent), 3072 + 1, 1);
        // SAFETY: live test records.
        assert_eq!(unsafe { canonical_entry(addr(&ns), addr(&past), p, &mut fake) }, 0);
        let misaligned = row(17, 0, addr(&parent), 3, 1);
        // SAFETY: live test records.
        assert_eq!(unsafe { canonical_entry(addr(&ns), addr(&misaligned), p, &mut fake) }, 0);
        let orphan = row(17, 0, 0, 25, 1);
        // SAFETY: live test records.
        assert_eq!(unsafe { canonical_entry(addr(&ns), addr(&orphan), p, &mut fake) }, 0);
    }

    #[test]
    fn validate_scans_every_block_and_reports_the_cookie_block() {
        let ns = namespace();
        let dir = row(12, 3072, 0, 0, KIND_DIRECTORY);
        let run = |cookie: u64, statuses: &[u32]| {
            let mut fake = Fake::new(3072);
            fake.statuses = statuses.to_vec();
            // SAFETY: live test records.
            let result = unsafe { directory_validate(addr(&ns), addr(&dir), cookie, &mut fake) };
            (result, fake.validations)
        };
        assert_eq!(run(1024 + 12, &[]), (BLOCK_VALID, std::vec![(0, 0), (1, 12), (2, 0)]));
        assert_eq!(run(1024 + 12, &[0, 2, 0]).0, BLOCK_BAD_COOKIE);
        assert_eq!(run(3072, &[]).0, BLOCK_VALID, "EOF is a valid cookie");
        assert_eq!(run(5000, &[]).0, BLOCK_BAD_COOKIE);
        // Corruption in a later block outranks the cookie verdict.
        assert_eq!(run(12, &[2, 0, 1]).0, BLOCK_BAD);
    }

    fn with_mode(mut fake: Fake, mode: u16) -> Fake {
        fake.inode[0..2].copy_from_slice(&mode.to_le_bytes());
        fake
    }

    #[test]
    fn lookup_streams_through_the_scratch_page() {
        let ns = namespace();
        let dir = row(12, 3072, 0, 0, KIND_DIRECTORY);
        let mut fake = Fake::new(3072);
        // SAFETY: live test records.
        assert_eq!(unsafe { directory_lookup(addr(&ns), addr(&dir), 0x5000, 3, &mut fake) }, 103);
        let stream = fake.streams[0];
        assert_eq!((stream.block_size, stream.inode_count, stream.has_filetype), (1024, 100, 1));
        assert_eq!(stream.read_block, COPY);
        assert_eq!(stream.scratch, fake.scratch.0.as_ptr() as u64);
        let file = row(12, 3072, 0, 0, 1);
        // SAFETY: live test records.
        assert_eq!(unsafe { directory_lookup(addr(&ns), addr(&file), 0x5000, 3, &mut fake) }, EIO);
    }

    #[test]
    fn symlink_targets_inline_and_in_blocks() {
        let ns = namespace();
        let page = Box::new(Page([0xEE; 4096]));
        let p = page.0.as_ptr() as u64;
        let link = row(30, 7, 0, 0, KIND_SYMLINK);
        let mut fake = with_mode(Fake::new(7), S_IFLNK | 0o777);
        fake.inode[0x28..0x2F].copy_from_slice(b"/bin/sh");
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&link), p, &mut fake) }, SYMLINK_VALID);
        assert_eq!(&page.0[..7], b"/bin/sh");
        assert!(page.0[7..].iter().all(|&b| b == 0));

        // Block symlink: one 1 KiB block copied, then validated.
        let long = row(30, 1500, 0, 0, KIND_SYMLINK);
        let mut fake = with_mode(Fake::new(1500), S_IFLNK | 0o777);
        fake.inode[0x1C] = 2;
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&long), p, &mut fake) }, SYMLINK_VALID);
        assert_eq!(fake.copies, [0, 1]);
        fake.copy_fails = Some(1);
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&long), p, &mut fake) }, SYMLINK_IO);

        // Malformed: inline target over 60 bytes, NUL inside, wrong type.
        let big = row(30, 61, 0, 0, KIND_SYMLINK);
        let mut fake = with_mode(Fake::new(61), S_IFLNK | 0o777);
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&big), p, &mut fake) }, SYMLINK_MALFORMED);
        let mut fake = with_mode(Fake::new(7), S_IFLNK | 0o777);
        fake.inode[0x28..0x2F].copy_from_slice(b"/bi\0/sh");
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&link), p, &mut fake) }, SYMLINK_MALFORMED);
        let mut fake = Fake::new(7);
        // SAFETY: live test records.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&link), p, &mut fake) }, SYMLINK_MALFORMED);
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { symlink_target(addr(&ns), addr(&link), p + 1, &mut fake) }, SYMLINK_MALFORMED);
    }
}
