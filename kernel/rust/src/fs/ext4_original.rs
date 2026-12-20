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

const KIND_DIRECTORY: u32 = 2;
const PAGE_MASK: u64 = 4095;
const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const INODE_MODE: u64 = 0x00;
const INODE_SIZE_LO: u64 = 0x04;
const INODE_SIZE_HI: u64 = 0x6C;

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
    /// The shared 4 KiB `ext4_range_scratch` page.
    fn scratch(&mut self) -> u64;
}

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

#[cfg(not(test))]
mod kernel {
    use super::{canonical_entry, directory_block, directory_validate, Platform};

    #[cfg(target_os = "none")]
    extern "C" {
        static ext4_range_scratch: u8;
    }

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
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym ext4_range_scratch,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }
        #[cfg(not(target_os = "none"))]
        fn scratch(&mut self) -> u64 {
            HOST_SCRATCH.0.get() as u64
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
}
