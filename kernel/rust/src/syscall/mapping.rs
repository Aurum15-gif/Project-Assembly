//! Linux `mmap`, `munmap`, `mprotect`, `mremap` and `MADV_DONTNEED` for the
//! running process.
//!
//! Private file mappings read file bytes into process-owned frames when a page is
//! used. Shared ext4 mappings instead alias the pinned file data frames directly.

use crate::mm::user_memory::{Access, AddressSpace, Error, Memory, PAGE, USER_END};
use super::IrqFrame;

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const PROT_SEM: u64 = 8;

const MAP_TYPE: u64 = 0x0f;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_32BIT: u64 = 0x40;
const MAP_HUGETLB: u64 = 0x4_0000;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

const EPERM: i64 = -1;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EOVERFLOW: i64 = -75;

const PAGE_MASK: u64 = PAGE - 1;
/// Linux's `vm.mmap_min_addr`: null pointers must keep faulting.
const LOWEST: u64 = 0x1_0000;
/// The end of the addresses `MAP_32BIT` allows.
const LOW_END: u64 = 0x8000_0000;

#[allow(non_upper_case_globals)]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_mmap_base: u64 = 0;
#[allow(non_upper_case_globals)]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_mmap_limit: u64 = 0;

/// An open regular file: its size and how it was opened.
#[derive(Clone, Copy)]
pub(super) struct File {
    pub node: u64,
    pub node_index: u16,
    pub size: u64,
    pub readable: bool,
    pub writable: bool,
    /// It exists only in memory.
    pub in_memory: bool,
    /// A shared mapping reads the pages from the disk when they are used.
    pub is_read_later: bool,
}

/// As many as fit into the page with a process's `Records`.
const FILE_MAPPING_LIMIT: usize = 288;
/// How the numbers in a record are divided, from the lowest bit on: the first page, the
/// page after the last one, the page in the file, the file, and whether it had ended.
const FILE_MAPPING_START_BITS: u32 = 35;
const FILE_MAPPING_END_BITS: u32 = 36;
const FILE_MAPPING_OFFSET_BITS: u32 = 27;
const FILE_MAPPING_FILE_BITS: u32 = 13;
const FILE_MAPPING_META_SHIFT: u32 = FILE_MAPPING_START_BITS + FILE_MAPPING_END_BITS;
const FILE_MAPPING_META_BITS: u32 = FILE_MAPPING_OFFSET_BITS + FILE_MAPPING_FILE_BITS + 1;
const FILE_MAPPING_BYTES: usize = 14;
const _: () = assert!(FILE_MAPPING_META_SHIFT + FILE_MAPPING_META_BITS == FILE_MAPPING_BYTES as u32 * 8);
const _: () = assert!(USER_END / PAGE <= 1 << FILE_MAPPING_START_BITS);
const FILE_MAPPING_OFFSET_MASK: u64 = (1 << FILE_MAPPING_OFFSET_BITS) - 1;
const FILE_MAPPING_FILE_MASK: u64 = (1 << FILE_MAPPING_FILE_BITS) - 1;
const _: () = assert!(crate::fs::ext4_rows::LONGEST_FILE <= PAGE << FILE_MAPPING_OFFSET_BITS);
const FILE_MAPPING_BEYOND_EOF: u64 = 1 << (FILE_MAPPING_META_BITS - 1);
/// Added to the number of a file whose mapping is shared.
const SHARED_FILE: u16 = 1 << (FILE_MAPPING_FILE_BITS - 1);
const _: () = assert!(crate::mm::user_memory::MOST_FILES <= SHARED_FILE as usize);

/// The inode row itself carries the current file size and stays
/// pinned for the lifetime of the mapping, so it need not be duplicated here.
#[derive(Clone, Copy)]
struct FileMapping([u8; FILE_MAPPING_BYTES]);

impl FileMapping {
    const EMPTY: Self = Self([0; FILE_MAPPING_BYTES]);

    fn bits(self, shift: u32, count: u32) -> u64 {
        let mut bytes = [0; 16];
        bytes[..FILE_MAPPING_BYTES].copy_from_slice(&self.0);
        (u128::from_le_bytes(bytes) >> shift) as u64 & ((1 << count) - 1)
    }

    /// `end` is not zero, and so a record in use never looks like an empty one.
    fn from_parts(start: u64, end: u64, meta: u64) -> Self {
        let value = u128::from(start / PAGE)
            | u128::from(end / PAGE) << FILE_MAPPING_START_BITS
            | u128::from(meta) << FILE_MAPPING_META_SHIFT;
        let mut record = Self::EMPTY;
        record.0.copy_from_slice(&value.to_le_bytes()[..FILE_MAPPING_BYTES]);
        record
    }

    fn start(self) -> u64 {
        self.bits(0, FILE_MAPPING_START_BITS) * PAGE
    }

    fn end(self) -> u64 {
        self.bits(FILE_MAPPING_START_BITS, FILE_MAPPING_END_BITS) * PAGE
    }

    fn with_range(self, start: u64, end: u64) -> Option<Self> {
        if start >= end || (start | end) & PAGE_MASK != 0 || end > USER_END {
            return None;
        }
        Some(Self::from_parts(start, end, self.meta()))
    }

    fn meta(self) -> u64 {
        self.bits(FILE_MAPPING_META_SHIFT, FILE_MAPPING_META_BITS)
    }

    fn new(start: u64, end: u64, node_index: u16, offset: u64) -> Option<Self> {
        if u64::from(node_index) > FILE_MAPPING_FILE_MASK || offset & PAGE_MASK != 0 {
            return None;
        }
        // The ext4 row ABI rejects files larger than 32 bits. Once a mapping
        // offset exceeds that range it is necessarily beyond EOF, so retain a
        // zero-fill marker rather than an unrepresentable page offset.
        let beyond_eof = offset / PAGE > FILE_MAPPING_OFFSET_MASK;
        let offset_pages = if beyond_eof { 0 } else { offset / PAGE };
        let meta = offset_pages
            | u64::from(node_index) << FILE_MAPPING_OFFSET_BITS
            | if beyond_eof { FILE_MAPPING_BEYOND_EOF } else { 0 };
        // A file in memory can be that long, and has no zeros to go on with.
        if beyond_eof && node_index & SHARED_FILE != 0 {
            return None;
        }
        Self::EMPTY.with_range(start, end).map(|_| Self::from_parts(start, end, meta))
    }

    fn node_index(self) -> u16 {
        self.key() & !SHARED_FILE
    }

    fn is_shared(self) -> bool {
        self.key() & SHARED_FILE != 0
    }

    /// The number of the file, and whether the mapping is shared.
    fn key(self) -> u16 {
        (self.meta() >> FILE_MAPPING_OFFSET_BITS & FILE_MAPPING_FILE_MASK) as u16
    }

    fn offset(self) -> u64 {
        (self.meta() & FILE_MAPPING_OFFSET_MASK) * PAGE
    }

    fn beyond_eof(self) -> bool {
        self.meta() & FILE_MAPPING_BEYOND_EOF != 0
    }

    fn shifted(self, start: u64, end: u64, delta: u64) -> Option<Self> {
        if self.beyond_eof() {
            return self.with_range(start, end);
        }
        let offset = self.offset().checked_add(delta)?;
        Self::new(start, end, self.key(), offset)
    }

    fn merge_adjacent(left: Self, right: Self) -> Option<Self> {
        let left_start = left.start();
        let left_end = left.end();
        let right_start = right.start();
        let right_end = right.end();
        if left_end != right_start || left.key() != right.key() {
            return None;
        }
        let contiguous = match (left.beyond_eof(), right.beyond_eof()) {
            (true, true) => true,
            (false, false) => {
                left.offset().checked_add(left_end.checked_sub(left_start)?) == Some(right.offset())
            }
            _ => false,
        };
        if !contiguous {
            return None;
        }
        if left.beyond_eof() {
            left.with_range(left_start, right_end)
        } else {
            Self::new(left_start, right_end, left.key(), left.offset())
        }
    }
}

/// Which file each private file mapping came from, and each shared one of a file in
/// memory or that is read page by page. The table is best effort: a
/// mapping that finds no room works, but it cannot grow, and `MADV_DONTNEED`
/// keeps its contents.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct FileMappings {
    entries: [FileMapping; FILE_MAPPING_LIMIT],
    /// Only the entries before this one were ever used.
    used: u16,
    /// A shared mapping went away, perhaps the last one of its file.
    lost_shared: bool,
}

impl FileMappings {
    const EMPTY: Self = Self { entries: [FileMapping::EMPTY; FILE_MAPPING_LIMIT], used: 0, lost_shared: false };

    fn used(&self) -> &[FileMapping] {
        self.entries.get(..usize::from(self.used)).unwrap_or(&self.entries)
    }

    /// Whether a mapping can be added, even if it splits another one.
    #[cfg(target_os = "none")]
    fn has_room(&self) -> bool {
        self.entries.iter().filter(|slot| slot.end() == 0).count() > 2
    }

    fn push(&mut self, mapping: FileMapping) {
        for (index, slot) in self.entries.iter_mut().enumerate() {
            if slot.end() == 0 {
                *slot = mapping;
                self.used = self.used.max(index as u16 + 1);
                return;
            }
        }
    }

    /// Forget the origin of the pages in a range.
    fn remove_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut index = 0;
        while index < usize::from(self.used) {
            let Some(slot) = self.entries.get_mut(index) else { return };
            index += 1;
            let mapping = *slot;
            let (from, to) = (mapping.start(), mapping.end());
            if to <= start || end <= from {
                continue;
            }
            self.lost_shared |= mapping.is_shared();
            *slot = mapping.with_range(from, start).unwrap_or(FileMapping::EMPTY);
            if let Some(right) = (to > end).then(|| mapping.shifted(end, to, end - from)).flatten() {
                self.push(right);
            }
        }
    }

    /// Note that a range now holds `mapping`, or nothing from a private file.
    fn replace(&mut self, start: u64, end: u64, mapping: Option<FileMapping>) {
        self.remove_range(start, end);
        if let Some(mapping) = mapping {
            self.insert(mapping);
        }
    }

    fn insert(&mut self, mut mapping: FileMapping) {
        loop {
            let mut merged = false;
            for slot in self.entries.iter_mut().take(self.used.into()) {
                let existing = *slot;
                if existing.end() == 0 {
                    continue;
                }
                if let Some(joined) = FileMapping::merge_adjacent(mapping, existing) {
                    mapping = joined;
                    *slot = FileMapping::EMPTY;
                    merged = true;
                    break;
                }
                if let Some(joined) = FileMapping::merge_adjacent(existing, mapping) {
                    mapping = joined;
                    *slot = FileMapping::EMPTY;
                    merged = true;
                    break;
                }
            }
            if !merged {
                break;
            }
        }
        self.push(mapping);
    }

    #[cfg(test)]
    fn exact(&self, start: u64, end: u64) -> Option<FileMapping> {
        self.entries.iter().copied()
            .find(|mapping| mapping.end() != 0 && mapping.start() == start && mapping.end() == end)
    }

    /// Where the first page of a shared file is or would be, for each of its mappings.
    fn starts<'a>(&'a self, is_meant: impl Fn(u16) -> bool + 'a) -> impl Iterator<Item = (u64, FileMapping)> + 'a {
        self.used().iter().filter(move |mapping| mapping.end() != 0 && mapping.is_shared() && is_meant(mapping.node_index()))
            .map(|&mapping| (mapping.start().wrapping_sub(mapping.offset()), mapping))
    }

    /// How often a shared file is mapped. As on Linux, both sides of a hole count.
    fn attachments(&self, file: u16) -> usize {
        self.starts(move |other| other == file).count()
    }

    /// The origin of a range that lies in one mapping.
    fn covering(&self, start: u64, end: u64) -> Option<FileMapping> {
        self.used().iter()
            .find(|mapping| mapping.start() <= start && end <= mapping.end())
            .and_then(|mapping| mapping.shifted(start, end, start - mapping.start()))
    }

    #[cfg(test)]
    fn at(&self, page: u64) -> Option<FileMapping> {
        self.entries.iter().copied()
            .find(|mapping| mapping.end() != 0 && mapping.start() <= page && page < mapping.end())
    }

    fn has_node(&self, node_index: u16) -> bool {
        self.used().iter().any(|mapping| {
            mapping.end() != 0 && mapping.node_index() == node_index
        })
    }
}

/// What the kernel notes about the memory of a process, in a page of its own.
/// Zeros are valid and stand for a program that nothing is known about.
#[repr(C)]
pub(crate) struct Records {
    files: FileMappings,
    /// One more than the index of the row of the program's file.
    program: u16,
    /// Where the arguments and the environment were on the stack at the start.
    pub arguments: (u64, u64),
    pub environment: (u64, u64),
    /// What the kernel has told the program at its start.
    pub vector: (u64, u64),
}

const _: () = assert!(core::mem::size_of::<Records>() <= PAGE as usize);

impl Records {
    /// The index of the row of the program's file.
    #[cfg(target_os = "none")]
    pub fn program(&self) -> Option<u16> {
        self.program.checked_sub(1)
    }

    /// Start over for the program in the file with this row.
    #[cfg(target_os = "none")]
    pub fn start_program(&mut self, file: u16) {
        *self = Self {
            files: FileMappings::EMPTY, program: file + 1, arguments: (0, 0), environment: (0, 0), vector: (0, 0),
        };
    }

    /// The program or its interpreter has this part of its file here.
    #[cfg(target_os = "none")]
    pub fn add(&mut self, start: u64, end: u64, file: u16, offset: u64) {
        self.files.replace(start, end, FileMapping::new(start, end, file, offset));
    }

    /// Add the files that the process needs.
    #[cfg(target_os = "none")]
    pub fn add_files(&self, found: &mut crate::mm::user_memory::FileSet) {
        let mappings = self.files.used().iter().filter(|mapping| mapping.end() != 0);
        for file in mappings.map(|mapping| mapping.node_index()).chain(self.program()) {
            found.add(file.into());
        }
    }

    /// The parts of a shared file that the process has mapped.
    #[cfg(target_os = "none")]
    pub fn shared_parts(&self, file: u16) -> impl Iterator<Item = (core::ops::Range<u64>, u64)> + '_ {
        self.files.starts(move |other| other == file).map(|(_, part)| (part.start()..part.end(), part.offset()))
    }

    #[cfg(target_os = "none")]
    pub fn attachments(&self, file: u16) -> usize {
        self.files.attachments(file)
    }

    /// Whether the process needs the file with this row.
    #[cfg(target_os = "none")]
    pub fn use_file(&self, file: u16) -> bool {
        self.program() == Some(file) || self.files.has_node(file)
    }

    /// The part from this page on, up to `end` at most, that comes from one file
    /// or from none. With its end, and with the file and the place in it.
    #[cfg(target_os = "none")]
    pub fn part(&self, page: u64, end: u64) -> (u64, Option<(u16, u64)>) {
        let mut end = end;
        for mapping in self.files.used() {
            if mapping.start() <= page && page < mapping.end() {
                let place = if mapping.beyond_eof() { 0 } else { mapping.offset() + (page - mapping.start()) };
                return (end.min(mapping.end()), Some((mapping.node_index(), place)));
            }
            if page < mapping.start() {
                end = end.min(mapping.start());
            }
        }
        (end, None)
    }
}

const fn access(protection: u64) -> Access {
    // The processor cannot make a page writable or executable but not readable.
    Access {
        read: protection & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0,
        write: protection & PROT_WRITE != 0,
        execute: protection & PROT_EXEC != 0,
    }
}

fn round_up(length: u64) -> Option<u64> {
    length.checked_add(PAGE_MASK).map(|end| end & !PAGE_MASK)
}

fn errno(error: Error) -> i64 {
    match error {
        Error::NoMemory | Error::NotMapped => ENOMEM,
        Error::Denied => EACCES,
        Error::Fill(error) => error,
    }
}

/// Choose the address of a mapping of `size` bytes.
fn place<M: Memory>(
    space: &AddressSpace<'_, M>, hint: u64, size: u64, flags: u64, arena: (u64, u64),
) -> Result<u64, i64> {
    if size > USER_END {
        return Err(ENOMEM);
    }
    let fits = |start: u64| start.checked_add(size).is_some_and(|end| end <= USER_END);
    if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
        if hint > USER_END - size {
            return Err(ENOMEM);
        }
        if hint & PAGE_MASK != 0 {
            return Err(EINVAL);
        }
        if hint < LOWEST {
            return Err(EPERM);
        }
        if flags & MAP_FIXED_NOREPLACE != 0 && !space.is_free(hint, hint + size) {
            return Err(EEXIST);
        }
        return Ok(hint);
    }
    let low = flags & MAP_32BIT != 0;
    let hint = hint & !PAGE_MASK;
    if !low && hint >= LOWEST && fits(hint) && space.is_free(hint, hint + size) {
        return Ok(hint);
    }
    let (start, end) = arena;
    let found = if low {
        space.find_free(size, LOWEST, LOW_END)
    } else {
        // Below the usual range only if that is full.
        space.find_free(size, start, end).or_else(|| space.find_free(size, LOWEST, end))
    };
    found.ok_or(ENOMEM)
}

#[cfg(test)]
fn mmap<M: Memory>(
    space: &mut AddressSpace<'_, M>, frame: &IrqFrame, arena: (u64, u64),
    file: Option<Result<File, i64>>,
    shared_backing: impl FnMut(u64, u64, u64) -> Result<u64, i64>,
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    mmap_tracked(space, &mut mappings, frame, arena, file, shared_backing)
}

/// `file` is the descriptor's file or the error of looking it up, and `None`
/// for an anonymous mapping.
fn mmap_tracked<M: Memory>(
    space: &mut AddressSpace<'_, M>, mappings: &mut FileMappings,
    frame: &IrqFrame, arena: (u64, u64), file: Option<Result<File, i64>>,
    mut shared_backing: impl FnMut(u64, u64, u64) -> Result<u64, i64>,
) -> i64 {
    let (hint, length, protection, flags, offset) =
        (frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r9);
    if offset & PAGE_MASK != 0 {
        return EINVAL;
    }
    let file = match file.transpose() {
        Ok(file) => file,
        Err(error) => return error,
    };
    if length == 0 {
        return EINVAL;
    }
    let Some(size) = round_up(length) else { return ENOMEM };
    if offset.checked_add(size).is_none() {
        return EOVERFLOW;
    }
    // Reserved huge pages do not exist, as on a Linux system without any.
    if flags & MAP_HUGETLB != 0 {
        return ENOMEM;
    }
    let start = match place(space, hint, size, flags, arena) {
        Ok(start) => start,
        Err(error) => return error,
    };
    let shared = match flags & MAP_TYPE {
        MAP_PRIVATE => false,
        MAP_SHARED => true,
        _ => return EINVAL,
    };
    if let Some(file) = file {
        if !file.readable || (shared && protection & PROT_WRITE != 0 && !file.writable) {
            return EACCES;
        }
        if shared && !file.in_memory {
            // The frames are mapped at once, so they have to exist.
            let Some(file_end) = round_up(file.size) else { return ENODEV };
            if offset >= file.size
                || offset.checked_add(size).map_or(true, |end| end > file_end)
            {
                return ENODEV;
            }
        }
    }
    let Some(end) = start.checked_add(size) else { return ENOMEM };
    if shared && file.is_none_or(|file| file.in_memory) {
        let place = match file {
            Some(file) => Some((file.node_index, offset / PAGE)),
            None => space.new_shared_area(size).map(|area| (area, 0)),
        };
        let Some(place) = place else { return ENOMEM };
        let no_write = file.is_some_and(|file| !file.writable);
        let result = space.map_shared(start, end, access(protection), place, no_write);
        let origin = result.ok().and_then(|()| FileMapping::new(start, end, place.0 | SHARED_FILE, place.1 * PAGE));
        // Without a mapping, the area is not needed.
        mappings.lost_shared |= file.is_none() && origin.is_none();
        mappings.replace(start, end, origin);
        return result.map_or_else(errno, |()| start as i64);
    }
    if let Some(file) = file.filter(|file| shared && file.is_read_later) {
        let result = space.map_to_follow(start, end, access(protection), (file.node_index, offset / PAGE));
        let origin = FileMapping::new(start, end, file.node_index | SHARED_FILE, offset).filter(|_| result.is_ok());
        mappings.replace(start, end, origin);
        return result.map_or_else(errno, |()| start as i64);
    }
    if let Some(file) = file {
        if shared {
            let physical = match shared_backing(file.node, offset, size) {
                Ok(physical) => physical,
                Err(error) => return error,
            };
            return match space.map_borrowed(
                start, end, physical, access(protection), !file.writable,
            ) {
                Ok(()) => {
                    mappings.remove_range(start, end);
                    start as i64
                }
                Err(error) => errno(error),
            };
        }
    }
    let from = file.map(|file| (file.node_index, offset / PAGE));
    let result = space.map_later(start, end, access(protection), from);
    // A failure may have unmapped a part of what was there.
    let origin = file.filter(|_| result.is_ok())
        .and_then(|file| FileMapping::new(start, end, file.node_index, offset));
    mappings.replace(start, end, origin);
    match result {
        Ok(()) => start as i64,
        Err(error) => errno(error),
    }
}

#[cfg(test)]
fn munmap<M: Memory>(
    space: &mut AddressSpace<'_, M>, address: u64, length: u64,
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    munmap_tracked(space, &mut mappings, address, length)
}

fn munmap_tracked<M: Memory>(
    space: &mut AddressSpace<'_, M>, mappings: &mut FileMappings,
    address: u64, length: u64,
) -> i64 {
    if address & PAGE_MASK != 0 || address > USER_END || length > USER_END - address {
        return EINVAL;
    }
    match round_up(length) {
        None | Some(0) => EINVAL,
        Some(size) => {
            let end = address + size;
            if let Err(error) = space.unmap(address, end) {
                return errno(error);
            }
            mappings.remove_range(address, end);
            0
        }
    }
}

fn mprotect<M: Memory>(
    space: &mut AddressSpace<'_, M>, address: u64, length: u64, protection: u64,
) -> i64 {
    if address & PAGE_MASK != 0 {
        return EINVAL;
    }
    if length == 0 {
        return 0;
    }
    let Some(end) = round_up(length).and_then(|size| address.checked_add(size)) else {
        return ENOMEM;
    };
    if protection & !(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_SEM) != 0 {
        return EINVAL;
    }
    if end > USER_END {
        return ENOMEM;
    }
    match space.protect(address, end, access(protection)) {
        Ok(()) => 0,
        Err(error) => errno(error),
    }
}

/// Map pages with the contents of a file from `from_offset` bytes into `backing`,
/// or zeros without one. `no_write` is only for shared mappings.
fn map_contents<M: Memory>(
    space: &mut AddressSpace<'_, M>, start: u64, end: u64, access: Access,
    backing: Option<FileMapping>, from_offset: u64, no_write: bool,
) -> Result<(), Error> {
    if let Some(shared) = backing.filter(|backing| backing.is_shared()) {
        let place = (shared.node_index(), (shared.offset() + from_offset) / PAGE);
        return space.map_shared(start, end, access, place, no_write);
    }
    let file = backing.map(|backing| {
        let first = if backing.beyond_eof() { u64::MAX } else { (backing.offset() + from_offset) / PAGE };
        (backing.node_index(), first)
    });
    space.map_later(start, end, access, file)
}

#[cfg(test)]
fn mremap<M: Memory>(
    space: &mut AddressSpace<'_, M>, frame: &IrqFrame, arena: (u64, u64),
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    mremap_tracked(space, &mut mappings, frame, arena)
}

/// Resize a mapping, and move it if it may move and cannot grow in place. New
/// pages have the rights of the last old one and continue what it holds: zeros
/// or its file. A shared mapping of a file on the disk moves and shrinks only.
fn mremap_tracked<M: Memory>(
    space: &mut AddressSpace<'_, M>, mappings: &mut FileMappings,
    frame: &IrqFrame, arena: (u64, u64),
) -> i64 {
    let (old, old_length, new_length, flags, target) =
        (frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8);
    let fixed = flags & MREMAP_FIXED != 0;
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED) != 0
        || (fixed && flags & MREMAP_MAYMOVE == 0)
        || old & PAGE_MASK != 0 || old_length == 0
    {
        return EINVAL;
    }
    let (Some(old_size), Some(new_size)) = (round_up(old_length), round_up(new_length)) else {
        return EINVAL;
    };
    if new_size == 0 || new_size > USER_END {
        return EINVAL;
    }
    if fixed {
        let overlaps = target < old.saturating_add(old_size) && old < target.saturating_add(new_size);
        if target & PAGE_MASK != 0 || target > USER_END - new_size || overlaps {
            return EINVAL;
        }
        if target < LOWEST {
            return EPERM;
        }
    }
    let Some(old_end) = old.checked_add(old_size).filter(|&end| end <= USER_END) else {
        return EFAULT;
    };
    if !space.is_mapped(old, old_end) {
        return EFAULT;
    }
    let backing = mappings.covering(old, old_end);
    let no_write = space.is_write_protected(old_end - PAGE);
    if new_size > old_size && backing.is_some_and(|file| file.is_shared() && !space.is_memory_file(file.node_index())) {
        return ENOMEM;
    }
    let kept = old_size.min(new_size);

    if !fixed && new_size <= old_size {
        if let Err(error) = space.unmap(old + new_size, old_end) {
            return errno(error);
        }
        mappings.remove_range(old + new_size, old_end);
        return old as i64;
    }

    let grown = if new_size > old_size {
        let access = if backing.is_some() {
            space.page_access(old_end - PAGE)
        } else {
            space.zero_page_access(old_end - PAGE)
        };
        let Some(access) = access else { return ENOMEM };
        Some(access)
    } else {
        None
    };

    if !fixed {
        let Some(access) = grown else { return old as i64 };
        let end = old.checked_add(new_size).filter(|&end| end <= USER_END);
        if let Some(end) = end.filter(|&end| space.is_free(old_end, end)) {
            if let Err(error) = map_contents(space, old_end, end, access, backing, old_size, no_write) {
                return errno(error);
            }
            mappings.replace(old_end, end,
                backing.and_then(|backing| backing.shifted(old_end, end, old_size)));
            return old as i64;
        }
        if flags & MREMAP_MAYMOVE == 0 {
            return ENOMEM;
        }
    }

    let start = if fixed {
        target
    } else {
        match place(space, 0, new_size, 0, arena) {
            Ok(start) => start,
            Err(error) => return error,
        }
    };
    let Some(end) = start.checked_add(new_size).filter(|&end| end <= USER_END) else {
        return ENOMEM;
    };
    // Everything that can fail comes before the old mapping changes. The pages
    // at the target go first, whether or not the call succeeds.
    if let Err(error) = space.split(old + kept).and_then(|()| space.split(old_end)) {
        return errno(error);
    }
    mappings.remove_range(start + kept, end);
    if let Some(access) = grown {
        if let Err(error) = map_contents(space, start + kept, end, access, backing, kept, no_write) {
            return errno(error);
        }
    }
    if let Err(error) = space.relocate(old, start, kept) {
        if grown.is_some() {
            let _ = space.unmap(start + kept, end);
        }
        return errno(error);
    }
    // These are whole areas since the split.
    let _ = space.unmap(old + kept, old_end);
    mappings.remove_range(old, old_end);
    mappings.replace(start, end, backing.and_then(|backing| backing.with_range(start, end)));
    start as i64
}

#[cfg(test)]
fn discard<M: Memory>(
    space: &mut AddressSpace<'_, M>, address: u64, length: u64,
) -> i64 {
    let mappings = FileMappings::EMPTY;
    discard_tracked(space, &mappings, address, length)
}

/// `MADV_DONTNEED`: the pages of a private file mapping hold the file's bytes
/// again, and anonymous pages are zero. Shared pages keep their contents.
fn discard_tracked<M: Memory>(
    space: &mut AddressSpace<'_, M>, mappings: &FileMappings,
    address: u64, length: u64,
) -> i64 {
    if address & PAGE_MASK != 0 {
        return EINVAL;
    }
    let Some(end) = round_up(length).and_then(|size| address.checked_add(size)) else {
        return EINVAL;
    };
    let (start, stop) = (address.min(USER_END), end.min(USER_END));
    // As on Linux, the mapped pages are discarded even if there are holes.
    let complete = space.discard(start, stop);
    for mapping in mappings.used().iter().filter(|mapping| !mapping.is_shared()) {
        let (from, to) = (start.max(mapping.start()), stop.min(mapping.end()));
        let mut page = from;
        while page < to {
            if let Some(access) = space.page_access(page) {
                let restored = map_contents(
                    space, page, page + PAGE, access, Some(*mapping), page - mapping.start(), false,
                );
                if let Err(error) = restored {
                    return errno(error);
                }
            }
            page += PAGE;
        }
    }
    if complete && end <= USER_END { 0 } else { ENOMEM }
}

#[cfg(target_os = "none")]
pub use kernel::{attach, detach};
#[cfg(target_os = "none")]
pub(super) use kernel::mapping_dispatch;

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::mm::user_memory::kernel::with_current;
    use crate::syscall::{nr, read_ext4};

    macro_rules! word {
        ($symbol:ident) => {{
            let address = address!($symbol);
            // SAFETY: the loader set this word before the process started.
            unsafe { (address as *const u64).read_volatile() }
        }};
    }

    /// The memory of a device that a program can map.
    #[derive(Clone, Copy)]
    enum Device {
        Pictures(crate::syscall::screen::Source),
        Sound(crate::syscall::sound::Way),
    }

    impl Device {
        fn mapping(self, offset: u64, length: u64) -> Option<u64> {
            use crate::syscall::{screen, sound};
            match self {
                Self::Pictures(source) => screen::kernel::mapping(source, offset, length),
                Self::Sound(way) => sound::mapping(sound::kernel::buffer(way), offset, length),
            }
        }
    }

    /// If the descriptor of an `mmap` stands for a device with memory, that
    /// and what can be mapped of it: only shared, and the backing decides where.
    fn device_file(frame: &IrqFrame) -> Option<(Device, Result<File, i64>)> {
        use crate::syscall::{event_files, fd_table};
        let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.r8 as u32));
        let source = match event_files::sound(state).and_then(event_files::way) {
            Some(way) => Device::Sound(way),
            None => Device::Pictures(event_files::pictures(state)?),
        };
        let file = File { node: 0, node_index: 0, size: u64::MAX & !PAGE_MASK, readable: true, writable: true, in_memory: false, is_read_later: false };
        let shared = frame.r10 & MAP_TYPE == MAP_SHARED;
        Some((source, if shared { Ok(file) } else { Err(EINVAL) }))
    }

    /// Map a whole file in memory, whose size is given, at `place` or anywhere. `write` and
    /// `execute` say what the program may do with it.
    pub fn attach(file: u16, size: u64, place: Option<u64>, replaces: bool, [write, execute]: [bool; 2]) -> i64 {
        let Some(records) = crate::process::kernel::records() else { return ENOMEM };
        let fixed = match place {
            None => 0,
            Some(_) if replaces => MAP_FIXED,
            Some(_) => MAP_FIXED_NOREPLACE,
        };
        let right = |has: bool, right: u64| if has { right } else { 0 };
        let frame = IrqFrame {
            rdi: place.unwrap_or(0), rsi: size, rdx: PROT_READ | right(write, PROT_WRITE) | right(execute, PROT_EXEC),
            r10: MAP_SHARED | fixed, ..IrqFrame::default()
        };
        let backing = File { node: 0, node_index: file, size, readable: true, writable: write, in_memory: true, is_read_later: false };
        let arena = (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit));
        let mappings = &mut records.files;
        with_current(|space| {
            match mmap_tracked(space, mappings, &frame, arena, Some(Ok(backing)), |_, _, _| Err(EINVAL)) {
                // Something is there already.
                EEXIST => EINVAL,
                error @ ..0 => error,
                // Nobody would know that the file is in use.
                start if mappings.covering(start as u64, start as u64 + size).is_none() => {
                    munmap_tracked(space, mappings, start as u64, size);
                    ENOMEM
                }
                start => start,
            }
        })
    }

    /// Unmap the file that was attached at this address, and tell which one it was.
    pub fn detach(address: u64, is_segment: impl Fn(u16) -> bool) -> Option<u16> {
        let mappings = &mut crate::process::kernel::records()?.files;
        let (_, first) = mappings.starts(is_segment).find(|&(start, _)| start == address)?;
        let file = first.node_index();
        let part = |mappings: &FileMappings| {
            mappings.starts(|other| other == file).find(|&(start, _)| start == address).map(|(_, part)| part)
        };
        while let Some(part) = part(mappings) {
            if with_current(|space| munmap_tracked(space, mappings, part.start(), part.end() - part.start())) != 0 {
                break;
            }
        }
        Some(file)
    }

    /// Handle `mmap`, `munmap`, `mprotect`, `pkey_mprotect`, `mremap` and the
    /// discarding `madvise`.
    pub fn mapping_dispatch(frame: &IrqFrame) -> i64 {
        let Some(records) = crate::process::kernel::records() else { return ENOMEM };
        let result = change(frame, &mut records.files);
        if core::mem::take(&mut records.files.lost_shared) {
            crate::mm::user_memory::memory_files::kernel::free_closed();
        }
        result
    }

    /// If an `mmap` is about a buffer of the graphics card, the call for its memory, whose
    /// place replaces the one that the program knows. The last value is a physical address
    /// if the card shares the memory.
    fn graphics_memory(frame: &IrqFrame) -> Option<Result<(IrqFrame, File, u64), i64>> {
        use crate::gpu::render::Place;
        use crate::syscall::{event_files, fd_table};
        if frame.rax != nr::MMAP || frame.r10 & MAP_ANONYMOUS != 0 {
            return None;
        }
        let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.r8 as u32));
        let size = round_up(frame.rsi).unwrap_or(u64::MAX);
        let place = event_files::render_memory(state, frame.r9, size)?;
        Some(place.and_then(|place| {
            if frame.r10 & MAP_TYPE != MAP_SHARED {
                return Err(EINVAL);
            }
            let (node_index, offset, physical) = match place {
                Place::File(file, offset) => (file, offset, 0),
                Place::Window(physical) => (0, 0, physical),
            };
            let in_memory = physical == 0;
            let file = File { node: 0, node_index, size: offset + size, readable: true, writable: true, in_memory, is_read_later: false };
            Ok((IrqFrame { r9: offset, ..*frame }, file, physical))
        }))
    }

    /// If an `mmap` is about the graphics card's driver, map what the driver has for the file.
    fn map_from_driver(frame: &IrqFrame, mappings: &mut FileMappings) -> Option<i64> {
        use crate::driver::kernel as driver;
        use crate::syscall::{event_files, fd_table};
        if frame.rax != nr::MMAP || frame.r10 & MAP_ANONYMOUS != 0 {
            return None;
        }
        let file = event_files::driver_file(fd_table::kernel_user_fd_state_impl(u64::from(frame.r8 as u32)))?;
        let size = round_up(frame.rsi).filter(|&size| size != 0);
        let (Some(size), MAP_SHARED, 0) = (size, frame.r10 & MAP_TYPE, frame.r9) else { return Some(EINVAL) };
        // What was at a fixed place stays if this fails.
        if let Err(error) = driver::can_map(file, size) {
            return Some(error);
        }
        let place = IrqFrame { r10: frame.r10 & !MAP_TYPE | MAP_PRIVATE | MAP_ANONYMOUS, ..*frame };
        let start = change(&place, mappings);
        if start > 0 {
            if let Err(error) = driver::map(file, start as u64, size, access(frame.rdx)) {
                with_current(|space| munmap_tracked(space, mappings, start as u64, size));
                return Some(error);
            }
        }
        Some(start)
    }

    /// The file of the descriptor of an `mmap`. A shared mapping that can never write to it
    /// reads it page by page, unless its contents are in memory anyway. For others they come
    /// there, which can change mappings that exist already.
    fn opened_file(frame: &IrqFrame, mappings: &FileMappings) -> Result<(u64, File), i64> {
        use crate::syscall::ext4_user::{can_be_followed, ext4_user_materialize_row, seals};
        use crate::syscall::seals::{FUTURE_WRITE, WRITE};
        let (node, mut file) = read_ext4::mappable(frame.r8)?;
        if frame.r10 & MAP_TYPE != MAP_SHARED {
            return Ok((node, file));
        }
        // SAFETY: the descriptor pins the row for this call.
        if unsafe { seals(node) } & (WRITE | FUTURE_WRITE) != 0 {
            if frame.rdx & PROT_WRITE != 0 {
                return Err(EPERM);
            }
            file.writable = false;
        }
        if file.in_memory {
            return Ok((node, file));
        }
        // SAFETY: as above.
        file.is_read_later = !file.writable && mappings.has_room() && unsafe { can_be_followed(node) };
        if !file.is_read_later {
            // SAFETY: as above.
            match unsafe { ext4_user_materialize_row(node) } {
                0 => {}
                error => return Err(error),
            }
        }
        Ok((node, file))
    }

    fn change(frame: &IrqFrame, mappings: &mut FileMappings) -> i64 {
        if let Some(result) = map_from_driver(frame, mappings) {
            return result;
        }
        let maps_file = frame.rax == nr::MMAP && frame.r10 & MAP_ANONYMOUS == 0;
        let device = maps_file.then(|| device_file(frame)).flatten();
        let opened = (maps_file && device.is_none()).then(|| opened_file(frame, mappings));
        with_current(|space| {
            if let Some(memory) = graphics_memory(frame) {
                return match memory {
                    Ok((frame, file, physical)) => mmap_tracked(
                        space, mappings, &frame,
                        (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                        Some(Ok(file)), |_, _, _| Ok(physical),
                    ),
                    Err(error) => error,
                };
            }
            match frame.rax {
                nr::MMAP => {
                    let node = match opened {
                        Some(Ok((node, _))) => node,
                        _ => 0,
                    };
                    let writable = opened.as_ref().and_then(|result| result.as_ref().ok())
                        .is_some_and(|(_, file)| file.writable);
                    let result = mmap_tracked(
                        space, mappings, frame,
                        (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                        device.map(|(_, file)| file)
                            .or(opened.map(|result| result.map(|(_, file)| file))),
                        |node, from, length| match device {
                            Some((device, _)) => device.mapping(from, length).ok_or(EINVAL),
                            None => read_ext4::shared_mapping(node, from, length),
                        },
                    );
                    if node != 0 && result >= 0 {
                        if frame.r10 & MAP_TYPE == MAP_PRIVATE {
                            let status = read_ext4::mark_private_mapping(node);
                            if status != 0 {
                                let size = round_up(frame.rsi).unwrap_or(0);
                                if size != 0 {
                                    munmap_tracked(space, mappings, result as u64, size);
                                }
                                return status;
                            }
                        }
                        read_ext4::accessed(node);
                        let file = opened.and_then(Result::ok).map(|(_, file)| file);
                        if frame.r10 & MAP_TYPE == MAP_SHARED && !file.is_some_and(|file| file.in_memory) {
                            let status = if file.is_some_and(|file| file.is_read_later) {
                                read_ext4::mark_followed_mapping(node)
                            } else {
                                read_ext4::mark_shared_mapping(node, writable)
                            };
                            if status != 0 {
                                if let Some(size) = round_up(frame.rsi) {
                                    // Its pages have tables.
                                    let _ = space.unmap(result as u64, result as u64 + size);
                                }
                                return status;
                            }
                        }
                    }
                    result
                }
                nr::MUNMAP => munmap_tracked(space, mappings, frame.rdi, frame.rsi),
                nr::MREMAP => mremap_tracked(
                    space, mappings, frame, (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                ),
                nr::MADVISE => discard_tracked(space, mappings, frame.rdi, frame.rsi),
                nr::PKEY_MPROTECT if frame.r10 as u32 != u32::MAX => EINVAL,
                _ => mprotect(space, frame.rdi, frame.rsi, frame.rdx),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::patience::Patience;
    use crate::mm::user_memory::Outcome;
    use crate::mm::user_memory::tests::{entry, pool, space, Space, FRAME_MASK, BORROWED_FLAG, RW};

    const ANONYMOUS: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
    const ARENA: (u64, u64) = (0x5000_0000_0000, 0x7000_0000_0000);
    const TOP: u64 = ARENA.1;
    const SHARED_DATA: u64 = 0x8000_0000;
    const LIBRARY: File = File { node: 7, node_index: 7, size: 0x1804, readable: true, writable: false, in_memory: false, is_read_later: false };

    fn call(hint: u64, length: u64, protection: u64, flags: u64, offset: u64) -> IrqFrame {
        IrqFrame { rdi: hint, rsi: length, rdx: protection, r10: flags, r9: offset, ..IrqFrame::default() }
    }

    fn anonymous(space: &mut Space<'_>, frame: IrqFrame) -> i64 {
        mmap(space, &frame, ARENA, None, |_, _, _| Err(ENODEV))
    }

    fn with_file(space: &mut Space<'_>, frame: IrqFrame, file: Result<File, i64>) -> i64 {
        mmap(space, &frame, ARENA, Some(file), |node, offset, length| {
            assert_ne!(node, 0);
            assert!(length != 0);
            Ok(SHARED_DATA + offset)
        })
    }

    #[test]
    fn anonymous_mappings_go_below_each_other_and_reuse_unmapped_space() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let first = anonymous(&mut space, call(0, 1, 3, ANONYMOUS, 0));
        let second = anonymous(&mut space, call(0, 0x1001, 3, ANONYMOUS, 0));
        assert_eq!((first as u64, second as u64), (TOP - PAGE, TOP - 3 * PAGE));
        assert!(space.accessible(TOP - 3 * PAGE, 3 * PAGE, true));
        assert_eq!(munmap(&mut space, TOP - PAGE, 1), 0);
        assert!(!space.accessible(TOP - PAGE, 1, false));
        assert_eq!(anonymous(&mut space, call(0, 1, 1, ANONYMOUS, 0)) as u64, TOP - PAGE);
        assert!(!space.accessible(TOP - PAGE, 1, true));
    }

    #[test]
    fn hints_are_used_when_free_and_fixed_mappings_replace() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = 0x2000_0000;
        assert_eq!(anonymous(&mut space, call(at + 5, 1, 3, ANONYMOUS, 0)) as u64, at);
        assert_eq!(anonymous(&mut space, call(at, 1, 3, ANONYMOUS, 0)) as u64, TOP - PAGE);
        assert_eq!(anonymous(&mut space, call(at, 1, 3, ANONYMOUS | MAP_FIXED_NOREPLACE, 0)), EEXIST);
        assert_eq!(anonymous(&mut space, call(at, 1, 1, ANONYMOUS | MAP_FIXED, 0)) as u64, at);
        assert!(!space.accessible(at, 1, true));
        let low = anonymous(&mut space, call(0, 1, 3, ANONYMOUS | MAP_32BIT, 0)) as u64;
        assert_eq!(low, LOW_END - PAGE);
    }

    #[test]
    fn bad_mappings_report_the_linux_error() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let fixed = ANONYMOUS | MAP_FIXED;
        for (frame, error) in [
            (call(0, 1, 3, ANONYMOUS, 1), EINVAL),
            (call(0, 0, 3, ANONYMOUS, 0), EINVAL),
            (call(0, 1, 3, MAP_ANONYMOUS, 0), EINVAL),
            (call(0, u64::MAX, 3, ANONYMOUS, 0), ENOMEM),
            (call(0, 1 << 47, 3, ANONYMOUS, 0), ENOMEM),
            (call(0, PAGE, 3, ANONYMOUS, !PAGE_MASK), EOVERFLOW),
            (call(0, 200 * PAGE, 3, ANONYMOUS, 0), ENOMEM),
            (call(0, 1, 3, ANONYMOUS | MAP_HUGETLB, 0), ENOMEM),
            (call(LOWEST + 1, 1, 3, fixed, 0), EINVAL),
            (call(0, 1, 3, fixed, 0), EPERM),
            (call(USER_END, 1, 3, fixed, 0), ENOMEM),
        ] {
            assert_eq!(anonymous(&mut space, frame), error, "{frame:?}");
        }
        assert_eq!(space.find_free(PAGE, ARENA.0, TOP), Some(TOP - PAGE));
    }

    #[test]
    fn file_mappings_read_the_file_when_they_are_used() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = with_file(&mut space, call(0, 0x3000, 5, MAP_PRIVATE, 0), Ok(LIBRARY));
        assert_eq!((at as u64, space.memory.reads.len()), (TOP - 0x3000, 0));
        assert!(space.accessible(at as u64, 1, false));
        // Its neighbors come with the first page.
        assert_eq!(space.memory.reads, [(7, 0), (7, 1), (7, 2)]);
        // A loader maps the data segment over it, then the zero-filled rest.
        let data = at as u64 + 0x1000;
        let at = with_file(&mut space, call(data, 0x1000, 3, MAP_PRIVATE | MAP_FIXED, 0x1000), Ok(LIBRARY));
        assert_eq!(at as u64, data);
        assert!(space.accessible(data, 0x1000, true) && !space.accessible(data + 0x1000, 1, true));
        assert_eq!(space.memory.reads[3..], [(7, 1)]);
    }

    #[test]
    fn file_mappings_follow_the_rights_of_the_descriptor() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let write_only = File { readable: false, writable: true, ..LIBRARY };
        let both = File { writable: true, ..LIBRARY };
        for (file, protection, flags, error) in [
            (Err(-9), 1, MAP_PRIVATE, -9),
            (Err(ENODEV), 1, MAP_PRIVATE, ENODEV),
            (Ok(write_only), 1, MAP_PRIVATE, EACCES),
            (Ok(LIBRARY), 3, MAP_SHARED, EACCES),
        ] {
            assert_eq!(with_file(&mut space, call(0, 1, protection, flags, 0), file), error);
        }
        let at = with_file(&mut space, call(0, 1, 1, MAP_SHARED, 0), Ok(LIBRARY));
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), EACCES);
        let at = with_file(&mut space, call(0, PAGE, 1, MAP_SHARED, PAGE), Ok(both));
        assert_eq!(entry(&space, at as u64) & FRAME_MASK, SHARED_DATA + PAGE);
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), 0);
        assert!(space.accessible(at as u64, PAGE, true));
        assert!(space.pool.borrowed.is_mapped(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
        let at = with_file(&mut space, call(0, 1, 1, MAP_PRIVATE, 0), Ok(LIBRARY));
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), 0);
        assert!(space.accessible(at as u64, PAGE, true));
    }

    #[test]
    fn shared_file_mappings_alias_the_file_frames_without_copying_them() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let free = space.pool.free_count();
        let at = with_file(
            &mut space,
            call(0, PAGE, 3, MAP_SHARED, PAGE),
            Ok(File { writable: true, ..LIBRARY }),
        );
        assert!(space.memory.reads.is_empty());
        assert_eq!(at as u64, TOP - PAGE);
        assert_eq!(entry(&space, at as u64) & (FRAME_MASK | BORROWED_FLAG), SHARED_DATA + PAGE | BORROWED_FLAG);
        assert!(space.accessible(at as u64, PAGE, true));
        assert_eq!(space.pool.free_count(), free - 3);
        assert!(space.pool.borrowed.is_mapped(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
        assert_eq!(munmap(&mut space, at as u64, PAGE), 0);
        assert_eq!(space.pool.free_count(), free - 3);
        assert!(!space.pool.borrowed.is_mapped(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
    }

    #[test]
    fn shared_mappings_that_only_read_get_the_file_page_by_page() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let file = File { is_read_later: true, ..LIBRARY };
        let request = call(0, 2 * PAGE, 1, MAP_SHARED, 0);
        let at = mmap_tracked(&mut space, &mut mappings, &request, ARENA, Some(Ok(file)), |_, _, _| unreachable!()) as u64;
        assert!(space.memory.reads.is_empty() && space.accessible(at, 1, false));
        assert_eq!(space.memory.reads, [(7, 0), (7, 1)]);
        assert_eq!(mprotect(&mut space, at, PAGE, PROT_READ | PROT_WRITE), EACCES);
        // It can move, but not grow.
        let resize = |space: &mut _, mappings: &mut _, size| {
            let frame = IrqFrame { rdi: at, rsi: 2 * PAGE, rdx: size, r10: MREMAP_MAYMOVE | MREMAP_FIXED, r8: LOWEST, ..IrqFrame::default() };
            mremap_tracked(space, mappings, &frame, ARENA)
        };
        assert_eq!(resize(&mut space, &mut mappings, 3 * PAGE), ENOMEM);
        assert_eq!(resize(&mut space, &mut mappings, 2 * PAGE), LOWEST as i64);
        let moved = mappings.covering(LOWEST, LOWEST + 2 * PAGE).unwrap();
        assert!(moved.is_shared() && moved.node_index() == 7);
    }

    #[test]
    fn shared_mappings_of_files_in_memory_grow_with_their_file() {
        const IN_MEMORY: File = File { node_index: 3, size: PAGE, writable: true, in_memory: true, ..LIBRARY };
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.pool.open_memory_file(3);
        space.resize_memory_file(3, 8 * PAGE);
        let mut mappings = FileMappings::EMPTY;
        let map = |space: &mut Space<'_>, mappings: &mut FileMappings, protection, file| mmap_tracked(
            space, mappings, &call(0, PAGE, protection, MAP_SHARED, PAGE), ARENA, Some(Ok(file)), |_, _, _| Err(ENODEV),
        );
        assert_eq!(anonymous(&mut space, call(0, PAGE, 3, ANONYMOUS, 0)) as u64, TOP - PAGE);
        let old = map(&mut space, &mut mappings, 3, IN_MEMORY) as u64;
        assert!(space.accessible(old, 1, true) && mappings.has_node(3));
        let frame = entry(&space, old) & FRAME_MASK;
        // Something is above it, so it has to move.
        let resize = |space: &mut Space<'_>, mappings: &mut FileMappings, from, pages: u64| mremap_tracked(space, mappings, &IrqFrame {
            rdi: from, rsi: PAGE, rdx: pages * PAGE, r10: MREMAP_MAYMOVE, ..IrqFrame::default()
        }, ARENA);
        let new = resize(&mut space, &mut mappings, old, 3) as u64;
        assert_eq!(entry(&space, new) & FRAME_MASK, frame);
        assert!(mappings.lost_shared && space.accessible(new + 2 * PAGE, 1, true));
        assert_eq!(space.memory_file_page(3, 3, false), Ok(Some(entry(&space, new + 2 * PAGE) & FRAME_MASK)));
        // Shared pages keep their contents.
        assert_eq!(discard_tracked(&mut space, &mappings, new, 3 * PAGE), 0);
        assert_eq!(entry(&space, new) & FRAME_MASK, frame);
        assert!(space.memory.reads.is_empty());
        // What a program must not write to stays that way.
        let sealed = map(&mut space, &mut mappings, 1, File { writable: false, ..IN_MEMORY }) as u64;
        let sealed = resize(&mut space, &mut mappings, sealed, 2) as u64;
        assert_eq!(mprotect(&mut space, sealed + PAGE, PAGE, 3), EACCES);
        for (at, pages) in [(new, 3), (sealed, 2)] {
            assert_eq!(munmap_tracked(&mut space, &mut mappings, at, pages * PAGE), 0);
        }
        assert!(!mappings.has_node(3) && !space.pool.waits_for(3));
    }

    #[test]
    fn the_parts_of_an_attached_file_belong_together() {
        const FILE: u16 = 40;
        let mut mappings = FileMappings::EMPTY;
        let whole = |start: u64, file| FileMapping::new(start, start + 4 * PAGE, file | SHARED_FILE, 0).unwrap();
        for start in [TOP - 64 * PAGE, TOP - 60 * PAGE] {
            mappings.insert(whole(start, FILE));
        }
        mappings.insert(whole(TOP - 32 * PAGE, FILE + 1));
        // A private one of the same number is another file's.
        mappings.insert(FileMapping::new(TOP - 16 * PAGE, TOP - 15 * PAGE, FILE, 0).unwrap());
        assert_eq!((mappings.attachments(FILE), mappings.attachments(FILE + 1), mappings.attachments(3)), (2, 1, 0));
        // Without its first page and one in the middle, it still starts at the same place.
        mappings.remove_range(TOP - 64 * PAGE, TOP - 63 * PAGE);
        mappings.remove_range(TOP - 62 * PAGE, TOP - 61 * PAGE);
        assert_eq!(mappings.attachments(FILE), 3);
        assert_eq!(mappings.starts(|file| file == FILE).filter(|&(start, _)| start == TOP - 64 * PAGE).count(), 2);
    }

    #[test]
    fn shared_file_mappings_cannot_extend_past_the_final_file_page() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let result = with_file(&mut space, call(0, 2 * PAGE, 1, MAP_SHARED, PAGE), Ok(LIBRARY));
        assert_eq!(result, ENODEV);
        assert!(space.memory.reads.is_empty());
        assert!(space.is_free(TOP - PAGE, TOP));
    }

    #[test]
    fn a_page_that_cannot_be_read_is_not_accessible_until_it_can() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = with_file(&mut space, call(0, PAGE, 1, MAP_PRIVATE, 0), Ok(LIBRARY)) as u64;
        let (page, free) = (entry(&space, at), space.pool.free_count());
        space.memory.read_error = Some(-5);
        assert_eq!(space.provide(at, false, false), Outcome::Failed);
        assert!(!space.accessible(at, 1, false));
        assert_eq!((entry(&space, at), space.pool.free_count()), (page, free));
        space.memory.read_error = None;
        assert!(space.accessible(at, 1, false));
    }

    #[test]
    fn a_page_from_a_slow_disk_comes_later() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = with_file(&mut space, call(0, 2 * PAGE, 1, MAP_PRIVATE, 0), Ok(LIBRARY)) as u64;
        let (page, free) = (entry(&space, at), space.pool.free_count());
        space.memory.is_slow = true;
        assert_eq!(space.provide_within(at, false, false, Patience::Retry), Outcome::Later);
        assert_eq!((entry(&space, at), space.pool.free_count()), (page, free));
        // The kernel needs its page now, but not the one next to it.
        let next = entry(&space, at + PAGE);
        assert!(space.accessible(at, 1, false));
        assert_ne!(entry(&space, at), page);
        assert_eq!(entry(&space, at + PAGE), next);
        space.memory.is_slow = false;
        assert_eq!(space.provide_within(at + PAGE, false, false, Patience::Retry), Outcome::Ready);
    }

    fn remap(space: &mut Space<'_>, old: u64, sizes: (u64, u64), flags: u64, target: u64) -> i64 {
        mremap(space, &IrqFrame {
            rdi: old, rsi: sizes.0, rdx: sizes.1, r10: flags, r8: target, ..IrqFrame::default()
        }, ARENA)
    }

    #[test]
    fn private_vma_record_packs_row_index_and_offset() {
        assert_eq!(core::mem::size_of::<FileMapping>(), 14);
        let at = 0x2000_0000;
        let backed = FileMapping::new(at, at + 2 * PAGE, 8191, PAGE).unwrap();
        assert!((backed.key(), backed.node_index()) == (8191, 4095) && backed.is_shared());
        assert_eq!(backed.offset(), PAGE);

        let maximum_offset = FileMapping::new(
            at, at + PAGE, 127, FILE_MAPPING_OFFSET_MASK * PAGE,
        ).unwrap();
        assert_eq!(maximum_offset.offset(), FILE_MAPPING_OFFSET_MASK * PAGE);
        let beyond = FileMapping::new(
            at, at + PAGE, 127, (FILE_MAPPING_OFFSET_MASK + 1) * PAGE,
        ).unwrap();
        assert!(beyond.beyond_eof());
        assert_eq!(beyond.offset(), 0);

        let high = FileMapping::new(USER_END - 2 * PAGE, USER_END, 126, 0).unwrap();
        assert_eq!(high.start(), USER_END - 2 * PAGE);
        assert_eq!(high.end(), USER_END);
    }

    #[test]
    fn splitting_a_mapping_beyond_the_ext4_offset_limit_preserves_zero_fill() {
        let mut mappings = FileMappings::EMPTY;
        let start = 0x2000_0000;
        let beyond = FileMapping::new(
            start, start + 3 * PAGE, 127,
            (FILE_MAPPING_OFFSET_MASK + 1) * PAGE,
        ).unwrap();
        assert!(beyond.beyond_eof());
        mappings.insert(beyond);
        mappings.remove_range(start + PAGE, start + 2 * PAGE);
        let right = mappings.at(start + 2 * PAGE).unwrap();
        assert!(right.beyond_eof());
        assert_eq!(right.offset(), 0);
    }

    #[test]
    fn adjacent_file_mappings_with_contiguous_offsets_share_one_record() {
        let mut mappings = FileMappings::EMPTY;
        let start = 0x2000_0000;
        let first = FileMapping::new(start, start + PAGE, LIBRARY.node_index, 0).unwrap();
        let second = FileMapping::new(start + PAGE, start + 2 * PAGE, LIBRARY.node_index, PAGE).unwrap();
        mappings.insert(first);
        mappings.insert(second);
        assert_eq!(mappings.exact(start, start + 2 * PAGE).map(FileMapping::offset), Some(0));
        assert_eq!(mappings.entries.iter().filter(|mapping| mapping.end() != 0).count(), 1);
    }

    #[test]
    fn a_full_table_does_not_stop_a_file_from_being_mapped() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        for index in 0..FILE_MAPPING_LIMIT as u64 {
            let start = 0x2000_0000 + index * 2 * PAGE;
            mappings.insert(FileMapping::new(start, start + PAGE, index as u16 + 1, 0).unwrap());
        }
        let at = 0x3000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        assert!(mappings.at(at).is_none());
        // Nothing knows the file of these pages, so they stay as they are.
        let page = entry(&space, at);
        assert_eq!(discard_tracked(&mut space, &mappings, at, PAGE), 0);
        assert_eq!(entry(&space, at), page);
        let grow = IrqFrame { rdi: at, rsi: PAGE, rdx: 2 * PAGE, ..IrqFrame::default() };
        assert_eq!(mremap_tracked(&mut space, &mut mappings, &grow, ARENA), ENOMEM);
        assert_eq!(munmap_tracked(&mut space, &mut mappings, 0x2000_0000, PAGE), 0);
        assert!(mappings.at(0x2000_0000).is_none() && mappings.at(0x2000_0000 + 2 * PAGE).is_some());
    }

    #[test]
    fn a_part_of_a_file_mapping_moves_with_its_offset() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let (at, to) = (0x2000_0000, 0x3000_0000);
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, 3 * PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let frame = IrqFrame {
            rdi: at + PAGE, rsi: PAGE, rdx: PAGE, r10: MREMAP_MAYMOVE | MREMAP_FIXED, r8: to,
            ..IrqFrame::default()
        };
        assert_eq!(mremap_tracked(
            &mut space, &mut mappings, &frame, ARENA,
        ) as u64, to);
        assert_eq!(mappings.exact(to, to + PAGE).unwrap().offset(), PAGE);
        assert_eq!(mappings.exact(at, at + PAGE).unwrap().offset(), 0);
        assert_eq!(mappings.exact(at + 2 * PAGE, at + 3 * PAGE).unwrap().offset(), 2 * PAGE);
        assert!(mappings.at(at + PAGE).is_none());
    }

    #[test]
    fn discarding_a_huge_range_skips_its_holes_and_reports_them() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        assert!(space.accessible(at, PAGE, false));
        assert_eq!(discard_tracked(&mut space, &mappings, LOWEST, USER_END - LOWEST), ENOMEM);
        assert!(space.accessible(at, PAGE, false));
        assert_eq!(space.memory.reads, [(7, 0), (7, 0)]);
    }

    #[test]
    fn private_file_mapping_growth_keeps_the_file_offset() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let grow = IrqFrame { rdi: at, rsi: PAGE, rdx: 3 * PAGE, ..IrqFrame::default() };
        assert_eq!(mremap_tracked(&mut space, &mut mappings, &grow, ARENA) as u64, at);
        assert!(space.accessible(at, 3 * PAGE, false));
        assert_eq!(space.memory.reads, [(7, 0), (7, 1), (7, 2)]);
        assert_eq!(mappings.exact(at, at + 3 * PAGE).unwrap().offset(), 0);
    }

    #[test]
    fn a_private_file_mapping_can_move_while_growing() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, PAGE), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        space.map_zero(at + PAGE, at + 2 * PAGE, RW).unwrap();

        let grow = IrqFrame {
            rdi: at, rsi: PAGE, rdx: 2 * PAGE, r10: MREMAP_MAYMOVE, ..IrqFrame::default()
        };
        let new = TOP - 2 * PAGE;
        assert_eq!(mremap_tracked(&mut space, &mut mappings, &grow, ARENA) as u64, new);
        assert!(space.is_free(at, at + PAGE));
        assert!(space.accessible(new, 2 * PAGE, false));
        assert_eq!(space.memory.reads, [(7, 1), (7, 2)]);
        assert_eq!(mappings.exact(new, new + 2 * PAGE).unwrap().offset(), PAGE);
    }

    #[test]
    fn partial_unmap_splits_private_file_backing_with_the_correct_offset() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, 3 * PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        assert_eq!(munmap_tracked(&mut space, &mut mappings, at + PAGE, PAGE), 0);
        assert!(mappings.at(at).is_some());
        assert!(mappings.at(at + PAGE).is_none());
        let right = mappings.at(at + 2 * PAGE).unwrap();
        assert_eq!(right.start(), at + 2 * PAGE);
        assert_eq!(right.node_index(), LIBRARY.node_index);
        assert_eq!(right.offset(), 2 * PAGE);
        assert!(space.is_mapped(at, at + PAGE));
        assert!(space.is_free(at + PAGE, at + 2 * PAGE));
        assert!(space.is_mapped(at + 2 * PAGE, at + 3 * PAGE));
    }

    #[test]
    fn madvise_dontneed_reloads_private_file_pages() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let free = space.pool.free_count();
        assert!(space.accessible(at, PAGE, true));
        assert_eq!(discard_tracked(&mut space, &mappings, at, PAGE), 0);
        assert_eq!(space.pool.free_count(), free);
        assert!(space.accessible(at, PAGE, true));
        assert_eq!(space.memory.reads, [(7, 0), (7, 0)]);
        assert_eq!(mappings.exact(at, at + PAGE).unwrap().node_index(), LIBRARY.node_index);
    }

    #[test]
    fn a_mapping_shrinks_grows_in_place_or_moves() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = 0x2000_0000;
        space.map_zero(at, at + 3 * PAGE, RW).unwrap();
        assert!(space.accessible(at, PAGE, true));
        let first = entry(&space, at);
        assert_eq!(remap(&mut space, at, (3 * PAGE, PAGE + 1), 0, 0) as u64, at);
        assert!(space.is_mapped(at, at + 2 * PAGE) && space.is_free(at + 2 * PAGE, at + 3 * PAGE));
        assert_eq!(remap(&mut space, at, (2 * PAGE, 4 * PAGE), 0, 0) as u64, at);
        assert!(space.accessible(at, 4 * PAGE, true));
        // Something is in the way.
        space.map_zero(at + 4 * PAGE, at + 5 * PAGE, RW).unwrap();
        assert_eq!(remap(&mut space, at, (4 * PAGE, 5 * PAGE), 0, 0), ENOMEM);
        let new = remap(&mut space, at, (4 * PAGE, 5 * PAGE), MREMAP_MAYMOVE, 0) as u64;
        assert_eq!((new, entry(&space, new)), (TOP - 5 * PAGE, first));
        assert!(space.accessible(new, 5 * PAGE, true) && space.is_free(at, at + 4 * PAGE));
        // To a given place, replacing what is there and dropping the rest.
        let both = MREMAP_MAYMOVE | MREMAP_FIXED;
        assert_eq!(remap(&mut space, new, (5 * PAGE, PAGE), both, at + 4 * PAGE) as u64, at + 4 * PAGE);
        assert_eq!(entry(&space, at + 4 * PAGE), first);
        assert!(space.is_free(new, TOP));
    }

    #[test]
    fn a_file_mapping_moves_but_does_not_grow() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let both = MREMAP_MAYMOVE | MREMAP_FIXED;
        for flags in [MAP_PRIVATE, MAP_SHARED] {
            let at = with_file(&mut space, call(0, PAGE, 1, flags, 0), Ok(LIBRARY));
            let page = entry(&space, at as u64);
            assert_eq!(remap(&mut space, at as u64, (PAGE, 2 * PAGE), MREMAP_MAYMOVE, 0), ENOMEM);
            assert_eq!(remap(&mut space, at as u64, (PAGE, PAGE), both, LOWEST) as u64, LOWEST);
            assert_eq!(entry(&space, LOWEST), page);
        }
    }

    #[test]
    fn bad_moves_report_the_linux_error_and_change_nothing() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = 0x2000_0000;
        space.map_zero(at, at + 2 * PAGE, RW).unwrap();
        let both = MREMAP_MAYMOVE | MREMAP_FIXED;
        for (old, sizes, flags, target, error) in [
            (at + 1, (PAGE, PAGE), 0, 0, EINVAL),
            (at, (PAGE, 0), 0, 0, EINVAL),
            (at, (0, PAGE), MREMAP_MAYMOVE, 0, EINVAL),
            (at, (PAGE, u64::MAX), MREMAP_MAYMOVE, 0, EINVAL),
            (at, (PAGE, PAGE), 8, 0, EINVAL),
            (at, (PAGE, PAGE), MREMAP_FIXED, LOWEST, EINVAL),
            (at, (2 * PAGE, 2 * PAGE), both, at + PAGE, EINVAL),
            (at, (PAGE, PAGE), both, USER_END, EINVAL),
            (at, (PAGE, PAGE), both, 0, EPERM),
            (at, (3 * PAGE, PAGE), 0, 0, EFAULT),
            (USER_END, (PAGE, PAGE), 0, 0, EFAULT),
            (at, (2 * PAGE, 200 * PAGE), MREMAP_MAYMOVE, 0, ENOMEM),
        ] {
            assert_eq!(remap(&mut space, old, sizes, flags, target), error, "{old:#x} {sizes:x?}");
        }
        assert!(space.accessible(at, 2 * PAGE, true));
        assert_eq!(space.find_free(PAGE, ARENA.0, TOP), Some(TOP - PAGE));
    }

    #[test]
    fn discarding_checks_its_range() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(LOWEST, LOWEST + PAGE, RW).unwrap();
        for (address, length, expected) in [
            (LOWEST, 1, 0), (LOWEST, 0, 0), (LOWEST + 1, 1, EINVAL), (LOWEST, u64::MAX, EINVAL),
            (LOWEST, 2 * PAGE, ENOMEM), (USER_END, PAGE, ENOMEM),
        ] {
            assert_eq!(discard(&mut space, address, length), expected, "{address:#x} {length:#x}");
        }
    }

    #[test]
    fn unmap_and_protect_check_their_range() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        for (address, length) in [(1, 1), (PAGE, 0), (USER_END, 1), (PAGE, USER_END), (PAGE, u64::MAX)] {
            assert_eq!(munmap(&mut space, address, length), EINVAL);
        }
        assert_eq!(munmap(&mut space, LOWEST, PAGE), 0);
        space.map_zero(LOWEST, LOWEST + PAGE, RW).unwrap();
        for (address, length, protection, expected) in [
            (LOWEST + 1, 1, 1, EINVAL), (LOWEST, 0, 1, 0), (LOWEST, 1, 1 << 24, EINVAL),
            (LOWEST, u64::MAX, 1, ENOMEM), (LOWEST, PAGE + 1, 1, ENOMEM), (USER_END, 1, 1, ENOMEM),
            (LOWEST, PAGE, 0, 0),
        ] {
            assert_eq!(mprotect(&mut space, address, length, protection), expected, "{address:#x} {length:#x}");
        }
        assert!(!space.accessible(LOWEST, 1, false));
    }
}
