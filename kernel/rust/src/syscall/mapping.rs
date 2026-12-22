//! Linux `mmap`, `munmap`, `mprotect`, `mremap` and `MADV_DONTNEED` for the
//! running process.
//!
//! Private file mappings copy file bytes into process-owned frames. Writable
//! shared ext4 mappings instead alias the pinned file data frames directly.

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
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_mmap_base: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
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
}

const FILE_MAPPING_LIMIT: usize = 41;
const FILE_MAPPING_ADDRESS_BYTES: usize = 5;
const FILE_MAPPING_META_OFFSET: usize = 2 * FILE_MAPPING_ADDRESS_BYTES;
const FILE_MAPPING_META_BYTES: usize = 4;
const FILE_MAPPING_RECORD_BYTES: usize = FILE_MAPPING_META_OFFSET + FILE_MAPPING_META_BYTES;
const FILE_MAPPING_PAGE_MASK: u64 = (1 << (FILE_MAPPING_ADDRESS_BYTES * 8)) - 1;
const _: () = assert!(USER_END / PAGE <= FILE_MAPPING_PAGE_MASK);
const FILE_MAPPING_NODE_SHIFT: u32 = 20;
const FILE_MAPPING_OFFSET_MASK: u32 = (1 << FILE_MAPPING_NODE_SHIFT) - 1;
const FILE_MAPPING_NODE_MASK: u32 = (1 << 11) - 1;
const FILE_MAPPING_BEYOND_EOF: u32 = 1 << 31;

/// Two 40-bit page numbers and one 31-bit file identity/offset value fit
/// in 14 bytes. The inode row itself carries the current file size and stays
/// pinned for the lifetime of the mapping, so it need not be duplicated here.
#[derive(Clone, Copy)]
struct FileMapping([u8; FILE_MAPPING_RECORD_BYTES]);

impl FileMapping {
    const EMPTY: Self = Self([0; FILE_MAPPING_RECORD_BYTES]);

    fn page(self, at: usize) -> u64 {
        let mut bytes = [0; 8];
        bytes[..FILE_MAPPING_ADDRESS_BYTES]
            .copy_from_slice(&self.0[at..at + FILE_MAPPING_ADDRESS_BYTES]);
        u64::from_le_bytes(bytes)
    }

    fn set_page(&mut self, at: usize, page: u64) {
        let bytes = page.to_le_bytes();
        self.0[at..at + FILE_MAPPING_ADDRESS_BYTES]
            .copy_from_slice(&bytes[..FILE_MAPPING_ADDRESS_BYTES]);
    }

    fn start(self) -> u64 {
        self.page(0) * PAGE
    }

    fn end(self) -> u64 {
        self.page(FILE_MAPPING_ADDRESS_BYTES) * PAGE
    }

    fn with_range(mut self, start: u64, end: u64) -> Option<Self> {
        if start >= end || start & PAGE_MASK != 0 || end & PAGE_MASK != 0 {
            return None;
        }
        let start_page = start / PAGE;
        let end_page = end / PAGE;
        if start_page > FILE_MAPPING_PAGE_MASK || end_page > FILE_MAPPING_PAGE_MASK {
            return None;
        }
        self.set_page(0, start_page);
        self.set_page(FILE_MAPPING_ADDRESS_BYTES, end_page);
        Some(self)
    }

    fn meta(self) -> u32 {
        let mut bytes = [0; FILE_MAPPING_META_BYTES];
        bytes.copy_from_slice(&self.0[FILE_MAPPING_META_OFFSET..]);
        u32::from_le_bytes(bytes)
    }

    fn set_meta(&mut self, meta: u32) {
        self.0[FILE_MAPPING_META_OFFSET..].copy_from_slice(&meta.to_le_bytes());
    }

    fn new(start: u64, end: u64, node_index: u16, offset: u64) -> Option<Self> {
        if u32::from(node_index) > FILE_MAPPING_NODE_MASK || offset & PAGE_MASK != 0 {
            return None;
        }
        // The ext4 row ABI rejects files larger than 32 bits. Once a mapping
        // offset exceeds that range it is necessarily beyond EOF, so retain a
        // zero-fill marker rather than an unrepresentable page offset.
        let beyond_eof = offset / PAGE > u64::from(FILE_MAPPING_OFFSET_MASK);
        let offset_pages = if beyond_eof { 0 } else { (offset / PAGE) as u32 };
        let meta = offset_pages
            | (u32::from(node_index) << FILE_MAPPING_NODE_SHIFT)
            | if beyond_eof { FILE_MAPPING_BEYOND_EOF } else { 0 };
        let mut mapping = Self::EMPTY.with_range(start, end)?;
        mapping.set_meta(meta);
        Some(mapping)
    }

    fn node_index(self) -> u16 {
        ((self.meta() >> FILE_MAPPING_NODE_SHIFT) & FILE_MAPPING_NODE_MASK) as u16
    }

    fn offset(self) -> u64 {
        u64::from(self.meta() & FILE_MAPPING_OFFSET_MASK) * PAGE
    }

    fn beyond_eof(self) -> bool {
        self.meta() & FILE_MAPPING_BEYOND_EOF != 0
    }

    fn shifted(self, start: u64, end: u64, delta: u64) -> Option<Self> {
        if self.beyond_eof() {
            return self.with_range(start, end);
        }
        let offset = self.offset().checked_add(delta)?;
        Self::new(start, end, self.node_index(), offset)
    }

    fn merge_adjacent(left: Self, right: Self) -> Option<Self> {
        let left_start = left.start();
        let left_end = left.end();
        let right_start = right.start();
        let right_end = right.end();
        if left_end != right_start || left.node_index() != right.node_index() {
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
            Self::new(left_start, right_end, left.node_index(), left.offset())
        }
    }
}

const _: [(); FILE_MAPPING_RECORD_BYTES] = [(); core::mem::size_of::<FileMapping>()];

/// Which file each private file mapping came from. The table is best effort: a
/// mapping that finds no room works, but it cannot grow, and `MADV_DONTNEED`
/// keeps its contents.
#[derive(Clone, Copy)]
pub(crate) struct FileMappings {
    entries: [FileMapping; FILE_MAPPING_LIMIT],
}

impl FileMappings {
    const EMPTY: Self = Self { entries: [FileMapping::EMPTY; FILE_MAPPING_LIMIT] };

    fn push(entries: &mut [FileMapping; FILE_MAPPING_LIMIT], mapping: FileMapping) {
        if let Some(slot) = entries.iter_mut().find(|slot| slot.end() == 0) {
            *slot = mapping;
        }
    }

    /// Forget the origin of the pages in a range.
    fn remove_range(&mut self, start: u64, end: u64) {
        if start >= end || !self.entries.iter().any(|old| old.start() < end && start < old.end()) {
            return;
        }
        let mut next = [FileMapping::EMPTY; FILE_MAPPING_LIMIT];
        for mapping in self.entries.into_iter().filter(|mapping| mapping.end() != 0) {
            let (from, to) = (mapping.start(), mapping.end());
            if to <= start || end <= from {
                Self::push(&mut next, mapping);
                continue;
            }
            if let Some(left) = mapping.with_range(from, start) {
                Self::push(&mut next, left);
            }
            if let Some(right) = (to > end).then(|| mapping.shifted(end, to, end - from)).flatten() {
                Self::push(&mut next, right);
            }
        }
        self.entries = next;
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
            for slot in &mut self.entries {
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
        Self::push(&mut self.entries, mapping);
    }

    #[cfg(test)]
    fn exact(&self, start: u64, end: u64) -> Option<FileMapping> {
        self.entries.iter().copied()
            .find(|mapping| mapping.end() != 0 && mapping.start() == start && mapping.end() == end)
    }

    /// The origin of a range that lies in one mapping.
    fn covering(&self, start: u64, end: u64) -> Option<FileMapping> {
        self.entries.iter()
            .find(|mapping| mapping.start() <= start && end <= mapping.end())
            .and_then(|mapping| mapping.shifted(start, end, start - mapping.start()))
    }

    #[cfg(test)]
    fn at(&self, page: u64) -> Option<FileMapping> {
        self.entries.iter().copied()
            .find(|mapping| mapping.end() != 0 && mapping.start() <= page && page < mapping.end())
    }

    fn has_node(&self, node_index: u16) -> bool {
        self.entries.iter().any(|mapping| {
            mapping.end() != 0 && mapping.node_index() == node_index
        })
    }
}

const _: [(); FILE_MAPPING_LIMIT * FILE_MAPPING_RECORD_BYTES] =
    [(); core::mem::size_of::<FileMappings>()];
const _: () = assert!(core::mem::size_of::<FileMappings>() <= 576);

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub(crate) static mut kernel_user_file_mappings: FileMappings = FileMappings::EMPTY;

/// Resolve the process-state table without introducing a GOT relocation.
#[inline(always)]
fn active_private_mappings_ptr() -> *mut FileMappings {
    let address: u64;
    // SAFETY: the table is a fixed kernel image symbol in the process-state section.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_file_mappings,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut FileMappings
}

/// Clear the active process's private VMA table when exec replaces its mm.
pub(crate) fn reset_private_mappings() {
    // SAFETY: exec runs as the sole owner of this process's syscall state.
    unsafe { active_private_mappings_ptr().write(FileMappings::EMPTY) };
}

#[cfg(target_os = "none")]
pub(crate) fn private_mappings_offset() -> u64 {
    extern "C" {
        static mut kernel_user_thread_state_end: u8;
    }
    let (base, mappings): (u64, u64);
    // SAFETY: LEA computes fixed image-symbol addresses without a GOT load.
    unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) base, sym kernel_user_thread_state_end,
            options(nomem, nostack, preserves_flags));
        core::arch::asm!("lea {}, [rip + {}]", out(reg) mappings,
            sym kernel_user_file_mappings, options(nomem, nostack, preserves_flags));
    }
    mappings.saturating_sub(base)
}

#[cfg(target_os = "none")]
pub(crate) fn has_private_file_mapping_at(node_index: u16, state: u64) -> bool {
    if state == 0 {
        return false;
    }
    // SAFETY: state points into the aligned process-state copy of a live process.
    unsafe { (*(state as *const FileMappings)).has_node(node_index) }
}

#[cfg(target_os = "none")]
pub(crate) fn has_private_file_mapping(node_index: u16) -> bool {
    // SAFETY: the BSP serializes syscalls and owns the current process state.
    unsafe { (&*active_private_mappings_ptr()).has_node(node_index) }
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
fn place<M: Memory, const WORDS: usize>(
    space: &AddressSpace<'_, M, WORDS>, hint: u64, size: u64, flags: u64, arena: (u64, u64),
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
fn mmap<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, frame: &IrqFrame, arena: (u64, u64),
    file: Option<Result<File, i64>>,
    mut read: impl FnMut(u64, u64, u64) -> Result<(), i64>,
    shared_backing: impl FnMut(u64, u64, u64) -> Result<u64, i64>,
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    mmap_tracked(
        space, &mut mappings, frame, arena, file,
        |_, from, count, destination| read(from, count, destination),
        shared_backing,
    )
}

/// `file` is the descriptor's file or the error of looking it up, and `None`
/// for an anonymous mapping. `read(node, offset, count, frame)` copies file bytes
/// to the start of a frame.
fn mmap_tracked<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, mappings: &mut FileMappings,
    frame: &IrqFrame, arena: (u64, u64), file: Option<Result<File, i64>>,
    mut read: impl FnMut(u64, u64, u64, u64) -> Result<(), i64>,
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
        if shared {
            // Page faults are not implemented yet. Restrict shared mappings to
            // pages belonging to the file's final, rounded-up data page.
            let Some(file_end) = round_up(file.size) else { return ENODEV };
            if offset >= file.size
                || offset.checked_add(size).map_or(true, |end| end > file_end)
            {
                return ENODEV;
            }
        }
    }
    let Some(end) = start.checked_add(size) else { return ENOMEM };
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
    let mut fill = |index: u64, frame: u64| {
        let Some(file) = file else { return Ok(()) };
        let from = offset + index * PAGE;
        let count = file.size.saturating_sub(from).min(PAGE);
        if count == 0 { Ok(()) } else { read(file.node, from, count, frame) }
    };
    let fill = file.is_some().then_some(&mut fill);
    let result = space.map(start, end, access(protection), false, fill);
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
fn munmap<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, address: u64, length: u64,
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    munmap_tracked(space, &mut mappings, address, length)
}

fn munmap_tracked<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, mappings: &mut FileMappings,
    address: u64, length: u64,
) -> i64 {
    if address & PAGE_MASK != 0 || address > USER_END || length > USER_END - address {
        return EINVAL;
    }
    match round_up(length) {
        None | Some(0) => EINVAL,
        Some(size) => {
            let end = address + size;
            space.unmap(address, end);
            mappings.remove_range(address, end);
            0
        }
    }
}

fn mprotect<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, address: u64, length: u64, protection: u64,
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

/// Map pages with the contents of a private file from `from_offset` bytes into
/// `backing`, or zeros without one.
fn map_contents<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, start: u64, end: u64, access: Access,
    backing: Option<FileMapping>, from_offset: u64,
    read: &mut impl FnMut(u64, u64, u64, u64) -> Result<(), i64>,
    file_size: &mut impl FnMut(u16) -> Result<u64, i64>,
) -> Result<(), Error> {
    if let Some(backing) = backing {
        let size = file_size(backing.node_index()).map_err(Error::Fill)?;
        let mut fill = |index: u64, frame: u64| {
            let Some(from) = backing.offset()
                .checked_add(from_offset)
                .and_then(|offset| index.checked_mul(PAGE).and_then(|delta| offset.checked_add(delta)))
            else {
                return Err(EOVERFLOW);
            };
            let count = if backing.beyond_eof() { 0 } else { size.saturating_sub(from).min(PAGE) };
            if count == 0 { Ok(()) } else { read(u64::from(backing.node_index()), from, count, frame) }
        };
        space.map(start, end, access, false, Some(&mut fill))
    } else {
        space.map_zero(start, end, access)
    }
}

#[cfg(test)]
fn mremap<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, frame: &IrqFrame, arena: (u64, u64),
) -> i64 {
    let mut mappings = FileMappings::EMPTY;
    mremap_tracked(space, &mut mappings, frame, arena, |_, _, _, _| Err(ENODEV), |_| Err(ENODEV))
}

/// Resize a mapping, and move it if it may move and cannot grow in place. New
/// pages have the rights of the last old one and continue what it holds: zeros
/// or its private file. A shared file mapping moves and shrinks only.
fn mremap_tracked<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, mappings: &mut FileMappings,
    frame: &IrqFrame, arena: (u64, u64),
    mut read: impl FnMut(u64, u64, u64, u64) -> Result<(), i64>,
    mut file_size: impl FnMut(u16) -> Result<u64, i64>,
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
    let kept = old_size.min(new_size);

    if !fixed && new_size <= old_size {
        space.unmap(old + new_size, old_end);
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
            if let Err(error) = map_contents(
                space, old_end, end, access, backing, old_size, &mut read, &mut file_size,
            ) {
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
    mappings.remove_range(start + kept, end);
    if let Some(access) = grown {
        if let Err(error) = map_contents(
            space, start + kept, end, access, backing, kept, &mut read, &mut file_size,
        ) {
            return errno(error);
        }
    }
    if let Err(error) = space.relocate(old, start, kept) {
        if grown.is_some() {
            space.unmap(start + kept, end);
        }
        return errno(error);
    }
    space.unmap(old + kept, old_end);
    mappings.remove_range(old, old_end);
    mappings.replace(start, end, backing.and_then(|backing| backing.with_range(start, end)));
    start as i64
}

#[cfg(test)]
fn discard<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, address: u64, length: u64,
) -> i64 {
    let mappings = FileMappings::EMPTY;
    discard_tracked(space, &mappings, address, length, |_, _, _, _| Err(ENODEV), |_| Err(ENODEV))
}

/// `MADV_DONTNEED`: the pages of a private file mapping hold the file's bytes
/// again, and anonymous pages are zero. Shared pages keep their contents.
fn discard_tracked<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, mappings: &FileMappings,
    address: u64, length: u64,
    mut read: impl FnMut(u64, u64, u64, u64) -> Result<(), i64>,
    mut file_size: impl FnMut(u16) -> Result<u64, i64>,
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
    for mapping in &mappings.entries {
        let (from, to) = (start.max(mapping.start()), stop.min(mapping.end()));
        let mut page = from;
        while page < to {
            if let Some(access) = space.page_access(page) {
                let restored = map_contents(
                    space, page, page + PAGE, access, Some(*mapping), page - mapping.start(),
                    &mut read, &mut file_size,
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
pub(super) use kernel::mapping_dispatch;

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::mm::user_memory::kernel::with_current;
    use crate::syscall::{nr, read_ext4};

    macro_rules! word {
        ($symbol:ident) => {{
            let address: u64;
            // SAFETY: LEA only computes a resident symbol's address.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            // SAFETY: the loader set this word before the process started.
            unsafe { (address as *const u64).read_volatile() }
        }};
    }

    /// If the descriptor of an `mmap` stands for the screen or a buffer, that
    /// and what can be mapped of it: only shared, and the backing decides where.
    fn screen_file(frame: &IrqFrame) -> Option<(crate::syscall::screen::Source, Result<File, i64>)> {
        use crate::syscall::{event_files, fd_table};
        let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.r8 as u32));
        let source = event_files::pictures(state)?;
        let file = File { node: 0, node_index: 0, size: u64::MAX & !PAGE_MASK, readable: true, writable: true };
        let shared = frame.r10 & MAP_TYPE == MAP_SHARED;
        Some((source, if shared { Ok(file) } else { Err(EINVAL) }))
    }

    /// Handle `mmap`, `munmap`, `mprotect`, `pkey_mprotect`, `mremap` and the
    /// discarding `madvise`.
    pub fn mapping_dispatch(frame: &IrqFrame) -> i64 {
        with_current(|space| {
            // SAFETY: syscalls are serialized on the BSP. This table is part
            // of the current process's saved state and is copied by fork.
            let mappings = unsafe { &mut *active_private_mappings_ptr() };
            match frame.rax {
                nr::MMAP => {
                    let screen = (frame.r10 & MAP_ANONYMOUS == 0).then(|| screen_file(frame)).flatten();
                    let mut opened = (frame.r10 & MAP_ANONYMOUS == 0 && screen.is_none())
                        .then(|| read_ext4::mappable(frame.r8));
                    if let (Some(Ok((node, file))), MAP_SHARED) = (&mut opened, frame.r10 & MAP_TYPE) {
                        use crate::syscall::seals::{FUTURE_WRITE, WRITE};
                        // SAFETY: the descriptor pins the row for this call.
                        if unsafe { crate::syscall::ext4_user::seals(*node) } & (WRITE | FUTURE_WRITE) != 0 {
                            if frame.rdx & PROT_WRITE != 0 {
                                return EPERM;
                            }
                            file.writable = false;
                        }
                    }
                    let node = match opened {
                        Some(Ok((node, _))) => node,
                        _ => 0,
                    };
                    let writable = opened.as_ref().and_then(|result| result.as_ref().ok())
                        .is_some_and(|(_, file)| file.writable);
                    let offset = space.memory.alias(0);
                    let result = mmap_tracked(
                        space, mappings, frame,
                        (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                        screen.map(|(_, file)| file)
                            .or(opened.map(|result| result.map(|(_, file)| file))),
                        // SAFETY: the descriptor pins its file for this call,
                        // and the frame is a new frame seen through the direct map.
                        |node, from, count, frame| unsafe {
                            read_ext4::read_exact(node, from, count, frame.wrapping_add(offset))
                        },
                        |node, from, length| match screen {
                            Some((source, _)) => {
                                crate::syscall::screen::kernel::mapping(source, from, length).ok_or(EINVAL)
                            }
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
                        if frame.r10 & MAP_TYPE == MAP_SHARED {
                            let status = read_ext4::mark_shared_mapping(node, writable);
                            if status != 0 {
                                if let Some(size) = round_up(frame.rsi) {
                                    space.unmap(result as u64, result as u64 + size);
                                }
                                return status;
                            }
                        }
                    }
                    result
                }
                nr::MUNMAP => munmap_tracked(space, mappings, frame.rdi, frame.rsi),
                nr::MREMAP => {
                    let offset = space.memory.alias(0);
                    mremap_tracked(
                        space, mappings, frame,
                        (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                        |node, from, count, frame| unsafe {
                            read_ext4::read_private_exact(node as u16, from, count, frame.wrapping_add(offset))
                        },
                        |index| read_ext4::private_file_size(index),
                    )
                }
                nr::MADVISE => {
                    let offset = space.memory.alias(0);
                    discard_tracked(space, mappings, frame.rdi, frame.rsi,
                        |node, from, count, frame| unsafe {
                            read_ext4::read_private_exact(node as u16, from, count, frame.wrapping_add(offset))
                        },
                        |index| read_ext4::private_file_size(index))
                }
                nr::PKEY_MPROTECT if frame.r10 as u32 != u32::MAX => EINVAL,
                _ => mprotect(space, frame.rdi, frame.rsi, frame.rdx),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::user_memory::tests::{entry, pool, space, Space, FRAME_MASK, BORROWED_FLAG, RW};
    use std::vec::Vec;

    const ANONYMOUS: u64 = MAP_PRIVATE | MAP_ANONYMOUS;
    const ARENA: (u64, u64) = (0x5000_0000_0000, 0x7000_0000_0000);
    const TOP: u64 = ARENA.1;
    const SHARED_DATA: u64 = 0x8000_0000;
    const LIBRARY: File = File { node: 7, node_index: 7, size: 0x1804, readable: true, writable: false };

    fn call(hint: u64, length: u64, protection: u64, flags: u64, offset: u64) -> IrqFrame {
        IrqFrame { rdi: hint, rsi: length, rdx: protection, r10: flags, r9: offset, ..IrqFrame::default() }
    }

    fn anonymous(space: &mut Space<'_>, frame: IrqFrame) -> i64 {
        mmap(space, &frame, ARENA, None, |_, _, _| Err(-5), |_, _, _| Err(ENODEV))
    }

    fn with_file(space: &mut Space<'_>, frame: IrqFrame, file: Result<File, i64>) -> (i64, Vec<(u64, u64)>) {
        let mut reads = Vec::new();
        let result = mmap(space, &frame, ARENA, Some(file), |from, count, _| {
            reads.push((from, count));
            Ok(())
        }, |node, offset, length| {
            assert_ne!(node, 0);
            assert!(length != 0);
            Ok(SHARED_DATA + offset)
        });
        (result, reads)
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
    fn file_mappings_read_the_file_up_to_its_end() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let (at, reads) = with_file(&mut space, call(0, 0x3000, 5, MAP_PRIVATE, 0), Ok(LIBRARY));
        assert_eq!((at as u64, reads), (TOP - 0x3000, [(0, 0x1000), (0x1000, 0x804)].to_vec()));
        assert!(space.accessible(at as u64, 0x3000, false));
        // A loader maps the data segment over it, then the zero-filled rest.
        let data = at as u64 + 0x1000;
        let (at, reads) = with_file(&mut space, call(data, 0x1000, 3, MAP_PRIVATE | MAP_FIXED, 0x1000), Ok(LIBRARY));
        assert_eq!((at as u64, reads), (data, [(0x1000, 0x804)].to_vec()));
        assert!(space.accessible(data, 0x1000, true) && !space.accessible(data + 0x1000, 1, true));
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
            assert_eq!(with_file(&mut space, call(0, 1, protection, flags, 0), file).0, error);
        }
        let (at, _) = with_file(&mut space, call(0, 1, 1, MAP_SHARED, 0), Ok(LIBRARY));
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), EACCES);
        let (at, _) = with_file(&mut space, call(0, PAGE, 1, MAP_SHARED, PAGE), Ok(both));
        assert_eq!(entry(&space, at as u64) & FRAME_MASK, SHARED_DATA + PAGE);
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), 0);
        assert!(space.accessible(at as u64, PAGE, true));
        assert!(space.has_borrowed_mapping(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
        let (at, _) = with_file(&mut space, call(0, 1, 1, MAP_PRIVATE, 0), Ok(LIBRARY));
        assert_eq!(mprotect(&mut space, at as u64, PAGE, PROT_READ | PROT_WRITE), 0);
        assert!(space.accessible(at as u64, PAGE, true));
    }

    #[test]
    fn shared_file_mappings_alias_the_file_frames_without_copying_them() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let free = space.pool.free_count();
        let (at, reads) = with_file(
            &mut space,
            call(0, PAGE, 3, MAP_SHARED, PAGE),
            Ok(File { writable: true, ..LIBRARY }),
        );
        assert_eq!(reads, Vec::<(u64, u64)>::new());
        assert_eq!(at as u64, TOP - PAGE);
        assert_eq!(entry(&space, at as u64) & (FRAME_MASK | BORROWED_FLAG), SHARED_DATA + PAGE | BORROWED_FLAG);
        assert!(space.accessible(at as u64, PAGE, true));
        assert_eq!(space.pool.free_count(), free - 3);
        assert!(space.has_borrowed_mapping(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
        assert_eq!(munmap(&mut space, at as u64, PAGE), 0);
        assert_eq!(space.pool.free_count(), free - 3);
        assert!(!space.has_borrowed_mapping(SHARED_DATA + PAGE, SHARED_DATA + 2 * PAGE));
    }

    #[test]
    fn shared_file_mappings_cannot_extend_past_the_final_file_page() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let (result, reads) = with_file(&mut space, call(0, 2 * PAGE, 1, MAP_SHARED, PAGE), Ok(LIBRARY));
        assert_eq!(result, ENODEV);
        assert!(reads.is_empty());
        assert!(space.is_free(TOP - PAGE, TOP));
    }

    #[test]
    fn a_read_error_is_returned_and_unmaps_the_range() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let frame = call(0, 0x2000, 1, MAP_PRIVATE, 0);
        let result = mmap(&mut space, &frame, ARENA, Some(Ok(LIBRARY)), |from, _, _| {
            if from == 0 { Ok(()) } else { Err(-5) }
        }, |_, _, _| Err(ENODEV));
        assert_eq!(result, -5);
        assert!(space.is_free(TOP - 0x2000, TOP));
    }

    fn remap(space: &mut Space<'_>, old: u64, sizes: (u64, u64), flags: u64, target: u64) -> i64 {
        mremap(space, &IrqFrame {
            rdi: old, rsi: sizes.0, rdx: sizes.1, r10: flags, r8: target, ..IrqFrame::default()
        }, ARENA)
    }

    #[test]
    fn private_vma_record_packs_row_index_and_offset() {
        assert_eq!(core::mem::size_of::<FileMapping>(), 14);
        assert_eq!(core::mem::size_of::<FileMappings>(), 14 * FILE_MAPPING_LIMIT);
        assert_eq!(FILE_MAPPING_LIMIT, 41);
        let at = 0x2000_0000;
        let backed = FileMapping::new(at, at + 2 * PAGE, 2047, PAGE).unwrap();
        assert_eq!(backed.node_index(), 2047);
        assert_eq!(backed.offset(), PAGE);

        let maximum_offset = FileMapping::new(
            at, at + PAGE, 127, u64::from(FILE_MAPPING_OFFSET_MASK) * PAGE,
        ).unwrap();
        assert_eq!(maximum_offset.offset(), u64::from(FILE_MAPPING_OFFSET_MASK) * PAGE);
        let beyond = FileMapping::new(
            at, at + PAGE, 127, (u64::from(FILE_MAPPING_OFFSET_MASK) + 1) * PAGE,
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
            (u64::from(FILE_MAPPING_OFFSET_MASK) + 1) * PAGE,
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
            Some(Ok(LIBRARY)), |_, _, _, _| Ok(()), |_, _, _| Err(ENODEV),
        ) as u64, at);
        assert!(mappings.at(at).is_none());
        // Nothing knows the file of these pages, so they stay as they are.
        let page = entry(&space, at);
        assert_eq!(discard_tracked(&mut space, &mappings, at, PAGE, |_, _, _, _| Err(-5), |_| Err(-5)), 0);
        assert_eq!(entry(&space, at), page);
        let grow = IrqFrame { rdi: at, rsi: PAGE, rdx: 2 * PAGE, ..IrqFrame::default() };
        assert_eq!(mremap_tracked(&mut space, &mut mappings, &grow, ARENA, |_, _, _, _| Ok(()), |_| Ok(0)), ENOMEM);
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
            Some(Ok(LIBRARY)), |_, _, _, _| Ok(()), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let frame = IrqFrame {
            rdi: at + PAGE, rsi: PAGE, rdx: PAGE, r10: MREMAP_MAYMOVE | MREMAP_FIXED, r8: to,
            ..IrqFrame::default()
        };
        assert_eq!(mremap_tracked(
            &mut space, &mut mappings, &frame, ARENA, |_, _, _, _| Err(-5), |_| Err(-5),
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
            Some(Ok(LIBRARY)), |_, _, _, _| Ok(()), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let mut reads = 0;
        assert_eq!(discard_tracked(
            &mut space, &mappings, LOWEST, USER_END - LOWEST,
            |_, _, _, _| { reads += 1; Ok(()) }, |_| Ok(LIBRARY.size),
        ), ENOMEM);
        assert_eq!(reads, 1);
    }

    #[test]
    fn private_file_mapping_growth_keeps_the_file_offset_and_zero_fills_past_eof() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        let mut reads = Vec::new();
        let mapped = mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)),
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_, _, _| Err(ENODEV),
        );
        assert_eq!(mapped as u64, at);
        assert_eq!(reads, [(LIBRARY.node, 0, PAGE)].to_vec());

        let grown = mremap_tracked(
            &mut space, &mut mappings,
            &IrqFrame { rdi: at, rsi: PAGE, rdx: 3 * PAGE, ..IrqFrame::default() },
            ARENA,
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_| Ok(LIBRARY.size),
        );
        assert_eq!(grown as u64, at);
        assert_eq!(reads, [
            (LIBRARY.node, 0, PAGE),
            (LIBRARY.node, PAGE, 0x804),
        ].to_vec());
        assert!(space.is_mapped(at, at + 3 * PAGE));
        assert_eq!(mappings.exact(at, at + 3 * PAGE).unwrap().offset(), 0);
        assert_eq!(mappings.at(at + 2 * PAGE).unwrap().offset(), 0);
    }

    #[test]
    fn a_private_file_mapping_can_move_while_growing() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        let mut reads = Vec::new();
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, PAGE), ARENA,
            Some(Ok(LIBRARY)),
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_, _, _| Err(ENODEV),
        ) as u64, at);
        space.map_zero(at + PAGE, at + 2 * PAGE, RW).unwrap();

        let moved = mremap_tracked(
            &mut space, &mut mappings,
            &IrqFrame {
                rdi: at, rsi: PAGE, rdx: 2 * PAGE, r10: MREMAP_MAYMOVE,
                ..IrqFrame::default()
            },
            ARENA,
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_| Ok(LIBRARY.size),
        );
        let new = TOP - 2 * PAGE;
        assert_eq!(moved as u64, new);
        assert_eq!(reads, [
            (LIBRARY.node, PAGE, 0x804),
        ].to_vec());
        assert!(space.is_free(at, at + PAGE));
        assert!(space.is_mapped(new, new + 2 * PAGE));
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
            Some(Ok(LIBRARY)), |_, _, _, _| Ok(()), |_, _, _| Err(ENODEV),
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
        let mut reads = Vec::new();
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)),
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_, _, _| Err(ENODEV),
        ) as u64, at);
        let original_frame = entry(&space, at) & FRAME_MASK;
        assert_eq!(discard_tracked(
            &mut space, &mappings, at, PAGE,
            |node, from, count, _| { reads.push((node, from, count)); Ok(()) },
            |_| Ok(LIBRARY.size),
        ), 0);
        let restored_frame = entry(&space, at) & FRAME_MASK;
        assert_ne!(restored_frame, original_frame);
        assert_eq!(reads, [
            (LIBRARY.node, 0, PAGE),
            (LIBRARY.node, 0, PAGE),
        ].to_vec());
    }

    #[test]
    fn failed_private_file_restore_preserves_the_mapping_and_reports_the_read_error() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut mappings = FileMappings::EMPTY;
        let at = 0x2000_0000;
        assert_eq!(mmap_tracked(
            &mut space, &mut mappings, &call(at, PAGE, PROT_READ, MAP_PRIVATE, 0), ARENA,
            Some(Ok(LIBRARY)), |_, _, _, _| Ok(()), |_, _, _| Err(ENODEV),
        ) as u64, at);
        let before = entry(&space, at);
        assert_eq!(discard_tracked(
            &mut space, &mappings, at, PAGE, |_, _, _, _| Err(-5),
            |_| Ok(LIBRARY.size),
        ), -5);
        assert_eq!(entry(&space, at), before);
        assert_eq!(mappings.exact(at, at + PAGE).unwrap().node_index(), LIBRARY.node_index);
    }

    #[test]
    fn a_mapping_shrinks_grows_in_place_or_moves() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let at = 0x2000_0000;
        space.map_zero(at, at + 3 * PAGE, RW).unwrap();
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
            let (at, _) = with_file(&mut space, call(0, PAGE, 1, flags, 0), Ok(LIBRARY));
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
