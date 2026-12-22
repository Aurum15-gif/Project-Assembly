//! Linux `mmap`, `munmap` and `mprotect` for the running process.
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

const EPERM: i64 = -1;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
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
    pub size: u64,
    pub readable: bool,
    pub writable: bool,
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

/// `file` is the descriptor's file or the error of looking it up, and `None`
/// for an anonymous mapping. `read(offset, count, frame)` copies file bytes
/// to the start of a frame.
fn mmap<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, frame: &IrqFrame, arena: (u64, u64),
    file: Option<Result<File, i64>>,
    mut read: impl FnMut(u64, u64, u64) -> Result<(), i64>,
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
            let physical = match shared_backing(file.node, offset, size) {
                Ok(physical) => physical,
                Err(error) => return error,
            };
            return match space.map_borrowed(
                start, start + size, physical, access(protection), !file.writable,
            ) {
                Ok(()) => start as i64,
                Err(error) => errno(error),
            };
        }
    }
    let mut fill = |index: u64, frame: u64| {
        let Some(file) = file else { return Ok(()) };
        let from = offset + index * PAGE;
        let count = file.size.saturating_sub(from).min(PAGE);
        if count == 0 { Ok(()) } else { read(from, count, frame) }
    };
    let fill = file.is_some().then_some(&mut fill);
    match space.map(start, start + size, access(protection), false, fill) {
        Ok(()) => start as i64,
        Err(error) => errno(error),
    }
}

fn munmap<M: Memory, const WORDS: usize>(
    space: &mut AddressSpace<'_, M, WORDS>, address: u64, length: u64,
) -> i64 {
    if address & PAGE_MASK != 0 || address > USER_END || length > USER_END - address {
        return EINVAL;
    }
    match round_up(length) {
        None | Some(0) => EINVAL,
        Some(size) => {
            space.unmap(address, address + size);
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

    /// Handle `mmap`, `munmap`, `mprotect` and `pkey_mprotect`.
    pub fn mapping_dispatch(frame: &IrqFrame) -> i64 {
        with_current(|space| match frame.rax {
            nr::MMAP => {
                let opened = (frame.r10 & MAP_ANONYMOUS == 0).then(|| read_ext4::mappable(frame.r8));
                let node = match opened {
                    Some(Ok((node, _))) => node,
                    _ => 0,
                };
                let writable = opened.as_ref().and_then(|result| result.as_ref().ok())
                    .is_some_and(|(_, file)| file.writable);
                let offset = space.memory.alias(0);
                let result = mmap(
                    space, frame, (word!(kernel_user_mmap_base), word!(kernel_user_mmap_limit)),
                    opened.map(|result| result.map(|(_, file)| file)),
                    // SAFETY: the descriptor pins its file for this call, and
                    // the frame is a new one, seen through the direct map.
                    |from, count, frame| unsafe {
                        read_ext4::read_exact(node, from, count, frame.wrapping_add(offset))
                    },
                    |node, from, length| read_ext4::shared_mapping(node, from, length),
                );
                if node != 0 && result >= 0 {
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
            nr::MUNMAP => munmap(space, frame.rdi, frame.rsi),
            nr::PKEY_MPROTECT if frame.r10 as u32 != u32::MAX => EINVAL, // No key exists.
            _ => mprotect(space, frame.rdi, frame.rsi, frame.rdx),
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
    const LIBRARY: File = File { node: 7, size: 0x1804, readable: true, writable: false };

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
