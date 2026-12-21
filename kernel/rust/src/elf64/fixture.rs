//! Build the bootstrap ELF at compile time. All six program headers share
//! the original page-aligned file offset. Only the RX load has file bytes.

use super::initial_stack::{BOOTSTRAP_SEGMENT_COUNT, BOOTSTRAP_STACK_BASE, BOOTSTRAP_STACK_PAGE_COUNT};
use super::plan::{EHDR_SIZE, ET_EXEC, PAGE_SIZE, PF_R, PF_W, PF_X, PHDR_SIZE};

const ENTRY: u64 = 0x400000;
const TEXT: &[u8; 0xfff] = include_bytes!(concat!(env!("OUT_DIR"), "/bootstrap.bin"));
const OFFSET: usize = PAGE_SIZE as usize;
pub(super) const SIZE: usize = OFFSET + TEXT.len();

const fn put<const N: usize>(out: &mut [u8; SIZE], at: usize, bytes: [u8; N]) {
    let mut i = 0;
    while i < N {
        out[at + i] = bytes[i];
        i += 1;
    }
}

const fn image() -> [u8; SIZE] {
    let mut out = [0; SIZE];
    put(&mut out, 0, *b"\x7fELF\x02\x01\x01");
    put(&mut out, 16, (ET_EXEC as u16).to_le_bytes());
    put(&mut out, 18, 62u16.to_le_bytes()); // EM_X86_64
    put(&mut out, 20, 1u32.to_le_bytes());
    put(&mut out, 24, ENTRY.to_le_bytes());
    put(&mut out, 32, EHDR_SIZE.to_le_bytes());
    put(&mut out, 52, (EHDR_SIZE as u16).to_le_bytes());
    put(&mut out, 54, (PHDR_SIZE as u16).to_le_bytes());
    put(&mut out, 56, ((BOOTSTRAP_SEGMENT_COUNT + 1) as u16).to_le_bytes());
    put(&mut out, 58, (EHDR_SIZE as u16).to_le_bytes());

    let rw = PF_R | PF_W;
    let size = TEXT.len() as u64;
    let headers = [
        (1u32, PF_R | PF_X, ENTRY, size, size, PAGE_SIZE),
        (1, rw, ENTRY + PAGE_SIZE, 0, 16, PAGE_SIZE),
        (1, rw, BOOTSTRAP_STACK_BASE, 0, BOOTSTRAP_STACK_PAGE_COUNT * PAGE_SIZE, PAGE_SIZE),
        (1, rw, 0x402000, 0, 16 * PAGE_SIZE, PAGE_SIZE),
        (1, rw, 0x1000_0000, 0, 64 * PAGE_SIZE, PAGE_SIZE),
        // The TLS template describes a subset of the writable BSS load.
        (7, PF_R, ENTRY + PAGE_SIZE, 0, 8, 8),
    ];
    let mut i = 0;
    while i < headers.len() {
        let (kind, flags, va, filesz, memsz, alignment) = headers[i];
        let at = EHDR_SIZE as usize + i * PHDR_SIZE as usize;
        put(&mut out, at, kind.to_le_bytes());
        put(&mut out, at + 4, flags.to_le_bytes());
        put(&mut out, at + 8, PAGE_SIZE.to_le_bytes());
        put(&mut out, at + 16, va.to_le_bytes());
        put(&mut out, at + 32, filesz.to_le_bytes());
        put(&mut out, at + 40, memsz.to_le_bytes());
        put(&mut out, at + 48, alignment.to_le_bytes());
        i += 1;
    }
    put(&mut out, OFFSET, *TEXT);
    out
}

// The linker puts this byte array first in page-aligned read-only storage
// and exports the exclusive end. No trailing alignment is part of the ELF.
#[used]
#[cfg_attr(target_os = "none", link_section = ".bootstrap_image")]
#[no_mangle]
pub static kernel_elf64_test_image: [u8; SIZE] = image();

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf64::{initial_stack::BOOTSTRAP_TOTAL_PAGES, page_plan::build_page_plan, parse::build_plan, plan::*};

    #[test]
    fn generated_image_round_trips_through_both_real_planners() {
        let bytes = &kernel_elf64_test_image;
        let mut plan = LoadPlan::default();
        assert_eq!(build_plan(&bytes[..OFFSET], &mut plan), STATUS_BOUNDS);
        assert_eq!(build_plan(bytes, &mut plan), STATUS_OK);
        assert_eq!((plan.entry_point, plan.segment_count), (ENTRY, 5));
        let mut pages = PagePlan::default();
        assert_eq!(build_page_plan(&plan, &mut pages), 0);
        assert_eq!(pages.total_page_count, BOOTSTRAP_TOTAL_PAGES);
        for (i, (base, count)) in [(ENTRY, 1), (0x401000, 1), (0x70000000, 4),
            (0x402000, 16), (0x10000000, 64)].into_iter().enumerate()
        {
            let segment = pages.segments[i];
            assert_eq!((segment.virtual_page_base, segment.page_count), (base, count));
            assert_eq!(segment.file_size, if i == 0 { 0xfff } else { 0 });
            assert_eq!(segment.map_flags, if i == 0 { PAGE_MAP_USER } else { PAGE_MAP_USER | PAGE_MAP_NX | PAGE_MAP_WRITE });
        }
    }

    #[test]
    fn qemu_can_patch_only_the_expected_write_and_exit_instructions() {
        let write = [0x83, 0xf8, 7, 0x74, 2, 0x0f, 0x0b];
        let exit = [0xb8, 60, 0, 0, 0, 0xbf, 42, 0, 0, 0, 0x0f, 5, 0x0f, 0x0b];
        assert_eq!(&TEXT[..0x16], &[
            0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xbe, 0, 8, 0x40, 0, 0xba, 7, 0, 0, 0, 0x0f, 5,
        ]);
        assert_eq!(&TEXT[0x16..0x1d], &write);
        assert_eq!(&TEXT[0x5a9..0x5b7], &exit);
        assert_eq!(TEXT.windows(write.len()).filter(|w| *w == write).count(), 1);
        assert_eq!(TEXT.windows(exit.len()).filter(|w| *w == exit).count(), 1);
        assert_eq!(&TEXT[0x800..0x813], b"hello\r\n\0/hello.txt\0");
        assert_eq!(&TEXT[0x813..0x844], b"Overwritten in place by the Project Assembly OS.\n");
        assert_eq!(&TEXT[0x844..0x87f], b"Project Assembly: CPL3 ext4 open/read verified /hello.txt\r\n");
    }
}
