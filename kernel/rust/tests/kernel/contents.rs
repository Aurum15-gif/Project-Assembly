//! What files contain: reading, changing the size, and the memory for it.

use project_rust_kernel::host as kernel;

use crate::disk::{directory, Disk, Read, Row, DIRECTORY, FILE, LINK, ROOT, SIZES};
use crate::machine::*;
use crate::mount::{refused, Mount, ARENA, CHILD, DATA, EPOCH, METADATA, UNTOUCHED};
use kernel::ext4_growth::{
    ext4_materialize_row, ext4_snapshot_allocate_growth, ext4_snapshot_plan_directory, ext4_snapshot_resize,
};
use kernel::ext4_user::{ext4_user_materialize_row, ext4_user_read_range};

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const PAGE: usize = 4096;

/// `/child` with contents that are only on the disk, and nothing in memory.
/// Each block has one letter: A, B, C and so on.
fn on_disk(block: usize, length: usize) -> Mount {
    let mount = Mount::with_blocks(block, |disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", FILE)]);
        disk.put_file(CHILD, &letters(block, length));
    });
    assert_eq!(mount.call(nr::ACCESS, &[mount.text("child"), 0]), 0);
    mount.reads();
    mount
}

fn letters(block: usize, length: usize) -> Vec<u8> {
    (0..length).map(|index| b'A' + (index / block) as u8).collect()
}

/// Read from `/child` at an offset. The rest of the buffer stays as it is.
fn reads(mount: &Mount, fd: u64, offset: u64, length: usize) -> Result<Vec<u8>, i64> {
    let to = mount.room(length + 9) + 1;
    let count = mount.call(nr::PREAD64, &[fd, to, length as u64, offset]);
    let found = count.max(0) as usize;
    assert_eq!(mount.read(to - 1, 1), [UNTOUCHED]);
    let rest = length + 1 - found;
    assert_eq!(mount.read(to + found as u64, rest), vec![UNTOUCHED; rest]);
    if count < 0 { Err(count) } else { Ok(mount.read(to, found)) }
}

#[test]
fn a_file_that_is_not_in_memory_is_read_from_the_disk() {
    let mount = on_disk(PAGE, 3 * PAGE);
    let fd = mount.open("child", O_RDONLY);
    mount.lose_block(CHILD, 1);
    mount.put_hole(CHILD, 1);
    // Whatever else was changed or could not be saved.
    set! { kernel_user_snapshot_dirty = 1; ext4_writeback_failed = 1; }
    let text = [vec![b'A'; PAGE - 9], vec![0; PAGE], vec![b'C'; 12]].concat();
    assert_eq!(reads(&mount, fd, 9, text.len()), Ok(text));
    assert_eq!(reads(&mount, fd, 3 * PAGE as u64 - 3, 8), Ok(b"CCC".to_vec()));
    assert_eq!(reads(&mount, fd, 3 * PAGE as u64, 8), Ok(vec![]));
    assert_eq!(mount.file(CHILD).data, 0);
}

#[test]
fn a_file_in_memory_is_read_from_there() {
    let mount = Mount::small();
    let fd = mount.open("child", O_RDONLY);
    assert_eq!(reads(&mount, fd, 1, 3), Ok(b"ell".to_vec()));
    mount.load(mount.at(CHILD));
    mount.set_contents(CHILD, b"HELLO");
    mount.reads();
    for (changes, failed) in [(0, 0), (1, 0), (2, 0), (0, 1)] {
        set! { kernel_user_snapshot_dirty = changes; ext4_writeback_failed = failed; }
        assert_eq!(reads(&mount, fd, 1, 3), Ok(b"ELL".to_vec()));
    }
    assert_eq!(mount.reads(), []);
}

#[test]
fn a_read_stops_at_a_block_that_cannot_be_read() {
    let mount = on_disk(PAGE, 3 * PAGE);
    let fd = mount.open("child", O_RDONLY);
    let size = 2 * PAGE;
    mount.with_block(CHILD, 0, None, || assert_eq!(reads(&mount, fd, 0, size), Err(EIO)));
    mount.with_block(CHILD, 1, None, || assert_eq!(reads(&mount, fd, 0, size), Ok(vec![b'A'; PAGE])));
    drop(mount);
    let mount = on_disk(1024, 8 * 1024);
    let fd = mount.open("child", O_RDONLY);
    let start = [vec![b'A'; 4], vec![b'B'; 1024]].concat();
    mount.with_block(CHILD, 2, None, || assert_eq!(reads(&mount, fd, 1020, 6000), Ok(start)));
}

#[test]
fn a_read_checks_the_file_and_where_it_goes() {
    let mount = on_disk(1024, 1024);
    let row = mount.at(CHILD);
    let to = mount.room(8);
    // SAFETY: the kernel checks every one of these addresses.
    let read = |row, offset, length, to| unsafe { ext4_user_read_range(row, offset, length, to) };
    assert_eq!(read(0, 0, 0, 0), 0);
    assert_eq!(read(row, u64::MAX, 8, to), 0);
    for (row, to) in [(row + 1, to), (row, 0), (row, u64::MAX - 1)] {
        assert_eq!(read(row, 0, 8, to), EIO);
    }
    assert_eq!((mount.reads(), mount.read(to, 8)), (vec![], vec![UNTOUCHED; 8]));
}

#[test]
fn a_file_is_copied_without_the_program() {
    const O_RDWR: u64 = 2;
    const O_APPEND: u64 = 0x400;
    let mount = Mount::small();
    let (from, to) = (mount.open("child", O_RDONLY), mount.call(nr::OPEN, &[mount.text("copy"), O_RDWR | 0x40, 0o644]) as u64);
    let offsets = mount.words(&[1, 2, u64::MAX]);
    let place = |index: u64| offsets + 8 * index;
    let offset = |index| u64::from_le_bytes(mount.read(place(index), 8).try_into().unwrap());
    let copied = || {
        let to = mount.room(16);
        let count = mount.call(nr::PREAD64, &[mount.open("copy", O_RDONLY), to, 16, 0]);
        mount.read(to, count as usize)
    };
    // The positions of the files move, unless there are others.
    calls!(mount; 3 => SENDFILE(to, from, 0, 3); 2 => SENDFILE(to, from, 0, 9); 0 => SENDFILE(to, from, 0, 9););
    assert_eq!(copied(), b"hello");
    calls!(mount; 4 => SENDFILE(to, from, place(0), 9); 5 => LSEEK(from, 0, 1););
    assert_eq!((offset(0), copied()), (5, b"helloello".to_vec()));
    calls!(mount;
        0 => LSEEK(from, 0, 0);
        2 => COPY_FILE_RANGE(from, 0, to, place(1), 2, 0);
        2 => LSEEK(from, 0, 1);
        9 => LSEEK(to, 0, 1);
    );
    assert_eq!((offset(1), copied()), (4, b"heheoello".to_vec()));
    let (writer, end) = (mount.open("copy", O_WRONLY), mount.open("copy", O_WRONLY | O_APPEND));
    calls!(mount;
        EBADF => SENDFILE(to, writer, 0, 1);
        EBADF => SENDFILE(from, to, 0, 1);
        EINVAL => SENDFILE(end, from, 0, 1);
        EINVAL => SENDFILE(to, from, place(2), 1);
        EBADF => COPY_FILE_RANGE(from, 0, end, 0, 1, 0);
        // Within one file the two parts must not touch.
        EINVAL => COPY_FILE_RANGE(to, place(0), to, place(1), 2, 0);
        1 => COPY_FILE_RANGE(to, place(0), to, place(1), 1, 0);
    );
    assert_eq!(copied(), b"heheeello");
}

fn load(row: u64) -> i64 {
    // SAFETY: the disk is mounted, and the kernel checks the address.
    unsafe { ext4_user_materialize_row(row) }
}

#[test]
fn a_file_is_in_memory_only_if_all_of_it_can_be_read() {
    let mount = on_disk(1024, 1027);
    let row = mount.at(CHILD);
    mount.with_block(CHILD, 1, None, || assert_eq!(load(row), EIO));
    assert_eq!(mount.reads(), [Read::Inode(CHILD), Read::Block(CHILD, 0), Read::Block(CHILD, 1)]);
    // The memory is free again.
    assert_eq!((mount.header().used, mount.free_blocks()), (2048, vec![0, 1]));
    assert_eq!((mount.file(CHILD).data, mount.changed(CHILD), mount.reserved(CHILD)), (0, 0, 0));
    assert_eq!(seen!(kernel_user_snapshot_dirty), 0);
    assert_eq!(load(row), 0);
    assert_eq!((mount.header().used, mount.free_blocks()), (2048, vec![]));
    let start = mount.arena_block(0);
    assert_eq!(mount.file(CHILD).data, start);
    assert_eq!(mount.read(start, 2048), [vec![b'A'; 1024], b"BBB".to_vec(), vec![0; 1021]].concat());
    assert_eq!(mount.reads().len(), 3);
    assert_eq!(load(row), 0);
    assert_eq!(mount.reads(), []);
}

#[test]
fn a_directory_comes_into_memory_only_if_it_is_whole() {
    let mount = Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY)]);
        disk.put_names(CHILD, ROOT, &[]);
    });
    calls!(mount; 0 => ACCESS(mount.text("child"), 0););
    mount.set_header(crate::disk::Header { capacity: 3072, used: 3072, ..mount.header() });
    mount.set_free(&[1]);
    let row = mount.at(CHILD);
    mount.with_block(CHILD, 0, Some(vec![0; 1024]), || assert_eq!(load(row), EIO));
    assert_eq!((mount.file(CHILD).data, mount.free_blocks()), (0, vec![1]));
    assert_eq!(load(row), 0);
    assert_eq!((mount.file(CHILD).data, mount.free_blocks()), (mount.arena_block(1), vec![]));
    assert_eq!(mount.contents(row), directory(1024, CHILD, ROOT, &[]));
}

#[test]
fn an_empty_file_needs_no_memory() {
    let mount = on_disk(1024, 0);
    let row = mount.at(CHILD);
    for row in [0, row + 1, mount.address(mount.count())] {
        // SAFETY: the kernel checks the address.
        assert_eq!((load(row), unsafe { ext4_materialize_row(row) }), (EIO, EIO));
    }
    assert_eq!(mount.reads(), []);
    assert_eq!(load(row), 0);
    assert_eq!((mount.header().used, mount.file(CHILD).data), (0, mount.arena_block(0)));
}

#[test]
fn a_file_that_does_not_fit_stays_on_the_disk() {
    let mount = on_disk(1024, 4096);
    mount.set_header(crate::disk::Header { capacity: 1024, ..mount.header() });
    let row = mount.at(CHILD);
    assert_eq!(load(row), ENOSPC);
    mount.change(CHILD, |row| (row.kind, row.size) = (LINK, 50));
    assert_eq!(load(row), EIO);
    assert_eq!((mount.header().used, mount.file(CHILD).data, mount.reads()), (0, 0, vec![]));
}

#[test]
fn a_file_is_read_before_it_gets_shorter() {
    let mount = on_disk(1024, 2048);
    let path = mount.text("child");
    mount.with_block(CHILD, 0, None, || {
        calls!(mount;
            0 => TRUNCATE(path, 2048);
            EIO => TRUNCATE(path, 5);
        );
    });
    assert_eq!((mount.file(CHILD).data, mount.file(CHILD).size), (0, 2048));
    calls!(mount; 0 => TRUNCATE(path, 5););
    assert_eq!(mount.contents(mount.at(CHILD)), b"AAAAA");
    assert_eq!((mount.reserved(CHILD), mount.changed(CHILD)), (1024, DATA | METADATA));
    assert_eq!(seen!(kernel_user_snapshot_dirty), 2);
    calls!(mount; 0 => FTRUNCATE(mount.open("child", O_WRONLY), 3););
    assert_eq!(mount.contents(mount.at(CHILD)), b"AAA");
}

#[test]
fn only_files_that_can_be_written_change_their_size() {
    let mount = Mount::small();
    let path = mount.text("child");
    let (to_read, to_write) = (mount.open("child", O_RDONLY), mount.open("child", O_WRONLY));
    refused!(mount;
        EINVAL => TRUNCATE(0, 1u64 << 63);
        EISDIR => TRUNCATE(mount.text("/"), 0);
        ENOENT => TRUNCATE(mount.text("missing"), 0);
        -27 => TRUNCATE(path, (1u64 << 39) + 1); // EFBIG
        EBADF => FTRUNCATE(9, 1u64 << 63);
        EINVAL => FTRUNCATE(0, 1);
        EINVAL => FTRUNCATE(to_read, 2);
    );
    put(mount.machine.open_file(), kernel::fd_table::EXT4_FD_IN_USE_OFFSET, 0u32);
    refused!(mount; EBADF => FTRUNCATE(to_read, 2););
    calls!(mount; 0 => FTRUNCATE(to_write, 2););
}

fn reserve(bytes: usize) -> u64 {
    // SAFETY: a disk is mounted.
    unsafe { ext4_snapshot_allocate_growth(bytes as u32) as u64 }
}

fn fits(row: u64, size: usize, child: usize) -> bool {
    // SAFETY: a disk is mounted, and the kernel checks the address.
    unsafe { ext4_snapshot_plan_directory(row, size as u32, child as u32) != 0 }
}

fn resize(row: u64, size: usize) -> i64 {
    // SAFETY: as above.
    unsafe { ext4_snapshot_resize(row, size) }
}

/// A file of this kind at a block of the memory for contents. `used` blocks
/// are taken, except for `free`, and there are `capacity`.
fn in_memory(kind: u32, size: usize, block: usize, used: usize, capacity: usize, free: &[usize]) -> Mount {
    let mount = on_disk(PAGE, size);
    let (used, capacity) = ((used * PAGE) as u32, (capacity * PAGE) as u32);
    mount.set_header(crate::disk::Header { used, capacity, ..mount.header() });
    mount.set_free(free);
    let data = mount.arena_block(block);
    mount.write(data, &letters(PAGE, size));
    mount.change(CHILD, |row| (row.data, row.kind) = (data, kind));
    mount
}

const BLOCKS: usize = ARENA / PAGE;

#[test]
fn memory_is_taken_from_the_first_gap_that_is_large_enough() {
    for size in SIZES {
        let mount = Mount::with_blocks(size, |disk: &Disk| disk.put_names(ROOT, ROOT, &[]));
        let tail = ARENA / size - 2;
        let set_used = |blocks: usize| {
            mount.set_header(crate::disk::Header { used: (blocks * size) as u32, ..mount.header() });
        };
        set_used(tail);
        let mut free = vec![1, 3, 4, 5, 8, 9];
        mount.set_free(&free);
        let mut used = tail;
        for (count, place) in
            [(2, Some(3)), (3, None), (1, Some(1)), (2, Some(8)), (2, Some(tail)), (1, Some(5)), (1, None)]
        {
            let expected = place.map_or(0, |place| mount.arena_block(place));
            assert_eq!(reserve(count * size), expected, "{count} blocks of {size}");
            if let Some(place) = place {
                free.retain(|block| !(place..place + count).contains(block));
                used = used.max(place + count);
            }
            assert_eq!((mount.free_blocks(), mount.header().used as usize), (free.clone(), used * size));
        }
    }
}

#[test]
fn a_new_file_can_have_the_memory_that_its_directory_leaves() {
    for remaining in 0..4 {
        let mount = in_memory(DIRECTORY, PAGE, 0, BLOCKS - remaining, BLOCKS, &[]);
        let row = mount.at(CHILD);
        for child in 0..3 {
            let answer = mount.unchanged(|| fits(row, 2 * PAGE, child * PAGE));
            assert_eq!(answer, remaining >= 2 && child <= 1, "{remaining} left, {child} for the file");
        }
    }
    // Something is behind the directory, so it moves.
    let mount = in_memory(DIRECTORY, PAGE, 0, 2, 4, &[]);
    let before = mount.file(CHILD);
    assert!(fits(mount.at(CHILD), 2 * PAGE, PAGE));
    assert_eq!(resize(mount.at(CHILD), 2 * PAGE), 0);
    let (size, data) = (2 * PAGE as u32, mount.arena_block(2));
    assert_eq!(mount.file(CHILD), Row { size, data, blocks: 16, ..before });
    assert_eq!((mount.reserved(CHILD), mount.changed(CHILD)), (size, DATA | METADATA));
    assert_eq!((mount.free_blocks(), mount.header().used as usize), (vec![0], 4 * PAGE));
    assert_eq!(mount.read(data, PAGE), [b'A'; PAGE]);
    assert_eq!(reserve(PAGE), mount.arena_block(0));
}

#[test]
fn a_file_that_grows_has_zeros_behind_its_old_end() {
    let mount = in_memory(FILE, 5, 0, 6, 6, &[3, 4]);
    let row = mount.at(CHILD);
    let place = mount.arena_block(3);
    mount.write(place, &[UNTOUCHED; 2 * PAGE]);
    let state = |mount: &Mount| (mount.file(CHILD).data, mount.reserved(CHILD) as usize / PAGE, mount.free_blocks());
    assert_eq!(resize(row, PAGE + 1), 0);
    assert_eq!(mount.read(place, 2 * PAGE), [b"AAAAA".to_vec(), vec![0; 2 * PAGE - 5]].concat());
    assert_eq!(state(&mount), (place, 2, vec![0]));
    assert_eq!((mount.file(CHILD).blocks, mount.changed(CHILD)), (16, DATA | METADATA));
    // What a shorter file leaves is free, and is taken again.
    assert_eq!(resize(row, 2), 0);
    assert_eq!(state(&mount), (place, 1, vec![0, 4]));
    assert_eq!(resize(row, 2 * PAGE), 0);
    assert_eq!(mount.read(place, 2 * PAGE), [b"AA".to_vec(), vec![0; 2 * PAGE - 2]].concat());
    assert_eq!(state(&mount), (place, 2, vec![0]));
    // Changes that cannot be saved stay that way.
    assert_eq!(seen!(kernel_user_snapshot_dirty), 2);
    set! { kernel_user_snapshot_dirty = 1; }
    assert_eq!(resize(row, 0), 0);
    let empty = mount.file(CHILD);
    assert_eq!((empty.size, empty.blocks, empty.data), (0, 0, place));
    assert_eq!(seen!(kernel_user_snapshot_dirty), 1);
}

#[test]
fn a_file_can_move_onto_its_old_place() {
    let mount = in_memory(FILE, 2 * PAGE, 1, 4, 4, &[0]);
    assert_eq!(resize(mount.at(CHILD), 3 * PAGE), 0);
    assert_eq!(mount.file(CHILD).data, mount.arena_block(0));
    let text = [letters(PAGE, 2 * PAGE), vec![0; PAGE]].concat();
    assert_eq!(mount.contents(mount.at(CHILD)), text);
    // Its last block is the one that it has taken from behind itself.
    assert_eq!((mount.free_blocks(), mount.reserved(CHILD) as usize), (vec![], 3 * PAGE));
}

#[test]
fn only_a_new_size_changes_the_times() {
    let mount = in_memory(FILE, 5, 0, 1, 4, &[]);
    let row = mount.at(CHILD);
    assert_eq!(mount.unchanged(|| resize(row, 5)), 0);
    assert_eq!(resize(row, 6), 0);
    let [accessed, contents, any] = mount.times(mount.index(CHILD));
    assert_eq!((accessed, contents), ((0, 0), any));
    assert!(contents.0 >= EPOCH);
}

#[test]
fn a_file_that_cannot_grow_stays_as_it_is() {
    let mount = in_memory(FILE, 5, 0, 1, 1, &[]);
    let row = mount.at(CHILD);
    mount.unchanged(|| {
        for row in [0, row - 1, mount.address(mount.count())] {
            assert_eq!((resize(row, 1), fits(row, PAGE, 0)), (ENOSPC, false));
        }
        for size in [PAGE + 1, ARENA + 1, usize::MAX] {
            assert_eq!(resize(row, size), ENOSPC);
        }
        for bytes in [0, PAGE - 1, 2 * PAGE, u32::MAX as usize] {
            assert_eq!(reserve(bytes), 0);
        }
    });
    // The memory of the file itself is marked as free.
    mount.set_free(&[0]);
    assert_eq!(mount.unchanged(|| resize(row, 100)), ENOSPC);
}
