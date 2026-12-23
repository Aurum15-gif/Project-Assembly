//! Which rows of the file table can be used again, and when.

use project_rust_kernel::host as kernel;

use crate::disk::{Disk, Header, Row, DIRECTORY, FILE, ROOT, ROWS};
use crate::machine::{put, set, FILE_ROW};
use kernel::ext4_rows::{ext4_reclaim_at_syscall_boundary, ext4_snapshot_reusable_row};
use kernel::fd_table::EXT4_FD_IN_USE_OFFSET;

/// A full table: the root directory and files with one name each.
fn full() -> Disk {
    let disk = Disk::new(1024);
    disk.set_header(Header { count: ROWS as u32, ..disk.header() });
    let root = disk.address(0);
    let first = Row { inode: ROOT, mode: 0o040755, links: 2, parent: root, kind: DIRECTORY, references: 1, ..Row::default() };
    first.store(root);
    for index in 1..ROWS {
        let inode = 11 + index as u32;
        Row { inode, mode: 0o100644, links: 1, kind: FILE, ..first }.store(disk.address(index));
    }
    disk
}

fn change(disk: &Disk, index: usize, change: impl FnOnce(&mut Row)) {
    let mut row = disk.row(index);
    change(&mut row);
    row.store(disk.address(index));
}

/// Take the last name of a file away.
fn delete(disk: &Disk, index: usize) {
    change(disk, index, |row| row.links = 0);
}

/// Make a deleted directory of a row.
fn delete_directory(disk: &Disk, index: usize, parent: usize) {
    let parent = disk.address(parent);
    change(disk, index, |row| (row.links, row.kind, row.parent) = (0, DIRECTORY, parent));
}

/// Fill one of the kernel's records of open files. Those from [`FILE_ROW`] on
/// are for regular files.
fn open(disk: &Disk, slot: usize, row: u64, in_use: bool) {
    let record = disk.machine.open_row(slot);
    put(record, EXT4_FD_IN_USE_OFFSET, u32::from(in_use));
    put(record, if slot < FILE_ROW { 0 } else { 24 }, row);
}

/// The row that the next new file gets.
fn reusable(disk: &Disk) -> Option<usize> {
    // SAFETY: the table is complete.
    let row = unsafe { ext4_snapshot_reusable_row() };
    (row != 0).then(|| (row - disk.address(0)) as usize / size_of::<Row>())
}

#[test]
fn an_empty_row_comes_before_one_of_a_deleted_file() {
    let disk = full();
    assert_eq!(reusable(&disk), None);
    change(&disk, 2, |row| (row.inode, row.links) = (0, 0));
    delete(&disk, 3);
    assert_eq!(reusable(&disk), Some(2));
}

#[test]
fn a_deleted_file_keeps_its_row_while_it_is_used() {
    let disk = full();
    (1..7).for_each(|index| delete(&disk, index));
    change(&disk, 1, |row| row.inode = 10); // One of the disk's own files.
    change(&disk, 2, |row| row.links = 1);
    set! { kernel_user_cwd_node = disk.address(3); }
    open(&disk, 0, disk.address(4), true);
    open(&disk, FILE_ROW, disk.address(5), true);
    assert_eq!(reusable(&disk), Some(6));
}

#[test]
fn every_open_file_counts_until_it_is_closed() {
    let disk = full();
    delete_directory(&disk, 1, 1);
    delete(&disk, 2);
    open(&disk, FILE_ROW - 1, disk.address(1), true);
    open(&disk, 2 * FILE_ROW - 1, disk.address(2), true);
    assert_eq!(reusable(&disk), None);
    open(&disk, FILE_ROW - 1, disk.address(1), false);
    assert_eq!(reusable(&disk), Some(1));
}

#[test]
fn a_deleted_directory_stays_for_the_dots_of_those_in_it() {
    let disk = full();
    (1..4).for_each(|index| delete_directory(&disk, index, index - 1));
    assert_eq!(reusable(&disk), Some(3));
    // Files have no such entry, and rows behind the end do not count.
    let parent = disk.address(1);
    change(&disk, 2, |row| (row.links, row.kind, row.parent) = (1, FILE, parent));
    change(&disk, 3, |row| (row.links, row.parent) = (1, parent));
    disk.set_header(Header { count: 3, ..disk.header() });
    assert_eq!(reusable(&disk), Some(1));
    disk.set_header(Header { count: 4, ..disk.header() });
    assert_eq!(reusable(&disk), None);
}

#[test]
fn a_table_with_an_impossible_length_has_no_row() {
    let disk = full();
    delete(&disk, ROWS - 1);
    assert_eq!(reusable(&disk), Some(ROWS - 1));
    for count in [0, ROWS as u32 - 1, ROWS as u32 + 1, u32::MAX] {
        disk.set_header(Header { count, ..disk.header() });
        assert_eq!(reusable(&disk), None);
    }
}

/// As at the end of a system call. The first rows that became free.
fn reclaimed(disk: &Disk) -> Vec<usize> {
    // SAFETY: the table is complete.
    unsafe { ext4_reclaim_at_syscall_boundary() };
    (0..ROWS).filter(|&index| disk.row(index).inode == 0).collect()
}

/// The rows that one system call can need.
const WANTED: usize = 64;

#[test]
fn rows_become_free_before_the_table_is_full() {
    let disk = full();
    // SAFETY: the disk holds the lock of the kernel's tables.
    unsafe {
        kernel::ext4_snapshot_dirty_rows[1] = 1;
        kernel::ext4_snapshot_capacities[2] = 4096;
    }
    set! { kernel_user_cwd_node = disk.address(3); }
    open(&disk, 0, disk.address(4), true);
    open(&disk, FILE_ROW, disk.address(5), true);
    assert_eq!(reclaimed(&disk), (6..6 + WANTED).collect::<Vec<_>>());
    // Now enough are free, so nobody looks for more.
    let row = Row { inode: 17, ..disk.row(1) };
    row.store(disk.address(6));
    assert_eq!(reclaimed(&disk), (7..6 + WANTED).collect::<Vec<_>>());
}

#[test]
fn changes_that_are_not_saved_keep_only_their_own_rows() {
    let disk = full();
    set! { kernel_user_snapshot_dirty = 2; }
    for index in 1..5 {
        // SAFETY: the disk holds the lock of the kernel's tables.
        unsafe { kernel::ext4_snapshot_dirty_rows[index] = 1 << index };
    }
    assert_eq!(reclaimed(&disk), (5..5 + WANTED).collect::<Vec<_>>());
}

#[test]
fn no_row_is_taken_without_need_or_after_a_failed_save() {
    let disk = full();
    set! { ext4_writeback_failed = 1; }
    assert_eq!(reclaimed(&disk), []);
    set! { ext4_writeback_failed = 0; }
    disk.set_header(Header { count: ROWS as u32 - 16, ..disk.header() });
    assert_eq!(reclaimed(&disk), []);
}

#[test]
fn addresses_that_are_no_rows_keep_nothing() {
    let disk = full();
    set! { kernel_user_cwd_node = disk.address(0) + 1; }
    open(&disk, 0, disk.address(ROWS), true);
    open(&disk, FILE_ROW, disk.address(2) + 1, true);
    assert_eq!(reclaimed(&disk)[..2], [1, 2]);
}
