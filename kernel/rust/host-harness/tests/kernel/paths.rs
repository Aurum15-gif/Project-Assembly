//! From a path to the row of a file.

use std::sync::Mutex;

use project_rust_host_harness as kernel;

use crate::disk::{
    directory, directory_inode, file_inode, link_inode, short_link, Disk, Row, DIRECTORY, FILE, LINK, OWNER, ROOT, SIZES,
};
use crate::machine::at;
use kernel::ext4_lookup::{ext4_namespace_lookup, FLAG_DEMAND, FLAG_FOLLOW_FINAL, FLAG_REAL_IDS, FLAG_SEARCH_PERMISSION};

const ENOENT: u32 = 2;
const EIO: u32 = 5;
const ENOTDIR: u32 = 20;
const EINVAL: u32 = 22;
const ENAMETOOLONG: u32 = 36;
const ELOOP: u32 = 40;

type Found = Result<u32, u32>;

/// Look for `path` from the directory in row `start`. Returns its row.
fn look_from(disk: &Disk, start: u64, path: &[u8], flags: u32, permission: u64) -> Result<u64, u32> {
    let mut path = [path, b"\0"].concat();
    let mut space = vec![0u8; 8192];
    let mut found = 0u64;
    // SAFETY: the path ends in a zero, and all of the memory is live.
    let status = unsafe {
        ext4_namespace_lookup(
            disk.namespace(), start, at(&mut path[..]), flags | FLAG_DEMAND, at(&mut space[..]), at(&mut found), permission,
        )
    };
    if status == 0 { Ok(found) } else { Err(status) }
}

fn look(disk: &Disk, path: &[u8], flags: u32) -> Found {
    look_from(disk, disk.address(0), path, flags, 0).map(|row| Row::at(row).inode)
}

/// `/bin/{busybox,sh->busybox}`, `/tests/run.sh`, and links that loop, lead
/// nowhere or go up.
fn tree() -> Disk {
    let disk = Disk::new(4096);
    disk.put_directory(ROOT, ROOT, &[(11, b"bin", DIRECTORY), (12, b"tests", DIRECTORY), (16, b"usr", LINK), (17, b"loop", LINK)]);
    disk.put_directory(11, ROOT, &[(13, b"busybox", FILE), (14, b"sh", LINK), (18, b"up", LINK), (19, b"dangling", LINK)]);
    disk.put_directory(12, ROOT, &[(15, b"run.sh", FILE)]);
    disk.put(13, file_inode(5));
    disk.put(15, file_inode(3));
    for (number, target) in [(14, &b"busybox"[..]), (16, b"/bin"), (17, b"loop"), (18, b"../tests/"), (19, b"missing")] {
        disk.put(number, short_link(target));
    }
    assert_eq!(disk.build(), 0);
    disk
}

/// Bring a directory into memory, where it stays as long as the result lives.
fn load(disk: &Disk, row: u64) -> Vec<u8> {
    let mut contents = vec![0; disk.size];
    // SAFETY: the row is live, and the memory is that large.
    let status = unsafe {
        kernel::ext4_rows::ext4_materialize_snapshot_row(disk.namespace(), row, at(&mut contents[..]), disk.size as u64)
    };
    assert_eq!(status, 0);
    contents
}

const PATHS: &[(&[u8], Found)] = &[
    (b"/", Ok(ROOT)),
    (b"//bin//busybox", Ok(13)),
    (b"bin/./busybox", Ok(13)),
    (b"/../..", Ok(ROOT)),
    (b"tests/../bin/", Ok(11)),
    (b"/tests/run.sh", Ok(15)),
    (b".", Ok(ROOT)),
    (b"bin/..//tests/.", Ok(12)),
    (b"", Err(ENOENT)),
    (b"/nope", Err(ENOENT)),
    (b"/bin/busybox/", Err(ENOTDIR)),
    (b"/bin/busybox/x", Err(ENOTDIR)),
    (b"/tests/run.sh/.", Err(ENOTDIR)),
    (b"/bin/sh", Ok(14)),
    (b"/usr/sh", Ok(14)),
    (b"/usr", Ok(16)),
    (b"/usr/", Ok(11)),
    (b"/bin/up/run.sh", Ok(15)),
    (b"/bin/dangling", Ok(19)),
    (b"/loop", Ok(17)),
    (b"/loop/x", Err(ELOOP)),
    (b"/bin/sh/", Err(ENOTDIR)),
];

/// With a link at the end of the path followed too.
const FOLLOWED: &[(&[u8], Found)] = &[
    (b"/bin/sh", Ok(13)),
    (b"/usr/sh", Ok(13)),
    (b"/bin/up", Ok(12)),
    (b"/usr/up/run.sh", Ok(15)),
    (b"/usr/up/../bin/sh", Ok(13)),
    (b"/bin/dangling", Err(ENOENT)),
    (b"/loop", Err(ELOOP)),
];

fn check_paths(disk: &Disk) {
    for (paths, flags) in [(PATHS, 0), (FOLLOWED, FLAG_FOLLOW_FINAL)] {
        for (path, expected) in paths {
            assert_eq!(look(disk, path, flags), *expected, "{}", String::from_utf8_lossy(path));
        }
    }
    let long = |length| [&b"/"[..], &vec![b'a'; length]].concat();
    assert_eq!(look(disk, &long(255), 0), Err(ENOENT));
    assert_eq!(look(disk, &long(256), 0), Err(ENAMETOOLONG));
    assert_eq!(look(disk, &[b'/'; 4095], 0), Ok(ROOT));
    assert_eq!(look(disk, &[b'/'; 4096], 0), Err(ENAMETOOLONG));
}

#[test]
fn a_path_leads_to_the_same_file_from_the_disk_and_from_memory() {
    let disk = tree();
    check_paths(&disk);
    let row = |path: &[u8]| look_from(&disk, disk.address(0), path, 0, 0).unwrap();
    let (bin, tests, file) = (row(b"/bin"), row(b"/tests"), row(b"/tests/run.sh"));
    for (path, expected) in [(&b"busybox"[..], 13), (b"../tests/run.sh", 15)] {
        assert_eq!(look_from(&disk, bin, path, 0, 0).map(|row| Row::at(row).inode), Ok(expected));
    }
    assert_eq!(look_from(&disk, file, b"/", 0, 0), Err(ENOTDIR));
    assert_eq!(look_from(&disk, disk.address(1000), b"/", 0, 0), Err(ENOTDIR));

    let _contents = [disk.address(0), bin, tests].map(|row| load(&disk, row));
    disk.reads();
    check_paths(&disk);
    assert_eq!(disk.blocks_read(), []);
}

#[test]
fn a_name_counts_as_missing_only_if_the_whole_directory_was_read() {
    let disk = tree();
    let one = |number, name, kind| Some(directory(4096, ROOT, ROOT, &[(number, name, kind)]));
    disk.with_block(ROOT, 0, one(11, b"alt", DIRECTORY), || {
        assert_eq!(look(&disk, b"/bin/sh", 0), Err(ENOENT));
        assert_eq!(look(&disk, b"/alt/sh", FLAG_FOLLOW_FINAL), Ok(13));
    });
    // A name without an inode, a broken block, and one that cannot be read.
    for block in [one(99, b"nope", FILE), Some(vec![0; 4096]), None] {
        disk.with_block(ROOT, 0, block, || assert_eq!(look(&disk, b"/nope", 0), Err(EIO)));
    }
    disk.with_inode(ROOT, directory_inode(8192), || assert_eq!(look(&disk, b"/nope", 0), Err(EIO)));
}

#[test]
fn a_directory_in_memory_hides_its_old_contents_on_the_disk() {
    for size in SIZES {
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[(11, b"old", DIRECTORY)]);
        disk.put_directory(11, ROOT, &[(12, b"file", FILE)]);
        disk.put(12, file_inode(0));
        assert_eq!(disk.build(), 0);
        let child = disk.discover(DIRECTORY, disk.address(0), 11).unwrap();
        let mut edited = directory(size, ROOT, ROOT, &[(11, b"new", DIRECTORY)]);
        Row { data: at(&mut edited[..]), ..disk.row(0) }.store(disk.address(0));
        // A failed read does not make a name missing.
        disk.with_block(11, 0, None, || assert_eq!(look(&disk, b"/new/file", 0), Err(EIO)));
        disk.reads();
        assert_eq!(look(&disk, b"/new/file", 0), Ok(12));
        assert!(disk.blocks_read().iter().all(|&(number, _)| number == 11));
        assert_eq!(look(&disk, b"/old/file", 0), Err(ENOENT));
        assert_eq!(disk.reads(), []);
        assert_eq!(look_from(&disk, child, b"file", 0, 0), look_from(&disk, disk.address(0), b"/new/file", 0, 0));
    }
}

#[test]
fn a_file_gets_its_row_from_the_first_path_to_it() {
    let disk = tree();
    let path = b"/tests/run.sh";
    disk.with_inode(15, directory_inode(4096), || {
        assert_eq!(look(&disk, path, 0), Err(EIO));
        assert_eq!(disk.count(), 2);
    });
    for _ in 0..2 {
        assert_eq!(look_from(&disk, disk.address(0), path, 0, 0), Ok(disk.address(2)));
        assert_eq!(disk.count(), 3);
    }
    let row = Row {
        inode: 15,
        mode: 0o100644,
        uid: OWNER.0,
        gid: OWNER.1,
        links: 2,
        size: 3,
        blocks: 8,
        data: 0,
        parent: disk.address(1),
        cookie: 25,
        kind: FILE,
        references: 2,
    };
    assert_eq!(disk.row(2), row);
}

#[test]
fn a_directory_has_only_one_parent() {
    let disk = tree();
    assert_eq!(look(&disk, b"/bin/up/..", 0), Ok(ROOT));
    let bin = look_from(&disk, disk.address(0), b"/bin", 0, 0).unwrap();
    let mut edited = directory(4096, 11, ROOT, &[(12, b"alias", DIRECTORY)]);
    Row { data: at(&mut edited[..]), ..Row::at(bin) }.store(bin);
    assert_eq!(look(&disk, b"/bin/alias", 0), Err(EIO));
}

#[test]
fn a_long_target_of_a_link_can_span_blocks() {
    for size in SIZES {
        let target = [&vec![b'/'; if size < 4096 { size + 5 } else { 1 }][..], b"file"].concat();
        let disk = Disk::new(size);
        disk.put_directory(ROOT, ROOT, &[(11, b"short", LINK), (12, b"long", LINK), (13, b"file", FILE)]);
        disk.put(11, short_link(b"file"));
        disk.put(12, link_inode(target.len()));
        disk.put(13, file_inode(0));
        for (logical, part) in target.chunks(size).enumerate() {
            let mut block = part.to_vec();
            block.resize(size, 0);
            disk.put_block(12, logical as u32, block);
        }
        assert_eq!(disk.build(), 0);
        for path in [&b"/short"[..], b"/long"] {
            assert_eq!(look(&disk, path, FLAG_FOLLOW_FINAL), Ok(13));
        }
        let last = (target.len() as u32 - 1) / size as u32;
        for block in [None, Some(vec![0; size])] {
            disk.with_block(12, last, block, || assert_eq!(look(&disk, b"/long", FLAG_FOLLOW_FINAL), Err(EIO)));
        }
    }
}

/// The directories that were asked about.
static ASKED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Allows everything but `/bin`.
extern "sysv64" fn permission(row: u64, access: u32, real: u32) -> i64 {
    assert_eq!((access, real), (1, 1));
    let inode = Row::at(row).inode;
    ASKED.lock().unwrap().push(inode);
    if inode == 11 { -13 } else { 0 }
}

#[test]
fn every_directory_on_the_way_is_asked_for_permission() {
    const EACCES: u32 = 13;
    let disk = tree();
    let flags = FLAG_FOLLOW_FINAL | FLAG_SEARCH_PERMISSION | FLAG_REAL_IDS;
    for (path, expected, asked) in [
        (&b"/bin"[..], Ok(11), &[2][..]),
        (b"/bin/sh", Err(EACCES), &[2, 11]),
        (b"/bin/..", Err(EACCES), &[2, 11]),
        (b"/usr/sh", Err(EACCES), &[2, 2, 11]),
        (b"/tests/run.sh", Ok(15), &[2, 12]),
    ] {
        ASKED.lock().unwrap().clear();
        let found = look_from(&disk, disk.address(0), path, flags, permission as *const () as u64);
        assert_eq!(found.map(|row| Row::at(row).inode), expected);
        assert_eq!(*ASKED.lock().unwrap(), asked);
    }
    assert_eq!(look_from(&disk, disk.address(0), b"/", FLAG_SEARCH_PERMISSION, 0), Err(EINVAL));
}
