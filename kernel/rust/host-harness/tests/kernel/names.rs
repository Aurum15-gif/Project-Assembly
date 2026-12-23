//! System calls that add, move and remove names.

use project_rust_host_harness as kernel;

use crate::disk::{directory, Entry, Row, DIRECTORY, FILE, LINK, ROOT};
use crate::machine::*;
use crate::mount::{refused, Mount, CHILD, DATA, EPOCH, METADATA};

const HERE: i64 = -100;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_DIRECTORY: u64 = 0o200000;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;
const RENAME_NOREPLACE: u64 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;

const CHILD_ENTRY: Entry = (CHILD, b"child", FILE);

/// A name as [`Mount::names`] gives it.
fn name(name: &str, number: u32, kind: u32) -> (String, u32, u32) {
    (name.into(), number, kind)
}

fn is_now((seconds, _): (i64, u64)) -> bool {
    (EPOCH..EPOCH + 1000).contains(&seconds)
}

const NEVER: (i64, u64) = (0, 0);

/// `/child` is an empty directory with these names.
fn with_directory(names: &[Entry]) -> Mount {
    Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY)]);
        disk.put_names(CHILD, ROOT, names);
        for &(number, _, _) in names {
            disk.put_file(number, b"");
        }
    })
}

#[test]
fn a_new_directory_has_a_name_a_row_and_dots() {
    let mount = Mount::small();
    set! { kernel_user_fsids = [0, 7]; }
    calls!(mount; 0 => MKDIR(mount.text("new//"), 0o1777););
    let row = mount.file(12);
    let expected = Row {
        inode: 12, mode: 0o040755, uid: 0, gid: 7, links: 2, size: 1024, blocks: 2, data: row.data,
        parent: mount.at(ROOT), cookie: 41, kind: DIRECTORY, references: 1,
    };
    assert_eq!((row, mount.reserved(12)), (expected, 1024));
    assert_eq!(mount.file(ROOT).links, 3);
    let root = directory(1024, ROOT, ROOT, &[CHILD_ENTRY, (12, b"new", DIRECTORY)]);
    assert_eq!(mount.contents(mount.at(ROOT)), root);
    assert_eq!(mount.contents(mount.at(12)), directory(1024, 12, ROOT, &[]));
    let times = mount.times(mount.index(12));
    assert!(is_now(times[0]) && times == [times[0]; 3]);
    assert_eq!((mount.changed(ROOT), mount.changed(12)), (DATA | METADATA, DATA | METADATA));
}

#[test]
fn a_new_name_needs_a_directory_that_the_user_may_write_to() {
    let mount = Mount::small();
    let new = mount.text("new");
    refused!(mount;
        EEXIST => MKDIR(mount.text("child"), 0);
        EEXIST => MKDIR(mount.text("."), 0);
        EEXIST => MKDIR(mount.text("/"), 0);
        ENOENT => MKDIR(mount.text("missing/x"), 0);
        ENOTDIR => MKDIR(mount.text("child/x"), 0);
        EFAULT => MKDIR(0, 0);
        EBADF => MKDIRAT(9, new, 0);
    );
    mount.become_user(1, 1);
    refused!(mount; EACCES => MKDIR(new, 0o700););
    mount.become_user(0, 0);
    // No free inode can be found.
    let disk = seen!(ext4_host_disk);
    set! { ext4_host_disk = 0; }
    refused!(mount; ENOSPC => MKDIR(new, 0o700););
    set! { ext4_host_disk = disk; }
    mount.change(ROOT, |root| (root.mode, root.gid) = (0o042755, 42));
    let root = mount.open("/", O_DIRECTORY);
    calls!(mount; 0 => MKDIRAT(root, new, 0o777););
    let row = mount.file(12);
    assert_eq!((row.mode, row.uid, row.gid), (0o042755, 0, 42));
}

#[test]
fn a_full_directory_grows_only_if_the_new_file_fits_too() {
    let fill = [(b'x', 255), (b'y', 255), (b'z', 255), (b'w', 170)].map(|(letter, length)| vec![letter; length]);
    let mut entries = vec![CHILD_ENTRY];
    entries.extend(fill.iter().map(|name| (CHILD, &name[..], FILE)));
    let mount = Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &entries);
        disk.put_file(CHILD, b"hello");
        disk.set_links(CHILD, entries.len() as u16);
    });
    let new = mount.text("newdir");
    let set_capacity = |blocks: u32| {
        let mut header = mount.header();
        header.capacity = blocks * 1024;
        mount.set_header(header);
    };
    set_capacity(2);
    refused!(mount; ENOSPC => MKDIR(new, 0o755););
    set_capacity(3);
    calls!(mount; 0 => MKDIR(new, 0o755););
    let (root, child) = (mount.file(ROOT), mount.file(12));
    // The directory grows where it is, and the new one goes behind it.
    assert_eq!((root.size, root.data), (2048, mount.arena_block(0)));
    assert_eq!((child.data, child.cookie), (mount.arena_block(2), 1025));
    assert_eq!((mount.header().used, mount.free_blocks()), (3072, vec![]));
    let mut expected: Vec<_> =
        entries.iter().map(|&(number, text, kind)| name(core::str::from_utf8(text).unwrap(), number, kind)).collect();
    expected.push(name("newdir", 12, DIRECTORY));
    assert_eq!(mount.names(ROOT), expected);
}

#[test]
fn a_symbolic_link_keeps_its_target_as_it_is() {
    let mount = Mount::small();
    calls!(mount; 0o022 => UMASK(0o077););
    let root = mount.open("/", O_DIRECTORY);
    let text = b"../no/such//file";
    let (target, link) = (mount.text(text), mount.text("link"));
    calls!(mount; 0 => SYMLINK(target, link););
    let row = mount.file(12);
    let expected = Row {
        inode: 12, mode: 0o120777, uid: 0, gid: 0, links: 1, size: 16, blocks: 2, data: row.data,
        parent: mount.at(ROOT), cookie: 41, kind: LINK, references: 1,
    };
    assert_eq!(row, expected);
    assert_eq!(mount.read(row.data, 17), b"../no/such//file\0");
    calls!(mount; 0 => SYMLINKAT(target, root, mount.text("second")););
    assert_eq!(mount.names(ROOT), [name("child", CHILD, FILE), name("link", 12, LINK), name("second", 13, LINK)]);
    let long = mount.text([b'x'; 4096]);
    let cut_off = mount.edge(4095);
    mount.write(cut_off, &[b'x'; 4095]);
    refused!(mount;
        EEXIST => SYMLINK(target, link);
        EEXIST => SYMLINK(target, mount.text("child"));
        ENOENT => SYMLINK(target, mount.text("other/"));
        ENOENT => SYMLINK(mount.text(""), link);
        ENOENT => SYMLINK(target, mount.text(""));
        EFAULT => SYMLINK(0, link);
        EBADF => SYMLINKAT(target, 9, link);
        ENAMETOOLONG => SYMLINK(long, 0);
        EFAULT => SYMLINK(cut_off, 0);
    );
}

#[test]
fn the_row_of_a_deleted_file_is_used_again_once_nobody_has_it_open() {
    let mount = Mount::small();
    mount.load(mount.at(CHILD));
    let old = mount.file(CHILD);
    let index = mount.index(CHILD);
    let file = mount.open("child", O_RDONLY);
    calls!(mount;
        0 => UNLINK(mount.text("child"));
        0 => MKDIR(mount.text("again"), 0o755);
    );
    assert_eq!((mount.count(), mount.index(12)), (3, 2));
    assert_eq!(mount.row(index).inode, CHILD);
    calls!(mount;
        0 => CLOSE(file);
        0 => MKDIR(mount.text("other"), 0o700);
    );
    // The number of the inode is free as well.
    let row = mount.row(index);
    assert_eq!((mount.count(), mount.header().used, mount.reserved(CHILD)), (3, 3072, 1024));
    assert_eq!((row.inode, row.mode, row.links, row.size, row.data), (CHILD, 0o040700, 2, 1024, old.data));
    assert_eq!(mount.contents(mount.at(CHILD)), directory(1024, CHILD, ROOT, &[]));
}

#[test]
fn a_used_row_gives_memory_back_that_is_too_small() {
    let mount = Mount::small();
    mount.load(mount.at(CHILD));
    assert_eq!(mount.file(CHILD).data, mount.arena_block(1));
    let target = vec![b't'; 1500];
    calls!(mount;
        0 => UNLINK(mount.text("child"));
        0 => SYMLINK(mount.text(&target), mount.text("link"));
    );
    let row = mount.file(CHILD);
    assert_eq!((mount.count(), row.links, row.size, row.blocks), (2, 1, 1500, 4));
    assert_eq!((row.data, mount.reserved(CHILD)), (mount.arena_block(2), 2048));
    assert_eq!((mount.header().used, mount.free_blocks()), (4096, vec![1]));
    assert_eq!(mount.read(row.data, 2048), [target, vec![0; 548]].concat());
}

#[test]
fn opening_can_create_an_empty_file() {
    let mount = Mount::small();
    let path = mount.text("made");
    let fd = mount.call(nr::OPEN, &[path, O_CREAT | O_EXCL | O_WRONLY, 0o666]);
    assert_eq!(fd, 3);
    let row = mount.file(12);
    let expected = Row {
        inode: 12, mode: 0o100644, uid: 0, gid: 0, links: 1, size: 0, blocks: 0, data: mount.arena_block(0),
        parent: mount.at(ROOT), cookie: 41, kind: FILE, references: 1,
    };
    assert_eq!((row, mount.header().used), (expected, 1024));
    assert_eq!(get::<u64>(mount.machine.open_file(), 24), mount.at(12));
    assert_eq!(mount.names(ROOT), [name("child", CHILD, FILE), name("made", 12, FILE)]);
    refused!(mount; EEXIST => OPEN(path, O_CREAT | O_EXCL | O_WRONLY, 0o666););
}

#[test]
fn a_second_name_leaves_the_first_one_alone() {
    let mount = Mount::small();
    let root = mount.open("/", O_DIRECTORY);
    let (child, alias) = (mount.text("child"), mount.text("alias"));
    refused!(mount;
        EEXIST => LINK(child, child);
        EPERM => LINK(mount.text("."), alias);
        ENOENT => LINK(mount.text("missing"), alias);
        ENOENT => LINK(child, mount.text("new/"));
        EINVAL => LINKAT(root, child, root, alias, 1);
    );
    calls!(mount; 0 => LINK(child, alias););
    let row = mount.file(CHILD);
    assert_eq!((row.links, row.references, row.cookie), (2, 2, 25));
    let names = directory(1024, ROOT, ROOT, &[CHILD_ENTRY, (CHILD, b"alias", FILE)]);
    assert_eq!(mount.contents(mount.at(ROOT)), names);
    let times = mount.times(mount.index(CHILD));
    assert_eq!(times[..2], [NEVER; 2]);
    assert!(is_now(times[2]));
    let other = mount.text("other");
    mount.change(CHILD, |row| row.links = 65000);
    refused!(mount; EMLINK => LINK(child, other););
    mount.change(CHILD, |row| row.links = 0);
    refused!(mount; ENOENT => LINK(child, other););
    mount.change(CHILD, |row| (row.links, row.references) = (1, 0));
    refused!(mount; EIO => LINK(child, other););
}

#[test]
fn an_open_file_gets_a_name_only_with_a_capability() {
    let mount = Mount::small();
    let (root, child) = (mount.open("/", O_DIRECTORY), mount.open("child", O_RDONLY));
    let (empty, alias) = (mount.text(""), mount.text("alias"));
    refused!(mount;
        ENOENT => LINKAT(child, empty, root, alias, AT_EMPTY_PATH);
        EFAULT => LINKAT(child, 0, root, alias, AT_EMPTY_PATH);
    );
    mount.machine.allow(&[CAP_DAC_READ_SEARCH]);
    refused!(mount;
        EPERM => LINKAT(root, empty, root, alias, AT_EMPTY_PATH);
        EPERM => LINKAT(HERE, empty, root, alias, AT_EMPTY_PATH);
        EXDEV => LINKAT(1, empty, root, alias, AT_EMPTY_PATH);
        EBADF => LINKAT(9, empty, root, alias, AT_EMPTY_PATH);
    );
    calls!(mount; 0 => LINKAT(child, empty, root, alias, AT_EMPTY_PATH););
    assert_eq!(mount.names(ROOT), [name("child", CHILD, FILE), name("alias", CHILD, FILE)]);
}

#[test]
fn removing_a_name_checks_what_it_belongs_to() {
    let mount = Mount::small();
    let root = mount.open("/", O_DIRECTORY);
    let (child, dot) = (mount.text("child"), mount.text("."));
    refused!(mount;
        ENOTDIR => RMDIR(child);
        EBUSY => RMDIR(mount.text("/"));
        EINVAL => RMDIR(dot);
        ENOTEMPTY => RMDIR(mount.text(".."));
        ENOENT => RMDIR(mount.text("missing"));
        EISDIR => UNLINK(dot);
        EINVAL => UNLINKAT(root, child, 1);
        ENOTDIR => UNLINKAT(root, child, AT_REMOVEDIR);
    );
    calls!(mount; 0 => UNLINKAT(root, child, 0););
    assert_eq!((mount.names(ROOT), mount.file(CHILD).links), (vec![], 0));
    refused!(mount; ENOENT => UNLINK(child););
}

#[test]
fn only_an_empty_directory_can_be_removed() {
    // Nothing of it is in memory yet.
    let mount = with_directory(&[]);
    calls!(mount; 0 => RMDIR(mount.text("child/")););
    let row = mount.file(CHILD);
    assert_eq!((row.links, row.references, row.cookie, row.parent), (0, 0, 0, mount.at(ROOT)));
    assert_eq!((mount.names(ROOT), mount.file(ROOT).links), (vec![], 2));
    // A program can still have it open.
    assert_eq!(mount.contents(mount.at(CHILD)), directory(1024, CHILD, ROOT, &[]));
    drop(mount);

    let mount = with_directory(&[(12, b"live", FILE)]);
    let path = mount.text("child");
    calls!(mount; 0 => ACCESS(path, 0););
    mount.with_block(CHILD, 0, None, || calls!(mount; EIO => RMDIR(path);));
    assert_eq!((mount.file(CHILD).data, mount.changed(CHILD), mount.changed(ROOT)), (0, 0, 0));
    calls!(mount; ENOTEMPTY => RMDIR(path););
    refused!(mount; ENOTEMPTY => RMDIR(path););
    let mut broken = mount.contents(mount.at(CHILD));
    put(&mut broken, 28, 0u16);
    mount.set_contents(CHILD, &broken);
    refused!(mount; EIO => RMDIR(path););
    // A broken disk can have another name for the root directory.
    mount.set_names(ROOT, &[(ROOT, b"child", DIRECTORY)]);
    refused!(mount; EBUSY => RMDIR(path););
    assert_eq!((mount.file(ROOT).links, mount.file(CHILD).links), (3, 2));
}

#[test]
fn a_file_keeps_its_contents_after_its_last_name() {
    let mount = two_names();
    mount.load(mount.at(CHILD));
    let fd = mount.open("child", O_RDONLY);
    let before = mount.contents(mount.at(ROOT));
    calls!(mount; 0 => UNLINK(mount.text("second")););
    // Only the inode number, the length of the name and its kind go.
    let mut after = before;
    after[40..44].fill(0);
    after[46..48].fill(0);
    assert_eq!(mount.contents(mount.at(ROOT)), after);
    let row = mount.file(CHILD);
    assert_eq!((row.links, row.references, row.cookie), (1, 1, 25));
    calls!(mount; 0 => UNLINK(mount.text("child")););
    let row = mount.file(CHILD);
    assert_eq!((row.links, row.references, row.cookie), (0, 0, 0));
    assert_eq!((mount.changed(ROOT), mount.changed(CHILD)), (DATA | METADATA, METADATA));
    let [accessed, contents, any] = mount.times(mount.index(ROOT));
    assert!(accessed == NEVER && is_now(contents) && contents == any);
    let [accessed, contents, any] = mount.times(mount.index(CHILD));
    assert!((accessed, contents) == (NEVER, NEVER) && is_now(any));
    let room = mount.room(8);
    calls!(mount; 5 => READ(fd, room, 8););
    assert_eq!(mount.read(room, 5), b"hello");
}

#[test]
fn a_name_stays_if_the_user_may_not_remove_it_or_the_directory_is_broken() {
    let mount = Mount::small();
    let child = mount.text("child");
    mount.become_user(5, 5);
    refused!(mount; EACCES => UNLINK(child););
    mount.change(ROOT, |root| root.mode = 0o041777);
    refused!(mount; EPERM => UNLINK(child););
    mount.become_user(0, 0);
    // A broken entry behind the name that is looked for.
    let mut broken = directory(1024, ROOT, ROOT, &[CHILD_ENTRY, (12, b"bad", FILE)]);
    put(&mut broken, 44, 0u16);
    mount.set_contents(ROOT, &broken);
    refused!(mount; EIO => UNLINK(child););
    mount.set_names(ROOT, &[CHILD_ENTRY]);
    // Memory that was given back holds no names.
    mount.set_free(&[0]);
    refused!(mount; EIO => UNLINK(child););
}

#[test]
fn a_directory_that_was_removed_gets_no_new_names() {
    let mount = with_directory(&[]);
    let fd = mount.open("child", O_DIRECTORY);
    let new = mount.text("new");
    calls!(mount;
        0 => RMDIR(mount.text("child"));
        ENOENT => MKDIRAT(fd, new, 0o755);
        ENOENT => SYMLINKAT(new, fd, new);
        ENOENT => OPENAT(fd, new, O_CREAT, 0o644);
        ENOENT => UNLINKAT(fd, new, 0);
        ENOENT => UNLINKAT(fd, new, AT_REMOVEDIR);
    );
}

/// `/child` and `/second`, two files.
fn two_files() -> Mount {
    Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[CHILD_ENTRY, (12, b"second", FILE)]);
        disk.put_file(CHILD, b"hello");
        disk.put_file(12, b"other");
    })
}

/// `/child` and `/second`, two names of one file.
fn two_names() -> Mount {
    Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[CHILD_ENTRY, (CHILD, b"second", FILE)]);
        disk.put_file(CHILD, b"hello");
        disk.set_links(CHILD, 2);
    })
}

#[test]
fn a_renamed_file_replaces_the_one_with_its_new_name() {
    let mount = two_files();
    let root = mount.open("/", O_DIRECTORY);
    let [child, second, moved] = ["child", "second", "a-longer-name"].map(|path| mount.text(path));
    refused!(mount; EEXIST => RENAMEAT2(root, child, root, second, RENAME_NOREPLACE););
    calls!(mount; 0 => RENAME(child, second););
    assert_eq!(mount.names(ROOT), [name("second", CHILD, FILE)]);
    let lost = mount.file(12);
    assert_eq!((lost.links, lost.cookie, lost.references), (0, 0, 0));
    assert_eq!((mount.file(CHILD).links, mount.file(CHILD).cookie), (1, 41));
    assert!(is_now(mount.times(mount.index(12))[2]));
    calls!(mount; 0 => RENAMEAT(root, second, HERE, moved););
    assert_eq!(mount.names(ROOT), [name("a-longer-name", CHILD, FILE)]);
    assert_eq!(mount.file(CHILD).cookie, 41);
}

#[test]
fn renaming_a_file_to_another_of_its_names_does_nothing() {
    let mount = two_names();
    let [child, second] = ["child", "second"].map(|path| mount.text(path));
    refused!(mount;
        0 => RENAME(child, second);
        EEXIST => RENAMEAT2(HERE, child, HERE, second, RENAME_NOREPLACE);
    );
}

#[test]
fn a_name_moves_if_it_no_longer_fits_its_place() {
    let mount = two_names();
    let [child, second, moved] = ["child", "second", "a-longer-name"].map(|path| mount.text(path));
    calls!(mount; 0 => RENAME(child, moved););
    assert_eq!(mount.names(ROOT), [name("second", CHILD, FILE), name("a-longer-name", CHILD, FILE)]);
    assert_eq!((mount.file(CHILD).cookie, mount.file(CHILD).links), (57, 2));
    // The other name moves alone.
    calls!(mount; 0 => RENAME(second, child););
    assert_eq!(mount.names(ROOT), [name("child", CHILD, FILE), name("a-longer-name", CHILD, FILE)]);
    assert_eq!(mount.file(CHILD).cookie, 57);
}

#[test]
fn a_rename_that_fails_changes_nothing() {
    let mount = Mount::small();
    let [child, dot, new] = ["child", ".", "new"].map(|path| mount.text(path));
    let root = mount.open("/", O_DIRECTORY);
    refused!(mount;
        EINVAL => RENAMEAT2(root, child, root, new, 3);
        EINVAL => RENAMEAT2(root, child, root, new, 8);
        EOPNOTSUPP => RENAMEAT2(root, child, root, new, 2);
        EOPNOTSUPP => RENAMEAT2(root, child, root, new, 4);
        EOPNOTSUPP => RENAMEAT2(root, child, root, new, 5);
        EBUSY => RENAME(dot, new);
        EBUSY => RENAME(mount.text("/"), new);
        EBUSY => RENAME(child, dot);
        ENOENT => RENAME(mount.text("missing"), new);
        ENOTDIR => RENAME(mount.text("child/"), new);
        EFAULT => RENAME(child, 0);
    );
    mount.become_user(5, 5);
    refused!(mount; EACCES => RENAME(child, new););
    mount.change(ROOT, |root| root.mode = 0o041777);
    refused!(mount; EPERM => RENAME(child, new););
}

#[test]
fn a_directory_moves_with_its_parent_link() {
    let mount = Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[(11, b"a", DIRECTORY), (12, b"b", DIRECTORY), (13, b"file", FILE)]);
        disk.put_names(11, ROOT, &[]);
        disk.put_names(12, ROOT, &[]);
        disk.put_file(13, b"");
    });
    let [a, b, bare, inner, below, file, last] =
        ["a", "b/", "b", "b/a/", "b/a/x", "file", "c"].map(|path| mount.text(path));
    refused!(mount;
        ENOTDIR => RENAME(a, file);
        EISDIR => RENAME(file, bare);
    );
    // It is also written to, since its `..` changes.
    mount.change(ROOT, |root| root.mode = 0o040777);
    mount.change(12, |row| row.mode = 0o040777);
    mount.become_user(5, 5);
    refused!(mount; EACCES => RENAME(a, inner););
    mount.become_user(0, 0);

    calls!(mount; 0 => RENAME(a, inner););
    assert_eq!((mount.file(ROOT).links, mount.file(12).links), (3, 3));
    assert_eq!((mount.file(11).parent, mount.file(11).cookie), (mount.at(12), 25));
    assert_eq!(mount.contents(mount.at(11)), directory(1024, 11, 12, &[]));
    assert_eq!(mount.names(ROOT), [name("b", 12, DIRECTORY), name("file", 13, FILE)]);
    assert_eq!(mount.names(12), [name("a", 11, DIRECTORY)]);
    refused!(mount;
        EINVAL => RENAME(b, below);
        ENOTEMPTY => RENAME(inner, b);
        0 => RENAME(inner, inner);
    );

    calls!(mount; 0 => RENAME(inner, last););
    assert_eq!((mount.file(ROOT).links, mount.file(12).links), (4, 2));
    // An empty directory can be replaced.
    calls!(mount; 0 => RENAME(last, b););
    assert_eq!((mount.file(ROOT).links, mount.file(12).links, mount.file(12).references), (3, 0, 0));
    assert_eq!(mount.names(ROOT), [name("b", 11, DIRECTORY), name("file", 13, FILE)]);
    assert_eq!(mount.file(11).parent, mount.at(ROOT));
    assert_eq!(mount.contents(mount.at(11)), directory(1024, 11, ROOT, &[]));
}

#[test]
fn names_are_found_on_the_disk_when_they_are_needed() {
    let mount = Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(11, b"from", DIRECTORY), (12, b"to", DIRECTORY)]);
        disk.put_names(11, ROOT, &[(13, b"file", FILE), (14, b"link", LINK), (15, b"lost", FILE), (16, b"dir", DIRECTORY)]);
        disk.put_names(12, ROOT, &[(17, b"file", FILE)]);
        disk.put_file(13, b"");
        disk.put_link(14, b"gone");
        disk.put_names(16, 11, &[]);
        disk.put_file(17, b"");
    });
    let [file, target] = ["from/file", "to/file"].map(|path| mount.text(path));
    calls!(mount;
        0 => RENAME(file, target);
        // The link itself loses its name, not its target.
        0 => UNLINK(mount.text("from/link"));
        EIO => UNLINK(mount.text("from/lost"));
        0 => RMDIR(mount.text("from/dir"));
    );
    assert_eq!(mount.names(11), [name("lost", 15, FILE)]);
    assert_eq!(mount.names(12), [name("file", 13, FILE)]);
    assert_eq!((mount.file(17).links, mount.file(14).links, mount.file(16).links), (0, 0, 0));
}

#[test]
fn a_save_goes_to_the_disk_only_with_changes() {
    let mount = Mount::small();
    let (file, root) = (mount.open("child", O_RDONLY), mount.open("/", O_DIRECTORY));
    let failed = |value: u8| set! { ext4_writeback_failed = value; };
    kernel::ext4_disk::ext4_host_prepare_writer(true);
    // The device does not answer.
    set! { ext4_host_disk = 0; ext4_host_disk_switches = [0, 0]; }
    for (changes, failed_before, status) in [(0, 0, 0), (1, 0, EOPNOTSUPP), (2, 1, EIO)] {
        set! { kernel_user_snapshot_dirty = changes; }
        failed(failed_before);
        calls!(mount; status => SYNC(););
    }
    assert_eq!(seen!(ext4_host_disk_switches)[0], 0);
    for (number, fd) in [(nr::SYNC, 0), (nr::FSYNC, file), (nr::FDATASYNC, root), (nr::SYNCFS, 1)] {
        failed(0);
        assert_eq!(mount.call(number, &[fd]), EIO);
        assert_eq!((seen!(ext4_writeback_failed), seen!(kernel_user_snapshot_dirty)), (1, 2));
    }
    calls!(mount;
        EINVAL => FSYNC(1);
        EBADF => FDATASYNC(9);
        EBADF => SYNCFS(9);
    );
    assert_eq!(seen!(ext4_host_disk_switches)[0], 4);
    kernel::ext4_disk::ext4_host_prepare_writer(false);
}
