//! System calls that walk through directories, list them and read links.

use crate::disk::{directory, Entry, DIRECTORY, FILE, LINK, ROOT};
use crate::machine::*;
use crate::mount::{refused, Mount, CHILD, EPOCH, UNTOUCHED};
use project_rust_kernel::host as kernel;
use kernel::fd_table::{EXT4_FD_IN_USE_OFFSET, FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE};

const HERE: i64 = -100;
const NOTHING: i64 = -1;
const O_RDONLY: u64 = 0;
const O_CREAT: u64 = 0o100;
const O_DIRECTORY: u64 = 0o200000;
const O_NOFOLLOW: u64 = 0o400000;
const AT_EACCESS: u64 = 0x200;
const F_OK: u64 = 0;
const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;

/// Names in `/child` for the tests of `getdents64`: two of them are gone.
const NAMES: &[Entry] = &[(0, b"dead", 0), (12, b"long-name", LINK), (0, b"", 0)];

/// `/child` is a directory with these names, for which there are no files.
fn listed(names: &[Entry]) -> (Mount, u64) {
    let mount = Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY)]);
        disk.put_names(CHILD, ROOT, names);
    });
    let fd = mount.open("child", O_DIRECTORY);
    mount.load(mount.at(CHILD));
    mount.reads();
    (mount, fd)
}

/// As [`listed`], with nothing in memory and this name in a second block.
fn listed_on_disk(first: Vec<u8>, second: Entry) -> (Mount, u64) {
    let second = crate::disk::entries(1024, &[second]);
    let mount = Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY)]);
        disk.put_names(CHILD, ROOT, &[]);
        disk.put(CHILD, crate::disk::directory_inode(2048));
        disk.put_block(CHILD, 0, first);
        disk.put_block(CHILD, 1, second);
    });
    let fd = mount.open("child", O_DIRECTORY);
    mount.reads();
    (mount, fd)
}

/// An entry as `getdents64` writes it. `next` is where the one behind it is.
fn listing(inode: u64, next: u64, kind: u8, name: &[u8]) -> Vec<u8> {
    let mut entry = vec![0; (19 + name.len() + 1).next_multiple_of(8)];
    put(&mut entry, 0, inode);
    put(&mut entry, 8, next);
    let length = entry.len() as u16;
    put(&mut entry, 16, length);
    entry[18] = kind;
    entry[19..19 + name.len()].copy_from_slice(name);
    entry
}

/// The kinds of entries in `getdents64`.
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

fn dots() -> Vec<u8> {
    [listing(CHILD.into(), 12, DT_DIR, b"."), listing(2, 36, DT_DIR, b"..")].concat()
}

/// Check that the program got these bytes at `address` and no more.
fn got(mount: &Mount, address: u64, expected: &[u8]) {
    let mut all = expected.to_vec();
    all.resize(512, UNTOUCHED);
    assert_eq!(mount.read(address, 512), all);
    mount.write(address, &[UNTOUCHED; 512]);
}

/// Where the kernel keeps the position in an open directory.
const POSITION: usize = 24;

fn position(mount: &Mount) -> u64 {
    get(mount.machine.open_row(0), POSITION)
}

fn access_time(mount: &Mount) -> i64 {
    mount.times(mount.index(CHILD))[0].0
}

#[test]
fn a_directory_is_listed_once_for_all_copies_of_its_descriptor() {
    let (mount, fd) = listed(NAMES);
    let copy = mount.call(nr::DUP, &[fd]) as u64;
    let to = mount.room(513) + 1;
    calls!(mount; 48 => GETDENTS64(fd | 1 << 32, to, 1u64 << 32 | 48););
    got(&mount, to, &dots());
    assert!(access_time(&mount) >= EPOCH);
    calls!(mount;
        36 => LSEEK(copy, 0, SEEK_CUR);
        32 => GETDENTS64(copy, to, 32);
    );
    got(&mount, to, &listing(12, 1024, DT_LNK, b"long-name"));
    // Nothing is left, so nobody looks at the buffer.
    let time = access_time(&mount);
    calls!(mount;
        1024 => LSEEK(fd, 0, SEEK_CUR);
        0 => GETDENTS64(fd, 0, 0);
    );
    assert_eq!(access_time(&mount), time);
    assert_eq!(mount.reads(), []);
}

#[test]
fn an_entry_without_room_stays_the_next_one() {
    let (mount, fd) = listed(NAMES);
    let to = mount.edge(512);
    for (address, length, error) in [(0, 31, EINVAL), (0, 32, EFAULT), (u64::MAX - 1, 32, EFAULT)] {
        calls!(mount;
            24 => LSEEK(fd, 24, SEEK_SET);
            error => GETDENTS64(fd, address, length);
            // The names that are gone are skipped all the same.
            36 => LSEEK(fd, 0, SEEK_CUR);
        );
        assert_eq!(access_time(&mount), 0);
    }
    calls!(mount;
        32 => GETDENTS64(fd, to, 32);
        1024 => LSEEK(fd, 0, SEEK_CUR);
        0 => LSEEK(fd, 0, SEEK_SET);
        // Room for one entry and a half.
        24 => GETDENTS64(fd, mount.edge(47), 512);
        12 => LSEEK(fd, 0, SEEK_CUR);
    );
    assert_eq!(mount.read(mount.edge(47), 24), listing(CHILD.into(), 12, DT_DIR, b"."));
}

#[test]
fn a_broken_or_removed_directory_lists_nothing() {
    let (mount, fd) = listed(NAMES);
    let to = mount.room(512);
    let row = |mount: &Mount| get::<u64>(mount.machine.open_row(0), 0);
    assert_eq!(row(&mount), mount.at(CHILD));
    put(mount.machine.open_row(0), POSITION, 4u64); // Between two entries.
    refused!(mount;
        EIO => GETDENTS64(fd, 0, 0);
        0 => LSEEK(fd, 0, SEEK_SET);
    );
    let whole = mount.contents(mount.at(CHILD));
    let mut broken = whole.clone();
    put(&mut broken, 60, 0u16);
    mount.set_contents(CHILD, &broken);
    refused!(mount; EIO => GETDENTS64(fd, to, 24););
    mount.change(CHILD, |row| row.links = 0);
    refused!(mount; 0 => GETDENTS64(fd, 0, 0););
    assert_eq!(access_time(&mount), 0);
    got(&mount, to, &[]);
    let row = row(&mount) + 1;
    put(mount.machine.open_row(0), 0, row);
    refused!(mount; EIO => GETDENTS64(fd, 0, 0););
    put(mount.machine.open_row(0), EXT4_FD_IN_USE_OFFSET, 0u32);
    refused!(mount; EBADF => GETDENTS64(fd, 0, 0););
}

#[test]
fn only_directories_are_listed() {
    let mount = Mount::small();
    let file = mount.open("child", O_RDONLY);
    refused!(mount;
        ENOTDIR => GETDENTS64(0, 0, 0);
        ENOTDIR => GETDENTS64(file, 0, 0);
        EBADF => GETDENTS64(9, 0, 0);
    );
    for state in [FD_PIPE_READ | 4, FD_PIPE_WRITE | 4, FD_EVENTFD | 4] {
        mount.machine.set_descriptor(5, state);
        refused!(mount; ENOTDIR => GETDENTS64(5, 0, 0););
    }
}

#[test]
fn a_disk_without_kinds_and_with_checksums_can_be_listed() {
    let name = [b'x'; 255];
    let (mount, fd) = listed(&[]);
    set! { ext4_dirent_has_filetype = 0; }
    let mut block = directory(1024, CHILD, ROOT, &[(12, &name, FILE)]);
    for kind in [7, 19, 31] {
        block[kind] = 0;
    }
    put(&mut block, 28, 1012u16 - 24);
    block[1012..].copy_from_slice(&[0, 0, 0, 0, 12, 0, 0, 0xDE, 0, 0, 0, 0]);
    mount.set_contents(CHILD, &block);
    let to = mount.room(512);
    calls!(mount;
        24 => LSEEK(fd, 24, SEEK_SET);
        EINVAL => GETDENTS64(fd, to, 279);
        280 => GETDENTS64(fd, to, 280);
        1024 => LSEEK(fd, 0, SEEK_CUR);
    );
    got(&mount, to, &listing(12, 1024, 0, &name));
}

#[test]
fn a_directory_on_the_disk_is_listed_block_by_block() {
    let (mount, fd) = listed_on_disk(directory(1024, CHILD, ROOT, &[(12, b"one", FILE)]), (13, b"two", LINK));
    let to = mount.room(512);
    calls!(mount; 24 => LSEEK(fd, 24, SEEK_SET););
    mount.reads();
    calls!(mount;
        48 => GETDENTS64(fd, to, 48);
        2048 => LSEEK(fd, 0, SEEK_CUR);
    );
    got(&mount, to, &[listing(12, 1024, DT_REG, b"one"), listing(13, 2048, DT_LNK, b"two")].concat());
    assert_eq!(mount.file(CHILD).data, 0);
    // The whole directory is checked for the listing and for the position.
    assert_eq!(mount.blocks_read(), [[(CHILD, 0), (CHILD, 1)]; 4].concat());
}

#[test]
fn a_directory_that_can_no_longer_be_read_lists_what_came_before() {
    let (mount, fd) = listed_on_disk(directory(1024, CHILD, ROOT, &[(12, b"one", FILE)]), (13, b"two", FILE));
    let to = mount.room(512);
    calls!(mount; 24 => LSEEK(fd, 24, SEEK_SET););
    mount.with_block(CHILD, 1, None, || calls!(mount; EIO => GETDENTS64(fd, to, 512);));
    got(&mount, to, &[]);
    calls!(mount; 0 => LSEEK(fd, 0, SEEK_SET););
    // The check at the start still finds the block.
    mount.replace_after(CHILD, 1, 1, None);
    calls!(mount; 48 => GETDENTS64(fd, to, 512););
    assert_eq!(position(&mount), 24);
    let dots = [listing(CHILD.into(), 12, DT_DIR, b"."), listing(2, 24, DT_DIR, b"..")].concat();
    got(&mount, to, &dots);
}

#[test]
fn an_entry_is_checked_again_when_its_block_is_read_again() {
    let first = directory(1024, CHILD, ROOT, &[(12, b"one", FILE)]);
    let (mount, fd) = listed_on_disk(first.clone(), (0, b"", 0));
    let to = mount.room(512);
    calls!(mount; 24 => LSEEK(fd, 24, SEEK_SET););
    // Now `..` is the last entry, and `one` is in what is left behind it.
    let mut changed = first;
    put(&mut changed, 16, 1012u16);
    mount.replace_after(CHILD, 0, 1, Some(changed));
    calls!(mount; EIO => GETDENTS64(fd, to, 24););
    assert_eq!((position(&mount), access_time(&mount)), (24, 0));
    got(&mount, to, &[]);
}

/// Check what `getcwd` says.
fn is_in(mount: &Mount, path: &[u8]) {
    let to = mount.room(64);
    calls!(mount; path.len() + 1 => GETCWD(to, 64););
    assert_eq!(mount.read(to, path.len() + 1), [path, b"\0"].concat());
}

/// `/child` with `/child/file`, and links to both: `/alias` and `/file`.
fn tree() -> Mount {
    Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY), (12, b"alias", LINK), (13, b"file", LINK)]);
        disk.put_names(CHILD, ROOT, &[(14, b"file", FILE)]);
        disk.put_link(12, b"child");
        disk.put_link(13, b"alias/file");
        disk.put_file(14, b"hello");
    })
}

#[test]
fn the_working_directory_is_where_the_last_path_led() {
    let mount = tree();
    is_in(&mount, b"/");
    calls!(mount; 0 => CHDIR(mount.text("/alias")););
    assert_eq!(mount.working_directory(), mount.at(CHILD));
    // The name of the directory is read from the disk or from memory.
    is_in(&mount, b"/child");
    mount.load(mount.at(ROOT));
    is_in(&mount, b"/child");
    for (path, error) in [
        (&b"file"[..], ENOTDIR), (b"missing", ENOENT), (b"", ENOENT), (&[b'a'; 4096], ENAMETOOLONG),
    ] {
        calls!(mount; error => CHDIR(mount.text(path)););
    }
    calls!(mount; EFAULT => CHDIR(0););
    is_in(&mount, b"/child");
    calls!(mount; 0 => CHDIR(mount.text("..")););
    is_in(&mount, b"/");
}

#[test]
fn an_open_directory_can_become_the_working_directory() {
    let mount = tree();
    let fd = mount.open("child", O_DIRECTORY);
    calls!(mount;
        0 => FCHDIR(1u64 << 32 | fd);
        0 => CLOSE(fd);
        EBADF => FCHDIR(fd);
    );
    is_in(&mount, b"/child");
    calls!(mount;
        EBADF => FCHDIR(HERE);
        EBADF => FCHDIR(1024);
        ENOTDIR => FCHDIR(1);
        ENOTDIR => FCHDIR(mount.open("file", O_RDONLY));
    );
    for state in [FD_PIPE_READ | 4, FD_PIPE_WRITE | 4, FD_EVENTFD | 4] {
        mount.machine.set_descriptor(9, state);
        calls!(mount; ENOTDIR => FCHDIR(9););
    }
    let fd = mount.open("/", O_DIRECTORY);
    let row = get::<u64>(mount.machine.open_row(0), 0);
    put(mount.machine.open_row(0), 0, row + 1);
    calls!(mount; EIO => FCHDIR(fd););
    put(mount.machine.open_row(0), EXT4_FD_IN_USE_OFFSET, 0u32);
    calls!(mount; EBADF => FCHDIR(fd););
    is_in(&mount, b"/child");
}

#[test]
fn nobody_enters_a_directory_without_the_right_to_search_it() {
    let mount = tree();
    let (path, fd) = (mount.text("/child"), mount.open("child", O_DIRECTORY));
    mount.change(CHILD, |row| row.mode = 0o040744);
    mount.become_user(1000, 1000);
    calls!(mount;
        EACCES => CHDIR(path);
        EACCES => FCHDIR(fd);
    );
    is_in(&mount, b"/");
    mount.machine.allow(&[CAP_DAC_READ_SEARCH]);
    calls!(mount; 0 => FCHDIR(fd););
    is_in(&mount, b"/child");
}

#[test]
fn a_directory_that_its_parent_does_not_name_has_no_path() {
    let mount = tree();
    calls!(mount; 0 => CHDIR(mount.text("child")););
    let to = mount.room(64);
    let mut children = directory(1024, ROOT, ROOT, &[(12, b"other", LINK)]);
    mount.with_block(ROOT, 0, Some(children.clone()), || assert!(mount.call(nr::GETCWD, &[to, 64]) < 0));
    mount.with_block(ROOT, 0, None, || assert!(mount.call(nr::GETCWD, &[to, 64]) < 0));
    put(&mut children, 28, 0u16);
    mount.load(mount.at(ROOT));
    mount.set_contents(ROOT, &children);
    assert!(mount.call(nr::GETCWD, &[to, 64]) < 0);
    let parent = mount.file(CHILD).parent;
    mount.change(CHILD, |row| row.parent = parent + 1);
    assert!(mount.call(nr::GETCWD, &[to, 64]) < 0);
}

#[test]
fn a_link_is_read_without_an_end_mark() {
    let target = b"original/target";
    let mount = Mount::new(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"link", LINK), (12, b"file", FILE), (13, b"bad", LINK)]);
        disk.put_link(CHILD, target);
        disk.put_file(12, b"");
        disk.put_link(13, b"bad\0xx");
    });
    let root = mount.open("/", O_DIRECTORY);
    let (link, file) = (mount.text("link"), mount.text("file"));
    let to = mount.room(512);
    let check = || {
        calls!(mount; 15 => READLINK(link, to, 24););
        got(&mount, to, target);
        calls!(mount; 4 => READLINK(link, to, 4););
        got(&mount, to, b"orig");
        calls!(mount; 15 => READLINKAT(root, link, to, 24););
        got(&mount, to, target);
    };
    check();
    calls!(mount;
        EINVAL => READLINK(link, to, 0);
        EINVAL => READLINK(link, to, u32::MAX);
        EINVAL => READLINK(file, to, 24);
        EFAULT => READLINK(link, 0, 24);
        ENOENT => READLINK(mount.text("missing"), to, 24);
        EIO => READLINK(mount.text("bad"), to, 24);
    );
    got(&mount, to, &[]);
    // What is in memory counts, and the disk is not asked.
    mount.load(mount.at(ROOT));
    let mut changed = *b"/another/target";
    mount.change(CHILD, |row| row.data = at(&mut changed));
    mount.reads();
    calls!(mount; 15 => READLINK(link, to, 24););
    got(&mount, to, b"/another/target");
    assert_eq!(mount.reads(), []);
}

#[test]
fn a_path_ends_at_its_mark_or_where_the_programs_memory_does() {
    let mount = tree();
    let path = mount.edge(6);
    mount.write(path, b"child\0");
    calls!(mount;
        0 => ACCESS(path, F_OK);
        EFAULT => ACCESS(0, F_OK);
        EFAULT => ACCESS(u64::MAX, F_OK);
    );
    mount.write(path, b"child/");
    calls!(mount; EFAULT => ACCESS(path, F_OK););
    // It may go on in another part, if the program can read that.
    mount.write(path, b"child\0");
    for (second, access, expected) in [
        (path + 2, PF_R, 0), (path + 2, PF_W, EFAULT), (path + 3, PF_R, EFAULT),
    ] {
        mount.machine.map(&[(path, 2, PF_R), (second, 4, access)]);
        calls!(mount; expected => ACCESS(path, F_OK););
    }
}

#[test]
fn a_path_has_limits() {
    let mount = tree();
    let made = mount.text([b'x'; 255]);
    calls!(mount;
        ENOENT => ACCESS(mount.text(""), F_OK);
        0 => ACCESS(mount.text([b'/'; 4095]), F_OK);
        ENAMETOOLONG => ACCESS(mount.text([b'/'; 4096]), F_OK);
        ENOENT => ACCESS(made, F_OK);
        ENAMETOOLONG => ACCESS(mount.text([b'x'; 256]), F_OK);
        ENAMETOOLONG => MKDIR(mount.text([b'x'; 256]), 0o755);
        0 => MKDIR(made, 0o755);
        0 => ACCESS(made, F_OK);
        ENOENT => OPEN(mount.text("only/"), O_CREAT, 0o644);
    );
    // Before the disk is mounted, there are no files.
    // SAFETY: the disk holds the lock of the kernel's tables.
    unsafe { kernel::ext4_path::ext4_root_mode = 0 };
    calls!(mount; ENOENT => ACCESS(mount.text("child"), F_OK););
}

#[test]
fn a_path_starts_at_the_root_the_working_directory_or_a_descriptor() {
    let mount = tree();
    calls!(mount; 0 => CHDIR(mount.text("child")););
    let root = mount.open("/", O_DIRECTORY);
    let [file, child, dot] = ["file", "/child", "."].map(|path| mount.text(path));
    let to = mount.room(144);
    let inode = |fd: u64, path| {
        calls!(mount; 0 => NEWFSTATAT(fd, path, to, 0););
        get::<u64>(&mount.read(to, 144), 8)
    };
    assert_eq!(inode(HERE as u64, dot), CHILD.into());
    assert_eq!(inode(HERE as u64, mount.text("..")), ROOT.into());
    assert_eq!(inode(HERE as u64, file), 14);
    assert_eq!(inode(root, file), 14);
    assert_eq!(inode(root, dot), ROOT.into());
    assert_eq!(inode(NOTHING as u64, child), CHILD.into());
    calls!(mount;
        EBADF => NEWFSTATAT(NOTHING, dot, to, 0);
        ENOTDIR => NEWFSTATAT(1, dot, to, 0);
        ENOTDIR => NEWFSTATAT(mount.open("file", O_RDONLY), dot, to, 0);
    );
    for state in [FD_PIPE_READ | 4, FD_PIPE_WRITE | 4, FD_EVENTFD | 4] {
        mount.machine.set_descriptor(9, state);
        calls!(mount; ENOTDIR => NEWFSTATAT(9, dot, to, 0););
    }
    put(mount.machine.open_row(0), EXT4_FD_IN_USE_OFFSET, 0u32);
    calls!(mount; EBADF => NEWFSTATAT(root, dot, to, 0););
}

#[test]
fn access_asks_for_the_user_who_started_the_program() {
    let mount = tree();
    let file = mount.text("child/file");
    calls!(mount; 0 => ACCESS(file, F_OK););
    mount.change(CHILD, |row| row.mode = 0o040700);
    set! { kernel_user_ids = [1000, 0, 0, 0, 0, 0]; }
    calls!(mount;
        EACCES => ACCESS(file, F_OK);
        0 => FACCESSAT2(HERE, file, F_OK, AT_EACCESS);
        3 => OPEN(file, O_RDONLY, 0);
        EACCES => ACCESS(mount.text("file"), F_OK);
    );
}

#[test]
fn links_lead_to_other_files_unless_the_call_wants_the_link() {
    let mount = tree();
    calls!(mount;
        5 => READ(mount.open("file", O_RDONLY), mount.room(8), 8);
        -40 => OPEN(mount.text("file"), O_NOFOLLOW, 0);
        0 => MKDIR(mount.text("alias/new"), 0o755);
        0 => ACCESS(mount.text("child/new"), F_OK);
    );
    // A broken directory is not one without the name.
    let mut broken = mount.contents(mount.at(CHILD));
    put(&mut broken, 4, 0u16);
    mount.set_contents(CHILD, &broken);
    calls!(mount;
        EIO => ACCESS(mount.text("child/file"), F_OK);
        ENOENT => ACCESS(mount.text("missing"), F_OK);
    );
}
