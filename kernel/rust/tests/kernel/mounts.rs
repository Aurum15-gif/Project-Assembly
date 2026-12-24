//! Processes with their own view of the files.

use crate::disk::{short_link, DIRECTORY, FILE, LINK, ROOT};
use crate::machine::*;
use crate::mount::Mount;
use kernel::namespaces::{NEW_MOUNTS, NEW_USERS};
use project_rust_kernel::host as kernel;

const DAC_OVERRIDE: u32 = 1;
const SYS_CHROOT: u32 = 18;
const SYS_ADMIN: u32 = 21;
const EXDEV: i64 = -18;
const ENODEV: i64 = -19;
const EROFS: i64 = -30;
const O_DIRECTORY: u64 = 0o200000;
const CREATE_AND_WRITE: u64 = 0o101;
const READ_ONLY: u64 = 1;
const NO_DEVICES: u64 = 4;
const REMOUNT: u64 = 32;
const BIND: u64 = 4096;
const MOVE: u64 = 8192;
const WITH_BELOW: u64 = 16384;
const PRIVATE: u64 = 1 << 18;
const SLAVE: u64 = 1 << 19;
const DETACH: u64 = 2;
const HERE: u64 = -100i64 as u64;

/// `/{dev,proc,sys,tmp,box}/`, `/usr/{lib/file,link->/usr/lib,up->../word}` and `/word`.
fn view() -> Mount {
    let mount = Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[
            (11, b"dev", DIRECTORY), (12, b"proc", DIRECTORY), (13, b"sys", DIRECTORY), (14, b"tmp", DIRECTORY),
            (15, b"usr", DIRECTORY), (16, b"word", FILE), (17, b"box", DIRECTORY),
        ]);
        for number in [11, 12, 13, 14, 17] {
            disk.put_directory(number, ROOT, &[]);
        }
        disk.put_directory(15, ROOT, &[(18, b"lib", DIRECTORY), (19, b"link", LINK), (20, b"up", LINK)]);
        disk.put_directory(18, 15, &[(21, b"file", FILE)]);
        disk.put(19, short_link(b"/usr/lib"));
        disk.put(20, short_link(b"../word"));
        disk.put_file(16, b"disk");
        disk.put_file(21, b"library");
    });
    mount.machine.allow(&[DAC_OVERRIDE, SYS_CHROOT, SYS_ADMIN]);
    assert_eq!(mount.call(nr::UNSHARE, &[NEW_MOUNTS]), 0);
    mount
}

fn put(mount: &Mount, source: &str, target: &str, kind: &str, flags: u64) -> i64 {
    mount.call(nr::MOUNT, &[mount.text(source), mount.text(target), mount.text(kind), flags, 0])
}

fn take(mount: &Mount, target: &str, flags: u64) -> i64 {
    mount.call(nr::UMOUNT2, &[mount.text(target), flags])
}

fn enter(mount: &Mount, path: &str) -> i64 {
    mount.call(nr::CHDIR, &[mount.text(path)])
}

fn make(mount: &Mount, path: &str) -> i64 {
    mount.call(nr::MKDIR, &[mount.text(path), 0o755])
}

fn here(mount: &Mount) -> String {
    let to = mount.room(512);
    let length = mount.call(nr::GETCWD, &[to, 512]);
    assert!(length > 0, "{length}");
    String::from_utf8(mount.read(to, length as usize - 1)).unwrap()
}

fn read(mount: &Mount, path: &str) -> Result<String, i64> {
    let fd = mount.call(nr::OPEN, &[mount.text(path), 0]);
    if fd < 0 {
        return Err(fd);
    }
    let (to, mut all) = (mount.room(2048), Vec::new());
    loop {
        let length = mount.call(nr::READ, &[fd as u64, to, 2048]);
        assert!(length >= 0, "{path}: {length}");
        if length == 0 {
            break;
        }
        all.extend(mount.read(to, length as usize));
    }
    mount.call(nr::CLOSE, &[fd as u64]);
    Ok(String::from_utf8(all).unwrap())
}

fn write(mount: &Mount, path: &str, text: &str) -> i64 {
    let fd = mount.call(nr::OPEN, &[mount.text(path), CREATE_AND_WRITE, 0o644]);
    if fd < 0 {
        return fd;
    }
    let done = mount.call(nr::WRITE, &[fd as u64, mount.text(text), text.len() as u64]);
    mount.call(nr::CLOSE, &[fd as u64]);
    done
}

fn is_there(mount: &Mount, path: &str) -> bool {
    mount.call(nr::ACCESS, &[mount.text(path), 0]) == 0
}

#[test]
fn a_new_view_shows_the_same_as_before() {
    let mount = view();
    for path in ["/word", "/usr/up", "usr/lib/../up", "/proc/../word", "/dev/../word", "/dev/input/../../word"] {
        assert_eq!(read(&mount, path).as_deref(), Ok("disk"), "{path}");
    }
    for path in ["/usr/link/file", "/usr/lib/file"] {
        assert_eq!(read(&mount, path).as_deref(), Ok("library"), "{path}");
    }
    assert_eq!(read(&mount, "/dev/null").as_deref(), Ok(""));
    assert!(is_there(&mount, "/proc/self/status") && is_there(&mount, "/sys/class"));
    for (path, error) in [("/no", ENOENT), ("/word/", ENOTDIR), ("/word/x", ENOTDIR), ("/dev/no", ENOENT),
        ("/dev/null/", ENOTDIR), ("/proc/no", ENOENT), ("", ENOENT)] {
        assert_eq!(read(&mount, path), Err(error), "{path}");
    }
    for path in ["/", "/usr/lib", "/dev", "/dev/input", "/proc", "/sys/class"] {
        assert_eq!((enter(&mount, path), here(&mount)), (0, path.into()));
    }
    // Names in `/dev` that are no devices are on the disk.
    assert_eq!((write(&mount, "/dev/mine", "x"), read(&mount, "/dev/mine")), (1, Ok("x".into())));
}

#[test]
fn a_file_system_in_memory_hides_what_is_below() {
    let mount = view();
    assert_eq!(write(&mount, "/tmp/old", "old"), 3);
    assert_eq!(put(&mount, "tmpfs", "/tmp", "tmpfs", NO_DEVICES), 0);
    assert_eq!(read(&mount, "/tmp/old"), Err(ENOENT));
    assert_eq!((make(&mount, "/tmp/a"), write(&mount, "/tmp/a/new", "new")), (0, 3));
    assert_eq!(read(&mount, "/tmp/a/../../tmp/a/new").as_deref(), Ok("new"));
    assert_eq!(read(&mount, "/tmp/../word").as_deref(), Ok("disk"));
    assert_eq!((enter(&mount, "/tmp/a"), here(&mount)), (0, "/tmp/a".into()));
    assert_eq!(read(&mount, "../../usr/up").as_deref(), Ok("disk"));
    let (new, word) = (mount.text("/tmp/a/new"), mount.text("/word"));
    calls! { mount;
        EXDEV => RENAME(new, mount.text("/new"));
        EXDEV => LINK(word, mount.text("/tmp/word"));
        EBUSY => RMDIR(mount.text("/tmp"));
        EBUSY => RENAME(mount.text("/tmp"), mount.text("/other"));
        ENODEV => MOUNT(0, mount.text("/box"), mount.text("ext3"), 0, 0);
        ENOTDIR => MOUNT(0, word, mount.text("tmpfs"), 0, 0);
        ENOENT => MOUNT(0, mount.text("/no"), mount.text("tmpfs"), 0, 0);
        EINVAL => UMOUNT2(mount.text("/box"), 0);
    }
    assert_eq!((enter(&mount, "/"), take(&mount, "/tmp", 0)), (0, 0));
    assert_eq!((read(&mount, "/tmp/old").as_deref(), read(&mount, "/tmp/a/new")), (Ok("old"), Err(ENOENT)));
}

/// `mount_setattr` with what to add, take away and pass on.
fn set(mount: &Mount, dirfd: u64, path: &str, flags: u64, attributes: [u64; 4]) -> i64 {
    let at = mount.room(40);
    mount.write(at, &attributes.map(u64::to_le_bytes).concat());
    mount.write(at + 32, &[0; 8]);
    mount.call(nr::MOUNT_SETATTR, &[dirfd, mount.text(path), flags, at, 40])
}

#[test]
fn rules_change_through_a_path_or_a_descriptor() {
    const EMPTY_PATH: u64 = 0x1000;
    const ALL_BELOW: u64 = 0x8000;
    const O_PATH: u64 = 0x200000;
    let mount = view();
    assert_eq!(put(&mount, "/usr", "/box", "", BIND), 0);
    assert_eq!(put(&mount, "/tmp", "/box/lib", "", BIND), 0);
    let make_in = |path: &str| mount.call(nr::MKDIR, &[mount.text(path), 0o755]);
    assert_eq!(set(&mount, HERE, "/box", 0, [READ_ONLY, 0, PRIVATE, 0]), 0);
    assert_eq!((make_in("/box/a"), make_in("/box/lib/a")), (EROFS, 0));
    let fd = mount.open("/box", O_PATH);
    assert_eq!(set(&mount, fd, "", EMPTY_PATH | ALL_BELOW, [READ_ONLY | NO_DEVICES, 0, 0, 0]), 0);
    assert_eq!((make_in("/box/a"), make_in("/box/lib/b")), (EROFS, EROFS));
    assert_eq!(set(&mount, fd, "", EMPTY_PATH, [0, READ_ONLY, 0, 0]), 0);
    assert_eq!((make_in("/box/a"), make_in("/box/lib/b")), (0, EROFS));
    // The root at a second place is another mount than the root.
    assert_eq!(put(&mount, "/", "/box", "", BIND | WITH_BELOW), 0);
    let root = mount.open("/box", O_PATH);
    assert_eq!(set(&mount, root, "", EMPTY_PATH, [READ_ONLY, 0, 0, 0]), 0);
    assert_eq!((make_in("/c"), make_in("/word/c")), (0, ENOTDIR));
    // A single file too.
    assert_eq!(put(&mount, "/word", "/usr/lib/file", "", BIND), 0);
    let file = mount.open("/usr/lib/file", O_PATH);
    assert_eq!(set(&mount, file, "", EMPTY_PATH, [READ_ONLY, 0, 0, 0]), 0);
    assert_eq!(mount.call(nr::OPEN, &[mount.text("/usr/lib/file"), 1]), EROFS);

    let failures = [
        (HERE, "/usr", 0, [READ_ONLY, 0, 0, 0], EINVAL), // Nothing is mounted there.
        (HERE, "/none", 0, [READ_ONLY, 0, 0, 0], ENOENT),
        (HERE, "", 0, [READ_ONLY, 0, 0, 0], ENOENT),
        (99, "", EMPTY_PATH, [READ_ONLY, 0, 0, 0], EBADF),
        (HERE, "/box", 0, [1 << 20, 0, 0, 0], EINVAL),
        (HERE, "/box", 0, [0x10, 0, 0, 0], EINVAL),
        (HERE, "/box", 0, [0, 0, PRIVATE | SLAVE, 0], EINVAL),
    ];
    for (dirfd, path, flags, attributes, error) in failures {
        assert_eq!(set(&mount, dirfd, path, flags, attributes), error, "{path} {attributes:?}");
    }
}

#[test]
fn descriptors_name_what_is_mounted_and_where() {
    const O_PATH: u64 = 0x200000;
    let mount = view();
    assert_eq!(put(&mount, "none", "/tmp", "tmpfs", 0), 0);
    assert_eq!((make(&mount, "/tmp/lib"), make(&mount, "/tmp/dev")), (0, 0));
    assert_eq!(enter(&mount, "/tmp/lib"), 0);
    let put_here = |path: &str, flags| {
        let fd = mount.open(path, O_PATH);
        let done = put(&mount, &format!("/proc/self/fd/{fd}"), "/proc/self/cwd", "", flags);
        mount.call(nr::CLOSE, &[fd]);
        done
    };
    assert_eq!(put_here("/usr/lib", BIND | WITH_BELOW), 0);
    assert_eq!(read(&mount, "/tmp/lib/file").as_deref(), Ok("library"));
    // The working directory is still below what is mounted now.
    assert_eq!(put_here("/box", BIND), 0);
    assert_eq!(read(&mount, "/tmp/lib/file"), Err(ENOENT));
    assert_eq!((enter(&mount, "/tmp/dev"), put_here("/dev", BIND | WITH_BELOW)), (0, 0));
    assert!(mount.open("/tmp/dev/null", 1) > 2);
}

#[test]
fn a_directory_inside_of_one_that_is_mounted_elsewhere_can_be_mounted_too() {
    let mount = view();
    assert_eq!(put(&mount, "none", "/tmp", "tmpfs", 0), 0);
    let top = mount.open("/", 0x200000);
    for path in ["usr", "usr/lib"] {
        let from = mount.call(nr::OPENAT, &[top, mount.text(path), 0x200000]);
        assert!(from > 0, "{path} {from}");
        mount.call(nr::CLOSE, &[from as u64]);
        let target = format!("/tmp/{path}");
        if path == "usr" {
            assert_eq!(make(&mount, &target), 0);
        }
        assert_eq!(put(&mount, path, &target, "", BIND | WITH_BELOW), 0, "{path}");
    }
    assert_eq!(read(&mount, "/tmp/usr/lib/file").as_deref(), Ok("library"));
    // Descriptors of the same directory know which mount they are about.
    let name = |path: &str| mount.call(nr::OPENAT, &[top, mount.text(path), 0x200000]) as u64;
    let rules = [READ_ONLY, 0, 0, 0];
    assert_eq!(set(&mount, name("usr"), "", 0x1000, rules), EINVAL);
    assert_eq!(set(&mount, name("tmp/usr"), "", 0x1000, rules), 0);
    assert_eq!(set(&mount, name("usr/../tmp/usr/lib"), ".", 0, rules), 0);
}

#[test]
fn a_directory_can_be_at_two_places_with_different_rules() {
    let mount = view();
    assert_eq!(put(&mount, "/usr", "/box", "", BIND), 0);
    assert_eq!(read(&mount, "/box/lib/file").as_deref(), Ok("library"));
    assert_eq!(read(&mount, "/box/up").as_deref(), Ok("disk"));
    assert_eq!((enter(&mount, "/box/lib"), here(&mount)), (0, "/box/lib".into()));
    assert_eq!(put(&mount, "", "/box", "", BIND | REMOUNT | READ_ONLY), 0);
    let file = mount.text("/box/lib/file");
    calls! { mount;
        EROFS => OPEN(file, 1);
        EROFS => UNLINK(file);
        EROFS => MKDIR(mount.text("/box/new"), 0o755);
        EROFS => CHMOD(file, 0o600);
        EROFS => ACCESS(file, 2);
        0 => ACCESS(file, 4);
        0 => MKDIR(mount.text("/tmp/new"), 0o755);
    }
    // A single file too, and a device.
    assert_eq!(put(&mount, "/word", "/usr/lib/file", "", BIND), 0);
    assert_eq!(read(&mount, "/usr/lib/file").as_deref(), Ok("disk"));
    assert_eq!(put(&mount, "/dev/null", "/word", "", BIND), 0);
    assert_eq!(read(&mount, "/word").as_deref(), Ok(""));
    assert_eq!(put(&mount, "/word", "/tmp", "", BIND), ENOTDIR);
    assert_eq!(mount.call(nr::UNLINK, &[mount.text("/word")]), EBUSY);
}

#[test]
fn a_root_that_is_visible_twice_stays_the_root() {
    let mount = view();
    assert_eq!((put(&mount, "", "/tmp", "tmpfs", 0), write(&mount, "/tmp/x", "x")), (0, 1));
    assert_eq!(put(&mount, "/", "/box", "", BIND), 0);
    assert_eq!(read(&mount, "/tmp/x").as_deref(), Ok("x"));
    assert_eq!(read(&mount, "/box/tmp/x"), Err(ENOENT));
    assert_eq!((enter(&mount, "/box/.."), here(&mount)), (0, "/".into()));
}

#[test]
fn a_mount_can_move() {
    let mount = view();
    assert_eq!(put(&mount, "", "/tmp", "tmpfs", 0), 0);
    assert_eq!(write(&mount, "/tmp/x", "x"), 1);
    assert_eq!(put(&mount, "/tmp", "/box", "", MOVE), 0);
    assert_eq!((read(&mount, "/box/x").as_deref(), read(&mount, "/tmp/x")), (Ok("x"), Err(ENOENT)));
    assert_eq!(put(&mount, "/usr", "/tmp", "", MOVE), EINVAL);
}

/// What `bwrap` does.
#[test]
fn a_container_gets_a_root_of_its_own() {
    let mount = view();
    assert_eq!(put(&mount, "", "/", "", SLAVE | WITH_BELOW), 0);
    assert_eq!(put(&mount, "tmpfs", "/tmp", "tmpfs", NO_DEVICES), 0);
    assert_eq!(enter(&mount, "/tmp"), 0);
    assert_eq!((make(&mount, "newroot"), make(&mount, "oldroot")), (0, 0));
    assert_eq!(put(&mount, "newroot", "newroot", "", BIND | WITH_BELOW), 0);
    assert_eq!(mount.call(nr::PIVOT_ROOT, &[mount.text("/tmp"), mount.text("oldroot")]), 0);
    assert_eq!((enter(&mount, "/"), here(&mount)), (0, "/".into()));
    assert_eq!(read(&mount, "/oldroot/usr/lib/file").as_deref(), Ok("library"));
    assert_eq!(read(&mount, "/word"), Err(ENOENT));
    for (name, source) in [("usr", "/oldroot/usr"), ("dev", "/oldroot/dev"), ("proc", "/oldroot/proc")] {
        let target = format!("/newroot/{name}");
        assert_eq!((make(&mount, &target), put(&mount, source, &target, "", BIND | WITH_BELOW)), (0, 0), "{name}");
    }
    assert_eq!(put(&mount, "", "/newroot/usr", "", BIND | REMOUNT | READ_ONLY), 0);
    assert_eq!(put(&mount, "", "oldroot", "", PRIVATE | WITH_BELOW), 0);
    assert_eq!(take(&mount, "oldroot", 0), EBUSY);
    assert_eq!(take(&mount, "oldroot", DETACH), 0);
    let old = mount.open("/", O_DIRECTORY);
    assert_eq!(enter(&mount, "/newroot"), 0);
    assert_eq!(mount.call(nr::PIVOT_ROOT, &[mount.text("."), mount.text(".")]), 0);
    assert_eq!(mount.call(nr::FCHDIR, &[old]), 0);
    assert_eq!(take(&mount, ".", DETACH), 0);
    assert_eq!((enter(&mount, "/"), here(&mount)), (0, "/".into()));
    mount.call(nr::CLOSE, &[old]);

    assert_eq!(read(&mount, "/usr/link/file").as_deref(), Ok("library"));
    // The file above `/usr` is not here.
    assert_eq!(read(&mount, "/usr/up"), Err(ENOENT));
    assert_eq!(read(&mount, "/../../word"), Err(ENOENT));
    assert!(!is_there(&mount, "/oldroot") && !is_there(&mount, "/sys"));
    assert!(is_there(&mount, "/dev/null") && is_there(&mount, "/proc/self"));
    assert_eq!((make(&mount, "/usr/new"), make(&mount, "/new")), (EROFS, 0));
}

#[test]
fn only_its_owner_changes_a_view() {
    let mount = view();
    mount.become_user(1000, 1000);
    mount.machine.allow(&[]);
    assert_eq!(put(&mount, "", "/tmp", "tmpfs", 0), EPERM);
    assert_eq!(take(&mount, "/dev", DETACH), EPERM);
    assert_eq!(mount.call(nr::UNSHARE, &[NEW_MOUNTS]), EPERM);
    // With users of its own it can, but it cannot look behind what was there.
    assert_eq!(mount.call(nr::UNSHARE, &[NEW_USERS | NEW_MOUNTS]), 0);
    assert_eq!(put(&mount, "", "/tmp", "tmpfs", 0), 0);
    assert_eq!((take(&mount, "/dev", DETACH), take(&mount, "/tmp", 0)), (EINVAL, 0));
    assert_eq!(put(&mount, "/", "/box", "", BIND), EINVAL);
    assert_eq!(put(&mount, "/", "/box", "", BIND | WITH_BELOW), 0);
}

#[test]
fn a_directory_that_is_open_stays_when_its_mount_goes() {
    let mount = view();
    assert_eq!((put(&mount, "", "/tmp", "tmpfs", 0), enter(&mount, "/tmp")), (0, 0));
    assert_eq!(take(&mount, "/tmp", DETACH), 0);
    assert_eq!(here(&mount), "(unreachable)/");
    assert_eq!(read(&mount, "/word").as_deref(), Ok("disk"));
    let stat = mount.room(144);
    assert_eq!(mount.call(nr::NEWFSTATAT, &[HERE, mount.text("."), stat, 0]), 0);
}
