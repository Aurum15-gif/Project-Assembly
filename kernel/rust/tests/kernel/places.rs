//! The working directory and the root of a process.

use crate::disk::{directory_inode, short_link, DIRECTORY, FILE, LINK, ROOT};
use crate::machine::*;
use crate::mount::Mount;

const HERE: u64 = -100i64 as u64;
const O_DIRECTORY: u64 = 0o200000;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_SYS_CHROOT: u32 = 18;
const ERANGE: i64 = -34;
const EMPTY_PATH: u64 = 0x1000;

/// `/jail/{deep/,file,out->/file,up->../../file}`, `/file` and `/locked/`.
fn jail() -> Mount {
    let mount = Mount::new(|disk| {
        disk.put_directory(ROOT, ROOT, &[(11, b"jail", DIRECTORY), (12, b"file", FILE), (13, b"locked", DIRECTORY)]);
        disk.put_directory(11, ROOT, &[(14, b"deep", DIRECTORY), (15, b"file", FILE), (16, b"out", LINK), (17, b"up", LINK)]);
        disk.put_directory(13, ROOT, &[]);
        disk.put_directory(14, 11, &[]);
        let mut locked = directory_inode(disk.size);
        locked[0..2].copy_from_slice(&0o040700u16.to_le_bytes());
        disk.put(13, locked);
        disk.put_file(12, b"outside");
        disk.put_file(15, b"inside");
        disk.put(16, short_link(b"/file"));
        disk.put(17, short_link(b"../../file"));
    });
    mount.machine.allow(&[CAP_DAC_OVERRIDE, CAP_SYS_CHROOT]);
    mount
}

fn here(mount: &Mount) -> String {
    let to = mount.room(512);
    let length = mount.call(nr::GETCWD, &[to, 512]);
    assert!(length > 0, "{length}");
    let mut path = mount.read(to, length as usize);
    assert_eq!(path.pop(), Some(0));
    String::from_utf8(path).unwrap()
}

fn text(mount: &Mount, path: &str) -> Result<Vec<u8>, i64> {
    let fd = mount.call(nr::OPEN, &[mount.text(path), 0]);
    if fd < 0 {
        return Err(fd);
    }
    let to = mount.room(64);
    let length = mount.call(nr::READ, &[fd as u64, to, 64]);
    mount.call(nr::CLOSE, &[fd as u64]);
    Ok(mount.read(to, length as usize))
}

fn enter(mount: &Mount, path: &str) -> i64 {
    mount.call(nr::CHDIR, &[mount.text(path)])
}

fn confine(mount: &Mount, path: &str) -> i64 {
    mount.call(nr::CHROOT, &[mount.text(path)])
}

#[test]
fn nothing_outside_of_the_root_has_a_name() {
    let mount = jail();
    assert_eq!((confine(&mount, "/jail"), here(&mount)), (0, "(unreachable)/".into()));
    assert_eq!((enter(&mount, "/"), here(&mount)), (0, "/".into()));
    for path in ["/file", "file", "../file", "/../../file", "/out", "up", "deep/../../../file", "/deep/../out"] {
        assert_eq!(text(&mount, path), Ok(b"inside".to_vec()), "{path}");
    }
    for path in ["/jail", "/dev/null", "/proc/self", "/sys/class", "dev", "proc", "../sys"] {
        assert_eq!(text(&mount, path), Err(ENOENT), "{path}");
    }
    assert_eq!((enter(&mount, "deep"), here(&mount)), (0, "/deep".into()));
    // A smaller root, and one that holds the working directory no more.
    assert_eq!((confine(&mount, "."), here(&mount)), (0, "/".into()));
    assert_eq!((enter(&mount, ".."), here(&mount)), (0, "/".into()));
}

#[test]
fn an_open_directory_leads_out_of_the_root() {
    let mount = jail();
    let top = mount.open("/", O_DIRECTORY);
    assert_eq!((confine(&mount, "/jail"), enter(&mount, "/")), (0, 0));
    assert_eq!((mount.call(nr::FCHDIR, &[top]), here(&mount)), (0, "(unreachable)/".into()));
    assert_eq!(text(&mount, "file"), Ok(b"outside".to_vec()));
    assert_eq!(text(&mount, "/file"), Ok(b"inside".to_vec()));
    assert_eq!((confine(&mount, "."), here(&mount)), (0, "/".into()));
    assert_eq!(text(&mount, "/dev/null"), Ok(Vec::new()));
}

#[test]
fn only_a_directory_that_may_be_entered_can_be_the_root() {
    let mount = jail();
    let nowhere = mount.text("/missing");
    calls!(mount;
        ENOENT => CHROOT(nowhere);
        ENOTDIR => CHROOT(mount.text("/file"));
        ENOTDIR => CHROOT(mount.text("/dev/null"));
        ENOTDIR => CHDIR(mount.text("/proc/uptime"));
        EFAULT => CHROOT(0);
        ENOENT => CHDIR(mount.text(""));
        EBADF => FCHDIR(99);
        EBADF => FCHDIR(HERE);
    );
    mount.become_user(1000, 1000);
    calls!(mount;
        EACCES => CHROOT(mount.text("/locked"));
        ENOENT => CHROOT(nowhere);
        EPERM => CHROOT(mount.text("/jail"));
    );
    mount.machine.allow(&[CAP_SYS_CHROOT]);
    assert_eq!(confine(&mount, "/jail"), 0);
    assert_eq!(text(&mount, "/out"), Ok(b"inside".to_vec()));
}

#[test]
fn the_working_directory_can_be_one_that_is_not_on_the_disk() {
    let mount = jail();
    let stat = mount.room(256);
    for (path, name) in [("/proc", "/proc"), ("self/fd", "/proc/1/fd"), ("..", "/proc/1"), ("/sys/class/drm", "/sys/class/drm"),
        ("/dev/input", "/dev/input")] {
        assert_eq!((enter(&mount, path), here(&mount)), (0, name.into()));
        calls!(mount;
            0 => STAT(mount.text("."), stat);
            0 => NEWFSTATAT(HERE, mount.text(""), stat, EMPTY_PATH);
            ENOENT => MKDIR(mount.text("new"), 0o755);
            ENOENT => CHDIR(mount.text("missing"));
            ERANGE => GETCWD(stat, name.len());
        );
        assert_eq!(here(&mount), name);
    }
    assert_eq!(text(&mount, "../null"), Ok(Vec::new()));
    for (path, up) in [("/proc", "../file"), ("/proc/self/fd", "../../..//file"), ("/sys/class", "./../../file")] {
        assert_eq!(enter(&mount, path), 0);
        assert_eq!(text(&mount, up), Ok(b"outside".to_vec()), "{up} from {path}");
    }
    assert_eq!((enter(&mount, "../.."), here(&mount)), (0, "/".into()));
    // What is made on the way out is on the disk.
    assert_eq!(enter(&mount, "/proc/self"), 0);
    calls!(mount; 0 => MKDIR(mount.text("../../jail/new"), 0o755); 0 => CHDIR(mount.text("../../jail/new")););
    assert_eq!(here(&mount), "/jail/new");
}

#[test]
fn a_path_goes_on_behind_the_link_to_an_open_directory() {
    const O_PATH: u64 = 0x200000;
    let mount = jail();
    let fd = mount.open("/jail", O_PATH | O_DIRECTORY);
    let behind = |rest: &str| format!("/proc/self/fd/{fd}/{rest}");
    assert_eq!(text(&mount, &behind("file")), Ok(b"inside".to_vec()));
    assert_eq!(text(&mount, &behind("deep/..//../file")), Ok(b"outside".to_vec()));
    assert_eq!(text(&mount, "/proc/self/root/jail/file"), Ok(b"inside".to_vec()));
    calls!(mount;
        0 => MKDIR(mount.text(&behind("new")), 0o755);
        0 => LINK(mount.text(&behind("file")), mount.text(&behind("new/same")));
        0 => RENAME(mount.text(&behind("new/same")), mount.text(&behind("other")));
        0 => ACCESS(mount.text("/jail/other"), 0);
        0 => UNLINK(mount.text(&behind("other")));
        0 => CHDIR(mount.text(&behind("")));
        ENOENT => ACCESS(mount.text(&behind("missing")), 0);
        ENOENT => ACCESS(mount.text("/proc/self/fd/99/file"), 0);
    );
    assert_eq!(here(&mount), "/jail");
    // What only the kernel makes up is there already too.
    calls!(mount;
        EEXIST => MKDIR(mount.text("/dev/input"), 0o755);
        EEXIST => SYMLINK(mount.text("x"), mount.text("/dev/null"));
        EEXIST => LINK(mount.text("/file"), mount.text("/proc/self"));
        0 => STAT(mount.text("/dev/input/.."), mount.room(256));
        0 => MKDIR(mount.text("/dev"), 0o755);
        0 => MKDIR(mount.text("/proc"), 0o755);
        EEXIST => MKDIR(mount.text("/proc"), 0o755);
    );
    // The same from a directory in there.
    assert_eq!(enter(&mount, "/proc/self/fd"), 0);
    assert_eq!(text(&mount, &format!("{fd}/file")), Ok(b"inside".to_vec()));
    // A file has nothing behind it.
    mount.call(nr::CLOSE, &[fd]);
    assert_eq!(mount.open("/file", 0), fd);
    assert_eq!(text(&mount, &behind("file")), Err(ENOTDIR));
}

#[test]
fn a_root_without_files_hides_everything() {
    let mount = jail();
    assert_eq!((confine(&mount, "/proc/self/fdinfo"), enter(&mount, "/"), here(&mount)), (0, 0, "/".into()));
    for path in ["/file", "file", "../file", "/../..", "/proc", "/dev/null", "/jail/file", "../../../jail/file", "/sys"] {
        let expected = if path == "/../.." { 0 } else { ENOENT };
        assert_eq!(mount.call(nr::ACCESS, &[mount.text(path), 0]), expected, "{path}");
        assert_eq!(mount.call(nr::MKDIR, &[mount.text(path), 0o755]), if expected == 0 { EEXIST } else { expected }, "{path}");
    }
    assert_eq!((enter(&mount, ".."), here(&mount)), (0, "/".into()));
}

#[test]
fn a_root_can_be_a_directory_of_devices() {
    let mount = jail();
    let stat = mount.room(256);
    assert_eq!((confine(&mount, "/dev/input"), enter(&mount, "/"), here(&mount)), (0, 0, "/".into()));
    for path in ["/", "..", "../.."] {
        assert_eq!(mount.call(nr::STAT, &[mount.text(path), stat]), 0, "{path}");
    }
    for path in ["/dev", "/dev/null", "../null", "/file", "../../file", "/proc"] {
        assert_eq!(mount.call(nr::STAT, &[mount.text(path), stat]), ENOENT, "{path}");
    }
}
