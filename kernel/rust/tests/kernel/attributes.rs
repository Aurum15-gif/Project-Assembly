//! System calls that change or tell the owner, the mode and the times of files.

use project_rust_kernel::host as kernel;

use crate::disk::{Row, DIRECTORY, FILE, LINK, ROOT, ROWS};
use crate::machine::*;
use crate::mount::{refused, Mount, CHILD, DATA, EPOCH, METADATA, UNTOUCHED};
use kernel::fd_table::{FD_CONSOLE, FD_EVENTFD, FD_SOCKET, FD_PIPE_READ, FD_PIPE_WRITE};

const HERE: i64 = -100;
const SAME: i64 = -1;
const O_RDONLY: u64 = 0;
const O_DIRECTORY: u64 = 0o200000;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_EMPTY_PATH: u64 = 0x1000;
const CAP_CHOWN: u32 = 0;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;
const UTIME_NOW: u64 = (1 << 30) - 1;
const UTIME_OMIT: u64 = (1 << 30) - 2;

const NEVER: (i64, u64) = (0, 0);

fn is_now((seconds, nanoseconds): (i64, u64)) -> bool {
    (EPOCH..EPOCH + 1000).contains(&seconds) && nanoseconds < 1_000_000_000
}

/// `/child` and a link to it, `/alias`.
fn with_link() -> Mount {
    Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", FILE), (12, b"alias", LINK)]);
        disk.put_file(CHILD, b"hello");
        disk.put_link(12, b"child");
    })
}

fn set_groups(groups: &[u32]) {
    let mut all = [0; 32];
    all[32 - groups.len()..].copy_from_slice(groups);
    set! {
        kernel_user_groups = all;
        kernel_user_group_count = 32;
    }
}

fn mode(mount: &Mount) -> u32 {
    mount.file(CHILD).mode
}

fn owner(mount: &Mount, number: u32) -> (u32, u32) {
    (mount.file(number).uid, mount.file(number).gid)
}

fn times(mount: &Mount) -> [(i64, u64); 3] {
    mount.times(mount.index(CHILD))
}

#[test]
fn a_mode_keeps_its_type_and_the_group_bit_only_for_members() {
    let mount = with_link();
    let root = mount.open("/", O_DIRECTORY);
    let child = mount.open("child", O_RDONLY);
    mount.change(CHILD, |row| row.gid = 42);
    calls!(mount; 0 => CHMOD(mount.text("child"), 0o042751););
    assert_eq!(mode(&mount), 0o100751);
    set_groups(&[42]);
    calls!(mount; 0 => FCHMODAT(root, mount.text("alias"), 0o2750, u64::MAX););
    assert_eq!(mode(&mount), 0o102750);
    // More groups than there can be.
    set! { kernel_user_group_count = 33; }
    refused!(mount; EIO => FCHMOD(child, 0o2700););
    mount.become_user(1001, 0);
    mount.machine.allow(&[CAP_FSETID]);
    refused!(mount; EPERM => FCHMOD(child, 0o2700););
    mount.machine.allow(&[CAP_FSETID, CAP_FOWNER]);
    calls!(mount; 0 => FCHMOD(child, 0o2700););
    assert_eq!(mode(&mount), 0o102700);
}

#[test]
fn an_owner_can_give_a_file_only_to_their_own_groups() {
    let mount = Mount::small();
    let root = mount.open("/", O_DIRECTORY);
    let (path, child) = (mount.text("child"), mount.open("child", O_RDONLY));
    mount.become_user(0, 13);
    set_groups(&[19]);
    refused!(mount;
        EPERM => CHOWN(path, 1, 13);
        EPERM => CHOWN(path, 0, 18);
    );
    calls!(mount; 0 => CHOWN(path, SAME, 13););
    assert_eq!(owner(&mount, CHILD), (0, 13));
    calls!(mount; 0 => FCHOWNAT(root, path, 0, 19, 0););
    assert_eq!(owner(&mount, CHILD), (0, 19));
    mount.become_user(5, 13);
    mount.machine.allow(&[CAP_FOWNER]);
    refused!(mount; EPERM => FCHOWN(child, 0, 19););
    mount.machine.allow(&[CAP_CHOWN]);
    calls!(mount; 0 => FCHOWN(child, 0xFEDC_BA98u32, 0x7654_3210););
    assert_eq!(owner(&mount, CHILD), (0xFEDC_BA98, 0x7654_3210));
}

#[test]
fn a_new_owner_takes_the_special_bits_of_a_program_away() {
    let mount = Mount::small();
    let child = mount.open("child", O_RDONLY);
    let empty = mount.text("");
    put(mount.machine.open_file(), 0, 71u64);
    // Without a name, only descriptors are left.
    calls!(mount; 0 => UNLINK(mount.text("child")););
    mount.change(CHILD, |row| row.mode = 0o106755);
    refused!(mount; 0 => FCHOWN(child, SAME, SAME););
    calls!(mount; 0 => FCHOWNAT(child, empty, 0, SAME, AT_EMPTY_PATH););
    assert_eq!((mode(&mount), mount.changed(CHILD)), (0o100755, METADATA));
    assert_eq!(times(&mount)[..2], [NEVER; 2]);
    assert!(is_now(times(&mount)[2]));
    assert_eq!(get::<u64>(mount.machine.open_file(), 0), 71);
    // A group bit without the right to run the file means something else.
    mount.change(CHILD, |row| row.mode = 0o106644);
    calls!(mount; 0 => FCHOWN(child, 0, SAME););
    assert_eq!(mode(&mount), 0o102644);
}

#[test]
fn only_real_changes_have_to_be_saved() {
    let mount = Mount::small();
    let (root, child) = (mount.open("/", O_DIRECTORY), mount.open("child", O_RDONLY));
    let empty = mount.text("");
    refused!(mount;
        0 => FCHMOD(child, 0o644);
        0 => FCHOWN(child, SAME, 0);
    );
    assert_eq!(seen!(kernel_user_snapshot_dirty), 0);
    calls!(mount; 0 => FCHMODAT2(child, empty, 0o640, AT_EMPTY_PATH););
    assert_eq!((mode(&mount), mount.changed(CHILD), mount.changed(ROOT)), (0o100640, METADATA, 0));
    assert_eq!(seen!(kernel_user_snapshot_dirty), 2);
    set! { kernel_user_fsids = [0, 11]; }
    calls!(mount;
        0 => FCHOWNAT(HERE, empty, SAME, 11, AT_EMPTY_PATH);
        0 => FCHMOD(root, 0o3770);
    );
    let row = mount.file(ROOT);
    assert_eq!((row.mode, row.uid, row.gid, mount.changed(ROOT)), (0o043770, 0, 11, METADATA));
}

#[test]
fn a_link_has_an_owner_but_no_mode_of_its_own() {
    let mount = with_link();
    let root = mount.open("/", O_DIRECTORY);
    let alias = mount.text("alias");
    mount.machine.allow(&[CAP_CHOWN]);
    refused!(mount; EOPNOTSUPP => FCHMODAT2(root, alias, 0o600, AT_SYMLINK_NOFOLLOW););
    calls!(mount;
        0 => CHMOD(alias, 0o600);
        0 => LCHOWN(alias, 5, 6);
        0 => FCHOWNAT(root, alias, SAME, 7, AT_SYMLINK_NOFOLLOW);
    );
    assert_eq!((mode(&mount), mount.file(12).mode), (0o100600, 0o120777));
    assert_eq!((owner(&mount, 12), owner(&mount, CHILD)), ((5, 7), (0, 0)));
    calls!(mount; 0 => CHOWN(alias, 8, SAME););
    assert_eq!((owner(&mount, 12), owner(&mount, CHILD)), ((5, 7), (8, 0)));
    assert_eq!([ROOT, CHILD, 12].map(|number| mount.changed(number)), [0, METADATA, METADATA]);
}

#[test]
fn a_link_can_be_opened_only_to_name_it() {
    const O_PATH: u64 = 0x200000;
    const O_NOFOLLOW: u64 = 0o400000;
    const FROM_ROOT: u64 = -100i64 as u64;
    let mount = with_link();
    let (alias, empty, room) = (mount.text("/alias"), mount.text(""), mount.room(256));
    refused!(mount;
        -40 => OPEN(alias, O_NOFOLLOW);
        ENOTDIR => OPEN(alias, O_PATH | O_NOFOLLOW | O_DIRECTORY);
    );
    let link = mount.open("/alias", O_PATH | O_NOFOLLOW);
    calls!(mount;
        5 => READLINKAT(link, empty, room, 100);
        0 => NEWFSTATAT(link, empty, room + 100, AT_EMPTY_PATH);
        EBADF => READ(link, room, 1);
        ENOTDIR => OPENAT(link, mount.text("name"), 0);
        ENOENT => READLINKAT(FROM_ROOT, empty, room, 100);
    );
    assert_eq!(mount.read(room, 5), b"child");
    assert_eq!(mount.read(room + 100 + 24, 4), 0o120777u32.to_le_bytes());
    // It stays as long as the descriptor.
    calls!(mount;
        0 => UNLINK(alias);
        5 => READLINKAT(link, empty, room, 100);
        0 => CLOSE(link);
        ENOENT => READLINK(alias, room, 100);
    );
}

#[test]
fn wrong_arguments_change_no_attributes() {
    let mount = Mount::small();
    let (root, child) = (mount.open("/", O_DIRECTORY), mount.open("child", O_RDONLY));
    let (empty, missing) = (mount.text(""), mount.text("missing"));
    refused!(mount;
        EINVAL => FCHMODAT2(child, 0, 0, 2);
        EINVAL => FCHOWNAT(child, 0, 0, 0, 2);
        EFAULT => FCHMODAT2(child, 0, 0, AT_EMPTY_PATH);
        EFAULT => FCHOWNAT(child, 1, SAME, SAME, AT_EMPTY_PATH);
        EFAULT => CHMOD(0, 0);
        ENOENT => CHOWN(missing, SAME, SAME);
        ENOENT => FCHMODAT(root, empty, 0);
        EBADF => FCHMOD(HERE, 0);
        EBADF => FCHOWN(200, SAME, SAME);
    );
    for row in [0, mount.at(CHILD) + 1, mount.address(mount.count())] {
        put(mount.machine.open_file(), 24, row);
        refused!(mount;
            EIO => FCHMOD(child, 0);
            EIO => FCHOWN(child, SAME, SAME);
        );
    }
    put(mount.machine.open_file(), kernel::fd_table::EXT4_FD_IN_USE_OFFSET, 0u32);
    refused!(mount; EBADF => FCHOWN(child, SAME, SAME););
}

#[test]
fn devices_have_attributes_only_in_memory_and_pipes_none() {
    let mount = Mount::small();
    let set = |state| mount.machine.set_descriptor(5, state);
    set(0x80 | u32::from(FD_CONSOLE));
    refused!(mount; EPERM => FCHOWN(5, 0, 5););
    mount.machine.allow(&[CAP_CHOWN, CAP_FOWNER]);
    refused!(mount;
        0 => FCHMOD(5, 0o600);
        0 => FCHOWN(5, 0, 5);
        0 => FCHMOD(5, 0o620);
        0 => FCHOWN(5, 0, 0);
    );
    mount.machine.allow(&[]);
    for state in [FD_PIPE_READ | 4, FD_PIPE_WRITE | 4, 0x80 | FD_EVENTFD | 4] {
        set(state);
        refused!(mount;
            EPERM => FCHMOD(5, 0);
            EPERM => FCHOWN(5, 0, SAME);
            0 => FCHOWN(5, SAME, SAME);
        );
    }
}

/// The parts of what `stat` and `statx` tell that differ here.
struct Told {
    /// The file system.
    on: u32,
    device: (u32, u32),
    inode: u64,
    links: u32,
    row: Row,
    block: u32,
    times: [(i64, u64); 3],
}

impl Told {
    fn stat(&self) -> Vec<u8> {
        let mut stat = vec![0; 144];
        put(&mut stat, 0, u64::from(self.on));
        put(&mut stat, 8, self.inode);
        put(&mut stat, 16, u64::from(self.links));
        put(&mut stat, 24, self.row.mode);
        put(&mut stat, 28, self.row.uid);
        put(&mut stat, 32, self.row.gid);
        put(&mut stat, 40, u64::from(self.device.0 << 8 | self.device.1));
        put(&mut stat, 48, u64::from(self.row.size));
        put(&mut stat, 56, u64::from(self.block));
        put(&mut stat, 64, self.row.blocks);
        for (index, (seconds, nanoseconds)) in self.times.into_iter().enumerate() {
            put(&mut stat, 72 + 16 * index, seconds as u64);
            put(&mut stat, 80 + 16 * index, nanoseconds);
        }
        stat
    }

    fn statx(&self) -> Vec<u8> {
        let mut stat = vec![0; 256];
        put(&mut stat, 0, 0x17FFu32);
        put(&mut stat, 4, self.block);
        put(&mut stat, 16, self.links);
        put(&mut stat, 20, self.row.uid);
        put(&mut stat, 24, self.row.gid);
        put(&mut stat, 28, self.row.mode as u16);
        put(&mut stat, 32, self.inode);
        put(&mut stat, 40, u64::from(self.row.size));
        put(&mut stat, 48, self.row.blocks);
        // The time of the last change of any kind comes before that of the contents.
        for (offset, (seconds, nanoseconds)) in [64, 112, 96].into_iter().zip(self.times) {
            put(&mut stat, offset, seconds as u64);
            put(&mut stat, offset + 8, nanoseconds as u32);
        }
        put(&mut stat, 128, self.device.0);
        put(&mut stat, 132, self.device.1);
        put(&mut stat, 140, self.on);
        put(&mut stat, 144, u64::from(self.on) + 1); // The disk is the first mount.
        stat
    }
}

const RECORD: usize = 256;

/// Check that a call writes exactly these bytes to `address`.
fn tells(mount: &Mount, address: u64, expected: &[u8], number: u64, arguments: &[u64]) {
    mount.write(address, &[UNTOUCHED; RECORD]);
    assert_eq!(mount.call(number, arguments), 0);
    let mut all = expected.to_vec();
    all.resize(RECORD, UNTOUCHED);
    assert_eq!(mount.read(address, RECORD), all);
}

/// `/child` with values that need every bit, open as the second result.
fn odd_file() -> (Mount, u64, Told) {
    let mount = Mount::small();
    let fd = mount.open("child", O_RDONLY);
    mount.change(CHILD, |row| {
        *row = Row {
            mode: 0o100640, uid: 0xABCD_1234, gid: 0x9876_5432, links: 2, size: 0x8000_0001, blocks: 1 << 35, ..*row
        };
    });
    let times = [(-5, 901), (202, 87), (303, 65)];
    let table = mount.address(ROWS) as *mut [(i64, u64); 3];
    // SAFETY: the times of all rows are behind the rows.
    unsafe { table.add(mount.index(CHILD)).write(times) };
    let told = Told { on: 0, device: (0, 0), inode: CHILD.into(), links: 2, row: mount.file(CHILD), block: 1024, times };
    (mount, fd, told)
}

#[test]
fn every_way_to_ask_tells_the_same_about_a_file() {
    let (mount, child, told) = odd_file();
    let root = mount.open("/", O_DIRECTORY);
    let (path, absolute, empty) = (mount.text("child"), mount.text("/child"), mount.text(""));
    let to = mount.room(RECORD + 1) + 1;
    mount.become_user(1, 1);
    let stat = told.stat();
    tells(&mount, to, &stat, nr::STAT, &[path, to]);
    tells(&mount, to, &stat, nr::LSTAT, &[path, to]);
    tells(&mount, to, &stat, nr::FSTAT, &[1 << 32 | child, to]);
    tells(&mount, to, &stat, nr::NEWFSTATAT, &[root, path, to, AT_NO_AUTOMOUNT]);
    tells(&mount, to, &stat, nr::NEWFSTATAT, &[child, 0, to, AT_EMPTY_PATH]);
    tells(&mount, to, &stat, nr::NEWFSTATAT, &[child, empty, to, AT_EMPTY_PATH]);
    let statx = told.statx();
    tells(&mount, to, &statx, nr::STATX, &[child, empty, AT_EMPTY_PATH, 0, to]);
    // A path from the root needs no directory, and each way to synchronize is fine alone.
    for flags in [0x2000, 0x4000] {
        tells(&mount, to, &statx, nr::STATX, &[999, absolute, flags, 0x7FF, to]);
    }
}

#[test]
fn links_are_followed_only_if_the_call_does_so() {
    let mount = Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", DIRECTORY), (12, b"alias", LINK)]);
        disk.put_names(CHILD, ROOT, &[]);
        disk.put_link(12, b"child");
    });
    let root = mount.open("/", O_DIRECTORY);
    mount.set_working_directory(mount.at(CHILD));
    let (path, name, empty) = (mount.text("/alias"), mount.text("alias"), mount.text(""));
    let to = mount.room(RECORD);
    // `stat` has the number of the inode at 8, and `statx` at 32.
    for (number, arguments, offset, inode) in [
        (nr::STAT, vec![path, to], 8, CHILD),
        (nr::LSTAT, vec![path, to], 8, 12),
        (nr::STATX, vec![root, name, AT_SYMLINK_NOFOLLOW, 0, to], 32, 12),
        (nr::NEWFSTATAT, vec![HERE as u64, 0, to, AT_EMPTY_PATH], 8, CHILD),
        (nr::STATX, vec![HERE as u64, empty, AT_EMPTY_PATH, 0, to], 32, CHILD),
        (nr::FSTAT, vec![root, to], 8, ROOT),
    ] {
        assert_eq!(mount.call(number, &arguments), 0);
        assert_eq!(get::<u64>(&mount.read(to, RECORD), offset), u64::from(inode));
    }
}

#[test]
fn descriptors_without_a_file_on_the_disk_have_attributes_too() {
    let mount = Mount::small();
    let empty = mount.text("");
    let to = mount.room(RECORD);
    for (state, mode, device, on, inode) in [
        (0x80 | u32::from(FD_CONSOLE), 0o020620, (4, 64), 0, 0xFFFF_0005),
        (FD_PIPE_READ | 4, 0o010600, (0, 0), 4, 5),
        (FD_PIPE_WRITE | 4, 0o010600, (0, 0), 4, 5),
        (FD_SOCKET | FD_EVENTFD | 4, 0o140777, (0, 0), 3, 5),
        (kernel::fd_table::FD_DEVICE | 1, 0o020666, (1, 5), 0, 0xFFFF_0001),
        (0x80 | FD_EVENTFD | 4, 0o600, (0, 0), 0, 0),
    ] {
        mount.machine.set_descriptor(5, state);
        let row = Row { mode, ..Row::default() };
        let told = Told { on, device, inode, links: 1, row, block: 4096, times: [NEVER; 3] };
        tells(&mount, to, &told.stat(), nr::FSTAT, &[5, to]);
        tells(&mount, to, &told.statx(), nr::STATX, &[5, empty, AT_EMPTY_PATH, 0, to]);
    }
}

#[test]
fn a_question_that_fails_writes_nothing() {
    let (mount, child, _) = odd_file();
    let (empty, path) = (mount.text(""), mount.text("child"));
    // One byte too few for either record.
    let (short, shorter) = (mount.edge(255), mount.edge(143));
    refused!(mount;
        EINVAL => STATX(child, 0, 0x6000, 0, 0);
        EINVAL => STATX(child, 0, 0, 1u64 << 31, 0);
        EFAULT => STATX(child, 0, AT_EMPTY_PATH, 0, 0);
        EINVAL => NEWFSTATAT(child, 0, 0, 0x2000);
        EFAULT => NEWFSTATAT(child, 0, 0, 0);
        ENOENT => NEWFSTATAT(child, empty, 0, 0);
        ENOTDIR => NEWFSTATAT(child, path, 0, 0);
        EBADF => FSTAT(HERE, 0);
        EFAULT => FSTAT(child, 0);
        ENOENT => STAT(mount.text("missing"), 0);
        EFAULT => STAT(path, shorter);
        EFAULT => STATX(child, empty, AT_EMPTY_PATH, 0, short);
    );
    let to = mount.edge(RECORD);
    for row in [0, mount.at(CHILD) + 1, mount.address(mount.count())] {
        put(mount.machine.open_file(), 24, row);
        refused!(mount; EIO => FSTAT(child, to););
    }
    put(mount.machine.open_file(), kernel::fd_table::EXT4_FD_IN_USE_OFFSET, 0u32);
    refused!(mount;
        EFAULT => FSTAT(child, 0);
        EBADF => FSTAT(child, to);
    );
    assert_eq!(mount.read(to, RECORD), [UNTOUCHED; RECORD]);
}

#[test]
fn each_call_for_times_has_its_own_unit() {
    let mount = Mount::small();
    let path = mount.text("child");
    calls!(mount; 0 => UTIME(path, mount.words(&[123, 456])););
    assert_eq!(times(&mount)[..2], [(123, 0), (456, 0)]);
    calls!(mount; 0 => UTIMES(path, mount.words(&[789, 123_456, 987, 654_321])););
    assert_eq!(times(&mount)[..2], [(789, 123_456_000), (987, 654_321_000)]);
    set! { kernel_user_snapshot_dirty = 0; ext4_snapshot_dirty_rows = [0; ROWS]; }
    calls!(mount; 0 => UTIMENSAT(HERE, path, mount.words(&[0, UTIME_OMIT, 345, 678]), 0););
    assert_eq!(times(&mount)[..2], [(789, 123_456_000), (345, 678)]);
    assert_eq!((mount.changed(CHILD), seen!(kernel_user_snapshot_dirty)), (METADATA, 2));
    calls!(mount; 0 => UTIMENSAT(HERE, path, mount.words(&[0, UTIME_NOW, 0, UTIME_NOW]), 0););
    assert!(times(&mount).into_iter().all(is_now));
}

#[test]
fn times_of_open_files_can_be_set_without_a_path() {
    let mount = Mount::small();
    let child = mount.open("child", O_RDONLY);
    calls!(mount; 0 => FUTIMESAT(child, 0, mount.words(&[21, 22, 23, 24])););
    assert_eq!(times(&mount)[..2], [(21, 22_000), (23, 24_000)]);
    refused!(mount;
        0 => FUTIMESAT(1, 0, 0);
        EOPNOTSUPP => FUTIMESAT(1, 0, mount.words(&[1, 2, 3, 4]));
        EBADF => FUTIMESAT(9, 0, 0);
    );
}

#[test]
fn wrong_times_are_refused_before_anything_changes() {
    let mount = Mount::small();
    let (path, empty) = (mount.text("child"), mount.text(""));
    let short = mount.edge(31);
    refused!(mount;
        EINVAL => UTIMENSAT(HERE, path, mount.words(&[1, 1_000_000_000, 2, 0]), 0);
        EINVAL => UTIMENSAT(HERE, 0, 0, 4);
        EINVAL => UTIMENSAT(HERE, path, short, 4);
        EFAULT => UTIMENSAT(HERE, path, short, 0);
        EFAULT => UTIME(0, 0);
        EFAULT => UTIMES(0, 0);
    );
    // Nothing to change: no path and no permission is needed.
    mount.become_user(9999, 0);
    refused!(mount; 0 => UTIMENSAT(HERE, 0, mount.words(&[0, UTIME_OMIT, 0, UTIME_OMIT]), 0););
    mount.become_user(0, 0);
    // Without a clock there is no present time.
    mount.set_working_directory(mount.at(CHILD));
    mount.machine.set_clock(0, EPOCH as u64);
    refused!(mount; EINVAL => UTIMENSAT(HERE, empty, 0, AT_EMPTY_PATH););
    mount.machine.set_clock(1 << 40, EPOCH as u64);
    calls!(mount; 0 => UTIMENSAT(HERE, empty, 0, AT_EMPTY_PATH););
    assert!(is_now(times(&mount)[0]) && times(&mount) == [times(&mount)[0]; 3]);
}

#[test]
fn others_can_only_set_both_times_to_now_if_they_may_write() {
    let mount = Mount::small();
    let (path, child) = (mount.text("child"), mount.open("child", O_RDONLY));
    mount.change(CHILD, |row| row.mode = 0o100666);
    mount.become_user(1234, 0);
    refused!(mount; EPERM => UTIMENSAT(HERE, path, mount.words(&[1, 2, 3, 4]), 0););
    calls!(mount; 0 => UTIMENSAT(HERE, path, mount.words(&[0, UTIME_NOW, 0, UTIME_NOW]), 0););
    mount.change(CHILD, |row| row.mode = 0o100444);
    refused!(mount; EACCES => FUTIMESAT(child, 0, 0););
    mount.machine.allow(&[CAP_FOWNER]);
    calls!(mount; 0 => FUTIMESAT(child, 0, mount.words(&[-2i64 as u64, 999_999, 10, 0])););
    assert_eq!(times(&mount)[..2], [(-2, 999_999_000), (10, 0)]);
    assert_eq!(mount.changed(CHILD) & DATA, 0);
}
