//! What a process can do and see after it left the users or the network of the
//! computer.

use project_rust_kernel::host as kernel;

use crate::disk::{DIRECTORY, FILE, ROOT};
use crate::machine::*;
use crate::mount::{Mount, CHILD};
use kernel::credentials;
use kernel::namespaces::{self, Kind, NEW_IPC, NEW_NETWORK, NEW_PROCESSES, NEW_USERS};

const NOBODY: u32 = 65534;
const SAME: u64 = 0xFFFF_FFFF;
const DAC_OVERRIDE: u32 = 1;
const SYS_CHROOT: u32 = 18;
const SYS_ADMIN: u32 = 21;
const EADDRINUSE: i64 = -98;
const EADDRNOTAVAIL: i64 = -99;
const ENETUNREACH: i64 = -101;
const ECONNREFUSED: i64 = -111;
const UNIX: u64 = 1;
const INET: u64 = 2;
const STREAM: u64 = 1;
const DATAGRAM: u64 = 2;
const UTS: u64 = 0x0400_0000;

/// `/child` belongs to user 1000 and `/jail` to root, both for the owner only.
fn mount() -> Mount {
    let mount = Mount::loaded(|disk| {
        disk.put_names(ROOT, ROOT, &[(CHILD, b"child", FILE), (12, b"jail", DIRECTORY)]);
        disk.put_file(CHILD, b"hello");
        disk.put_directory(12, ROOT, &[]);
    });
    mount.change(CHILD, |row| (row.uid, row.gid, row.mode) = (1000, 1000, 0o100600));
    mount.become_user(1000, 1000);
    mount.machine.allow(&[]);
    mount
}

fn map(kind: Kind, text: &str) -> Result<(), i64> {
    namespaces::set_map(namespaces::own().users, kind, text.as_bytes(), &credentials::caller())
}

fn owner(mount: &Mount, path: &str) -> [u32; 2] {
    let to = mount.room(144);
    assert_eq!(mount.call(nr::STAT, &[mount.text(path), to]), 0);
    [28, 32].map(|offset| u32::from_le_bytes(mount.read(to + offset, 4).try_into().unwrap()))
}

#[test]
fn a_user_becomes_root_of_its_own_namespace_only() {
    let mount = mount();
    calls! { mount;
        EPERM => UNSHARE(NEW_NETWORK);
        EPERM => UNSHARE(NEW_IPC);
        EPERM => UNSHARE(NEW_PROCESSES);
        EINVAL => UNSHARE(UTS);
        EINVAL => UNSHARE(NEW_USERS | 1);
        1000 => GETUID();
        0 => UNSHARE(NEW_USERS | NEW_IPC);
        i64::from(NOBODY) => GETUID();
        i64::from(NOBODY) => GETEGID();
        EINVAL => SETUID(0);
        EINVAL => SETRESUID(1000, SAME, SAME);
        0 => SETRESUID(SAME, SAME, SAME);
        EPERM => SETGROUPS(0, 0);
        // It has no numbers yet, so it can make no other.
        EPERM => UNSHARE(NEW_USERS);
    }
    assert_eq!(owner(&mount, "/child"), [NOBODY; 2]);
    assert_eq!(map(Kind::User, "0 0 1"), Err(EPERM));
    assert_eq!(map(Kind::User, "0 1000 1"), Ok(()));
    assert_eq!(map(Kind::Group, "5 1000 1"), Err(EPERM));
    assert_eq!(namespaces::write_group_rule(namespaces::own().users, b"deny"), Ok(()));
    assert_eq!(map(Kind::Group, "5 1000 1"), Ok(()));
    calls! { mount;
        0 => GETUID();
        5 => GETGID();
        EPERM => SETGROUPS(0, 0);
        EINVAL => SETUID(1000);
        0 => SETUID(0);
        EPERM => SETHOSTNAME(mount.text("x"), 1);
        EPERM => UMOUNT2(mount.text("/"), 0);
        EINVAL => CHOWN(mount.text("/child"), 1000, SAME);
        0 => CHOWN(mount.text("/child"), 0, 5);
    }
    assert_eq!((owner(&mount, "/child"), owner(&mount, "/jail")), ([0, 5], [NOBODY; 2]));
    assert_eq!(mount.file(CHILD).uid, 1000);
    calls!(mount; 0 => UNSHARE(NEW_USERS); i64::from(NOBODY) => GETUID(););
}

#[test]
fn its_rights_do_not_reach_the_files_of_others() {
    let mount = mount();
    mount.change(12, |row| row.mode = 0o040700);
    mount.change(CHILD, |row| row.mode = 0o100000);
    let (child, jail) = (mount.text("/child"), mount.text("/jail"));
    calls!(mount; EACCES => ACCESS(child, 4); EACCES => ACCESS(jail, 1); 0 => UNSHARE(NEW_USERS););
    // Nobody in the namespace has the number of the owner.
    calls!(mount; EACCES => OPEN(child, 0); EPERM => CHMOD(jail, 0o777););
    map(Kind::User, "0 1000 1").unwrap();
    namespaces::write_group_rule(namespaces::own().users, b"deny").unwrap();
    map(Kind::Group, "0 1000 1").unwrap();
    calls! { mount;
        3 => OPEN(child, 0);
        0 => ACCESS(child, 4);
        EACCES => ACCESS(jail, 1);
        EACCES => CHDIR(jail);
        EPERM => CHMOD(jail, 0o777);
        EPERM => CHOWN(jail, 0, 0);
    }
}

#[test]
fn a_program_without_a_way_out_of_its_root_gets_none() {
    let mount = mount();
    calls!(mount; EPERM => CHROOT(mount.text("/")); 0 => UNSHARE(NEW_USERS); 0 => CHROOT(mount.text("/")););
    map(Kind::User, "0 1000 1").unwrap();
    namespaces::write_group_rule(namespaces::own().users, b"deny").unwrap();
    map(Kind::Group, "0 1000 1").unwrap();
    mount.machine.allow(&[DAC_OVERRIDE, SYS_CHROOT]);
    mount.change(12, |row| row.mode = 0o040755);
    calls!(mount; 0 => CHROOT(mount.text("/jail")); EPERM => UNSHARE(NEW_USERS););
}

fn internet(mount: &Mount, port: u16, address: [u8; 4]) -> u64 {
    let [high, low] = port.to_be_bytes();
    let [a, b, c, d] = address;
    mount.text([2, 0, high, low, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0])
}

#[test]
fn a_new_network_leads_nowhere() {
    const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
    const ANY: [u8; 4] = [0; 4];
    let mount = mount();
    let name = mount.text(b"\x01\0\0server");
    let (low, high) = (internet(&mount, 80, ANY), internet(&mount, 8080, LOOPBACK));
    // A server for each kind in the first network.
    calls! { mount;
        3 => SOCKET(UNIX, STREAM);
        0 => BIND(3, name, 9);
        0 => LISTEN(3, 1);
        4 => SOCKET(INET, STREAM);
        EACCES => BIND(4, low, 16);
        0 => BIND(4, high, 16);
        0 => LISTEN(4, 1);
        5 => SOCKET(INET, DATAGRAM);
        0 => BIND(5, high, 16);
        6 => SOCKET(UNIX, STREAM);
        7 => SOCKET(INET, DATAGRAM);
        0 => UNSHARE(NEW_USERS | NEW_NETWORK);
        8 => SOCKET(UNIX, STREAM);
        ECONNREFUSED => CONNECT(8, name, 9);
        0 => BIND(8, name, 9);
        9 => SOCKET(INET, STREAM);
        ENETUNREACH => CONNECT(9, high, 16);
        0 => BIND(9, high, 16);
        0 => LISTEN(9, 1);
        10 => SOCKET(INET, DATAGRAM);
        ENETUNREACH => CONNECT(10, high, 16);
        ENETUNREACH => SENDTO(10, name, 1, 0, high, 16);
        11 => SOCKET(INET, DATAGRAM);
        EADDRNOTAVAIL => BIND(11, internet(&mount, 80, [10, 0, 2, 15]), 16);
        0 => BIND(11, low, 16);
        12 => SOCKET(INET, DATAGRAM);
        EADDRINUSE => BIND(12, low, 16);
        // What was open before still belongs to the first one.
        0 => CONNECT(6, name, 9);
        1 => SENDTO(7, name, 1, 0, high, 16);
        EACCES => BIND(4, low, 16);
    }
    let to = mount.room(4);
    calls!(mount; 1 => READ(5, to, 4); EAGAIN => RECVFROM(11, to, 4, 0x40, 0, 0););
}

#[test]
fn who_sent_something_is_told_in_the_numbers_of_the_receiver() {
    const SOCKET: u64 = 1;
    const PASS_CREDENTIALS: u64 = 16;
    const PEER: u64 = 17;
    let mount = mount();
    let (pair, length, peer) = (mount.room(8), mount.text([12, 0, 0, 0]), mount.room(12));
    calls!(mount; 0 => SOCKETPAIR(UNIX, STREAM, 0, pair); 0 => GETSOCKOPT(3, SOCKET, PEER, peer, length););
    let ids = |at: u64| [4, 8].map(|offset| u32::from_le_bytes(mount.read(at + offset, 4).try_into().unwrap()));
    assert_eq!(ids(peer), [1000, 1000]);
    calls!(mount; 0 => UNSHARE(NEW_USERS); 0 => GETSOCKOPT(3, SOCKET, PEER, peer, length););
    assert_eq!(ids(peer), [NOBODY; 2]);
    map(Kind::User, "7 1000 1").unwrap();

    // The group has no number, so it cannot be named.
    let on = mount.text([1, 0, 0, 0]);
    let control = mount.words(&[28, 0x2_0000_0001, 7 << 32 | 1, 0]);
    let vector = mount.words(&[on, 1]);
    let message = mount.words(&[0, 0, vector, 1, control, 32, 0]);
    calls!(mount; 0 => SETSOCKOPT(4, SOCKET, PASS_CREDENTIALS, on, 4); EINVAL => SENDMSG(3, message, 0););
    namespaces::write_group_rule(namespaces::own().users, b"deny").unwrap();
    map(Kind::Group, "0 1000 1").unwrap();
    calls!(mount; 1 => SENDMSG(3, message, 0););
    mount.write(control, &[0; 32]);
    mount.write(message + 40, &32u64.to_le_bytes());
    calls!(mount; 1 => RECVMSG(4, message, 0););
    assert_eq!(ids(control + 16), [7, 0]);
    // Only the rights over the whole computer allow to be another process.
    mount.machine.allow(&[SYS_ADMIN]);
    let control = mount.words(&[28, 0x2_0000_0001, 7 << 32 | 9, 0]);
    let message = mount.words(&[0, 0, vector, 1, control, 32, 0]);
    calls!(mount; EPERM => SENDMSG(3, message, 0););
}

#[test]
fn only_new_processes_go_into_a_new_namespace_of_processes() {
    let mount = mount();
    calls!(mount; 0 => UNSHARE(NEW_USERS); 0 => UNSHARE(NEW_PROCESSES););
    assert_ne!(namespaces::own().processes, 0);
    calls!(mount; EINVAL => UNSHARE(NEW_PROCESSES););
}
