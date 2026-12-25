//! Options of sockets that programs set and read back.

use crate::disk::ROOT;
use crate::machine::*;
use crate::mount::Mount;

const UNIX: u64 = 1;
const INET: u64 = 2;
const STREAM: u64 = 1;
const DATAGRAM: u64 = 2;
const IP: u64 = 0;
const SOCKET: u64 = 1;
const TCP: u64 = 6;
const REUSE_ADDRESS: u64 = 2;
const KEEP_ALIVE: u64 = 9;
const ENOPROTOOPT: i64 = -92;

fn mount() -> Mount {
    Mount::loaded(|disk| disk.put_names(ROOT, ROOT, &[]))
}

/// Read an option of four bytes.
fn option(mount: &Mount, fd: u64, level: u64, option: u64) -> Result<u32, i64> {
    let (value, length) = (mount.room(4), mount.text([4, 0, 0, 0]));
    match mount.call(nr::GETSOCKOPT, &[fd, level, option, value, length]) {
        0 => Ok(u32::from_le_bytes(mount.read(value, 4).try_into().unwrap())),
        error => Err(error),
    }
}

#[test]
fn options_are_read_back_as_they_were_set() {
    let mount = mount();
    let word = |value: u32| mount.text(value.to_le_bytes());
    calls!(mount; 3 => SOCKET(INET, STREAM); 4 => SOCKET(INET, DATAGRAM); 5 => SOCKET(UNIX, STREAM););
    for fd in [3, 4, 5] {
        assert_eq!(option(&mount, fd, SOCKET, REUSE_ADDRESS), Ok(0));
        calls!(mount; 0 => SETSOCKOPT(fd, SOCKET, REUSE_ADDRESS, word(7), 4););
        assert_eq!(option(&mount, fd, SOCKET, REUSE_ADDRESS), Ok(1));
        assert_eq!(option(&mount, fd, SOCKET, KEEP_ALIVE), Ok(0));
    }
    calls! { mount;
        0 => SETSOCKOPT(3, TCP, 4, word(60), 4);
        EINVAL => SETSOCKOPT(3, TCP, 4, word(0), 4);
        EINVAL => SETSOCKOPT(3, TCP, 4, word(60), 3);
        // One byte is enough for options of IP.
        0 => SETSOCKOPT(4, IP, 1, word(0x10), 1);
        EINVAL => SETSOCKOPT(4, IP, 1, word(0x10), 0);
        EFAULT => SETSOCKOPT(4, IP, 1, 0, 4);
        ENOPROTOOPT => SETSOCKOPT(4, IP, 99, word(1), 4);
        ENOPROTOOPT => SETSOCKOPT(4, SOCKET, 99, word(1), 4);
        EOPNOTSUPP => SETSOCKOPT(5, IP, 1, word(1), 4);
        EOPNOTSUPP => SETSOCKOPT(4, TCP, 4, word(60), 4);
    }
    assert_eq!([4, 5, 1].map(|which| option(&mount, 3, TCP, which)), [Ok(60), Ok(75), Ok(1)]);
    assert_eq!([1, 2, 10].map(|which| option(&mount, 4, IP, which)), [Ok(0x10), Ok(64), Ok(1)]);
    assert_eq!(option(&mount, 4, IP, 99), Err(ENOPROTOOPT));
    assert_eq!(option(&mount, 4, TCP, 4), Err(EOPNOTSUPP));
    assert_eq!(option(&mount, 5, IP, 1), Err(EOPNOTSUPP));
}

#[test]
fn ports_are_shared_when_both_sockets_say_so() {
    const REUSE_PORT: u64 = 15;
    const EADDRINUSE: i64 = -98;
    let mount = mount();
    let one = mount.text(1u32.to_le_bytes());
    // 127.0.0.1, port 5353.
    let address = mount.text([2, 0, 0x14, 0xE9, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    for (kind, first) in [(STREAM, 3), (DATAGRAM, 6)] {
        let [second, third] = [first + 1, first + 2];
        for fd in [first, second, third] {
            calls!(mount; fd as i64 => SOCKET(INET, kind););
        }
        calls! { mount;
            0 => SETSOCKOPT(first, SOCKET, REUSE_PORT, one, 4);
            0 => SETSOCKOPT(second, SOCKET, REUSE_PORT, one, 4);
            0 => BIND(first, address, 16);
            0 => BIND(second, address, 16);
            EADDRINUSE => BIND(third, address, 16);
        }
        assert_eq!([first, third].map(|fd| option(&mount, fd, SOCKET, REUSE_PORT)), [Ok(1), Ok(0)]);
    }
}

#[test]
fn a_family_alone_asks_for_a_name() {
    let mount = mount();
    let (family, name, length) = (mount.text([1, 0]), mount.room(16), mount.text([16, 0, 0, 0]));
    calls! { mount;
        3 => SOCKET(UNIX, STREAM);
        0 => BIND(3, family, 2);
        0 => BIND(3, family, 2);
        0 => GETSOCKNAME(3, name, length);
    }
    assert_eq!(mount.read(length, 4), [8, 0, 0, 0]);
    assert_eq!(mount.read(name, 3), [1, 0, 0]);
    assert!(mount.read(name + 3, 5).iter().all(u8::is_ascii_hexdigit));
}
