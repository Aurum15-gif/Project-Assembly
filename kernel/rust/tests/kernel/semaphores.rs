//! System V semaphores as programs use them.

use crate::disk::ROOT;
use crate::machine::*;
use crate::mount::Mount;
use project_rust_kernel::host::namespaces::{NEW_IPC, NEW_USERS};

const CREATE: u64 = 0o1000;
const NEW: u64 = 0o3000;
const NO_WAIT: u16 = 0o4000;
const UNDO: u16 = 0x1000;

const REMOVE: u64 = 0;
const SET: u64 = 1;
const DESCRIBE: u64 = 2;
const GET_PROCESS: u64 = 11;
const GET_VALUE: u64 = 12;
const GET_ALL: u64 = 13;
const COUNT_WAITING: u64 = 14;
const COUNT_WAITING_FOR_ZERO: u64 = 15;
const SET_VALUE: u64 = 16;
const SET_ALL: u64 = 17;

const EFBIG: i64 = -27;
const ERANGE: i64 = -34;

fn mount() -> Mount {
    Mount::loaded(|disk| disk.put_names(ROOT, ROOT, &[]))
}

fn numbers(mount: &Mount, numbers: &[u16]) -> u64 {
    let address = mount.room(2 * numbers.len());
    for (index, number) in numbers.iter().enumerate() {
        mount.write(address + 2 * index as u64, &number.to_le_bytes());
    }
    address
}

fn operations(mount: &Mount, list: &[(u16, i16, u16)]) -> u64 {
    let words: Vec<u16> = list.iter().flat_map(|&(semaphore, change, flags)| [semaphore, change as u16, flags]).collect();
    numbers(mount, &words)
}

#[test]
fn a_key_leads_to_a_set() {
    let mount = mount();
    let set = mount.call(nr::SEMGET, &[5, 2, NEW | 0o600]);
    assert!(set >= 0);
    calls! { mount;
        EINVAL => SEMGET(0, 32001);
        EINVAL => SEMGET(0, 0);
        EINVAL => SEMGET(6, 0, CREATE);
        ENOSPC => SEMGET(0, 32000);
        ENOENT => SEMGET(6, 1);
        set => SEMGET(5, 1);
        set => SEMGET(5, 0, CREATE);
        EEXIST => SEMGET(5, 1, NEW);
        EINVAL => SEMGET(5, 3);
        0 => SEMCTL(set, 0, REMOVE);
        EINVAL => SEMCTL(set, 0, REMOVE);
        ENOENT => SEMGET(5, 1);
    }
    // Without a key, each one is new.
    let first = mount.call(nr::SEMGET, &[0, 1, 0]);
    assert_ne!(first, set);
    assert_ne!(mount.call(nr::SEMGET, &[0, 1, 0]), first);
}

#[test]
fn values_change_with_operations() {
    let mount = mount();
    let set = mount.call(nr::SEMGET, &[0, 2, 0o600]);
    let list = |list: &[(u16, i16, u16)]| operations(&mount, list);
    let (short, late) = (mount.words(&[0, 1]), mount.words(&[0, 1_000_000_000]));
    let own = mount.call(nr::GETPID, &[]);
    calls! { mount;
        0 => SEMCTL(set, 0, GET_PROCESS);
        0 => SEMOP(set, list(&[(0, 2, UNDO), (1, 1, 0)]), 2);
        2 => SEMCTL(set, 0, GET_VALUE);
        own => SEMCTL(set, 0, GET_PROCESS);
        EAGAIN => SEMOP(set, list(&[(0, -1, 0), (1, 0, NO_WAIT)]), 2);
        2 => SEMCTL(set, 0, GET_VALUE);
        EAGAIN => SEMTIMEDOP(set, list(&[(0, 0, 0)]), 1, short);
        EINVAL => SEMTIMEDOP(set, list(&[(0, 0, 0)]), 1, late);
        EFAULT => SEMTIMEDOP(set, list(&[(0, 0, 0)]), 1, 8);
        EFBIG => SEMOP(set, list(&[(2, 1, 0)]), 1);
        EFAULT => SEMOP(set, 8, 1);
        EINVAL => SEMOP(set, short, 0);
        E2BIG => SEMOP(set, short, 501);
        EINVAL => SEMOP(set + 1, short, 1);
        0 => SEMCTL(set, 0, COUNT_WAITING);
        0 => SEMCTL(set, 0, COUNT_WAITING_FOR_ZERO);
        0 => SEMCTL(set, 1, SET_VALUE, 32767);
        ERANGE => SEMCTL(set, 1, SET_VALUE, 32768);
        ERANGE => SEMOP(set, list(&[(1, 1, 0)]), 1);
        EINVAL => SEMCTL(set, 2, GET_VALUE);
        EINVAL => SEMCTL(set, 2, SET_VALUE, 0);
        EINVAL => SEMCTL(set, 0, 99);
    }
    let all = mount.room(4);
    calls!(mount; 0 => SEMCTL(set, 0, GET_ALL, all); EFAULT => SEMCTL(set, 0, GET_ALL, 8););
    assert_eq!(mount.read(all, 4), [2, 0, 0xff, 0x7f]);
    calls! { mount;
        ERANGE => SEMCTL(set, 0, SET_ALL, numbers(&mount, &[1, 32768]));
        0 => SEMCTL(set, 0, SET_ALL, numbers(&mount, &[4, 3]));
        4 => SEMCTL(set, 0, GET_VALUE);
        3 => SEMCTL(set, 1, GET_VALUE);
    }
}

#[test]
fn the_mode_and_the_owner_say_who_may_use_a_set() {
    let mount = mount();
    let set = mount.call(nr::SEMGET, &[7, 1, CREATE | 0o640]);
    let description = mount.room(104);
    let look = mount.words(&[0]);
    mount.write(look, &[0, 0, 0, 0, 0, 0]);
    let up = operations(&mount, &[(0, 1, 0)]);
    calls!(mount; 0 => SEMCTL(set, 0, DESCRIBE, description););
    let word = |offset| u32::from_le_bytes(mount.read(description + offset, 4).try_into().unwrap());
    assert_eq!([0, 4, 8, 12, 16, 20, 80].map(word), [7, 0, 0, 0, 0, 0o640, 1]);
    // Give it to somebody else, who is in no group of the first one.
    mount.write(description + 4, &1000u32.to_le_bytes());
    mount.write(description + 20, &0o7604u32.to_le_bytes());
    calls! { mount;
        EFAULT => SEMCTL(set, 0, SET, 8);
        0 => SEMCTL(set, 0, SET, description);
    }
    mount.become_user(2000, 2000);
    mount.machine.allow(&[]);
    calls! { mount;
        set => SEMGET(7, 1, 0o004);
        EACCES => SEMGET(7, 1, 0o002);
        0 => SEMOP(set, look, 1);
        EACCES => SEMOP(set, up, 1);
        EACCES => SEMCTL(set, 0, SET_VALUE, 1);
        EPERM => SEMCTL(set, 0, REMOVE);
        EPERM => SEMCTL(set, 0, SET, description);
        0 => SEMCTL(set, 0, DESCRIBE, description);
    }
    assert_eq!([4, 12, 20].map(word), [1000, 0, 0o604]);
    mount.machine.allow(&[15]);
    calls!(mount; 0 => SEMOP(set, up, 1); EPERM => SEMCTL(set, 0, REMOVE););
    mount.machine.allow(&[21]);
    calls!(mount; EACCES => SEMOP(set, up, 1); 0 => SEMCTL(set, 0, REMOVE););
}

#[test]
fn a_namespace_has_its_own_sets() {
    let mount = mount();
    let set = mount.call(nr::SEMGET, &[7, 1, CREATE | 0o666]);
    calls! { mount;
        0 => UNSHARE(NEW_USERS | NEW_IPC);
        ENOENT => SEMGET(7, 1);
        EINVAL => SEMCTL(set, 0, GET_VALUE);
    }
    let own = mount.call(nr::SEMGET, &[7, 1, NEW | 0o666]);
    assert!(own >= 0 && own != set);
}
