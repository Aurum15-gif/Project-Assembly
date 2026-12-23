//! Users, groups, processes and names.

use crate::machine::*;
use project_rust_host_harness as kernel;

const SAME: u64 = 0xFFFF_FFFF;
const SETGID: u32 = 6;
const SETUID: u32 = 7;
const SYS_ADMIN: u32 = 21;
const ALL: u64 = 0x1F_FFFF_FFFF;

/// Real, effective and saved user, the same for the group, and the two for
/// files.
type Ids = ([u32; 6], [u32; 2]);

fn set(ids: Ids) {
    // SAFETY: every caller holds the machine.
    unsafe { (kernel::kernel_user_ids, kernel::kernel_user_fsids) = ids };
}

fn ids() -> Ids {
    // SAFETY: as for `set`.
    unsafe { (kernel::kernel_user_ids, kernel::kernel_user_fsids) }
}

fn give_all_capabilities() {
    // SAFETY: as for `set`.
    unsafe {
        kernel::kernel_user_test_effective_caps = ALL;
        kernel::kernel_user_test_permitted_caps = ALL;
    }
}

fn capabilities() -> (u64, u64) {
    // SAFETY: as for `set`.
    unsafe { (kernel::kernel_user_test_effective_caps, kernel::kernel_user_test_permitted_caps) }
}

const MIXED: Ids = ([10, 11, 12, 20, 21, 22], [11, 21]);

#[test]
fn a_program_that_leaves_root_loses_its_capabilities() {
    let machine = Machine::new();
    give_all_capabilities();
    calls! { machine; 0 => SETGID(2000); }
    assert_eq!(capabilities(), (ALL, ALL));
    calls! { machine; 0 => SETUID(1000); }
    assert_eq!(ids(), ([1000, 1000, 1000, 2000, 2000, 2000], [1000, 2000]));
    assert_eq!(capabilities(), (0, 0));
    calls! { machine;
        EPERM => SETUID(0);
        EINVAL => SETUID(SAME);
        1000 => GETUID();
        1000 => GETEUID();
        2000 => GETGID();
        2000 => GETEGID();
    }

    const SET_KEEPCAPS: u64 = 8;
    set(([0; 6], [0; 2]));
    give_all_capabilities();
    calls! { machine; 0 => PRCTL(SET_KEEPCAPS, 1); 0 => SETUID(1000); }
    assert_eq!(capabilities(), (0, ALL));
}

#[test]
fn an_ordinary_program_may_only_exchange_its_ids() {
    let machine = Machine::new();
    set(MIXED);
    calls! { machine;
        10 => GETUID();
        11 => GETEUID();
        20 => GETGID();
        21 => GETEGID();
        0 => SETREUID(SAME, SAME);
        0 => SETRESGID(SAME, SAME, SAME);
    }
    assert_eq!(ids(), MIXED);
    calls! { machine; 0 => SETREUID(11, SAME); EPERM => SETREUID(13, SAME); 0 => SETREGID(SAME, 22); }
    assert_eq!(ids(), ([11, 11, 11, 20, 22, 22], [11, 22]));

    set(MIXED);
    calls! { machine; 0 => SETRESUID(12, 10, SAME); EPERM => SETRESUID(12, 99, SAME); 0 => SETRESGID(22, 20, SAME); }
    assert_eq!(ids(), ([12, 10, 12, 22, 20, 22], [10, 20]));
}

#[test]
fn the_ids_for_files_answer_with_the_old_ones() {
    let machine = Machine::new();
    set((MIXED.0, [30, 40]));
    calls! { machine;
        30 => SETFSUID(12);
        12 => SETFSUID(5000);
        40 => SETFSGID(22);
        22 => SETFSGID(6000);
    }
    assert_eq!(ids(), (MIXED.0, [12, 22]));
    machine.allow(&[SETUID]);
    calls! { machine; 12 => SETFSUID(1u64 << 32 | 9000); 9000 => SETFSUID(SAME); 22 => SETFSGID(9001); }
    machine.allow(&[SETGID]);
    calls! { machine; 22 => SETFSGID(9001); }
    assert_eq!(ids(), (MIXED.0, [9000, 9001]));
}

#[test]
fn groups_are_replaced_as_a_whole() {
    let machine = Machine::new();
    let numbers: [u32; 32] = core::array::from_fn(|index| index as u32);
    let list = Shared::new(numbers);
    let mut answer = [7u32; 33];
    let (list_at, answer_at) = (list.at(), at(&mut answer));
    machine.map(&[(list_at, 128, PF_R), (answer_at, 127, PF_W)]);
    calls! { machine;
        EINVAL => SETGROUPS(65537);
        EPERM => SETGROUPS(65536);
        EPERM => SETGROUPS(0);
    }
    machine.allow(&[SETGID]);
    calls! { machine;
        ENOMEM => SETGROUPS(65536);
        ENOMEM => SETGROUPS(33);
        EFAULT => SETGROUPS(32);
        0 => SETGROUPS(1u64 << 32 | 32, list_at);
    }
    let mut damaged = [5; 32];
    damaged[31] = SAME as u32;
    list.set(damaged);
    calls! { machine;
        EINVAL => SETGROUPS(32, list_at);
        32 => GETGROUPS(0);
        32 => GETGROUPS(1u64 << 32);
        EINVAL => GETGROUPS(31, answer_at);
        EINVAL => GETGROUPS(SAME, answer_at);
        EFAULT => GETGROUPS(100, answer_at);
    }
    assert_eq!(answer, [7; 33]);
    machine.map(&[(answer_at, 128, PF_W)]);
    calls! { machine; 32 => GETGROUPS(100, answer_at); }
    assert_eq!(answer[..32], numbers);
    assert_eq!(answer[32], 7);
    calls! { machine; 0 => SETGROUPS(1u64 << 32); 0 => GETGROUPS(10); }
}

/// Permission to use a file through the first fields of its row.
fn node(mode: u32, uid: u32, gid: u32) -> [u32; 16] {
    let mut node = [0; 16];
    node[..4].copy_from_slice(&[1, mode, uid, gid]);
    node[14] = if mode & 0o170000 == 0o040000 { 2 } else { 1 };
    node
}

fn may(node: &[u32; 16], wanted: u32) -> i64 {
    // SAFETY: a complete row.
    unsafe { kernel::ext4_permissions::ext4_node_permission(node.as_ptr().cast(), wanted, 0) }
}

const EIO: i64 = -5;

#[test]
fn files_are_open_to_their_owner_group_and_others() {
    let _machine = Machine::new();
    set(([0; 6], [1000, 2000]));
    // SAFETY: null is refused.
    assert_eq!(unsafe { kernel::ext4_permissions::ext4_node_permission(core::ptr::null(), 0, 0) }, EIO);
    assert_eq!(may(&node(0, 0, 0), 0), 0);
    assert_eq!(may(&node(0o100700, 1000, 3000), 7), 0);
    let group = node(0o100040, 3000, 2000);
    assert_eq!((may(&group, 4), may(&group, 2)), (0, EACCES));

    // One of the further groups, the last of a full list.
    let further = node(0o100040, 3000, 4000);
    // SAFETY: the machine is held.
    let list = |count| unsafe {
        kernel::kernel_user_groups[31] = 4000;
        kernel::kernel_user_group_count = count;
    };
    list(31);
    assert_eq!(may(&further, 4), EACCES);
    list(32);
    assert_eq!((may(&further, 4), may(&further, 2)), (0, EACCES));
    // The owner does not get what only the group may do.
    set(([0; 6], [3000, 2000]));
    assert_eq!(may(&further, 4), EACCES);
    // A damaged count is an error only where the list is needed.
    set(([0; 6], [1000, 2000]));
    list(33);
    assert_eq!((may(&further, 4), may(&group, 4), may(&node(0o100700, 1000, 4000), 7)), (EIO, 0, 0));
}

#[test]
fn a_real_user_is_checked_with_its_own_capabilities() {
    let _machine = Machine::new();
    set(([1000, 0, 0, 2000, 0, 0], [0, 0]));
    // SAFETY: the machine is held.
    unsafe { kernel::kernel_user_test_permitted_caps = ALL };
    let node = node(0o100700, 1000, 2000);
    let as_real = |wanted| {
        // SAFETY: a complete row.
        unsafe { kernel::ext4_permissions::ext4_node_permission(node.as_ptr().cast(), wanted, 1) }
    };
    assert_eq!((as_real(7), may(&node, 4)), (0, EACCES));
    // `access` by root counts what root could do.
    set(([0; 6], [1000, 2000]));
    assert_eq!(as_real(6), 0);
    set(([5, 0, 0, 5, 0, 0], [1000, 2000]));
    assert_eq!(as_real(4), EACCES);
}

#[test]
fn capabilities_open_files_and_directories() {
    const DAC_OVERRIDE: u32 = 1;
    const DAC_READ_SEARCH: u32 = 2;
    let machine = Machine::new();
    set(([0; 6], [1000, 2000]));
    let (file, directory) = (node(0o100600, 3000, 4000), node(0o040000, 3000, 4000));
    machine.allow(&[DAC_OVERRIDE]);
    // A file that nobody may run stays so.
    assert_eq!((may(&file, 2), may(&file, 1)), (0, EACCES));
    assert_eq!((may(&node(0o100601, 3000, 4000), 1), may(&directory, 3)), (0, 0));
    machine.allow(&[DAC_READ_SEARCH]);
    assert_eq!((may(&file, 4), may(&file, 5)), (0, EACCES));
    assert_eq!((may(&directory, 5), may(&directory, 6)), (0, EACCES));
}

#[test]
fn a_sticky_directory_protects_the_files_of_others() {
    const FOWNER: u32 = 3;
    let machine = Machine::new();
    let (parent, victim) = (node(0o041777, 1000, 2000), node(0o100600, 2000, 2000));
    let remove = |user, victim: *const u8| {
        set(([0; 6], [user, 4000]));
        // SAFETY: complete rows, or none for a new name.
        unsafe { kernel::ext4_permissions::ext4_mutation_permission(parent.as_ptr().cast(), victim) }
    };
    let victim = victim.as_ptr().cast();
    assert_eq!(remove(3000, victim), EPERM);
    assert_eq!(remove(3000, core::ptr::null()), 0);
    assert_eq!((remove(1000, victim), remove(2000, victim)), (0, 0));
    machine.allow(&[FOWNER]);
    assert_eq!(remove(3000, victim), 0);
    // Nothing helps where the directory cannot be written.
    let closed = node(0o040555, 1000, 2000);
    // SAFETY: complete rows.
    let result = unsafe { kernel::ext4_permissions::ext4_mutation_permission(closed.as_ptr().cast(), victim) };
    assert_eq!(result, EACCES);
}

#[test]
fn the_first_process_leads_its_group_and_session() {
    let machine = Machine::new();
    calls! { machine;
        1 => GETPID(27);
        1 => GETTID(27);
        0 => GETPPID(27);
        1 => GETPGRP(27);
        EPERM => SETSID(27);
        EINVAL => SETPGID(27, 0x8000_0000);
        ESRCH => SETPGID(27, 1);
        EPERM => SETPGID(1u64 << 32, 1);
        EPERM => SETPGID(1, 0);
    }
    for pid in [0, 1, 1u64 << 32 | 1] {
        calls! { machine; 1 => GETPGID(pid); 1 => GETSID(pid); }
    }
    calls! { machine; ESRCH => GETPGID(u64::MAX); ESRCH => GETSID(u64::MAX); }
}

#[test]
fn umask_and_personality_answer_with_the_old_value() {
    let machine = Machine::new();
    calls! { machine;
        0o022 => UMASK(0o077);
        0o077 => UMASK(SAME);
        0o777 => UMASK(0o022);
        // All ones only ask.
        0 => PERSONALITY(1u64 << 32 | 0x8000_1234);
        0x8000_1234 => PERSONALITY(u64::MAX);
        0x8000_1234 => PERSONALITY(1u64 << 32 | SAME);
        0x8000_1234 => PERSONALITY(0);
        0 => PERSONALITY(SAME);
    }
}

/// A field of the answer of `uname`, whose rest must be zero.
fn field(record: &[u8], index: usize) -> &str {
    let field = &record[index * 65..][..65];
    let end = field.iter().position(|&byte| byte == 0).unwrap();
    assert!(field[end..].iter().all(|&byte| byte == 0));
    core::str::from_utf8(&field[..end]).unwrap()
}

#[test]
fn names_of_the_machine() {
    let machine = Machine::new();
    let (mut name, mut record) = ([b'n'; 64], [0xA5u8; 392]);
    let (name_at, record_at) = (at(&mut name), at(&mut record) + 1);
    machine.map(&[(name_at, 64, PF_R), (record_at, 389, PF_W)]);
    calls! { machine; EFAULT => UNAME(record_at); }
    assert_eq!(record, [0xA5; 392]);
    machine.map(&[(name_at, 64, PF_R), (record_at, 390, PF_W)]);
    calls! { machine; 0 => UNAME(record_at); }
    let fields: Vec<&str> = (0..6).map(|index| field(&record[1..], index)).collect();
    assert_eq!(fields, ["Linux", "project-rust", "6.1.0-project-rust", "#1 Project Rust", "x86_64", "(none)"]);
    assert_eq!((record[0], record[391]), (0xA5, 0xA5));

    calls! { machine; EPERM => SETHOSTNAME(name_at, 65); }
    machine.allow(&[SYS_ADMIN]);
    calls! { machine;
        EINVAL => SETHOSTNAME(name_at, 65);
        EFAULT => SETHOSTNAME(name_at + 1, 64);
        EFAULT => SETDOMAINNAME(0, 0);
        0 => SETHOSTNAME(name_at, 64);
        0 => SETDOMAINNAME(name_at, 0);
        0 => UNAME(record_at);
    }
    assert_eq!(field(&record[1..], 1), "n".repeat(64));
    assert_eq!(field(&record[1..], 5), "");

    // As it was, for the other tests.
    name[..18].copy_from_slice(b"project-rust(none)");
    calls! { machine; 0 => SETHOSTNAME(name_at, 12); 0 => SETDOMAINNAME(name_at + 12, 6); 0 => UNAME(record_at); }
    assert_eq!((field(&record[1..], 1), field(&record[1..], 5)), ("project-rust", "(none)"));
}
