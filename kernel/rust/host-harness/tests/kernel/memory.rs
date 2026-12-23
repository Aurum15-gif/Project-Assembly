//! Calls about mapped ranges and memory policies.

use crate::machine::*;
use project_rust_host_harness as kernel;

#[repr(align(4096))]
struct Pages([u8; 0x3000]);

#[test]
fn mincore_reports_whole_ranges_only() {
    let machine = Machine::new();
    let page = 0x40_0000;
    let mut vector = [0xA5u8; 4];
    let vector_at = at(&mut vector);
    machine.map(&[(page, 0x3000, PF_R), (vector_at, 2, PF_W)]);
    calls! { machine;
        EINVAL => MINCORE(page + 1, 1, vector_at);
        EFAULT => MINCORE(page, 0x1000, 0);
        EFAULT => MINCORE(page, 0x2001, vector_at);
        0 => MINCORE(page, 0, 0);
        ENOMEM => MINCORE(-4096i64, 0x1000, 0);
    }
    machine.map(&[(page, 0x2001, PF_R), (vector_at, 3, PF_W)]);
    calls! { machine; ENOMEM => MINCORE(page, 0x2001, vector_at); }
    assert_eq!(vector, [0xA5; 4]);
    machine.map(&[(page, 0x3000, PF_R), (vector_at, 3, PF_W)]);
    calls! { machine; 0 => MINCORE(page, 0x2001, vector_at); }
    assert_eq!(vector, [1, 1, 1, 0xA5]);
}

#[test]
fn locking_rounds_both_ends_to_pages() {
    let machine = Machine::new();
    let base = 0x40_0000;
    machine.map(&[(base, 8192, PF_R)]);
    for number in [nr::MLOCK, nr::MUNLOCK, nr::MLOCK2] {
        for (address, length, result) in [
            (base + 4095, 2, 0),
            (base + 4095, 4097, 0),
            (base + 4095, 4098, ENOMEM),
            (base - 1, 2, ENOMEM),
            (u64::MAX, 0, 0),
            (u64::MAX, 1, EINVAL),
            (-4096i64 as u64, 1, EINVAL),
        ] {
            assert_eq!(machine.call(number, &[address, length]), result, "{number} {address:x} {length}");
        }
    }
    calls! { machine;
        EINVAL => MLOCK2(0, 0, 2);
        0 => MLOCK2(0, 0, 1u64 << 32 | 1);
        0 => MUNLOCKALL(u64::MAX);
        0 => MSYNC(base, 4097, 4);
        ENOMEM => MSYNC(base, 8193, 0);
        ENOMEM => MSYNC(-4096i64, 4096, 0);
        EINVAL => MSYNC(1, 0, 0);
    }
    for flags in [1, 2, 3, 5, 6, 7] {
        calls! { machine; 0 => MLOCKALL(flags); }
    }
    for flags in [0, 4, 8, u64::MAX] {
        calls! { machine; EINVAL => MLOCKALL(flags); }
    }
    // The flags of msync count even for an empty range.
    for flags in [0, 1, 2, 3, 4, 6, 1u64 << 32] {
        calls! { machine; 0 => MSYNC(0, 0, flags); }
    }
    for flags in [5, 7, 8, u64::MAX] {
        calls! { machine; EINVAL => MSYNC(0, 0, flags); }
    }
}

#[test]
fn advice_and_protection_keys() {
    let machine = Machine::new();
    calls! { machine;
        0 => MADVISE(4096, 123, 1);
        EINVAL => MADVISE(4095, 123, 1);
        ENOSPC => PKEY_ALLOC(0, 3);
        EINVAL => PKEY_ALLOC(0, 4);
        EINVAL => PKEY_ALLOC(1, 0);
        EINVAL => PKEY_FREE(0);
    }
}

#[test]
fn membarrier_must_be_registered_for_private_use() {
    let machine = Machine::new();
    calls! { machine;
        25 => MEMBARRIER(0);
        0 => MEMBARRIER(1);
        EINVAL => MEMBARRIER(2);
        EPERM => MEMBARRIER(8);
        0 => MEMBARRIER(16);
        EINVAL => MEMBARRIER(8, 1);
        0 => MEMBARRIER(8);
    }
    // A new program starts without it.
    kernel::process_reset::kernel_user_process_reset();
    calls! { machine; EPERM => MEMBARRIER(8); }
}

#[test]
fn move_pages_answers_for_each_page() {
    const SYS_NICE: u32 = 23;
    let machine = Machine::new();
    let (pages, mut nodes, mut status) = (Shared::new([0u64; 3]), [0i32, 0, -1], [7i32; 3]);
    let (pages_at, nodes_at, status_at) = (pages.at(), at(&mut nodes), at(&mut status));
    pages.set([pages_at, 0, 1]);
    let whole = [(pages_at, 24, PF_R), (nodes_at, 12, PF_R), (status_at, 12, PF_W)];
    // Every list must be complete before anything is stored.
    for short in 0..3 {
        let mut ranges = whole;
        ranges[short].1 -= 1;
        machine.map(&ranges);
        calls! { machine; EFAULT => MOVE_PAGES(1, 3, pages_at, nodes_at, status_at, 2); }
    }
    machine.map(&whole);
    calls! { machine; EFAULT => MOVE_PAGES(1, 1 << 28, pages_at, nodes_at, status_at, 2); }
    assert_eq!(status, [7; 3]);
    // The second page does not exist, and neither does the third node.
    calls! { machine; 0 => MOVE_PAGES(1, 3, pages_at, nodes_at, status_at, 2); }
    assert_eq!(status.map(i64::from), [0, EFAULT, ENODEV]);
    calls! { machine; 0 => MOVE_PAGES(1, 3, pages_at, 0, status_at, 0); }
    assert_eq!(status.map(i64::from), [0, EFAULT, EFAULT]);

    calls! { machine;
        EINVAL => MOVE_PAGES(2, 0, 0, 0, 0, 5);
        EPERM => MOVE_PAGES(2, 0, 0, 0, 0, 1u64 << 32 | 4);
    }
    machine.allow(&[SYS_NICE]);
    calls! { machine;
        ESRCH => MOVE_PAGES(2, 0, 0, 0, 0, 4);
        0 => MOVE_PAGES(1u64 << 32 | 1, 0, 0, 0, 0, 4);
        // Only masks that hold bits are read.
        ESRCH => MIGRATE_PAGES(2, 2, 1, 1);
        EFAULT => MIGRATE_PAGES(0, 2, 1, 1);
        EFAULT => MIGRATE_PAGES(0, 2, pages_at, 1);
        0 => MIGRATE_PAGES(0, 2, pages_at, nodes_at);
        0 => MIGRATE_PAGES(0, 1, 1, 1);
    }
}

#[test]
fn a_memory_policy_names_nodes_that_exist() {
    let machine = Machine::new();
    let mut words = [0u64; 2];
    let (mask, mode) = (at(&mut words), at(&mut words) + 8);
    machine.map(&[(mask, 16, PF_R | PF_W)]);
    let current = |words: &[u64; 2]| {
        calls! { machine; 0 => GET_MEMPOLICY(mode, 0, 0, 0, 0); }
        words[1] as u32
    };
    // The count includes one bit too many: the 64th bit is not looked at.
    words[0] = 1u64 << 63;
    calls! { machine; 0 => SET_MEMPOLICY(0, mask, 64); EINVAL => SET_MEMPOLICY(0, mask, 65); }
    for policy in [2, 3, 5, 6] {
        words[0] = 1u64 << 63;
        calls! { machine; EINVAL => SET_MEMPOLICY(policy, mask, 65); }
        words[0] = 1;
        calls! { machine; EINVAL => SET_MEMPOLICY(policy, mask, 1); 0 => SET_MEMPOLICY(policy | 0xA000, mask, 2); }
        assert_eq!(u64::from(current(&words)), policy);
    }
    calls! { machine; 0 => SET_MEMPOLICY(1u64 << 32 | 1, 1, 1); }
    for (policy, error) in [(7, EINVAL), (0xC001, EINVAL), (2, EFAULT)] {
        calls! { machine; error => SET_MEMPOLICY(policy, 1, 64); }
    }
    assert_eq!(current(&words), 1);
    calls! { machine; 0 => SET_MEMPOLICY(0, 0, 0); }
}

#[test]
fn a_memory_policy_is_reported_in_whole_words() {
    let machine = Machine::new();
    let mut pages = Box::new(Pages([0; 0x3000]));
    let page = at(&mut *pages);
    let (mask, mode) = (page + 1, page + 33);
    machine.map(&[(page, 4096, PF_R | PF_W)]);
    for (policy, flags, address, expected, nodes) in [
        (2u64, 0u64, 0, 2u8, 1u8),
        (4, 0, 0, 0, 0),
        (0, 4, 0, 0, 1),
        (3, 2, page, 0, 0),
        (3, 3, page, 0, 0),
        (5, 1u64 << 32, 0, 5, 1),
    ] {
        pages.0[1..9].copy_from_slice(&1u64.to_le_bytes());
        let list = if policy == 0 || policy == 4 { (0, 0) } else { (mask, 2) };
        calls! { machine; 0 => SET_MEMPOLICY(policy, list.0, list.1); }
        pages.0[..64].fill(0xA5);
        calls! { machine; 0 => GET_MEMPOLICY(mode, mask, 65, address, flags); }
        let mut answer = [0xA5; 64];
        answer[1..17].fill(0);
        answer[1] = nodes;
        answer[33..37].copy_from_slice(&[expected, 0, 0, 0]);
        assert_eq!(pages.0[..64], answer, "policy {policy}, flags {flags}");
    }

    pages.0.fill(0xA5);
    for (bits, address, flags, error) in [
        (0, 0, 0, EINVAL),
        (32769, 0, 0, EINVAL),
        (64, 0, 1, EINVAL),
        (64, 0, 6, EINVAL),
        (64, 0, 8, EINVAL),
        (64, 1, 0, EINVAL),
        (64, 1, 2, EFAULT),
    ] {
        calls! { machine; error => GET_MEMPOLICY(mode, mask, bits, address, flags); }
    }
    assert_eq!(pages.0, [0xA5; 0x3000]);
    // The mode is stored before the mask is found to be too long.
    calls! { machine; EFAULT => GET_MEMPOLICY(mode, mask, 32768); }
    assert_eq!(pages.0[33..37], [5, 0, 0, 0]);
    assert_eq!(pages.0[1..9], [0xA5; 8]);
    calls! { machine; 0 => GET_MEMPOLICY(0, page, 32768); }
    assert_eq!(pages.0[0], 1);
    assert_eq!(pages.0[1..4096], [0; 4095]);
    calls! { machine; 0 => SET_MEMPOLICY(0, 0, 0); }
}

#[test]
fn a_range_with_its_own_policy_leaves_the_tasks_alone() {
    let machine = Machine::new();
    let mut pages = Box::new(Pages([0; 0x3000]));
    let page = at(&mut *pages);
    pages.0[0] = 1;
    machine.map(&[(page, 4096, PF_R | PF_W)]);
    calls! { machine;
        0 => MBIND(page, 4096, 2, page, 64);
        EINVAL => MBIND(page + 1, 0);
        EINVAL => MBIND(page, 4097, 7);
        EFAULT => MBIND(page, 4097, 0);
        EFAULT => MBIND(page, 0, 2, 1, 64);
        EINVAL => MBIND(page, 0, 4, page, 64);
        0 => MBIND(0, 0, 1);
        0 => SET_MEMPOLICY_HOME_NODE(page, 4096);
        EINVAL => SET_MEMPOLICY_HOME_NODE(1, 0);
        EINVAL => SET_MEMPOLICY_HOME_NODE(0, 0, 1);
        EINVAL => SET_MEMPOLICY_HOME_NODE(0, 0, 0, 1);
        EINVAL => SET_MEMPOLICY_HOME_NODE(-4096i64, 4096);
        0 => GET_MEMPOLICY(page);
    }
    assert_eq!(pages.0[..4], [0; 4]);
}
