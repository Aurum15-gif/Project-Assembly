//! `capget` and `capset`.

use crate::machine::*;
use project_rust_host_harness as kernel;

const VERSION_3: u32 = 0x2008_0522;
const ALL: u64 = (1 << 41) - 1;
const SETPCAP: u64 = 1 << 8;

/// The effective, permitted and inheritable set.
type Sets = [u64; 3];

fn set(sets: Sets) {
    // SAFETY: every caller holds the machine.
    unsafe {
        kernel::kernel_user_test_effective_caps = sets[0];
        kernel::kernel_user_test_permitted_caps = sets[1];
        kernel::user_capabilities::kernel_user_cap_inheritable = sets[2];
    }
}

fn current() -> Sets {
    // SAFETY: as for `set`.
    unsafe {
        [
            kernel::kernel_user_test_effective_caps,
            kernel::kernel_user_test_permitted_caps,
            kernel::user_capabilities::kernel_user_cap_inheritable,
        ]
    }
}

/// The program's form: the low halves of the three sets, then the high ones.
fn pack(sets: Sets) -> [u32; 6] {
    core::array::from_fn(|word| (sets[word % 3] >> (word / 3 * 32)) as u32)
}

/// The header (version and process) as `capget` and `capset` leave it.
fn call(machine: &Machine, number: u64, header: &mut [u32; 2], data: Option<&mut [u32; 6]>) -> i64 {
    let header_at = at(header);
    let data_at = data.map_or(0, |data| at(data));
    let access = if number == nr::CAPGET { PF_W } else { PF_R };
    let ranges = [(header_at, 8, PF_R | PF_W), (data_at, 24, access)];
    machine.map(if data_at == 0 { &ranges[..1] } else { &ranges });
    machine.call(number, &[header_at, data_at])
}

fn capset(machine: &Machine, sets: Sets) -> i64 {
    call(machine, nr::CAPSET, &mut [VERSION_3, 0], Some(&mut pack(sets)))
}

#[test]
fn capget_returns_the_three_sets() {
    let machine = Machine::new();
    let sets = [1 << 40 | 1 << 33 | 0x1234_5678, 1 << 40 | 1 << 35 | 0x8765_4321, 1 << 39 | 1 << 32 | 0xA5A5_A5A5];
    set(sets);
    let mut data = [0; 6];
    assert_eq!(call(&machine, nr::CAPGET, &mut [VERSION_3, 1], Some(&mut data)), 0);
    assert_eq!(data, pack(sets));
    // Without data the call only tells the version.
    assert_eq!(call(&machine, nr::CAPGET, &mut [VERSION_3, 0], None), 0);
}

#[test]
fn a_wrong_header_is_refused() {
    let machine = Machine::new();
    let negative = -1i32 as u32;
    for number in [nr::CAPGET, nr::CAPSET] {
        // The version is corrected even with a wrong process.
        for process in [0, negative] {
            let mut header = [0x1998_0330, process];
            assert_eq!(call(&machine, number, &mut header, None), EINVAL);
            assert_eq!(header[0], VERSION_3);
        }
        assert_eq!(call(&machine, number, &mut [VERSION_3, negative], None), EINVAL);
    }
    assert_eq!(call(&machine, nr::CAPGET, &mut [VERSION_3, 2], None), ESRCH);
    assert_eq!(call(&machine, nr::CAPSET, &mut [VERSION_3, 2], None), EPERM);
}

#[test]
fn header_and_data_must_be_accessible() {
    let machine = Machine::new();
    let (mut header, mut data) = ([VERSION_3, 0], [0u32; 6]);
    let (header_at, data_at) = (at(&mut header), at(&mut data));
    machine.map(&[(data_at, 24, PF_W)]);
    assert_eq!(machine.call(nr::CAPGET, &[header_at, data_at]), EFAULT);
    machine.map(&[(header_at, 8, PF_R | PF_W)]);
    assert_eq!(machine.call(nr::CAPGET, &[header_at, data_at]), EFAULT);
    assert_eq!(machine.call(nr::CAPSET, &[header_at, 0]), EFAULT);
    machine.map(&[(header_at, 8, PF_R | PF_W), (data_at, 24, PF_W)]);
    assert_eq!(machine.call(nr::CAPSET, &[header_at, data_at]), EFAULT);
}

#[test]
fn capset_only_gives_capabilities_up() {
    let machine = Machine::new();
    set([ALL, ALL, 0]);
    let fewer = [1 << 1 | SETPCAP, 1 << 1 | SETPCAP | 1 << 9, 1 << 2 | 1 << 40];
    assert_eq!(capset(&machine, fewer), 0);
    assert_eq!(current(), fewer);

    let now = [1 << 1, 1 << 1 | 1 << 3, 0];
    set(now);
    // A new permitted one, then an effective one that is not permitted.
    assert_eq!(capset(&machine, [1 << 1, now[1] | 1 << 9, 0]), EPERM);
    assert_eq!(capset(&machine, [1 << 5, 1 << 3, 0]), EPERM);
    assert_eq!(current(), now);
}

#[test]
fn inheritable_capabilities_must_be_permitted_without_setpcap() {
    let machine = Machine::new();
    let now = [1 << 1, 1 << 1 | 1 << 4, 1 << 2];
    set(now);
    let more = [now[0], now[1], 1 << 2 | 1 << 4];
    assert_eq!(capset(&machine, more), 0);
    assert_eq!(current(), more);
    assert_eq!(capset(&machine, [now[0], now[1], 1 << 2 | 1 << 6]), EPERM);
    assert_eq!(current(), more);
}

#[test]
fn unknown_capabilities_are_dropped() {
    let machine = Machine::new();
    set([ALL, ALL, 0]);
    assert_eq!(capset(&machine, [1 << 63, ALL | 1 << 63, 1 << 63]), 0);
    assert_eq!(current(), [0, ALL, 0]);
}
