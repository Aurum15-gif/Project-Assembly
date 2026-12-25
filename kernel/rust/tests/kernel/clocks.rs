//! Reading and setting the clock, sleeping and what the kernel says about
//! itself.

use crate::machine::*;

/// So fast that no whole second passes during a test.
const FAST: u64 = u64::MAX;
const EPOCH: u64 = 123;
const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const SYS_TIME: u32 = 25;

/// Memory for the records, all of it accessible.
fn program(machine: &Machine) -> (Box<[u8; 210]>, u64) {
    let mut memory = Box::new([0xA5; 210]);
    let address = at(&mut *memory) + 1;
    machine.map(&[(address, 208, PF_R | PF_W)]);
    machine.set_clock(FAST, EPOCH);
    (memory, address)
}

fn two(memory: &[u8; 210]) -> [u64; 2] {
    [get(memory, 1), get(memory, 9)]
}

fn put_two(memory: &mut [u8; 210], seconds: i64, fraction: i64) {
    put(memory, 1, seconds as u64);
    put(memory, 9, fraction as u64);
}

#[test]
fn clocks_and_their_resolution() {
    let machine = Machine::new();
    let (memory, address) = program(&machine);
    for clock in 0..=7 {
        calls! { machine; 0 => CLOCK_GETRES(clock, 0); 0 => CLOCK_GETRES(clock, address); }
        assert_eq!(two(&memory), [0, 1]);
        calls! { machine; 0 => CLOCK_GETTIME(clock, address); }
        let [seconds, nanoseconds] = two(&memory);
        assert_eq!(seconds, if clock == 0 || clock == 5 { EPOCH } else { 0 });
        assert!(nanoseconds < 1_000_000_000);
    }
    // The clock comes before the address.
    let of_process = |pid: u64| !pid << 3 | 2;
    let of_file = |file: u64| !file << 3 | 3;
    for clock in [8, 1 << 32 | 8, of_process(30_000), of_process(30_000) | 4, of_file(0)] {
        calls! { machine; EINVAL => CLOCK_GETRES(clock, 1); EINVAL => CLOCK_GETTIME(clock, 1); }
    }
    // As on Linux, the number of a clock has 32 bits. Process 0 is the running one.
    for clock in [1 << 32, of_process(0), of_process(0) | 4, of_process(0) as u32 as u64] {
        calls! { machine; EFAULT => CLOCK_GETTIME(clock, 1); 0 => CLOCK_GETTIME(clock, address); }
    }
    calls! { machine; EFAULT => CLOCK_GETTIME(MONOTONIC, 1); }
    machine.set_clock(FAST, 0);
    calls! { machine; EINVAL => CLOCK_GETTIME(REALTIME, 1); }
    machine.set_clock(0, EPOCH);
    calls! { machine; EINVAL => CLOCK_GETTIME(REALTIME, 1); 0 => CLOCK_GETRES(REALTIME, 0); }
}

#[test]
fn older_calls_for_the_time() {
    let machine = Machine::new();
    let (memory, address) = program(&machine);
    calls! { machine;
        EFAULT => GETTIMEOFDAY(address, address + 201);
        EFAULT => GETTIMEOFDAY(address + 193, address);
        EFAULT => TIME(address + 201);
        EFAULT => TIMES(address + 177);
    }
    assert_eq!(*memory, [0xA5; 210]);
    calls! { machine; EPOCH => TIME(0); EPOCH => TIME(address); }
    assert_eq!(get::<u64>(&*memory, 1), EPOCH);
    machine.set_clock(0, EPOCH);
    calls! { machine; EPOCH => TIME(0); 0 => TIMES(address); 0 => GETTIMEOFDAY(0, 0); 0 => TIMES(0); }
    assert_eq!((&memory[1..33], memory[33]), (&[0; 32][..], 0xA5));
    // A counter slower than the unit of the answer.
    machine.set_clock(99, EPOCH);
    calls! { machine; 0 => TIMES(0); }
    machine.set_clock(FAST, EPOCH);
    let ticks = machine.call(nr::TIMES, &[0]);
    assert!((0..=100).contains(&ticks));
}

#[test]
fn setting_the_clock_needs_a_capability() {
    let machine = Machine::new();
    let (mut memory, address) = program(&machine);
    calls! { machine; EINVAL => CLOCK_SETTIME(MONOTONIC, 1); EFAULT => CLOCK_SETTIME(REALTIME, 1); }
    for (seconds, nanoseconds) in [(-1, 0), (1, -1), (1, 1_000_000_000)] {
        put_two(&mut memory, seconds, nanoseconds);
        calls! { machine; EINVAL => CLOCK_SETTIME(REALTIME, address); }
    }
    put_two(&mut memory, 77, 999_999_999);
    calls! { machine; EPERM => CLOCK_SETTIME(REALTIME, address); }
    machine.allow(&[SYS_TIME]);
    machine.set_clock(0, EPOCH);
    calls! { machine; EINVAL => CLOCK_SETTIME(REALTIME, address); }
    machine.set_clock(FAST, EPOCH);
    calls! { machine; 0 => CLOCK_SETTIME(REALTIME, address); }
    assert_eq!(machine.epoch(), 77);
}

#[test]
fn settimeofday_also_sets_the_time_zone() {
    let machine = Machine::new();
    let (mut memory, address) = program(&machine);
    let zone = address + 16;
    calls! { machine; EPERM => SETTIMEOFDAY(0, 0); }
    put_two(&mut memory, -1, 1_000_000);
    calls! { machine; EINVAL => SETTIMEOFDAY(address, 1); }
    put_two(&mut memory, -1, 0);
    calls! { machine; EFAULT => SETTIMEOFDAY(address, 1); EINVAL => SETTIMEOFDAY(address, zone); }
    for minutes in [-901i32, 901, -900, 900] {
        put_two(&mut memory, 456, 999_999);
        put(&mut *memory, 17, minutes as u32);
        put(&mut *memory, 21, 3u32);
        machine.allow(&[]);
        calls! { machine; EPERM => SETTIMEOFDAY(address, zone); }
        machine.allow(&[SYS_TIME]);
        if minutes.abs() > 900 {
            calls! { machine; EINVAL => SETTIMEOFDAY(address, zone); }
            assert_eq!(machine.epoch(), EPOCH);
            continue;
        }
        calls! { machine; 0 => SETTIMEOFDAY(address, zone); }
        memory.fill(0);
        machine.set_clock(0, machine.epoch());
        calls! { machine; 0 => GETTIMEOFDAY(address, zone); }
        assert_eq!(two(&memory), [456, 0]);
        assert_eq!([get::<u32>(&*memory, 17), get(&*memory, 21)], [minutes as u32, 3]);
        machine.set_clock(FAST, 456);
    }
}

#[test]
fn the_state_of_the_clock_can_only_be_read() {
    let machine = Machine::new();
    let (mut memory, address) = program(&machine);
    for (clock, error) in [(1, EOPNOTSUPP), (9, EOPNOTSUPP), (10, EINVAL), (11, EOPNOTSUPP), (12, EINVAL)] {
        calls! { machine; error => CLOCK_ADJTIME(clock, 0); }
    }
    calls! { machine; EFAULT => ADJTIMEX(address + 1); }
    put(&mut *memory, 1, 1u32);
    calls! { machine; EPERM => ADJTIMEX(address); }
    machine.allow(&[SYS_TIME]);
    calls! { machine; EINVAL => CLOCK_ADJTIME(REALTIME, address); }
    put(&mut *memory, 1, 0u32);
    machine.set_clock(0, EPOCH);
    // Not synchronized.
    calls! { machine; 5 => CLOCK_ADJTIME(REALTIME, address); }
    assert_eq!((get::<u32>(&*memory, 41), get::<u64>(&*memory, 73)), (0x40, EPOCH));
}

#[test]
fn sleeping() {
    const ABSOLUTE: u64 = 1;
    let machine = Machine::new();
    let (mut memory, address) = program(&machine);
    machine.set_clock(1_000_000_000, EPOCH);
    put_two(&mut memory, 0, 0);
    calls! { machine;
        0 => NANOSLEEP(address);
        0 => CLOCK_NANOSLEEP(MONOTONIC, 0, address);
        EFAULT => NANOSLEEP(0);
        EINVAL => CLOCK_NANOSLEEP(2, 0, 0);
        EINVAL => CLOCK_NANOSLEEP(MONOTONIC, 2, 0);
    }
    put_two(&mut memory, EPOCH as i64 - 1, 999_999_999);
    calls! { machine; 0 => CLOCK_NANOSLEEP(REALTIME, ABSOLUTE, address); }
    put_two(&mut memory, 0, 1_000_000_000);
    calls! { machine; EINVAL => NANOSLEEP(address); }
    machine.set_clock(0, EPOCH);
    put_two(&mut memory, 0, 0);
    calls! { machine; EINVAL => NANOSLEEP(address); }
}

#[test]
fn interval_timers_name_one_of_three_clocks() {
    let machine = Machine::new();
    for clock in [3, 1u64 << 32, u64::MAX] {
        calls! { machine; EINVAL => GETITIMER(clock, 0); }
    }
    calls! { machine; EFAULT => GETITIMER(0, 1); }
    // Each of the three has its own time.
    let (mut memory, address) = program(&machine);
    for clock in 0..3u64 {
        put_two(&mut memory, 1000, 0);
        put(&mut *memory, 17, 5000 * (clock + 1));
        put(&mut *memory, 25, 0u64);
        calls! { machine; 0 => SETITIMER(clock, address, 0); }
    }
    for clock in 0..3u64 {
        calls! { machine; 0 => SETITIMER(clock, 0, address); }
        assert_eq!(two(&memory), [1000, 0]);
        assert!((5000 * clock..=5000 * (clock + 1)).contains(&get(&*memory, 17)));
        calls! { machine; 0 => GETITIMER(clock, address); }
        assert_eq!(two(&memory), [0, 0]);
    }
}

#[test]
fn random_bytes() {
    let machine = Machine::new();
    let mut bytes = [0xA5u8; 34];
    let address = at(&mut bytes) + 1;
    machine.map(&[(address, 32, PF_W)]);
    calls! { machine;
        0 => GETRANDOM(0, 0);
        EFAULT => GETRANDOM(0, 1);
        EFAULT => GETRANDOM(address, 33);
        EINVAL => GETRANDOM(address, 32, 8);
    }
    assert_eq!(bytes, [0xA5; 34]);
    let expected = if std::arch::is_x86_feature_detected!("rdrand") { 32 } else { ENOSYS };
    calls! { machine; expected => GETRANDOM(address, 32); }
    assert_eq!((bytes[0], bytes[33]), (0xA5, 0xA5));
    assert_eq!(bytes[1..33] != [0xA5; 32], expected == 32);
}

#[test]
fn used_time_fills_the_whole_record_and_nothing_else() {
    let machine = Machine::new();
    let (memory, address) = program(&machine);
    machine.set_clock(1000, EPOCH);
    for who in [-1i64, 0, 1] {
        calls! { machine; 0 => GETRUSAGE(who, address); }
        assert_eq!((memory[0], memory[145]), (0xA5, 0xA5));
        assert!(memory[17..145].iter().all(|&byte| byte == 0));
    }
    calls! { machine; EFAULT => GETRUSAGE(0, address + 65); }
}
