//! `prctl`, the settings of the terminal, and `reboot`.

use crate::machine::*;
use project_rust_kernel::host as kernel;

const REST: [[u64; 3]; 3] = [[1, 0, 0], [0, 1, 0], [0, 0, 1]];

fn new_program() {
    kernel::process_reset::kernel_user_process_reset();
}

#[test]
fn the_name_of_a_program() {
    const SET_NAME: u64 = 15;
    const GET_NAME: u64 = 16;
    let machine = Machine::new();
    let (source, mut answer) = (Shared::new(*b"abcdefghijklmnop"), [0xA5u8; 16]);
    let (source_at, answer_at) = (source.at(), at(&mut answer));
    machine.map(&[(source_at, 16, PF_R), (answer_at, 16, PF_W)]);
    calls! { machine;
        EFAULT => PRCTL(SET_NAME, source_at + 1);
        EFAULT => PRCTL(SET_NAME, answer_at);
        EFAULT => PRCTL(GET_NAME, source_at);
        EFAULT => PRCTL(GET_NAME, answer_at + 1);
    }
    assert_eq!(answer, [0xA5; 16]);
    calls! { machine; 0 => PRCTL(GET_NAME, answer_at); }
    assert_eq!(answer, *b"init\0\0\0\0\0\0\0\0\0\0\0\0");
    calls! { machine; 0 => PRCTL(SET_NAME, source_at); 0 => PRCTL(GET_NAME, answer_at); }
    assert_eq!(answer, *b"abcdefghijklmno\0");
    // Nothing behind the end of the name is kept.
    source.set(*b"ab\0defghijklmnop");
    calls! { machine; 0 => PRCTL(SET_NAME, source_at); 0 => PRCTL(GET_NAME, answer_at); }
    assert_eq!(answer, *b"ab\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    new_program();
    calls! { machine; 0 => PRCTL(GET_NAME, answer_at); }
    assert_eq!(answer, *b"init\0\0\0\0\0\0\0\0\0\0\0\0");
}

#[test]
fn settings_that_are_written_to_memory() {
    let machine = Machine::new();
    let mut bytes = *b"abcdef";
    let address = at(&mut bytes) + 1;
    machine.map(&[(address, 4, PF_W)]);
    // The signal at the end of the parent.
    calls! { machine;
        0 => PRCTL(1, 64);
        EFAULT => PRCTL(59, 1, 0, 0, u64::MAX);
        EINVAL => PRCTL(59, 0, 0, 0, 1);
        EINVAL => PRCTL(59, 3);
        0 => PRCTL(59, 1, 4096, 4096, 0);
        0 => PRCTL(59, 0);
        EINVAL => PRCTL(1, 65);
        EFAULT => PRCTL(2, address + 1);
    }
    assert_eq!(bytes, *b"abcdef");
    calls! { machine; 0 => PRCTL(2, address); }
    assert_eq!(bytes, *b"a\x40\0\0\0f");
    // Only who becomes another user loses it.
    calls! { machine; 0 => SETUID(0); 0 => PRCTL(2, address); }
    assert_eq!(bytes, *b"a\x40\0\0\0f");
    machine.allow(&[7]);
    calls! { machine; 0 => SETUID(1000); 0 => PRCTL(2, address); }
    assert_eq!(bytes, *b"a\0\0\0\0f");
    // Taking over orphans: any value but zero means yes.
    calls! { machine; 0 => PRCTL(36, 1u64 << 40); EFAULT => PRCTL(37, 0); 0 => PRCTL(37, address); }
    assert_eq!(bytes, *b"a\x01\0\0\0f");
}

#[test]
fn settings_that_are_answered_directly() {
    let machine = Machine::new();
    calls! { machine;
        // Core dumps.
        1 => PRCTL(3);
        0 => PRCTL(4, 0);
        EINVAL => PRCTL(4, 2);
        0 => PRCTL(3);
        EINVAL => PRCTL(1u64 << 32 | 3);
        // Keeping capabilities.
        0 => PRCTL(8, 1);
        EINVAL => PRCTL(8, 1u64 << 32);
        1 => PRCTL(7);
        0 => PRCTL(21);
        1 => PRCTL(23, 40);
        EINVAL => PRCTL(23, 41);
        // Slack of timers, where zero is the default.
        50000 => PRCTL(30);
        0 => PRCTL(29, 1u64 << 40);
        1u64 << 40 => PRCTL(30);
        0 => PRCTL(29, 0);
        50000 => PRCTL(30);
    }
    new_program();
    calls! { machine; 0 => PRCTL(7); 1 => PRCTL(3); }
}

#[test]
fn settings_whose_other_arguments_must_be_zero() {
    const SET_NO_NEW_PRIVILEGES: u64 = 38;
    const GET_NO_NEW_PRIVILEGES: u64 = 39;
    const SET_NO_HUGE_PAGES: u64 = 41;
    const GET_NO_HUGE_PAGES: u64 = 42;
    let machine = Machine::new();
    for (set, get) in [(SET_NO_NEW_PRIVILEGES, GET_NO_NEW_PRIVILEGES), (SET_NO_HUGE_PAGES, GET_NO_HUGE_PAGES)] {
        for [a, b, c] in REST {
            calls! { machine; EINVAL => PRCTL(set, 1, a, b, c); EINVAL => PRCTL(get, 0, a, b, c); }
        }
        calls! { machine;
            EINVAL => PRCTL(get, 1);
            0 => PRCTL(get);
            0 => PRCTL(set, 1, 0, 0, 0, 42);
            1 => PRCTL(get);
        }
    }
    // Privileges once given up do not come back, except for a new program.
    calls! { machine;
        EINVAL => PRCTL(SET_NO_NEW_PRIVILEGES, 0);
        1 => PRCTL(GET_NO_NEW_PRIVILEGES);
        0 => PRCTL(SET_NO_HUGE_PAGES, 0);
        0 => PRCTL(GET_NO_HUGE_PAGES);
    }
    new_program();
    calls! { machine; 0 => PRCTL(GET_NO_NEW_PRIVILEGES); }
}

#[test]
fn the_terminal_answers_its_owner() {
    const TAKE: u64 = 0x540E;
    const GROUP: u64 = 0x540F;
    const SESSION: u64 = 0x5429;
    const WAITING: u64 = 0x541B;
    let machine = Machine::new();
    calls! { machine; 0 => IOCTL(0, TAKE, 0); }
    for (request, expected) in [(GROUP, 1), (1u64 << 32 | GROUP, 1), (SESSION, 1), (WAITING, 0)] {
        let mut bytes = [0xA5u8; 6];
        let address = at(&mut bytes) + 1;
        machine.map(&[(address, 4, PF_W)]);
        calls! { machine; 0 => IOCTL(0, request, address); }
        assert_eq!(bytes, [0xA5, expected, 0, 0, 0, 0xA5]);
    }
}

#[test]
fn the_size_of_the_window() {
    const GET_SIZE: u64 = 0x5413;
    const SET_SIZE: u64 = 0x5414;
    let machine = Machine::new();
    let size = Shared::new([7u16; 4]);
    let address = size.at();
    machine.map(&[(address, 7, PF_R | PF_W)]);
    calls! { machine;
        EFAULT => IOCTL(0, GET_SIZE, 0);
        EFAULT => IOCTL(0, GET_SIZE, address);
        ENOTTY => IOCTL(0, 0xDEAD, 0);
    }
    assert_eq!(size.get(), [7; 4]);
    machine.map(&[(address, 8, PF_R | PF_W)]);
    calls! { machine; 0 => IOCTL(0, GET_SIZE, address); }
    let usual = [24, 80, 0, 0];
    assert_eq!(size.get(), usual);
    let other = [50, 132, 1056, 800];
    for wanted in [other, usual] {
        size.set(wanted);
        calls! { machine; 0 => IOCTL(0, SET_SIZE, address); }
        size.set([0; 4]);
        calls! { machine; 0 => IOCTL(0, GET_SIZE, address); }
        assert_eq!(size.get(), wanted);
    }
}

#[test]
fn reboot_needs_a_capability_and_two_magic_numbers() {
    const MAGIC: u64 = 0xFEE1_DEAD;
    const MAGIC2: u64 = 672274793;
    const CTRL_ALT_DELETE_ON: u64 = 0x89AB_CDEF;
    const SYS_BOOT: u32 = 22;
    let machine = Machine::new();
    calls! { machine; EPERM => REBOOT(0, 0, 0); EPERM => REBOOT(MAGIC, MAGIC2, 0); }
    machine.allow(&[SYS_BOOT]);
    for second in [MAGIC2, 85072278, 369367448, 537993216] {
        calls! { machine; 0 => REBOOT(MAGIC, second, CTRL_ALT_DELETE_ON); 0 => REBOOT(MAGIC, second, 0); }
    }
    calls! { machine;
        EINVAL => REBOOT(0, MAGIC2, 0);
        EINVAL => REBOOT(MAGIC, 0, 0);
        // Suspending, another kernel and an unknown command.
        EINVAL => REBOOT(MAGIC, MAGIC2, 0xD000_FCE2);
        EINVAL => REBOOT(MAGIC, MAGIC2, 0x4558_4543);
        EINVAL => REBOOT(MAGIC, MAGIC2, 0xFFFF_FFFF);
    }
}
