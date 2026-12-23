//! Sending signals, and what a program does about them.

use crate::machine::*;
use project_rust_host_harness as kernel;

const USR1: u64 = 10;
const IGNORE: u64 = 1;

/// Handler, flags, restorer and mask.
type Action = [u64; 4];

#[test]
fn only_what_exists_can_be_signalled() {
    let machine = Machine::new();
    calls! { machine;
        0 => KILL(0, 0);
        ESRCH => KILL(-1i64, 0);
        EINVAL => KILL(2, u64::MAX);
        EINVAL => TKILL(0, 0);
        0 => TKILL(1, 0);
        0 => TGKILL(1, 1, 0);
        ESRCH => TGKILL(1, 2, 0);
        ESRCH => TGKILL(2, 1, 0);
        EINVAL => TGKILL(2, 2, 65);
    }
}

#[test]
fn a_program_ends_with_its_status_or_the_signal() {
    let machine = Machine::new();
    for number in [nr::EXIT, nr::EXIT_GROUP] {
        assert_eq!(machine.try_call(number, &[0x1234]), Err(0x1234));
    }
    assert_eq!(machine.try_call(nr::KILL, &[0, 15]), Err(128 + 15));
    assert_eq!(machine.try_call(nr::TKILL, &[1, 9]), Err(128 + 9));
    assert_eq!(machine.try_call(nr::TGKILL, &[1, 1, 64]), Err(128 + 64));
    // About children, the window and job control: ignored unless handled.
    for signal in [17, 18, 19, 20, 21, 22, 23, 28] {
        calls! { machine; 0 => KILL(1, signal); }
    }
}

#[test]
fn actions_are_exchanged_complete() {
    let machine = Machine::new();
    let mut action: Action = [IGNORE, 0, 0, 0];
    let mut old: Action = [9; 4];
    let (action_at, old_at) = (at(&mut action), at(&mut old));
    machine.map(&[(action_at, 32, PF_R | PF_W), (old_at, 32, PF_W)]);
    calls! { machine; 0 => RT_SIGACTION(USR1, action_at, old_at, 8); 0 => TGKILL(1, 1, USR1); }
    assert_eq!(old, [0; 4]);
    action = [0x401000, 0x0400_0000, 0x402000, 0x1234_5678];
    let handled = action;
    // Without room for the old action nothing changes.
    calls! { machine;
        EFAULT => RT_SIGACTION(USR1, action_at, old_at + 1, 8);
        0 => KILL(1, USR1);
        0 => RT_SIGACTION(USR1, action_at, 0, 8);
        // Nothing is delivered here, where the process table is missing.
        ENOSYS => KILL(1, USR1);
        0 => RT_SIGACTION(USR1, 0, old_at, 8);
    }
    assert_eq!(old, handled);
    // The new and the old action may be in the same place.
    action = [0x403000, 0, 0, 0];
    calls! { machine; 0 => RT_SIGACTION(USR1, action_at, action_at, 8); 0 => RT_SIGACTION(USR1, 0, old_at, 8); }
    assert_eq!((action, old), (handled, [0x403000, 0, 0, 0]));

    for signal in [0, 65, 1u64 << 32, u64::MAX] {
        calls! { machine; EINVAL => RT_SIGACTION(signal, 0, 0, 8); }
    }
    calls! { machine;
        EINVAL => RT_SIGACTION(2, 0, 0, 4);
        // SIGKILL and SIGSTOP can be looked at only.
        EINVAL => RT_SIGACTION(9, action_at, 0, 8);
        EINVAL => RT_SIGACTION(19, action_at, 0, 8);
        0 => RT_SIGACTION(9, 0, old_at, 8);
    }
    kernel::process_reset::kernel_user_process_reset();
    assert_eq!(machine.try_call(nr::KILL, &[1, USR1]), Err(128 + USR1));
}

#[test]
fn the_mask_of_blocked_signals() {
    const BLOCK: u64 = 0;
    const UNBLOCK: u64 = 1;
    const SET: u64 = 2;
    let machine = Machine::new();
    let mut words = [0u64; 2];
    let (set, old) = (at(&mut words), at(&mut words) + 8);
    machine.map(&[(set, 16, PF_R | PF_W)]);
    let bit = |signal: u32| 1u64 << (signal - 1);
    // Each step: what to do, with which signals, and the mask before it.
    for (how, signals, before) in [
        (SET, bit(2) | bit(9) | bit(19), 0),
        (BLOCK, bit(4), bit(2)), // SIGKILL and SIGSTOP are never blocked.
        (UNBLOCK, bit(2), bit(2) | bit(4)),
        (SET, 0, bit(4)),
        (SET, bit(3), 0),
    ] {
        words = [signals, u64::MAX];
        calls! { machine; 0 => RT_SIGPROCMASK(how, set, old, 8); }
        assert_eq!(words[1], before);
    }
    words[0] = bit(8);
    calls! { machine; 0 => RT_SIGPROCMASK(SET, set, set, 8); }
    assert_eq!(words[0], bit(3));
    calls! { machine;
        // Without a new mask it does not matter how.
        0 => RT_SIGPROCMASK(99, 0, old, 8);
        0 => RT_SIGPROCMASK(99, 0, 0, 8);
        EINVAL => RT_SIGPROCMASK(3, set, 0, 8);
        EINVAL => RT_SIGPROCMASK(BLOCK, set, 0, 4);
    }
    assert_eq!(words[1], bit(8));
    kernel::process_reset::kernel_user_process_reset();
    calls! { machine; 0 => RT_SIGPROCMASK(0, 0, old, 8); }
    assert_eq!(words[1], 0);
}

#[test]
fn pending_signals_are_written_up_to_the_given_length() {
    let machine = Machine::new();
    let mut bytes = [0xA5u8; 10];
    let address = at(&mut bytes) + 1;
    machine.map(&[(address, 8, PF_W)]);
    calls! { machine;
        0 => RT_SIGPENDING(0, 0);
        EINVAL => RT_SIGPENDING(0, 9);
        EFAULT => RT_SIGPENDING(0, 1);
        EFAULT => RT_SIGPENDING(address + 1, 8);
    }
    assert_eq!(bytes, [0xA5; 10]);
    calls! { machine; 0 => RT_SIGPENDING(address, 7); }
    assert_eq!(bytes, [0xA5, 0, 0, 0, 0, 0, 0, 0, 0xA5, 0xA5]);
}

#[test]
fn a_stack_for_handlers() {
    const DISABLED: u64 = 2;
    let machine = Machine::new();
    // Address, flags and size.
    let (new, old) = (Shared::new([0x50_0000u64, 0, 2048]), Shared::new([9u64; 3]));
    let (new_at, old_at) = (new.at(), old.at());
    machine.map(&[(new_at, 24, PF_R | PF_W), (old_at, 24, PF_W)]);
    calls! { machine; 0 => SIGALTSTACK(new_at, old_at); }
    assert_eq!(old.get(), [0, DISABLED, 0]);
    // Unknown flags, and too small.
    new.set([0x60_0000, 1, 4096]);
    calls! { machine; EINVAL => SIGALTSTACK(new_at, 0); }
    new.set([0x60_0000, 0, 2047]);
    calls! { machine; ENOMEM => SIGALTSTACK(new_at, 0); EFAULT => SIGALTSTACK(0, old_at + 1); 0 => SIGALTSTACK(0, old_at); }
    assert_eq!(old.get(), [0x50_0000, 0, 2048]);
    // The new and the old record may be in the same place.
    new.set([0x70_0000, 0, 4096]);
    calls! { machine; 0 => SIGALTSTACK(new_at, new_at); }
    assert_eq!(new.get(), [0x50_0000, 0, 2048]);
    new.set([0, DISABLED, 0]);
    calls! { machine; 0 => SIGALTSTACK(new_at, old_at); }
    assert_eq!(old.get(), [0x70_0000, 0, 4096]);
    calls! { machine; 0 => SIGALTSTACK(0, old_at); }
    assert_eq!(old.get(), [0, DISABLED, 0]);

    new.set([0x50_0000, 0, 2048]);
    calls! { machine; 0 => SIGALTSTACK(new_at, 0); }
    kernel::process_reset::kernel_user_process_reset();
    calls! { machine; 0 => SIGALTSTACK(0, old_at); }
    assert_eq!(old.get(), [0, DISABLED, 0]);
}
