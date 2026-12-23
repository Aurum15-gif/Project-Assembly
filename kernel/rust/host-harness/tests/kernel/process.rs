//! `brk`, and the requests for port access.

use crate::machine::*;
use project_rust_host_harness as kernel;

fn heap(base: u64, limit: u64, current: u64) {
    // SAFETY: every caller holds the machine.
    unsafe {
        kernel::kernel_user_heap_base = base;
        kernel::kernel_user_heap_limit = limit;
        kernel::brk::kernel_user_current_break = current;
    }
}

#[test]
fn the_heap_starts_on_the_page_after_the_program() {
    let machine = Machine::new();
    machine.map(&[(0x400123, 0x1A00, 0)]);
    // SAFETY: the machine is ours alone.
    unsafe { kernel::kernel_user_image_segments = 1 };
    heap(0x402000, 0x403000, 0);
    assert_eq!(machine.call(nr::BRK, &[0]), 0x402000);
    // SAFETY: as above.
    assert_eq!(unsafe { kernel::brk::kernel_user_current_break }, 0x402000);
}

#[test]
fn growing_the_heap_clears_only_new_bytes() {
    let machine = Machine::new();
    let mut memory = *b"abcdefghijklmnop";
    let base = at(&mut memory);
    heap(base, base + 16, base + 4);
    let brk = |end: u64| machine.call(nr::BRK, &[end]) as u64;
    assert_eq!(brk(base + 9), base + 9);
    assert_eq!(&memory, b"abcd\0\0\0\0\0jklmnop");
    // Given back, the bytes stay until the heap grows over them again.
    assert_eq!(brk(base + 2), base + 2);
    assert_eq!(&memory, b"abcd\0\0\0\0\0jklmnop");
    assert_eq!(brk(base + 7), base + 7);
    assert_eq!(&memory, b"ab\0\0\0\0\0\0\0jklmnop");
}

#[test]
fn an_impossible_heap_end_changes_nothing() {
    let machine = Machine::new();
    let mut memory = *b"abcdefgh";
    let base = at(&mut memory);
    heap(base, base + 8, base + 4);
    for end in [base - 1, base + 9, 0] {
        assert_eq!(machine.call(nr::BRK, &[end]) as u64, base + 4);
    }
    assert_eq!(&memory, b"abcdefgh");
}

#[test]
fn programs_never_get_access_to_ports() {
    const CAP_SYS_RAWIO: u64 = 1 << 17;
    let machine = Machine::new();
    for (allowed, error) in [(0, EPERM), (CAP_SYS_RAWIO, EOPNOTSUPP)] {
        // SAFETY: the machine is ours alone.
        unsafe { kernel::kernel_user_test_effective_caps = allowed };
        assert_eq!(machine.call(nr::IOPL, &[0]), 0);
        assert_eq!(machine.call(nr::IOPL, &[3]), error);
        assert_eq!(machine.call(nr::IOPERM, &[0, 1, 0]), 0);
        assert_eq!(machine.call(nr::IOPERM, &[0, 1, 1]), error);
    }
}
