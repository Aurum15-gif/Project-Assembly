//! Reading the first program: `#!` lines and the time stamps of its files.

use crate::machine::*;
use project_rust_kernel::host as kernel;

/// The interpreter and its argument, or the error.
fn parse(contents: &[u8]) -> Result<(Option<String>, Option<String>), u32> {
    // Size and address, as in the row of a file.
    let mut row = [0u8; 40];
    put(&mut row, 20, contents.len() as u32);
    put(&mut row, 32, contents.as_ptr() as u64);
    // SAFETY: the row names readable bytes, and the caller holds the machine.
    let status = unsafe { kernel::script::kernel_init_parse_script(row.as_ptr()) };
    let text = |address: u64| {
        // SAFETY: an address inside the kernel's copy, which ends with zero.
        (address != 0).then(|| unsafe { std::ffi::CStr::from_ptr(address as *const _) }.to_str().unwrap().to_owned())
    };
    // SAFETY: the caller holds the machine.
    let found = unsafe { (text(kernel::kernel_init_interp_name), text(kernel::kernel_init_interp_arg)) };
    if status == 0 { Ok(found) } else { assert_eq!(found, (None, None)); Err(status) }
}

#[test]
fn a_script_names_its_interpreter() {
    let _machine = Machine::new();
    let line = b"#! /bin/sh -e \n";
    assert_eq!(parse(line), Ok((Some("/bin/sh".into()), Some("-e".into()))));
    // SAFETY: the machine is held.
    let copy = unsafe { kernel::kernel_init_script };
    assert_eq!(copy[..line.len()], *b"#! /bin/sh\0-e\0\n");
    assert!(copy[line.len()..].iter().all(|&byte| byte == 0));

    assert_eq!(parse(b"#!/bin/sh"), Ok((Some("/bin/sh".into()), None)));
    for other in [&b""[..], b"#", b"# !/bin/sh\n", b"\x7fELF"] {
        assert_eq!(parse(other), Ok((None, None)));
    }
    assert_eq!(parse(b"#!  \n"), Err(kernel::script::ENOEXEC));
}

const OLD: [u64; 6] = [11, 12, 21, 22, 31, 32];

/// Access, change of contents and change of status, in seconds and
/// nanoseconds, of the first file after `touch`; and whether it must be saved.
fn times_after(machine: &Machine, touch: extern "sysv64" fn(*mut u8), offset: usize) -> ([bool; 3], u8) {
    const EPOCH: u64 = 1_700_000_000;
    machine.set_clock(1_000_000_000, EPOCH);
    const HEADER: usize = 56;
    const TIMES: usize = HEADER + crate::disk::ROWS * 64;
    // SAFETY: the machine is held, and both rows are inside the table.
    let (row, times) = unsafe {
        (&raw mut kernel::ext4_snapshot_dirty_rows).write_bytes(0, 1);
        let table = (&raw mut kernel::ext4_namespace).cast::<u8>();
        (table.add(HEADER + offset), table.add(TIMES).cast::<[u64; 6]>())
    };
    // SAFETY: as above.
    unsafe { times.write_unaligned(OLD) };
    touch(row);
    // SAFETY: as above.
    let (now, dirty) = unsafe { (times.read_unaligned(), kernel::ext4_snapshot_dirty_rows[0]) };
    let changed = core::array::from_fn(|index| {
        let (seconds, nanoseconds) = (now[index * 2], now[index * 2 + 1]);
        if [seconds, nanoseconds] == OLD[index * 2..][..2] {
            return false;
        }
        assert!(seconds >= EPOCH && nanoseconds < 1_000_000_000);
        true
    });
    (changed, dirty)
}

#[test]
fn each_kind_of_use_sets_its_times() {
    use kernel::ext4_times::*;
    let machine = Machine::new();
    assert_eq!(times_after(&machine, ext4_snapshot_touch_ctime, 0), ([false, false, true], 2));
    assert_eq!(times_after(&machine, ext4_snapshot_touch_data_times, 0), ([false, true, true], 2));
    assert_eq!(times_after(&machine, ext4_snapshot_touch_new_times, 0), ([true, true, true], 2));
    // Reading alone is not worth a write to the disk.
    assert_eq!(times_after(&machine, ext4_snapshot_touch_atime, 0), ([true, false, false], 0));
    // Not the start of a row.
    assert_eq!(times_after(&machine, ext4_snapshot_touch_ctime, 1), ([false; 3], 0));
}
