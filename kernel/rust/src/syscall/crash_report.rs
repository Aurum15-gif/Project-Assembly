//! Tell the serial port about a program that a processor exception ends, as
//! Linux tells its log.

use super::system_files::Line;
use super::{ext4_user, getcwd, prctl};
use crate::process::{fault::Fault, kernel as processes};

fn write(text: &[u8]) {
    // SAFETY: a readable buffer of this length.
    unsafe { crate::serial::hardware::arch_serial_write_bytes(text.as_ptr(), text.len()) };
}

/// Write an address, and the file it comes from with the place in it.
fn write_place(address: u64) {
    const PAGE: u64 = 4096;
    let mut line = <Line>::EMPTY;
    line.push_number(address, 16);
    write(line.text());
    let page = address & !(PAGE - 1);
    let file = processes::records().and_then(|records| records.part(page, page + PAGE).1);
    let Some((node, offset)) = file else { return };
    let mut path = [0; getcwd::PATH_MAX];
    if let Some(path) = ext4_user::mapping_row(node).and_then(|row| getcwd::path_of(row, &mut path)) {
        let mut line = <Line>::EMPTY;
        line.push(b"+0x");
        line.push_number(offset + address % PAGE, 16);
        line.push(b")");
        write(b" (");
        write(path);
        write(line.text());
    }
}

/// The running process ends because of this. `instruction` is where it was.
pub fn report(fault: &Fault, frame: &crate::irq_frame::IrqFrame) {
    let instruction = frame.rip;
    // SAFETY: the name is plain bytes, and the variables are the running thread's.
    let name = unsafe { (prctl::name_address() as *const [u8; 16]).read() };
    let length = name.iter().position(|&byte| byte == 0).unwrap_or(name.len());
    let mut line = <Line>::EMPTY;
    line.push(b"\r\nProject Rust: ");
    line.push(name.get(..length).unwrap_or(&[]));
    line.push(b" (");
    line.push_number(processes::current_pid().into(), 10);
    line.push(b") crashed with signal ");
    line.push_number(fault.signal.into(), 10);
    line.push(b", error ");
    line.push_number(fault.error, 10);
    line.push(b", at 0x");
    write(line.text());
    write_place(instruction);
    write(b", about 0x");
    write_place(fault.address);
    write(b"\r\n");
    for (name, value) in [(b"rax ", frame.rax), (b"rbx ", frame.rbx), (b"rcx ", frame.rcx), (b"rdx ", frame.rdx),
        (b"rsi ", frame.rsi), (b"rdi ", frame.rdi), (b"rbp ", frame.rbp), (b"rsp ", frame.rsp),
        (b"r8  ", frame.r8), (b"r9  ", frame.r9), (b"r10 ", frame.r10), (b"r11 ", frame.r11),
        (b"r12 ", frame.r12), (b"r13 ", frame.r13), (b"r14 ", frame.r14), (b"r15 ", frame.r15)] {
        write(name);
        write_place(value);
        write(b"\r\n");
    }
    let mut told = 0;
    for step in 0..1500u64 {
        let at = (frame.rsp & !7) + step * 8;
        if super::plan_query::kernel_user_range_readable(at, 8) == 0 || told == 70 {
            break;
        }
        // SAFETY: just checked.
        let value = unsafe { (at as *const u64).read() };
        let page = value & !4095;
        if step < 24 || value < 1 << 47 && processes::records().is_some_and(|records| records.part(page, page + 4096).1.is_some()) {
            write(b"  ");
            write_place(value);
            write(b"\r\n");
            told += 1;
        }
    }
}
