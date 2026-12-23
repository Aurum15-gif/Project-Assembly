//! Tell the serial port about a program that a processor exception ends, as
//! Linux tells its log.

use super::system_files::Line;
use super::{ext4_user, getcwd, prctl};
use crate::mm::user_memory::kernel as memory;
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
pub fn report(fault: &Fault, instruction: u64) {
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
    let mut line = <Line>::EMPTY;
    line.push(b"; ");
    line.push_number(memory::free_pages(), 10);
    line.push(b" free pages\r\n");
    write(line.text());
}
