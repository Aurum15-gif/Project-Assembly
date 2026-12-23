//! What takes the place of the machine when the kernel is built for the tests
//! in `tests/`, or as a library for the ones in Python: a disk in memory, and
//! variables that decide what the hardware answers.
#![allow(non_upper_case_globals)]

pub mod ext4_disk;
pub mod ext4_roots;
pub mod paging;

// The tests reach the kernel's modules by their own names.
pub use crate::elf64::*;
pub use crate::fs::*;
pub use crate::cpu::{ap_entry as cpu_ap_entry, timekeeping::*};
pub use crate::elf64::plan;
pub use crate::irq_frame::IrqFrame;
pub use crate::mm::*;
pub use crate::storage::*;
pub use crate::syscall::*;
pub use paging::*;

pub mod user_capabilities {
    pub use crate::user_capabilities::*;
}

#[no_mangle]
pub static mut kernel_init_interp_name: u64 = 0;
#[no_mangle]
pub static mut kernel_init_interp_arg: u64 = 0;
#[no_mangle]
pub static mut kernel_init_script: [u8; script::BINPRM_BUF_SIZE] = [0; script::BINPRM_BUF_SIZE];

#[no_mangle]
pub static mut kernel_user_process_state_host:
    [u8; process_reset::HOST_PROCESS_STATE_BYTES] =
    [0; process_reset::HOST_PROCESS_STATE_BYTES];
#[no_mangle]
pub static mut kernel_user_exit_status: u64 = 0;
#[no_mangle]
pub static mut kernel_user_exit_count: u64 = 0;
#[no_mangle]
pub static mut kernel_user_write_count: u64 = 0;

#[no_mangle]
pub static mut kernel_user_host_serial_bytes: [u8; 8192] = [0; 8192];
#[no_mangle]
pub static mut kernel_user_host_serial_len: usize = 0;

/// Keep what the kernel would send to the serial port.
#[no_mangle]
pub unsafe extern "sysv64" fn arch_serial_write_bytes(data: *const u8, count: usize) {
    const CAPACITY: usize = 8192;
    if data.is_null() || count == 0 {
        return;
    }
    // SAFETY: host integration calls pass the same source spans validated by
    // the kernel's syscall range checker before reaching the serial sink.
    unsafe {
        let length_pointer = core::ptr::addr_of_mut!(kernel_user_host_serial_len);
        let start = core::ptr::read_volatile(length_pointer);
        if start >= CAPACITY {
            return;
        }
        let copied = core::cmp::min(count, CAPACITY - start);
        let destination = core::ptr::addr_of_mut!(kernel_user_host_serial_bytes)
            .cast::<u8>()
            .add(start);
        core::ptr::copy_nonoverlapping(data, destination, copied);
        core::ptr::write_volatile(length_pointer, start + copied);
    }
}

#[no_mangle]
pub static mut kernel_user_pipe_rings: fd_table::AlignedBytes<{ pipe_io::RINGS_BYTES }> =
    fd_table::AlignedBytes([0; pipe_io::RINGS_BYTES]);

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_state(fd: u64) -> u32 {
    fd_table::kernel_user_fd_state_impl(fd)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_store(fd: u64, state: u32) {
    fd_table::kernel_user_fd_store_impl(fd, state)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_lowest_free(first: u64) -> u64 {
    fd_table::kernel_user_fd_lowest_free_impl(first)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_acquire(fd: u64, state: u32) {
    fd_table::kernel_user_fd_acquire_impl(fd, state)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_release(fd: u64) {
    fd_table::kernel_user_fd_release_impl(fd)
}

#[no_mangle]
pub static mut kernel_elf64_test_plan: plan::LoadPlan = plan::LoadPlan::ZERO;

pub unsafe extern "sysv64" fn ext4_cached_read_block(page: *mut u8, block: u64) -> i32 {
    // SAFETY: tests that supply an image read every block from it.
    unsafe {
        if ext4_disk::ext4_host_disk == 0 || page.is_null() {
            return 1;
        }
        ext4_disk::ext4_device_read(page, block, 0) as i32
    }
}

