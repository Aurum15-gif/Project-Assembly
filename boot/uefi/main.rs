//! The program that the firmware starts at power-on (`BOOTX64.EFI`). It loads
//! the kernel, stops the firmware and jumps to the kernel.
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use core::arch::asm;
use core::ffi::c_void;
use loader::{load, print, Failure, SystemTable};

mod loader;

// These files are shared with the kernel, which uses more of them.
#[allow(dead_code)]
#[path = "../../kernel/rust/src/boot_info.rs"]
mod boot_info;
#[allow(dead_code)]
#[path = "../../kernel/rust/src/cpu/ap_trampoline_page.rs"]
mod ap_trampoline_page;
mod cpu {
    pub(crate) use super::ap_trampoline_page;
}

/// Stop this processor for good.
fn halt() -> ! {
    loop {
        // SAFETY: this only stops the processor; it touches no memory.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    halt()
}

/// # Safety
/// Only the firmware may call this, as it starts the program.
#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: *mut c_void, system: *const SystemTable) -> usize {
    // SAFETY: these are the firmware's own values, and it is still running.
    match unsafe { load(image, system) } {
        // SAFETY: the firmware has stopped. The kernel image was checked, and
        // the kernel sets up its own stack. It expects its block in RDI.
        Ok(handoff) => unsafe {
            asm!(
                "cli",
                "cld",
                "xor ebp, ebp",
                "jmp rax",
                in("rax") handoff.entry,
                in("rdi") handoff.boot_info,
                options(noreturn),
            )
        },
        Err(Failure::Report(text)) => {
            // SAFETY: with this failure the firmware is still running.
            unsafe { print(system, text) };
            halt()
        }
        Err(Failure::Silent) => halt(),
    }
}
