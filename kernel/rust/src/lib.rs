//! The Project Rust kernel.
//!
//! It is linked as a static library into a flat kernel image. Functions that
//! `global_asm!` code and the native tests reach by symbol name are exported
//! with the System V AMD64 calling convention.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(target_os = "none", deny(warnings))]
// Tests leave out the parts that need the machine, and with them the only
// users of some code. They also change records that are read by address.
#![cfg_attr(test, allow(dead_code, unused_assignments, unused_imports, unused_macros))]

#[macro_use]
mod address;
mod acpi_info;
mod address_space;
mod address_space_build;
mod bus;
mod boot_map;
// The boot loader uses the rest of it.
#[allow(dead_code)]
mod boot_info;
mod boot_screen;
mod cache_policy;
mod cpu;
mod cpu_info;
mod elf64;
mod fadt_info;
mod firmware;
mod fs;
mod irq_frame;
mod madt_info;
mod mcfg_info;
mod memory_info;
mod memory_ownership;
mod mm;
mod net;
mod paging_flags;
mod pci_info;
mod process;
mod scheduler;
mod syscall;
mod user_capabilities;
mod serial;
mod startup;
#[cfg(target_os = "none")]
mod storage;

/// The UEFI loader is a separate program. Only its tests run here.
#[cfg(test)]
#[path = "../../../boot/uefi/loader.rs"]
mod uefi_loader;

/// The kernel never unwinds. A panic is a kernel bug: stop this CPU.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        // SAFETY: `cli; hlt` only stops this processor; it touches no memory.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
