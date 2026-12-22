//! Project Assembly kernel, Rust port.
//!
//! This crate replaces the NASM kernel modules one at a time. It is linked
//! as a static library into the same flat kernel image as the remaining
//! NASM objects, so every exported function keeps the symbol name, System V
//! AMD64 calling convention and observable behavior of the routine it
//! replaces. See "Being built now: the Rust port" in STATUS.md.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod acpi_info;
pub mod address_space;
pub mod address_space_build;
pub mod bus;
pub mod boot_map;
pub mod boot_info;
mod boot_screen;
pub mod cache_policy;
pub mod cpu;
pub mod cpu_info;
pub mod elf64;
pub mod fadt_info;
pub mod firmware;
pub mod fs;
pub mod irq_frame;
pub mod madt_info;
pub mod mcfg_info;
pub mod memory_info;
pub mod memory_ownership;
pub mod mm;
mod nasm;
pub mod net;
pub mod paging_flags;
pub mod pci_info;
pub mod process;
pub mod scheduler;
pub mod syscall;
pub mod user_capabilities;
pub mod serial;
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
