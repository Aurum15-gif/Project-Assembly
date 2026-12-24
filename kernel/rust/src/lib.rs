//! The Project Rust kernel.
//!
//! It is linked as a static library into a flat kernel image. The tests run it
//! as a normal program, where `host` takes the place of the hardware.

#![cfg_attr(target_os = "none", no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(target_os = "none", deny(warnings))]
// Tests leave out the parts that need the machine, and with them the only
// users of some code. They also change records that are read by address.
#![cfg_attr(not(target_os = "none"), allow(dead_code, unused_assignments, unused_imports, unused_macros))]

#[macro_use]
mod address;
mod acpi_info;
mod address_space;
#[cfg(any(target_os = "none", test))]
mod address_space_build;
mod bus;
#[cfg(any(target_os = "none", test))]
mod boot_map;
// The boot loader uses the rest of it.
#[allow(dead_code)]
mod boot_info;
mod boot_screen;
mod cache_policy;
mod cpu;
mod cpu_info;
mod driver;
mod elf64;
mod fadt_info;
mod firmware;
mod fs;
mod gpu;
mod irq_frame;
mod madt_info;
mod mcfg_info;
mod memory_info;
mod memory_ownership;
mod mm;
mod mounts;
mod namespaces;
mod net;
mod paging_flags;
mod pci_info;
mod process;
mod scheduler;
mod syscall;
mod user_capabilities;
mod serial;
mod startup;
mod storage;

#[cfg(not(target_os = "none"))]
pub mod host;

/// The UEFI loader is a separate program. Only its tests run here.
#[cfg(test)]
#[path = "../../../boot/uefi/loader.rs"]
mod uefi_loader;

/// The kernel never unwinds. A panic is a kernel bug: stop this CPU.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        // SAFETY: `cli; hlt` only stops this processor; it touches no memory.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
