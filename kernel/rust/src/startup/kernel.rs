//! Boot-processor driver for the whole start-up.

use super::*;
use crate::cpu_info::CpuInfo;
use crate::boot_info::{BootInfo, IMAGE_HEADER_BYTES, IMAGE_MAGIC, IMAGE_VERSION};
use crate::mm::records::PagingInfo;
use crate::mm::root_set_init::PAGING_FLAG_UEFI_IDENTITY_VALIDATED;
use crate::mm::uefi_resolver::ResolverContext;
use crate::serial::hardware::{arch_serial_init, arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::{asm, global_asm, naked_asm};
use core::ptr::{addr_of, addr_of_mut};

// The header the loader checks, at the start of the image. The image is linked
// at address zero, so the entry point is an offset. This is `global_asm!` because a static would put these two addresses in writable memory.
global_asm!(
    ".pushsection .kernel_header, \"a\", @progbits",
    ".balign 8",
    ".quad {magic}",
    ".long {version}",
    ".long {header_bytes}",
    ".quad kernel_entry",
    ".quad __kernel_memory_size",
    ".popsection",
    magic = const IMAGE_MAGIC,
    version = const IMAGE_VERSION,
    header_bytes = const IMAGE_HEADER_BYTES,
);

/// The loader jumps here with the address of its block in RDI, on its own
/// stack. The image file leaves out the kernel's cleared memory, so clear it,
/// including the first stack, before code uses any of it.
#[no_mangle]
#[link_section = ".kernel_entry"]
#[unsafe(naked)]
unsafe extern "sysv64" fn kernel_entry() -> ! {
    naked_asm!(
        "cli",
        "cld",
        "xor ebp, ebp",
        "mov r12, rdi",
        "lea rsp, [rip + {stack_top}]",
        "and rsp, -16",
        "lea rdi, [rip + {start}]",
        "lea rcx, [rip + {end}]",
        "sub rcx, rdi",
        "xor eax, eax",
        "rep stosb",
        "mov rdi, r12",
        "call {rust}",
        "ud2",
        stack_top = sym kernel_stack_top,
        start = sym __bss_start,
        end = sym __bss_end,
        rust = sym kernel_start,
    )
}

use crate::boot_screen::{kernel_draw_boot_screen, log::kernel as log};
use crate::bus::nvme::kernel::kernel_storage_start;
use crate::cpu::bsp_descriptors::kernel::arch_init_descriptors;
use crate::cpu::cpuid::cpu_detect;
use crate::cpu::interrupt_check::kernel::{kernel_interrupts_check, kernel_timer_check};
use crate::cpu::processors_launch::kernel::kernel_processors_launch;
use crate::cpu::processors_online::kernel::kernel_processors_online;
use crate::cpu::syscall_msr::kernel::arch_init_syscall;
use crate::cpu::timekeeping::{time_calibrate_tsc, time_read_rtc};
use crate::cpu::user_descriptors::arch_verify_user_descriptors;
use crate::elf64::first_program::kernel::kernel_first_programs_run;
use crate::firmware::report::kernel::kernel_firmware_tables_report;
use crate::mm::allocator_start::kernel_page_allocator_start;
use crate::mm::boot_plan::kernel::kernel_memory_and_devices_plan;
use crate::mm::kernel_root_start::kernel::kernel_root_start;
use crate::mm::new_root_build::kernel::kernel_new_root_build;
use crate::mm::new_root_check::kernel::kernel_new_root_create;
use crate::mm::uefi_resolver::kernel::{
    paging_resolve_uefi_identity, paging_uefi_resolver_diag_cover_attributes,
    paging_uefi_resolver_diag_cover_found, paging_uefi_resolver_diag_cover_type,
    paging_uefi_resolver_diag_descriptor_attributes, paging_uefi_resolver_diag_descriptor_type,
    paging_uefi_resolver_diag_page, paging_uefi_resolver_diag_stage,
};
use crate::mm::walk::kernel::{paging_capture_context, paging_walk_virtual};
use crate::scheduler::kernel::kernel_scheduler_init;
use crate::storage::{
    acpi_info_record, apic_probe_status, cpu_info_record, paging_info_record,
    paging_uefi_resolver_context,
};
extern "sysv64" {
    static __kernel_header_start: u8;
    static __bss_start: u8;
    static __bss_end: u8;
    static kernel_stack_top: u8;
}

macro_rules! word {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident word of this width.
        unsafe { word.read_volatile() }
    }};
}

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn print_value(text: &'static CStr, value: u64) {
    print(text);
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

fn halt() -> ! {
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

/// Take the processor over from the firmware: descriptor tables, serial
/// port, system calls, clocks and the list of processor features.
///
/// # Safety
/// As for [`kernel_start`].
unsafe fn start_processor() {
    // SAFETY: the kernel's memory is cleared, and interrupts are off.
    unsafe {
        arch_init_descriptors();
        arch_serial_init();
    }
    print(c"Project Rust: kernel entry reached\r\n");
    print_value(c"Project Rust: kernel load base (hex): ", address!(__kernel_header_start));
    if arch_verify_user_descriptors() != 0 {
        halt();
    }
    print(c"Project Rust: ring-3 GDT descriptors, DPL3 exit gate and BSP TSS RSP0 stack verified\r\n");
    arch_init_syscall();
    print(c"Project Rust: SYSCALL entry enabled (EFER.SCE, STAR, LSTAR, SFMASK)\r\n");
    let cpu = address!(cpu_info_record, *mut CpuInfo);
    // SAFETY: only this processor runs, so nothing else uses the clock ports
    // or the record.
    let detected = unsafe {
        time_calibrate_tsc();
        time_read_rtc();
        cpu_detect(cpu)
    };
    if detected != 0 {
        halt();
    }
    print(c"Project Rust: CPU capability discovery complete\r\n");
    let paging = address!(paging_info_record, *mut PagingInfo);
    // SAFETY: both records are resident, and the processor's is complete.
    let captured = unsafe { paging_capture_context(paging, cpu) };
    print(if captured == 0 {
        c"Project Rust: active x86-64 paging context captured; walking is resolver-gated\r\n"
    } else {
        c"Project Rust: active paging context could not be validated\r\n"
    });
}

/// Check that the firmware's page tables can be read, by looking up a kernel
/// address in them. Later steps refuse to run without this.
///
/// # Safety
/// `boot` is valid, and the firmware's page tables are in use.
unsafe fn check_firmware_tables(boot: *const BootInfo) {
    let info = address!(paging_info_record);
    let context = address!(paging_uefi_resolver_context);
    let resolver = address!(paging_resolve_uefi_identity);
    let mut found = PagingResult::default();
    // SAFETY: the records are resident, and nothing borrows them. The
    // resolver only allows page-table pages in the firmware's memory list.
    let status = unsafe {
        (context as *mut ResolverContext).write(ResolverContext { boot_info: boot as u64, paging_info: info });
        paging_walk_virtual(info as *mut PagingInfo, info, resolver, context, &mut found)
    };
    let info_record = info as *mut PagingInfo;
    if status != 0 {
        // SAFETY: the record is resident.
        let error = unsafe { addr_of!((*info_record).last_error).read() };
        // SAFETY: the serial port is ready, and every text ends in a zero byte.
        unsafe { arch_serial_write(walk_problem(error).as_ptr()) };
        if error == ERROR_RESOLVER {
            report_refused_page();
        }
    } else if let Some(problem) = mapping_problem(info, &found) {
        print(problem);
    } else {
        // SAFETY: the record is resident, and nothing borrows it.
        unsafe {
            let flags = addr_of_mut!((*info_record).flags);
            flags.write(flags.read() | PAGING_FLAG_UEFI_IDENTITY_VALIDATED);
        }
        print(c"Project Rust: UEFI resolver verified kernel BSS translation\r\n");
    }
}

/// Report which page the resolver refused, and why.
fn report_refused_page() {
    print_value(c"Project Rust: resolver failure stage (hex): ", word!(paging_uefi_resolver_diag_stage, u32).into());
    print_value(c"Project Rust: requested page-table PA (hex): ", word!(paging_uefi_resolver_diag_page, u64));
    print_value(c"Project Rust: last descriptor type (hex): ", word!(paging_uefi_resolver_diag_descriptor_type, u32).into());
    print_value(
        c"Project Rust: last descriptor attributes (hex): ",
        word!(paging_uefi_resolver_diag_descriptor_attributes, u64),
    );
    print_value(
        c"Project Rust: matching page descriptor found (hex): ",
        word!(paging_uefi_resolver_diag_cover_found, u32).into(),
    );
    print_value(c"Project Rust: matching descriptor type (hex): ", word!(paging_uefi_resolver_diag_cover_type, u32).into());
    print_value(
        c"Project Rust: matching descriptor attributes (hex): ",
        word!(paging_uefi_resolver_diag_cover_attributes, u64),
    );
}

/// Plan the memory, start the page allocator, and create and fill the
/// kernel's page tables. A step that fails has reported why, and the later
/// ones are skipped.
///
/// # Safety
/// As for [`check_firmware_tables`], which has run.
unsafe fn prepare_memory(boot: *const BootInfo) {
    // SAFETY: each step runs only after the one it needs.
    unsafe {
        if kernel_memory_and_devices_plan(boot) != 0
            && kernel_page_allocator_start() != 0
            && kernel_new_root_create() != 0
        {
            kernel_new_root_build();
        }
    }
}

/// Start the kernel, then idle. Never returns.
///
/// # Safety
/// Called once, by `kernel_entry`, with interrupts off, on the kernel's own
/// stack and with its memory cleared. `boot` is the loader's block or null.
unsafe extern "sysv64" fn kernel_start(boot: *const BootInfo) -> ! {
    // SAFETY: the loader's block is readable while the firmware's page tables
    // are in use.
    let info = unsafe { boot.as_ref() }.filter(|info| info.is_valid());
    if let Some(info) = info {
        // SAFETY: they are, and the block is valid.
        unsafe { log::start(info) };
    }
    // SAFETY: forwarded caller contract.
    unsafe { start_processor() };
    let Some(info) = info else { halt() };
    let acpi = address!(acpi_info_record);
    // SAFETY: the block is valid, and the firmware's tables and page tables
    // stay in use until `kernel_root_start`.
    let drawn = unsafe {
        check_firmware_tables(boot);
        prepare_memory(boot);
        kernel_firmware_tables_report(acpi as *const _, boot);
        if log::is_on() { 0 } else { kernel_draw_boot_screen(addr_of!(info.framebuffer) as u64) }
    };
    if drawn != 0 {
        halt();
    }
    crate::syscall::screen::kernel::found(info);
    // The probe finished while the devices were listed.
    let probe = word!(apic_probe_status, u32);
    // SAFETY: from here only memory in the kernel's own page tables is used.
    // Each step needs the ones before it. The other processors stay offline
    // until `kernel_processors_online`.
    let scheduled = unsafe {
        kernel_root_start();
        kernel_storage_start();
        crate::bus::xhci::kernel::kernel_usb_start();
        crate::net::kernel::kernel_network_start();
        crate::gpu::kernel::kernel_graphics_start();
        kernel_interrupts_check();
        kernel_processors_launch(boot as u64);
        kernel_first_programs_run();
        kernel_timer_check(probe);
        kernel_processors_online();
        asm!("cli", options(nomem, nostack));
        kernel_scheduler_init()
    };
    if scheduled != 0 {
        print(c"Project Rust: kernel scheduler initialization failed\r\n");
        halt();
    }
    loop {
        // SAFETY: every interrupt has a handler. `sti` takes effect after
        // `hlt` starts, so no interrupt is missed.
        unsafe { asm!("sti", "hlt", options(nostack)) };
    }
}
