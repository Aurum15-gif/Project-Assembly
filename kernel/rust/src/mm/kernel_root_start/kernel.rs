//! Boot-processor driver for the switch to the kernel's page tables.

use super::*;
use crate::cpu::apic::ApicInfo;
use crate::mm::allocator_mapping::PageAccessInfo;
use crate::mm::direct_map_resolver::{direct_map_resolve_table, ResolverContext, RESOLVER_CONTEXT_VALID};
use crate::mm::records::{PagingInfo, PagingRootSetInfo};
use crate::mm::walk::{paging_walk_virtual, ERROR_NOT_PRESENT};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

extern "sysv64" {
    static apic_info_record: u8;
    static paging_info_record: u8;
    static paging_smp_info_record: u8;
    static paging_root_set_info_record: u8;
    static paging_global_mutation_lock: AtomicU64;
    static mut page_access_info_record: u8;
    static inactive_root_smoke_target_info: u8;
    static inactive_root_smoke_space_info: u8;
    static direct_map_info_record: u8;
    static direct_map_install_info: u8;
    static mut kernel_root_resolver_context: u8;
    fn paging_root_set_activate_kernel_root(set: u64, root: u64, generation: u64, space: u64) -> u32;
    fn paging_smp_bsp_root_handoff(info: u64, apic_id: u32, root: u64, generation: u64) -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
}

/// The address of a kernel symbol, without a load from the GOT.
macro_rules! address {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

/// Read one field of a kernel record.
macro_rules! field {
    ($symbol:path, $record:ty, $field:ident) => {{
        let record = address!($symbol) as *const $record;
        // SAFETY: the symbol names a resident record of this layout, and only
        // the boot processor runs.
        unsafe { addr_of!((*record).$field).read_volatile() }
    }};
}

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn print_hex(value: u64) {
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

fn halt() -> ! {
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

fn activation_failed(status: u32) -> ! {
    print(c"Project Assembly: kernel-root CR3 activation failed; status (hex): ");
    print_hex(status.into());
    halt()
}

fn check_failed(stage: u64, address: u64, flags: u64) -> ! {
    print(c"Project Assembly: kernel root self-walk failed; stage, VA, flags (hex): ");
    print_hex(stage);
    print_hex(address);
    print_hex(flags);
    halt()
}

/// Load the kernel's page tables, and tell the processor inventory.
fn activate(root: u64) {
    let set = address!(paging_root_set_info_record);
    let space = address!(inactive_root_smoke_space_info);
    let generation = field!(paging_root_set_info_record, PagingRootSetInfo, generation);
    // SAFETY: the tables are sealed, and they map this code and its stack.
    let status = unsafe { paging_root_set_activate_kernel_root(set, root, generation, space) };
    if status != 0 {
        activation_failed(status);
    }

    // SAFETY: interrupts are off during start-up.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        activation_failed(0);
    }
    let processors = address!(paging_smp_info_record);
    let apic_id = field!(apic_info_record, ApicInfo, bsp);
    // Activation advanced the generation.
    let generation = field!(paging_root_set_info_record, PagingRootSetInfo, generation);
    // SAFETY: the lock is held, and this is the only online processor.
    let status = unsafe {
        let status = paging_smp_bsp_root_handoff(processors, apic_id, root, generation);
        paging_global_lock_release();
        status
    };
    let word = address!(paging_global_mutation_lock) as *const AtomicU64;
    // SAFETY: the symbol names the resident lock word.
    if status != 0 || unsafe { &*word }.load(SeqCst) != 0 {
        activation_failed(status);
    }

    // The page-access registry described the firmware's page tables.
    let access = address!(page_access_info_record) as *mut PageAccessInfo;
    // SAFETY: the record is resident, and only this processor uses it.
    unsafe {
        addr_of_mut!((*access).flags).write_volatile(0);
        addr_of_mut!((*access).mapping_count).write_volatile(0);
        addr_of_mut!((*access).allocator_generation).write_volatile(0);
    }
}

/// Look one page up in the live page tables, or halt.
fn check(stage: u64, address: u64, expected: Expected) {
    let info = address!(inactive_root_smoke_target_info) as *mut PagingInfo;
    let resolver = address!(direct_map_resolve_table);
    let context = address!(kernel_root_resolver_context);
    let mut page = PagingResult::default();
    // SAFETY: the records are resident, and the resolver reaches the live
    // tables through the direct map.
    let found = match unsafe { paging_walk_virtual(info, address, resolver, context, &mut page) } {
        0 => Some(&page),
        ERROR_NOT_PRESENT => None,
        _ => check_failed(stage, address, page.effective_flags),
    };
    if !matches(expected, found) {
        check_failed(stage, address, page.effective_flags);
    }
}

/// Switch to the sealed kernel page tables, and check that they map the
/// kernel correctly and nothing of the firmware's. Halts on any failure.
///
/// # Safety
/// Only the boot processor runs, with interrupts off, once per boot. After
/// this, only memory that the kernel's own page tables map may be used.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_root_start() {
    let root = field!(inactive_root_smoke_target_info, PagingInfo, root_physical);
    activate(root);
    print(c"Project Assembly: CR3 handed off to sealed kernel root (PCID 0, full TLB flush); firmware root inactive\r\n");
    print(c"Project Assembly: live CR3 (hex): ");
    let live: u64;
    // SAFETY: the kernel may always read CR3.
    unsafe { asm!("mov {}, cr3", out(reg) live, options(nomem, nostack, preserves_flags)) };
    print_hex(live);

    // The resolver accepts the direct map only while its own tables are live.
    let context = address!(kernel_root_resolver_context);
    let resolver = ResolverContext {
        plan_info: address!(direct_map_info_record),
        install_info: address!(direct_map_install_info),
        flags: RESOLVER_CONTEXT_VALID,
        reserved: 0,
    };
    // SAFETY: the context is resident, and only this processor uses it.
    unsafe { (context as *mut ResolverContext).write_volatile(resolver) };

    let code = address!(kernel_root_start);
    check(1, code, Expected::Code(code));
    let stack = addr_of!(live) as u64;
    check(2, stack, Expected::Data(stack));
    // SAFETY: the context is complete and the kernel's tables are live.
    let alias = unsafe { direct_map_resolve_table(root, context) };
    if alias >> 63 == 0 {
        check_failed(3, stack, 0);
    }
    check(4, alias, Expected::Data(root));
    print(c"Project Assembly: kernel root self-walk via high direct map verified code RX, stack RW+NX, and root-table alias\r\n");

    let firmware_root = field!(paging_info_record, PagingInfo, root_physical);
    if firmware_root == 0 || firmware_root == root {
        check_failed(5, firmware_root, 0);
    }
    check(5, firmware_root, Expected::Absent);
    check(6, 0, Expected::Absent);
    print(c"Project Assembly: firmware root page and null page are not present in the live kernel root\r\n");
}
