//! Boot-processor driver for the checks in the parent module.

use super::*;
use crate::elf64::fixture::{kernel_elf64_test_image, SIZE};
use crate::elf64::init::kernel::{
    kernel_elf64_run_init_packed, prepare_user_memory, process_state, seal_root, set_process_globals, PageAccessInfo,
};
use crate::elf64::initial_stack::{
    kernel_elf64_initial_stack_argv0, kernel_elf64_initial_stack_diag_stage,
    kernel_elf64_initial_stack_rsp, kernel_elf64_prepare_initial_stack, BOOTSTRAP_STACK_ARGV0_OFFSET, BOOTSTRAP_STACK_SEGMENT_INDEX,
    PAGE_OWNER_USER_IMAGE,
};
use crate::elf64::materialize::kernel_elf64_materialize_backing;
use crate::elf64::process_map::kernel::{
    kernel_elf64_map_backing_smoke, kernel_elf64_process_map_context,
    kernel_elf64_process_map_diag_error, kernel_elf64_process_map_diag_leaked,
    kernel_elf64_process_map_diag_pa, kernel_elf64_process_map_diag_page,
    kernel_elf64_process_map_diag_reclaimed, kernel_elf64_process_map_diag_segment,
    kernel_elf64_process_map_diag_space_error, kernel_elf64_process_map_diag_stage,
    kernel_elf64_process_map_diag_tables, kernel_elf64_process_map_diag_va,
};
use crate::elf64::process_map::{ProcessMapContext, KEEP_ROOT, VALID as MAP_VALID};
use crate::elf64::records::{
    kernel_elf64_backing_context, kernel_elf64_direct_alias_context, kernel_elf64_test_backing_plan,
    kernel_elf64_test_page_plan, kernel_elf64_test_plan, kernel_user_exit_count,
    kernel_user_write_count,
};
use crate::mm::{
    allocator_mapping::DirectAliasContext,
    direct_map_install::{InstallInfo, PageAllocatorInfo},
    page_access::page_access_owner_contains,
    records::{
        PagingInfo, PagingResult, PagingSpaceInfo, PAGING_SPACE_FLAG_SEALED,
        PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID,
    },
    walk::paging_walk_virtual,
};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::ptr::{addr_of_mut, null};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

/// `PAGE_ACCESS_MAX_MAPPINGS` and `PAGE_ACCESS_FLAG_VALID`.
const ACCESS_CAPACITY: u32 = 256;
const ACCESS_VALID: u32 = 1;
const DIRECT_ALIAS_VALID: u32 = 1;
const WALK_NOT_PRESENT: u32 = 7;
/// `PROCESS_STATE_RETAINED_FLAGS` and the bit set by a completed run.
const ROUNDTRIP_FLAGS: u32 = PROCESS_STATE_RETAINED_FLAGS | 1 << 6;
const SEALED_FLAGS: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
/// The loader's status when `/init` does not exist.
const INIT_ABSENT: u32 = 1;

extern "sysv64" {
    static mut page_allocator_info_record: u8;
    static mut page_access_info_record: u8;
    static mut page_access_ranges: u8;
    static mut inactive_root_smoke_target_info: u8;
    static mut kernel_root_resolver_context: u8;
    static mut cache_policy_info_record: u8;
    static mut paging_root_set_info_record: u8;
    static mut mmio_registry_info_record: u8;
    static mut address_space_build_stage: u32;
    static mut kernel_process_address_space_build_info: u8;
    static mut kernel_process_direct_map_install_info: u8;
    fn direct_map_resolve_table(page: u64, context: u64) -> u64;
    fn kernel_storage_mount();
    fn kernel_enter_user_smoke() -> u32;
}

/// The address of a kernel symbol, without a load from the GOT.
macro_rules! address {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

/// Copy a fixed kernel record.
macro_rules! read {
    ($symbol:path, $record:ty) => {{
        let address = address!($symbol) as *const $record;
        // SAFETY: the symbol names a live record of this type, and only the
        // boot processor runs.
        unsafe { address.read_volatile() }
    }};
}

macro_rules! print {
    ($text:literal) => {
        // SAFETY: the serial port is ready, and the text ends in a zero.
        unsafe { arch_serial_write(concat!("Project Rust: ", $text, "\0").as_ptr()) }
    };
    ($text:literal, $value:expr) => {{
        let value: u64 = $value;
        print!($text);
        // SAFETY: the serial port is ready.
        unsafe { arch_serial_write_hex64(value) }
    }};
}

enum Failure {
    Plan(u32),
    Pages(u32),
    Backing(u32),
    Stack(u32),
    Map(u32),
    Run(u32),
}

/// Point the loader and mapper at the kernel's memory records.
fn publish_contexts() {
    let direct_alias = DirectAliasContext {
        active_paging_info: address!(inactive_root_smoke_target_info),
        direct_map_context: address!(kernel_root_resolver_context),
        cache_policy_info: address!(cache_policy_info_record),
        flags: DIRECT_ALIAS_VALID,
        reserved: 0,
    };
    let backing = BackingContext {
        allocator_info: address!(page_allocator_info_record),
        page_access_info: address!(page_access_info_record),
        page_access_ranges: address!(page_access_ranges),
        direct_alias_context: address!(kernel_elf64_direct_alias_context),
        page_access_capacity: ACCESS_CAPACITY,
        flags: BACKING_CONTEXT_VALID,
        reserved: 0,
    };
    let map = ProcessMapContext {
        allocator_info: backing.allocator_info,
        root_set: address!(paging_root_set_info_record),
        active_paging_info: direct_alias.active_paging_info,
        direct_map_context: direct_alias.direct_map_context,
        direct_alias_context: backing.direct_alias_context,
        mmio_registry: address!(mmio_registry_info_record),
        cache_policy: direct_alias.cache_policy_info,
        page_access_info: backing.page_access_info,
        page_access_ranges: backing.page_access_ranges,
        flags: MAP_VALID | KEEP_ROOT,
        reserved: 0,
        stack_segment_index: BOOTSTRAP_STACK_SEGMENT_INDEX as u32,
        reserved2: 0,
    };
    let direct_alias_record = address!(kernel_elf64_direct_alias_context) as *mut DirectAliasContext;
    let backing_record = address!(kernel_elf64_backing_context) as *mut BackingContext;
    let map_record = address!(kernel_elf64_process_map_context) as *mut ProcessMapContext;
    // SAFETY: each symbol names a record of the written type, and only the
    // boot processor runs.
    unsafe {
        direct_alias_record.write(direct_alias);
        backing_record.write(backing);
        map_record.write(map);
    }
}

/// Check the loaded frames against the allocator, and that the program is not
/// yet mapped in the kernel's root.
fn backing_correct() -> bool {
    let allocator = address!(page_allocator_info_record);
    let access = read!(page_access_info_record, PageAccessInfo);
    let registered = access.flags == ACCESS_VALID
        && access.mapping_count == BOOTSTRAP_SEGMENT_COUNT
        && access.allocator_generation == read!(page_allocator_info_record, PageAllocatorInfo).generation;
    let owned = frame_extents(&read!(kernel_elf64_test_backing_plan, BackingPlan)).is_some_and(|extents| {
        extents.iter().all(|&(start, end)| {
            // SAFETY: the allocator and its ledger are live and stable here.
            unsafe { page_access_owner_contains(allocator, start, end, PAGE_OWNER_USER_IMAGE) == 0 }
        })
    });
    let mut result = PagingResult::default();
    let root = address!(inactive_root_smoke_target_info) as *mut PagingInfo;
    let resolver = address!(direct_map_resolve_table);
    let cookie = address!(kernel_root_resolver_context);
    // SAFETY: the paging snapshot and resolver context describe the live root.
    let walk = unsafe { paging_walk_virtual(root, ENTRY, resolver, cookie, addr_of_mut!(result)) };
    registered && owned && walk == WALK_NOT_PRESENT
}

/// Seal the program's root and check the seal.
fn seal() -> Result<(), u32> {
    seal_root()?;
    let space = process_state().space_info as *const PagingSpaceInfo;
    // SAFETY: `seal_root` accepted this live record.
    let space = unsafe { space.read() };
    if space.flags == SEALED_FLAGS && space.activation_generation != 0 { Ok(()) } else { Err(MISMATCH) }
}

/// Plan, load, map and run the built-in program, mounting the disk on the way.
fn run_built_in() -> Result<(), Failure> {
    let plan = address!(kernel_elf64_test_plan) as *mut LoadPlan;
    let pages = address!(kernel_elf64_test_page_plan) as *mut PagePlan;
    let backing = address!(kernel_elf64_test_backing_plan) as *mut BackingPlan;
    let context = address!(kernel_elf64_backing_context) as *const BackingContext;
    let image = address!(kernel_elf64_test_image);

    // SAFETY: the image is constant, and nothing else uses the plans while
    // these references live.
    let (bytes, load, page) = unsafe {
        (core::slice::from_raw_parts(image as *const u8, SIZE), &mut *plan, &mut *pages)
    };
    plan_image(bytes, load).map_err(Failure::Plan)?;
    print!("ELF64 static executable load-plan validation passed; no user transition yet\r\n");
    plan_pages(load, page).map_err(Failure::Pages)?;
    print!("ELF64 page-granular mapping plan passed; ELF segment pages not mapped yet\r\n");

    // Mount before taking any frame for the program. A process inherits the
    // direct map, but never the disk's doorbells.
    publish_contexts();
    // SAFETY: the disk was started, and the allocator and direct map are live.
    unsafe { kernel_storage_mount() };
    if !prepare_user_memory() {
        return Err(Failure::Backing(MISMATCH));
    }

    // SAFETY: all records are live, aligned and filled in above.
    let status = unsafe { kernel_elf64_materialize_backing(image, pages, backing, context, null()) };
    if status != 0 || !backing_correct() {
        return Err(Failure::Backing(failure(status)));
    }
    print!("ELF64 image pages allocated, verified, zeroed and populated; still supervisor-only\r\n");

    // SAFETY: as above; the stack frames were loaded with zeros.
    let status = unsafe { kernel_elf64_prepare_initial_stack(pages, backing, context) };
    let published = read!(kernel_elf64_initial_stack_rsp, u64)
            == BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_FRAME_OFFSET
        && read!(kernel_elf64_initial_stack_argv0, u64)
            == BOOTSTRAP_STACK_BASE + BOOTSTRAP_STACK_ARGV0_OFFSET;
    if status != 0 || !published {
        return Err(Failure::Stack(failure(status)));
    }
    print!("ELF64 initial user stack frame verified: argc=1 argv[0]=hello envp=empty auxv=AT_PAGESZ,AT_ENTRY,AT_NULL RSP aligned\r\n");

    let map = address!(kernel_elf64_process_map_context) as *const ProcessMapContext;
    // SAFETY: as above; the mapper builds a separate, inactive root.
    let status = unsafe { kernel_elf64_map_backing_smoke(pages, backing, map) };
    let kernel_root = read!(inactive_root_smoke_target_info, PagingInfo).root_physical;
    if status != 0 || !process_ready(&process_state(), kernel_root) {
        return Err(Failure::Map(failure(status)));
    }
    print!("ELF64 process root has verified supervisor direct-map and boot-continuity mappings plus user image and guarded stack; CPL3 smoke follows\r\n");
    print!("ELF64 user stack verified as 16 KiB RW+NX with a non-present lower guard page and 16-byte-aligned top\r\n");

    seal().map_err(Failure::Run)?;
    set_process_globals(&LAYOUT);
    // SAFETY: enters the sealed root and returns on the kernel root after exit.
    let status = unsafe { kernel_enter_user_smoke() };
    print!("user process exited with status (hex): ", u64::from(status));
    if status != EXIT_STATUS || read!(kernel_user_exit_count, u64) != 1
        || read!(kernel_user_write_count, u64) != 2 || process_state().flags != ROUNDTRIP_FLAGS
    {
        return Err(Failure::Run(status));
    }
    print!("ELF64 CPL3 entry and vector-0x80 exit returned to the kernel root; status 42 verified\r\n");
    print!("ELF64 user fixture wrote hello, read ext4 /hello.txt, and exited with status 42\r\n");
    Ok(())
}

/// Print where the mapper stopped.
fn report_map() {
    macro_rules! word {
        ($name:ident, $atomic:ty) => {{
            let word = address!($name) as *const $atomic;
            // SAFETY: the symbol names a resident atomic of this type.
            unsafe { &*word }.load(Relaxed).into()
        }};
    }
    print!("process map diagnostic stage: ", word!(kernel_elf64_process_map_diag_stage, AtomicU32));
    print!("process map diagnostic segment: ", word!(kernel_elf64_process_map_diag_segment, AtomicU32));
    print!("process map diagnostic page: ", word!(kernel_elf64_process_map_diag_page, AtomicU32));
    print!("process map paging error: ", word!(kernel_elf64_process_map_diag_error, AtomicU32));
    print!("process map virtual address: ", word!(kernel_elf64_process_map_diag_va, AtomicU64));
    print!("process map space last_error: ", word!(kernel_elf64_process_map_diag_space_error, AtomicU32));
    print!("process map reclaimed tables: ", word!(kernel_elf64_process_map_diag_reclaimed, AtomicU32));
    print!("process map leaked tables: ", word!(kernel_elf64_process_map_diag_leaked, AtomicU32));
    print!("process map table journal count: ", word!(kernel_elf64_process_map_diag_tables, AtomicU32));
    print!("process map physical address: ", word!(kernel_elf64_process_map_diag_pa, AtomicU64));
    print!("process supervisor address-space build substage (hex): ",
        u64::from(read!(address_space_build_stage, u32)));
    let build = read!(kernel_process_address_space_build_info, [u32; 2]);
    print!("process supervisor build flags (hex): ", u64::from(build[0]));
    print!("process supervisor build error (hex): ", u64::from(build[1]));
    let install = read!(kernel_process_direct_map_install_info, InstallInfo);
    print!("process direct-map preflight stage (hex): ", u64::from(install.current_range));
    print!("process direct-map install error (hex): ", u64::from(install.last_error));
}

fn report(failure: Failure) {
    match failure {
        Failure::Plan(status) => {
            print!("ELF64 load-plan validation failed; status (hex): ", u64::from(status));
        }
        Failure::Pages(status) => {
            print!("ELF64 page-plan preparation failed; status (hex): ", u64::from(status));
        }
        Failure::Backing(status) => {
            print!("ELF64 physical backing population failed; status (hex): ", u64::from(status));
        }
        Failure::Stack(status) => {
            print!("ELF64 initial user stack frame preparation failed; status (hex): ", u64::from(status));
            print!("initial stack plan validation stage (hex): ",
                u64::from(read!(kernel_elf64_initial_stack_diag_stage, u32)));
        }
        Failure::Map(status) => {
            print!("ELF64 private process-root mapping/teardown smoke failed; status (hex): ", u64::from(status));
            report_map();
        }
        Failure::Run(status) => {
            print!("ELF64 CPL3 entry/exit transition failed; status (hex): ", u64::from(status));
        }
    }
}

/// Run the built-in program and `/init`, or report the failure and halt.
///
/// # Safety
/// Only the boot processor runs, on the kernel root, after
/// `kernel_storage_start` and before any other process.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_first_programs_run() {
    use crate::cpu::bsp_timer::kernel::{start_user_turns, stop_user_turns};
    // SAFETY: forwarded caller contract.
    if !unsafe { start_user_turns() } {
        print!("no timer; programs are interrupted only in system calls\r\n");
    }
    if let Err(failure) = run_built_in() {
        report(failure);
        // SAFETY: stops this processor for good.
        unsafe { kernel_halt() };
    }
    // The low half is the loader's status, the high half the exit status.
    let result = kernel_elf64_run_init_packed();
    // SAFETY: the last program has ended, so this is the kernel root again.
    unsafe { stop_user_turns() };
    match result as u32 {
        0 => print!("init: /init exited with status (hex): ", result >> 32),
        INIT_ABSENT => print!("init: no /init in the ext4 snapshot; skipped\r\n"),
        status => print!("init: /init could not be started; status (hex): ", u64::from(status)),
    }
}
