//! Boot-processor driver that launches the other processors.

use super::*;
use crate::cache_policy::CachePolicyInfo;
use crate::cpu::ap_entry::ApCpuLocal;
use crate::cpu::ap_records::{Request, ResourceRecord};
use crate::cpu::apic::{ApicInfo, Sequence};
use crate::mm::direct_map_install::PageAllocatorInfo;
use crate::mm::records::{PagingInfo, PagingRootSetInfo};
use crate::mm::smp_lookup::Info;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::{asm, global_asm};
use core::ffi::CStr;
use core::hint::spin_loop;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{fence, AtomicU64, Ordering::SeqCst};

const MAX_VARIABLE_MTRRS: u32 = 32;
const FIRST_VARIABLE_MTRR: u32 = 0x200;
const APIC_STATUS_LOCK: u32 = 8;
const PREPARE_BUSY: u32 = 6;
const MAILBOX_EMPTY: u32 = 0;
const MAILBOX_READY: u32 = 1;
const CONTEXT_VALID: u32 = 1;
const WAIT_SPINS: u32 = 0x0400_0000;
/// The start-up page's address in the boot record.
const BOOT_TRAMPOLINE_BASE: usize = 160;
const MAILBOX_OFFSET: usize = 64;

/// The mailbox fields that this driver reads (include/ap_trampoline.inc).
#[allow(dead_code)]
#[repr(C)]
struct MailboxRecord {
    state: u32,
    error: u32,
    apic_id: u32,
    mode: u32,
    cr3_low: u32,
    virtual_address_bits: u32,
    flags: u32,
    reserved: u32,
    stack_top: u64,
    entry: u64,
}

/// `AP_TRAMPOLINE_VALIDATE_CONTEXT`.
#[allow(dead_code)]
#[repr(C, align(16))]
struct ValidateContext {
    boot_info: u64,
    memory_map_info: u64,
    target_paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    cache_policy_info: u64,
    expected_root_generation: u64,
    flags: u32,
    reserved: u32,
    allocator_info: u64,
    expected_allocator_generation: u64,
    stack_size: u64,
    cpu_local_size: u64,
    entry_code_base: u64,
    entry_code_size: u64,
    stack_physical_base: u64,
    cpu_local_physical_base: u64,
}

/// `AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT`.
#[allow(dead_code)]
#[repr(C)]
struct LocalCacheContext {
    request: u64,
    cpu_info: u64,
    paging_info: u64,
    cache_policy_info: u64,
    mtrr_ranges: u64,
    mtrr_capacity: u32,
    flags: u32,
    reserved: u64,
}

const _: () = {
    assert!(size_of::<ValidateContext>() == 128);
    assert!(size_of::<LocalCacheContext>() == 56);
    assert!(offset_of!(MailboxRecord, entry) == 40);
};

/// Room for the state that a new processor captures about itself.
#[allow(dead_code)]
#[repr(C, align(16))]
struct Captured {
    cpu: [u64; 8],
    paging: PagingInfo,
    policy: CachePolicyInfo,
    mtrr_ranges: [u64; 3 * MAX_VARIABLE_MTRRS as usize],
}

/// The start-up checks require this alignment of the sequence.
#[allow(dead_code)]
#[repr(C, align(16))]
struct Aligned(Sequence);

// SAFETY: these records hold only integers.
static mut SEQUENCE: Aligned = unsafe { zeroed() };
// SAFETY: as above.
static mut VALIDATE: ValidateContext = unsafe { zeroed() };
// SAFETY: as above.
static mut CAPTURED: Captured = unsafe { zeroed() };

extern "sysv64" {
    static apic_info_record: u8;
    static paging_smp_info_record: u8;
    static memory_map_info_record: u8;
    static cache_policy_info_record: u8;
    static page_allocator_info_record: u8;
    static paging_root_set_info_record: u8;
    static inactive_root_smoke_target_info: u8;
    static kernel_root_resolver_context: u8;
    static paging_global_mutation_lock: AtomicU64;
    static ap_startup_resource_slot_count: u32;
    static ap_startup_resource_records: u8;
    static ap_startup_resource_requests: u8;
    static mut ap_startup_resource_record: u8;
    static mut ap_startup_resource_request: u8;
    static mut ap_startup_local_cache_context: u8;
    static mut ap_startup_mtrr_raw: u8;
    static mut ap_startup_local_cache_stage: u32;
    static mut ap_startup_root_validate_stage: u32;
    static ap_startup_mailbox_state_first: u32;
    static ap_startup_mailbox_state_second: u32;
    static ap_startup_page_validate_stage: u32;
    static ap_startup_page_descriptor_index: u32;
    static ap_startup_page_descriptor_flags: u32;
    static ap_startup_page_descriptor_type: u32;
    static ap_startup_page_descriptor_base: u64;
    static ap_startup_page_descriptor_length: u64;
    static ap_startup_page_descriptor_attributes: u64;
    static ap_startup_page_walk_status: u32;
    static ap_startup_page_walk_physical: u64;
    static ap_startup_page_walk_size: u64;
    static ap_startup_page_walk_flags: u64;
    static ap_startup_code_range_stage: u32;
    static ap_startup_code_physical: u64;
    static ap_startup_kernel_reservation_count: u32;
    static ap_startup_kernel_reservation_base: u64;
    static ap_startup_kernel_reservation_length: u64;
    static ap_startup_kernel_reservation_match_count: u32;
    static ap_startup_owned_virtual_page: u64;
    static ap_startup_owned_actual_physical: u64;
    static ap_startup_owned_expected_physical: u64;
    static ap_startup_owned_owner: u32;
    static ap_startup_owned_owner_status: u32;
    fn kernel_ap_entry_rust();
    fn ap_entry();
    fn ap_entry_end();
    fn kernel_scheduler_ap_idle();
    fn direct_map_resolve_table();
    fn ap_trampoline_validate_page(request: u64) -> u32;
    fn ap_trampoline_validate_root(request: u64) -> u32;
    fn ap_trampoline_resources_bind(record: u64, request: u64, context: u64) -> u32;
    fn ap_trampoline_prepare(request: u64) -> u32;
    fn apic_prepare_startup_sequence(info: *const ApicInfo, target: u32, out: *mut Sequence) -> u32;
    fn apic_send_init_sequence(info: u64, sequence: u64) -> u32;
    fn apic_send_startup_sequence(info: u64, sequence: u64, request: u64) -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
}

// Where a new processor enters the kernel in long mode. The launch checks
// that exactly this code is mapped read-only and executable for it.
global_asm!(
    ".global ap_entry",
    ".type ap_entry,@function",
    "ap_entry:",
    "jmp {continue_entry}",
    ".size ap_entry, .-ap_entry",
    ".global ap_entry_end",
    "ap_entry_end:",
    continue_entry = sym kernel_ap_entry_rust,
);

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

/// Read one field that another processor may write.
macro_rules! field {
    ($record:expr, $field:ident) => {{
        let record = $record;
        // SAFETY: the caller passes a resident record of this layout.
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

fn print_value(text: &'static CStr, value: u64) {
    print(text);
    print_hex(value);
}

fn read32(address: u64) -> u64 {
    // SAFETY: the callers pass resident 32-bit diagnostics.
    unsafe { (address as *const u32).read_volatile() }.into()
}

fn read64(address: u64) -> u64 {
    // SAFETY: as above, for 64-bit diagnostics. They need not be aligned.
    unsafe { (address as *const u64).read_unaligned() }
}

fn halt() -> ! {
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

fn lock() -> bool {
    // SAFETY: interrupts are off throughout the launch.
    unsafe { paging_global_lock_try_acquire() != 0 }
}

/// Release the page-table lock and report whether it is really free.
fn unlock() -> bool {
    // SAFETY: only this processor can own the lock during the launch.
    unsafe { paging_global_lock_release() };
    let word = address!(paging_global_mutation_lock) as *const AtomicU64;
    // SAFETY: the symbol names the resident lock word.
    unsafe { &*word }.load(SeqCst) == 0
}

fn apic() -> *const ApicInfo {
    address!(apic_info_record) as *const ApicInfo
}

fn online_count() -> u32 {
    field!(address!(paging_smp_info_record) as *const Info, online_count)
}

/// The start-up page and the mailbox in it.
#[derive(Clone, Copy)]
struct StartPage {
    boot_info: u64,
    base: u64,
}

impl StartPage {
    fn mailbox(self) -> *mut MailboxRecord {
        (self.base as *mut u8).wrapping_add(MAILBOX_OFFSET).cast()
    }

    fn read(self) -> Mailbox {
        let record = self.mailbox();
        Mailbox {
            state: field!(record, state),
            error: field!(record, error),
            apic_id: field!(record, apic_id),
        }
    }
}

fn published(record: *const ApCpuLocal) -> Published {
    Published {
        state: field!(record, state),
        apic_id: field!(record, apic_id),
        launch_generation: field!(record, launch_generation),
        root_generation: field!(record, root_generation),
        stack_top: field!(record, stack_top),
        descriptor_state: field!(record, descriptor_state),
        cache_state: field!(record, cache_state),
        cache_error: field!(record, cache_error),
        scheduler_state: field!(record, scheduler_state),
        scheduler_flags: field!(record, scheduler_flags),
        scheduler_error: field!(record, scheduler_error),
        current_thread: field!(record, scheduler_current_thread),
        idle_entry: field!(record, scheduler_idle_entry),
        idle_stack_top: field!(record, scheduler_idle_stack_top),
        ticks: field!(record, scheduler_tick_count),
    }
}

fn init_failed(stage: u32, transport: u32, target: u32) -> ! {
    print(c"Project Assembly: BSP AP INIT transport failed\r\n");
    print_hex(stage.into());
    print_hex(transport.into());
    print_value(c"AP INIT target: ", target.into());
    halt()
}

/// Send INIT to one processor.
fn send_init(target: u32) {
    let sequence = address!(SEQUENCE);
    // SAFETY: both records are resident, and the output is this driver's own.
    let status = unsafe { apic_prepare_startup_sequence(apic(), target, sequence as *mut Sequence) };
    if status != 0 {
        init_failed(4, status, target);
    }
    if !lock() {
        init_failed(5, APIC_STATUS_LOCK, target);
    }
    // SAFETY: the lock is held and the sequence was just validated.
    let status = unsafe { apic_send_init_sequence(apic() as u64, sequence) };
    if !unlock() {
        init_failed(6, status, target);
    }
    if status != 0 {
        init_failed(7, status, target);
    }
    print_value(c"Project Assembly: BSP INIT delivered to APIC ID: ", target.into());
}

/// Fill in the request and the record that its checks use. `None` if the
/// processor has no stack or no per-processor record.
fn bind_request(page: StartPage, resource: &ResourceRecord, request: &mut Request) -> Option<*mut ApCpuLocal> {
    let target = address!(inactive_root_smoke_target_info) as *const PagingInfo;
    let roots = address!(paging_root_set_info_record) as *const PagingRootSetInfo;
    let allocator = address!(page_allocator_info_record) as *const PageAllocatorInfo;
    let root_generation = field!(roots, generation);
    let entry = address!(ap_entry);
    let context = address!(VALIDATE);
    let cpu = request.cpu_local as *mut ApCpuLocal;
    if request.stack_top == 0 || cpu.is_null() {
        return None;
    }
    // SAFETY: the mapped record is not in use before the processor starts.
    unsafe {
        addr_of_mut!((*cpu).stack_top).write_volatile(request.stack_top);
        addr_of_mut!((*cpu).descriptor_state).write_volatile(0);
        addr_of_mut!((*cpu).cache_state).write_volatile(0);
        addr_of_mut!((*cpu).cache_error).write_volatile(0);
    }
    *request = Request {
        image_virtual: page.base,
        image_physical: page.base,
        apic_info: apic() as u64,
        sequence: address!(SEQUENCE),
        root_physical: field!(target, root_physical),
        stack_top: request.stack_top,
        entry,
        cpu_local: request.cpu_local,
        launch_generation: resource.launch_generation,
        root_generation,
        validate_page: address!(ap_trampoline_validate_page),
        validate_root: address!(ap_trampoline_validate_root),
        cookie: context,
        virtual_address_bits: field!(target, virtual_address_bits),
        flags: 0,
        reserved: 0,
        reserved2: 0,
    };
    let checks = ValidateContext {
        boot_info: page.boot_info,
        memory_map_info: address!(memory_map_info_record),
        target_paging_info: target as u64,
        table_resolver: address!(direct_map_resolve_table),
        resolver_cookie: address!(kernel_root_resolver_context),
        cache_policy_info: address!(cache_policy_info_record),
        expected_root_generation: root_generation,
        flags: CONTEXT_VALID,
        reserved: 0,
        allocator_info: allocator as u64,
        expected_allocator_generation: field!(allocator, generation),
        stack_size: resource.stack_bytes,
        cpu_local_size: resource.cpu_local_bytes,
        entry_code_base: entry,
        entry_code_size: address!(ap_entry_end).wrapping_sub(entry),
        stack_physical_base: resource.stack_base,
        cpu_local_physical_base: resource.cpu_local_base,
    };
    // SAFETY: this driver owns the static record, and earlier processors no
    // longer read it.
    unsafe { (context as *mut ValidateContext).write_volatile(checks) };
    Some(cpu)
}

/// The results of preparing the start-up page, for the failure report.
#[derive(Default)]
struct Prepared {
    root: u32,
    bind: u32,
    status: u32,
    mailbox_before: u32,
}

fn prepare_failed(prepared: &Prepared) -> ! {
    print_value(
        c"Project Assembly: AP resource binding or trampoline preparation failed; bind/preparation status (hex): ",
        prepared.bind.into(),
    );
    print_hex(prepared.status.into());
    print_hex(prepared.root.into());
    print_hex(read32(address!(ap_startup_root_validate_stage)));
    print_hex(read32(address!(ap_startup_page_validate_stage)));
    print_hex(read32(address!(ap_startup_page_descriptor_index)));
    print_hex(read32(address!(ap_startup_page_descriptor_flags)));
    print_hex(read32(address!(ap_startup_page_descriptor_type)));
    print_hex(read64(address!(ap_startup_page_descriptor_base)));
    print_hex(read64(address!(ap_startup_page_descriptor_length)));
    print_hex(read64(address!(ap_startup_page_descriptor_attributes)));
    print_hex(read32(address!(ap_startup_page_walk_status)));
    print_hex(read64(address!(ap_startup_page_walk_physical)));
    print_hex(read64(address!(ap_startup_page_walk_size)));
    print_hex(read64(address!(ap_startup_page_walk_flags)));
    print_hex(read32(address!(ap_startup_code_range_stage)));
    print_hex(read64(address!(ap_startup_code_physical)));
    print_hex(read32(address!(ap_startup_kernel_reservation_count)));
    print_hex(read64(address!(ap_startup_kernel_reservation_base)));
    print_hex(read64(address!(ap_startup_kernel_reservation_length)));
    print_hex(read32(address!(ap_startup_kernel_reservation_match_count)));
    print_hex(read64(address!(ap_startup_owned_virtual_page)));
    print_hex(read64(address!(ap_startup_owned_actual_physical)));
    print_hex(read64(address!(ap_startup_owned_expected_physical)));
    print_hex(read32(address!(ap_startup_owned_owner)));
    print_hex(read32(address!(ap_startup_owned_owner_status)));
    print_value(
        c"Project Assembly: AP trampoline mailbox state before/after prepare (hex): ",
        prepared.mailbox_before.into(),
    );
    print_hex(read32(address!(ap_startup_mailbox_state_first)));
    print_hex(read32(address!(ap_startup_mailbox_state_second)));
    halt()
}

fn clear(address: u64) {
    // SAFETY: the callers pass resident 32-bit diagnostics.
    unsafe { (address as *mut u32).write_volatile(0) };
}

/// Check the page tables and resources, and publish the mailbox.
fn prepare(page: StartPage, target: u32) {
    let request = address!(ap_startup_resource_request);
    let resource = address!(ap_startup_resource_record);
    let mut done = Prepared::default();
    if !lock() {
        done.status = PREPARE_BUSY;
        prepare_failed(&done);
    }
    clear(address!(ap_startup_root_validate_stage));
    clear(address!(ap_startup_code_range_stage));
    clear(address!(ap_startup_page_validate_stage));
    // SAFETY: the lock is held, and the request and its context are complete.
    done.root = unsafe { ap_trampoline_validate_root(request) };
    if done.root == 1 {
        // SAFETY: as above.
        done.bind = unsafe { ap_trampoline_resources_bind(resource, request, address!(VALIDATE)) };
    }
    if done.root != 1 || done.bind != 1 {
        unlock();
        done.status = PREPARE_BUSY;
        prepare_failed(&done);
    }
    done.mailbox_before = page.read().state;
    // SAFETY: as above.
    done.status = unsafe { ap_trampoline_prepare(request) };
    if !unlock() {
        done.status = PREPARE_BUSY;
        prepare_failed(&done);
    }
    let mailbox = page.read();
    if done.status != 0
        || mailbox.state != MAILBOX_READY
        || mailbox.apic_id != target
        || field!(page.mailbox(), entry) != address!(ap_entry)
    {
        prepare_failed(&done);
    }
    print_value(c"Project Assembly: AP trampoline mailbox READY for APIC ID: ", target.into());
}

fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: the validated cache policy reported this variable range.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(low) | (u64::from(high) << 32)
}

/// Give the new processor this one's variable MTRRs. INIT cleared its own,
/// and it must install the same values before it turns its caches on.
fn share_cache_state() -> bool {
    clear(address!(ap_startup_local_cache_stage));
    let policy = address!(cache_policy_info_record) as *const CachePolicyInfo;
    let count = field!(policy, variable_count);
    if count > MAX_VARIABLE_MTRRS {
        return false;
    }
    let raw = address!(ap_startup_mtrr_raw) as *mut u64;
    for index in 0..count.wrapping_mul(2) {
        let value = read_msr(FIRST_VARIABLE_MTRR.wrapping_add(index));
        // SAFETY: the table has a base and a mask for each of 32 ranges.
        unsafe { raw.wrapping_add(index as usize).write_volatile(value) };
    }
    fence(SeqCst);
    let captured = address!(CAPTURED);
    let context = LocalCacheContext {
        request: address!(ap_startup_resource_request),
        cpu_info: captured + offset_of!(Captured, cpu) as u64,
        paging_info: captured + offset_of!(Captured, paging) as u64,
        cache_policy_info: captured + offset_of!(Captured, policy) as u64,
        mtrr_ranges: captured + offset_of!(Captured, mtrr_ranges) as u64,
        mtrr_capacity: MAX_VARIABLE_MTRRS,
        flags: CONTEXT_VALID,
        reserved: 0,
    };
    let shared = address!(ap_startup_local_cache_context) as *mut LocalCacheContext;
    // SAFETY: the 56-byte record is resident, and no processor reads it now.
    unsafe { shared.write_volatile(context) };
    fence(SeqCst);
    true
}

fn send_startup_failed(status: u32) -> ! {
    print_value(c"Project Assembly: AP SIPI transport failed; status (hex): ", status.into());
    halt()
}

fn arrival_failed(stage: u32, page: StartPage, cpu: *const ApCpuLocal) -> ! {
    if !unlock() {
        send_startup_failed(APIC_STATUS_LOCK);
    }
    print_value(
        c"Project Assembly: AP failed to publish a valid ARRIVED record; stage and state diagnostics (hex): ",
        stage.into(),
    );
    // Every arrival failure follows a successful SIPI or comes before it.
    print_hex(0);
    let mailbox = page.read();
    print_hex(mailbox.state.into());
    print_hex(mailbox.error.into());
    let seen = published(cpu);
    print_hex(seen.state.into());
    print_hex(seen.cache_state.into());
    print_hex(seen.cache_error.into());
    print_hex(seen.descriptor_state.into());
    print_hex(seen.scheduler_state.into());
    print_hex(seen.scheduler_flags.into());
    print_hex(seen.scheduler_error.into());
    print_hex(seen.stack_top);
    print_hex(seen.current_thread);
    print_hex(seen.idle_entry);
    print_hex(field!(cpu, scheduler_thread_a_frame));
    print_hex(field!(cpu, scheduler_thread_b_frame));
    let captured = address!(CAPTURED) as *const Captured;
    let policy = field!(captured, policy);
    print_hex(policy.last_error.into());
    print_hex(policy.flags.into());
    print_hex(policy.mtrr_def_type);
    print_hex(policy.mtrr_cap);
    print_hex(policy.pat_msr);
    print_hex(seen.apic_id.into());
    print_hex(seen.launch_generation);
    print_hex(seen.root_generation);
    halt()
}

/// Poll until `ready` reports success, a failure stage, or `timeout`.
fn wait(timeout: u32, ready: impl Fn() -> Result<bool, u32>) -> Result<(), u32> {
    for _ in 0..WAIT_SPINS {
        fence(SeqCst);
        if ready()? {
            return Ok(());
        }
        spin_loop();
    }
    Err(timeout)
}

/// Wait for the processor to arrive and idle, and check all it published.
fn await_arrival(page: StartPage, cpu: *const ApCpuLocal, launch: &Launch) -> Result<(), u32> {
    wait(STAGE_ARRIVAL_TIMEOUT, || published(cpu).arrived(page.read().state))?;
    wait(STAGE_IDLE_TIMEOUT, || published(cpu).idles())?;
    fence(SeqCst);
    let seen = published(cpu);
    if !seen.matches(launch) {
        return Err(STAGE_BAD_RECORD);
    }
    // SAFETY: the frame is on the mapped, aligned stack that the check above
    // tied to this launch. The idle thread runs higher on that stack.
    let frame = unsafe { (seen.idle_frame() as *const IrqFrame).read_volatile() };
    if !launch.frame_matches(&frame, seen.stack_top)
        || !launch.mailbox_matches(&page.read())
        || online_count() != 1
    {
        return Err(STAGE_BAD_RECORD);
    }
    Ok(())
}

/// Send SIPI and wait for the processor. The lock stays held until then: the
/// new processor checks that this one owns it while it validates its state.
fn start(page: StartPage, cpu: *const ApCpuLocal, launch: &Launch) {
    if !lock() {
        send_startup_failed(APIC_STATUS_LOCK);
    }
    if !share_cache_state() {
        arrival_failed(STAGE_CACHE_SNAPSHOT, page, cpu);
    }
    // SAFETY: the lock is held, and the sender checks the request again.
    let status = unsafe {
        apic_send_startup_sequence(apic() as u64, address!(SEQUENCE), address!(ap_startup_resource_request))
    };
    if status != 0 {
        let freed = unlock();
        send_startup_failed(if freed { status } else { APIC_STATUS_LOCK });
    }
    if let Err(stage) = await_arrival(page, cpu, launch) {
        arrival_failed(stage, page, cpu);
    }
    // SAFETY: the processor has left the start-up page. Clear the mailbox for
    // the next one while the lock is held.
    unsafe { addr_of_mut!((*page.mailbox()).state).write_volatile(MAILBOX_EMPTY) };
    fence(SeqCst);
    if !unlock() {
        send_startup_failed(APIC_STATUS_LOCK);
    }
    let id = launch.apic_id.into();
    print_value(c"Project Assembly: AP passed local cache qualification and published ARRIVED for APIC ID: ", id);
    print_value(c"Project Assembly: AP-local scheduler context initialized offline for APIC ID: ", id);
    print_value(c"Project Assembly: AP entered its local idle thread for APIC ID: ", id);
}

/// Launch the processor in one slot. The working copies of its records stay
/// at fixed addresses, because the new processor reads them too.
fn launch(page: StartPage, slot: usize) {
    let resources = address!(ap_startup_resource_records) as *mut ResourceRecord;
    let requests = address!(ap_startup_resource_requests) as *mut Request;
    let resource_slot = resources.wrapping_add(slot);
    let request_slot = requests.wrapping_add(slot);
    let current_resource = address!(ap_startup_resource_record) as *mut ResourceRecord;
    let current_request = address!(ap_startup_resource_request) as *mut Request;
    // SAFETY: start-up filled this slot, and the caller checked its index.
    let (resource, mut request) = unsafe { (resource_slot.read(), request_slot.read()) };
    // SAFETY: no processor uses the working copies between launches.
    unsafe {
        current_resource.write_volatile(resource);
        current_request.write_volatile(request);
    }
    let target = resource.apic_id;
    send_init(target);
    let Some(cpu) = bind_request(page, &resource, &mut request) else {
        prepare_failed(&Prepared::default());
    };
    // SAFETY: as above.
    unsafe { current_request.write_volatile(request) };
    prepare(page, target);
    let expected = Launch {
        apic_id: target,
        cpu_local: request.cpu_local,
        launch_generation: request.launch_generation,
        root_generation: request.root_generation,
        idle_entry: address!(kernel_scheduler_ap_idle),
    };
    start(page, cpu, &expected);
    // SAFETY: the slot and the working copies are distinct records. Binding
    // may have updated the working copies.
    unsafe {
        resource_slot.write(current_resource.read_volatile());
        request_slot.write(current_request.read_volatile());
    }
}

/// Launch every processor that has start-up resources, or report the failure
/// and halt.
///
/// # Safety
/// Only the boot processor calls this, once per boot, with interrupts off, on
/// the kernel root, and with the validated boot record.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_processors_launch(boot_info: u64) {
    if field!(apic(), madt) == 0 {
        init_failed(1, 0, 0);
    }
    if field!(apic(), candidates) == 0 {
        print(c"Project Assembly: no enabled AP candidate; INIT transport skipped\r\n");
        print(c"Project Assembly: no enabled AP candidate; AP trampoline preparation skipped\r\n");
        print(c"Project Assembly: no enabled AP candidate; AP entry launch skipped\r\n");
        print(c"Project Assembly: no enabled AP candidate; AP scheduler initialization skipped\r\n");
        print(c"Project Assembly: no enabled AP candidate; AP idle thread startup skipped\r\n");
    } else {
        let base = (boot_info as *const u8).wrapping_add(BOOT_TRAMPOLINE_BASE) as *const u64;
        // SAFETY: the caller passes the validated, resident boot record.
        let page = StartPage { boot_info, base: unsafe { base.read() } };
        let count = address!(ap_startup_resource_slot_count) as *const u32;
        // SAFETY: the symbol names a resident word. Start-up fills at most 64
        // slots, the size of both tables.
        let count = unsafe { count.read_volatile() };
        for slot in 0..count {
            launch(page, slot as usize);
        }
    }
    if online_count() != 1 {
        init_failed(8, 0, 0);
    }
    print(c"Project Assembly: AP INIT startup gate complete\r\n");
}
