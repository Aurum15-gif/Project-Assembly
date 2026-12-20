//! The BSP two-thread demonstration scheduler and the per-AP scheduler
//! (ported from `kernel/scheduler.asm`).
//!
//! BSP: vector 32 alternates two kernel threads, A and B, by saving the
//! interrupted normalized `IRQ_FRAME` and publishing the other thread's saved
//! frame in `kernel_scheduler_switch_frame`; each thread prints its letter.
//!
//! AP: `kernel_scheduler_ap_init` builds an idle frame and two worker frames
//! on the AP's private stack pages, the idle thread admits the CPU online, and
//! vector 33 counts ticks and alternates the two workers once the BSP opens
//! dispatch. The AP timer finds its CPU-local record through the interrupted
//! context's R12, so every AP loop that runs with interrupts enabled is a
//! naked function that keeps R12 pinned to the record.

use core::sync::atomic::{fence, Ordering};

/// `IRQ_FRAME` (176 bytes): pushed GPRs, vector, error code, then the
/// hardware interrupt frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = assert!(core::mem::size_of::<IrqFrame>() == 176);

pub const KERNEL_CS: u64 = 0x08;
pub const KERNEL_DS: u64 = 0x10;
/// RFLAGS with only the reserved bit set: interrupts disabled.
const RFLAGS_IF_CLEAR: u64 = 0x2;

/// Byte offsets of the scheduler fields in `AP_TRAMPOLINE_CPU_LOCAL`.
pub mod local {
    pub const APIC_ID: u64 = 4;
    pub const ROOT_GENERATION: u64 = 16;
    pub const STACK_TOP: u64 = 24;
    pub const DESCRIPTOR_STATE: u64 = 32;
    pub const CACHE_STATE: u64 = 220;
    pub const SCHEDULER_STATE: u64 = 228;
    pub const SCHEDULER_FLAGS: u64 = 232;
    pub const SCHEDULER_ERROR: u64 = 236;
    pub const CURRENT_THREAD: u64 = 240;
    pub const IDLE_ENTRY: u64 = 248;
    pub const IDLE_STACK_TOP: u64 = 256;
    pub const TICK_COUNT: u64 = 264;
    pub const THREAD_A_FRAME: u64 = 272;
    pub const THREAD_B_FRAME: u64 = 280;
    pub const CURRENT_INDEX: u64 = 288;
    pub const DISPATCH_STARTED: u64 = 292;
    pub const THREAD_A_RUNS: u64 = 296;
    pub const THREAD_B_RUNS: u64 = 304;
    pub const SWITCH_COUNT: u64 = 312;
    pub const DISPATCH_ENABLED: u64 = 320;
    pub const SIZE: u64 = 336;
}

pub const DESCRIPTOR_READY: u32 = 1;
pub const CACHE_READY: u32 = 2;
pub const STATE_EMPTY: u32 = 0;
pub const STATE_BUSY: u32 = 1;
pub const STATE_READY: u32 = 2;
pub const STATE_FAILED: u32 = 3;
pub const STATE_RUNNING: u32 = 4;
pub const FLAG_OFFLINE: u32 = 1 << 0;
pub const FLAG_ADMIT_REQUEST: u32 = 1 << 1;
pub const FLAG_ONLINE: u32 = 1 << 2;
pub const FLAG_INTERRUPTS_ENABLED: u32 = 1 << 3;
pub const STACK_SLICE: u64 = 0x1000;
pub const THREAD_A_STACK_OFFSET: u64 = 0x4000;
pub const THREAD_B_STACK_OFFSET: u64 = 0x5000;
pub const SCHEDULER_STACK_BYTES: u64 = 0x6000;

/// `kernel_scheduler_ap_init` results.
/// BSP readiness diagnostics emitted after the A-B-A-B scheduler proof.
pub const BSP_SCHEDULER_READY_MESSAGE: &[u8] =
    b"Project Assembly: two kernel threads alternated output A-B-A-B\r\n\0";
pub const BSP_KERNEL_IDLE_MESSAGE: &[u8] =
    b"Project Assembly: kernel reached idle loop\r\n\0";

pub const AP_OK: u32 = 0;
pub const AP_INVALID: u32 = 1;
pub const AP_IF_ENABLED: u32 = 2;
pub const AP_CACHE_NOT_READY: u32 = 3;
pub const AP_DESCRIPTORS_NOT_READY: u32 = 4;
pub const AP_BAD_STATE: u32 = 5;
pub const AP_BAD_STACK: u32 = 6;
/// `scheduler_error` codes set by the AP timer.
pub const TICK_BAD_CPU: u32 = 8;
pub const TICK_NO_LOCAL: u32 = 9;
pub const TICK_BAD_STATE: u32 = 10;

/// A CPU-local record shared with the BSP: every access is volatile.
#[derive(Clone, Copy)]
pub struct Local(pub u64);

impl Local {
    fn get32(self, offset: u64) -> u32 {
        // SAFETY: a live, 16-byte-aligned CPU-local record; in-bounds field.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u32) }
    }
    fn set32(self, offset: u64, value: u32) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u32, value) }
    }
    fn get64(self, offset: u64) -> u64 {
        // SAFETY: as above; 64-bit fields are 8-byte aligned.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u64) }
    }
    fn set64(self, offset: u64, value: u64) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u64, value) }
    }
    fn bump(self, offset: u64) {
        self.set64(offset, self.get64(offset).wrapping_add(1));
    }
    /// Record `error` and publish FAILED after it.
    fn fail(self, error: u32) {
        self.set32(local::SCHEDULER_ERROR, error);
        fence(Ordering::SeqCst);
        self.set32(local::SCHEDULER_STATE, STATE_FAILED);
    }
}

/// Write a zeroed kernel IRET frame at `frame` that enters `rip` with RDI =
/// `rdi`, RSP = `rsp` and interrupts disabled.
///
/// # Safety
/// `frame` is writable for 176 bytes.
unsafe fn write_entry_frame(frame: u64, rip: u64, rdi: u64, rsp: u64) {
    let entry = IrqFrame { rdi, rip, cs: KERNEL_CS, rflags: RFLAGS_IF_CLEAR, rsp, ss: KERNEL_DS, ..IrqFrame::default() };
    // SAFETY: caller contract.
    unsafe { core::ptr::write_volatile(frame as *mut IrqFrame, entry) };
}

/// Entry points published in the AP frames.
#[derive(Clone, Copy)]
pub struct ApEntries {
    pub idle: u64,
    pub thread_a: u64,
    pub thread_b: u64,
}

/// Prepare the AP's scheduler state; returns an `AP_*` code. A failure after
/// the record is known valid is also published as `scheduler_error` and
/// state FAILED.
///
/// # Safety
/// `record` is null or a live CPU-local record whose stack top names the
/// AP's mapped `SCHEDULER_STACK_BYTES` of stack pages.
pub unsafe fn ap_init(record: u64, interrupts_enabled: bool, entries: ApEntries) -> u32 {
    if record == 0 || record & 15 != 0 {
        return AP_INVALID;
    }
    let l = Local(record);
    let check = if interrupts_enabled {
        Err(AP_IF_ENABLED)
    } else if l.get32(local::CACHE_STATE) != CACHE_READY {
        Err(AP_CACHE_NOT_READY)
    } else if l.get32(local::DESCRIPTOR_STATE) != DESCRIPTOR_READY {
        Err(AP_DESCRIPTORS_NOT_READY)
    } else if l.get32(local::SCHEDULER_STATE) != STATE_EMPTY {
        Err(AP_BAD_STATE)
    } else {
        let top = l.get64(local::STACK_TOP);
        if top < SCHEDULER_STACK_BYTES || top & 15 != 0 { Err(AP_BAD_STACK) } else { Ok(top) }
    };
    let top = match check {
        Ok(top) => top,
        Err(error) => {
            l.fail(error);
            return error;
        }
    };
    l.set32(local::SCHEDULER_STATE, STATE_BUSY);
    l.set32(local::SCHEDULER_FLAGS, FLAG_OFFLINE);
    // The idle frame sits at the bottom of the ordinary RSP0 slice, clear of
    // the AP startup call frames that are still live near the stack top.
    let idle_frame = top - STACK_SLICE;
    // SAFETY: the AP's mapped stack pages (caller contract).
    unsafe { write_entry_frame(idle_frame, entries.idle, record, top - 8) };
    l.set64(local::CURRENT_THREAD, idle_frame);
    l.set64(local::IDLE_ENTRY, entries.idle);
    l.set64(local::IDLE_STACK_TOP, top);
    for offset in [local::TICK_COUNT, local::THREAD_A_RUNS, local::THREAD_B_RUNS, local::SWITCH_COUNT] {
        l.set64(offset, 0);
    }
    l.set32(local::CURRENT_INDEX, u32::MAX);
    l.set32(local::DISPATCH_STARTED, 0);
    l.set32(local::DISPATCH_ENABLED, 0);
    l.set64(local::THREAD_A_FRAME, 0);
    l.set64(local::THREAD_B_FRAME, 0);
    // The two worker stacks occupy the two pages below the RSP0/IST pages.
    for (offset, entry, slot) in [
        (THREAD_A_STACK_OFFSET, entries.thread_a, local::THREAD_A_FRAME),
        (THREAD_B_STACK_OFFSET, entries.thread_b, local::THREAD_B_FRAME),
    ] {
        let frame = top - offset - STACK_SLICE;
        // SAFETY: as above.
        unsafe { write_entry_frame(frame, entry, record, top - offset - 8) };
        l.set64(slot, frame);
    }
    l.set32(local::SCHEDULER_ERROR, 0);
    fence(Ordering::SeqCst);
    l.set32(local::SCHEDULER_STATE, STATE_READY);
    AP_OK
}

/// Services the AP idle thread's admission uses.
pub trait AdmitPlatform {
    fn enable_local_apic(&mut self) -> u32;
    fn cr3(&self) -> u64;
    fn cpu_online(&mut self, apic_id: u32, root: u64, generation: u64) -> u32;
    fn start_local_timer(&mut self) -> u32;
    fn pause(&mut self);
}

/// The AP idle thread's work before it first enables interrupts: enable the
/// local APIC, publish RUNNING, wait for the BSP's admission request, join
/// the SMP inventory, start the vector-33 timer and clear the dispatch slot.
/// Returns zero, or the failing status after publishing FAILED.
pub fn ap_admit(p: &mut impl AdmitPlatform, l: Local) -> u32 {
    if l.get32(local::SCHEDULER_STATE) != STATE_READY {
        return u32::MAX;
    }
    let status = p.enable_local_apic();
    if status != 0 {
        l.fail(status);
        return status;
    }
    l.set32(local::SCHEDULER_STATE, STATE_RUNNING);
    fence(Ordering::SeqCst);
    while l.get32(local::SCHEDULER_FLAGS) != FLAG_OFFLINE | FLAG_ADMIT_REQUEST {
        p.pause();
    }
    // The BSP installed the TLB-IPI sender before requesting admission. This
    // CPU publishes its own active root with IF clear and enables interrupts
    // only once the inventory marks it ONLINE.
    let status = p.cpu_online(l.get32(local::APIC_ID), p.cr3() & !0xFFF, l.get64(local::ROOT_GENERATION));
    if status != 0 {
        l.fail(status);
        return status;
    }
    l.set32(local::SCHEDULER_FLAGS, FLAG_ONLINE);
    fence(Ordering::SeqCst);
    let status = p.start_local_timer();
    if status != 0 {
        l.fail(status);
        return status;
    }
    // From here the field is the per-CPU pending dispatch-frame publication.
    l.set64(local::CURRENT_THREAD, 0);
    fence(Ordering::SeqCst);
    0
}

/// Vector-33 work for one AP tick: validate the CPU, count the tick, and once
/// the BSP enables dispatch alternate workers A and B by saving the
/// interrupted `frame` and publishing the other worker's frame.
///
/// `fallback` is the startup request's CPU-local record, used only to report
/// a tick whose interrupted context carried no record.
pub fn ap_tick(frame: u64, interrupted_r12: u64, apic_id: u32, fallback: u64) {
    if interrupted_r12 == 0 {
        if fallback != 0 {
            Local(fallback).set32(local::SCHEDULER_ERROR, TICK_NO_LOCAL);
            fence(Ordering::SeqCst);
        }
        return;
    }
    let l = Local(interrupted_r12);
    let error = |code| {
        l.set32(local::SCHEDULER_ERROR, code);
        fence(Ordering::SeqCst);
    };
    if apic_id != l.get32(local::APIC_ID) {
        return error(TICK_BAD_CPU);
    }
    l.bump(local::TICK_COUNT);
    // Ticks may arrive while the BSP completes the remote TLB barrier; worker
    // dispatch stays parked until the BSP opens this gate.
    if l.get32(local::DISPATCH_ENABLED) == 0 {
        return;
    }
    let next = if l.get32(local::DISPATCH_STARTED) == 0 {
        l.set32(local::DISPATCH_STARTED, 1);
        l.set32(local::CURRENT_INDEX, 0);
        l.get64(local::THREAD_A_FRAME)
    } else {
        match l.get32(local::CURRENT_INDEX) {
            0 => {
                l.set64(local::THREAD_A_FRAME, frame);
                l.set32(local::CURRENT_INDEX, 1);
                l.get64(local::THREAD_B_FRAME)
            }
            1 => {
                l.set64(local::THREAD_B_FRAME, frame);
                l.set32(local::CURRENT_INDEX, 0);
                l.get64(local::THREAD_A_FRAME)
            }
            _ => return error(TICK_BAD_STATE),
        }
    };
    if next == 0 {
        return error(TICK_BAD_STATE);
    }
    l.set64(local::CURRENT_THREAD, next);
    l.bump(local::SWITCH_COUNT);
}

/// BSP scheduler state, mirrored by the NASM-visible globals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BspScheduler {
    pub started: bool,
    pub current: u8,
    pub last_output: u8,
    pub alternations: u8,
    pub ready: bool,
    pub frames: [u64; 2],
}

impl BspScheduler {
    pub const fn new() -> Self {
        BspScheduler { started: false, current: 0xFF, last_output: 0xFF, alternations: 0, ready: false, frames: [0; 2] }
    }

    /// One vector-32 tick with interrupted `frame`; returns the frame to
    /// switch to. The first tick starts A; later ticks save the outgoing
    /// frame and select the other thread's.
    pub fn tick(&mut self, frame: u64) -> u64 {
        if !self.started {
            self.started = true;
            self.current = 0;
            return self.frames[0];
        }
        let current = usize::from(self.current & 1);
        if let Some(slot) = self.frames.get_mut(current) {
            *slot = frame;
        }
        let next = current ^ 1;
        self.current = next as u8;
        self.frames.get(next).copied().unwrap_or(0)
    }

    /// Note that thread `id` (0 = A, 1 = B) printed; returns the length of
    /// the current run of alternating lines. A repeated line (one thread
    /// woken twice by a non-timer interrupt) restarts the run, so 4 means the
    /// last five lines strictly alternated.
    pub fn note_output(&mut self, id: u32) -> u32 {
        if id <= 1 {
            if u32::from(self.last_output) == id {
                self.alternations = 0;
            } else {
                self.last_output = id as u8;
                self.alternations = self.alternations.wrapping_add(1);
            }
        }
        u32::from(self.alternations)
    }

    /// Whether this output completes the first full A-B-A-B-A run, which is
    /// reported exactly once.
    pub fn note_and_check_ready(&mut self, id: u32) -> bool {
        if self.note_output(id) >= 4 && !self.ready {
            self.ready = true;
            return true;
        }
        false
    }
}

impl Default for BspScheduler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(test))]
mod kernel {
    use core::arch::naked_asm;
    use core::cell::UnsafeCell;

    use super::{ap_admit, ap_tick, local, write_entry_frame, AdmitPlatform, ApEntries, BspScheduler, IrqFrame, Local};
    use crate::nasm::nasm_call;
    use crate::serial::hardware::arch_serial_write;

    extern "sysv64" {
        static paging_smp_info_record: u8;
        static apic_info_record: u8;
        static ap_startup_resource_request: u8;
        fn apic_enable_local() -> u32;
        fn apic_start_local_timer() -> u32;
        fn apic_tlb_ipi_eoi(info: u64);
        fn paging_smp_cpu_online(info: u64, id: u32, root: u64, epoch: u64) -> u32;
        fn paging_smp_current_apic_id() -> u32;
    }

    fn report_ready() {
        // SAFETY: both messages are static NUL-terminated byte strings.
        unsafe {
            arch_serial_write(super::BSP_SCHEDULER_READY_MESSAGE.as_ptr());
            arch_serial_write(super::BSP_KERNEL_IDLE_MESSAGE.as_ptr());
        }
    }

    /// Published frame for the vector-32 return path in `cpu::interrupt_entry`.
    #[no_mangle]
    static mut kernel_scheduler_switch_frame: u64 = 0;
    /// Nonzero once `kernel_scheduler_init` has built both BSP frames.
    #[no_mangle]
    static mut kernel_scheduler_enabled: u8 = 0;

    macro_rules! address_of {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    const STACK_BYTES: usize = 16384;

    #[repr(C, align(4096))]
    struct Stack(UnsafeCell<[u8; STACK_BYTES]>);

    // SAFETY: each stack is owned by exactly one BSP thread.
    unsafe impl Sync for Stack {}

    static THREAD_A_STACK: Stack = Stack(UnsafeCell::new([0; STACK_BYTES]));
    static THREAD_B_STACK: Stack = Stack(UnsafeCell::new([0; STACK_BYTES]));

    struct Shared(UnsafeCell<BspScheduler>);

    // SAFETY: the BSP scheduler is touched only on the BSP, by its timer
    // interrupt and by the two threads with interrupts disabled.
    unsafe impl Sync for Shared {}

    static STATE: Shared = Shared(UnsafeCell::new(BspScheduler::new()));

    fn state() -> *mut BspScheduler {
        STATE.0.get()
    }

    fn stack_top(stack: &'static Stack) -> u64 {
        stack.0.get() as u64 + STACK_BYTES as u64
    }

    fn publish_switch(frame: u64) {
        let slot = address_of!(kernel_scheduler_switch_frame) as *mut u64;
        // SAFETY: BSP-only word read by the vector-32 return path.
        unsafe { core::ptr::write_volatile(slot, frame) };
    }

    fn interrupts_enabled() -> bool {
        let flags: u64;
        // SAFETY: reads RFLAGS only.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
        flags & (1 << 9) != 0
    }

    unsafe extern "sysv64" fn init_body() -> u32 {
        let frame_a = stack_top(&THREAD_A_STACK) - core::mem::size_of::<IrqFrame>() as u64;
        let frame_b = stack_top(&THREAD_B_STACK) - core::mem::size_of::<IrqFrame>() as u64;
        let (entry_a, entry_b) = (address_of!(kernel_scheduler_thread_a), address_of!(kernel_scheduler_thread_b));
        let enabled = address_of!(kernel_scheduler_enabled) as *mut u8;
        publish_switch(0);
        // SAFETY: BSP init with the scheduler disabled; the frames sit at the
        // top of the two private thread stacks. IRETQ restores RSP and SS, and
        // both threads start with IF clear.
        unsafe {
            *state() = BspScheduler { frames: [frame_a, frame_b], ..BspScheduler::new() };
            write_entry_frame(frame_a, entry_a, 0, stack_top(&THREAD_A_STACK) - 8);
            write_entry_frame(frame_b, entry_b, 0, stack_top(&THREAD_B_STACK) - 8);
            core::ptr::write_volatile(enabled, 1);
        }
        0
    }

    unsafe extern "sysv64" fn tick_body(frame: u64) {
        // SAFETY: vector 32 on the BSP with interrupts disabled.
        let next = unsafe { (*state()).tick(frame) };
        publish_switch(next);
    }

    /// One BSP thread's loop: print its letter, report the first full
    /// alternation run once, then wait for the next tick.
    fn thread_loop(id: u32, line: &'static [u8]) -> ! {
        loop {
            // SAFETY: masks interrupts around the shared scheduler state.
            unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
            // SAFETY: NUL-terminated static text; IF is clear.
            let ready = unsafe {
                arch_serial_write(line.as_ptr());
                (*state()).note_and_check_ready(id)
            };
            if ready {
                report_ready();
            }
            // SAFETY: wait for the next interrupt; the timer may switch away.
            unsafe { core::arch::asm!("sti", "hlt", options(nomem, nostack)) };
        }
    }

    extern "sysv64" fn kernel_scheduler_thread_a() -> ! {
        thread_loop(0, b"A\r\n\0")
    }

    extern "sysv64" fn kernel_scheduler_thread_b() -> ! {
        thread_loop(1, b"B\r\n\0")
    }

    struct Kernel;

    impl AdmitPlatform for Kernel {
        fn enable_local_apic(&mut self) -> u32 {
            // SAFETY: the executing AP's local APIC, IF clear.
            unsafe { nasm_call!(apic_enable_local) as u32 }
        }
        fn cr3(&self) -> u64 {
            let cr3: u64;
            // SAFETY: CPL0 read of CR3.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
            cr3
        }
        fn cpu_online(&mut self, apic_id: u32, root: u64, generation: u64) -> u32 {
            let info = address_of!(paging_smp_info_record);
            // SAFETY: the resident SMP inventory; IF clear.
            unsafe { paging_smp_cpu_online(info, apic_id, root, generation) }
        }
        fn start_local_timer(&mut self) -> u32 {
            // SAFETY: the executing AP's local APIC, enabled above.
            unsafe { nasm_call!(apic_start_local_timer) as u32 }
        }
        fn pause(&mut self) {
            core::hint::spin_loop();
        }
    }

    extern "sysv64" fn admit_body(record: u64) -> u32 {
        ap_admit(&mut Kernel, Local(record))
    }

    unsafe extern "sysv64" fn ap_init_body(record: u64) -> u32 {
        let entries = ApEntries {
            idle: address_of!(kernel_scheduler_ap_idle),
            thread_a: address_of!(kernel_scheduler_ap_thread_a),
            thread_b: address_of!(kernel_scheduler_ap_thread_b),
        };
        // SAFETY: forwarded caller contract.
        unsafe { super::ap_init(record, interrupts_enabled(), entries) }
    }

    unsafe extern "sysv64" fn ap_timer_body(frame: u64) {
        // SAFETY: the normalized interrupt frame of this vector-33 tick.
        let interrupted_r12 = unsafe { core::ptr::read_volatile(frame as *const IrqFrame) }.r12;
        let request = address_of!(ap_startup_resource_request);
        // SAFETY: AP_TRAMPOLINE_REQUEST.cpu_local is at byte offset 56.
        let fallback = unsafe { core::ptr::read_volatile((request + 56) as *const u64) };
        // SAFETY: CPUID-based APIC ID query.
        let apic_id = unsafe { paging_smp_current_apic_id() };
        ap_tick(frame, interrupted_r12, apic_id, fallback);
        let apic = address_of!(apic_info_record);
        // SAFETY: completes this AP's local timer interrupt.
        let _ = unsafe { nasm_call!(apic_tlb_ipi_eoi, apic) };
    }

    /// Saves every general register except RAX around a System V body.
    macro_rules! preserving_shim {
        ($body:ident) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
    }

    /// Kernel ABI (unchanged): build both BSP thread frames and enable the
    /// scheduler; EAX = 0.
    ///
    /// # Safety
    /// BSP startup, before the vector-32 timer runs.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_scheduler_init() -> u32 {
        preserving_shim!(init_body)
    }

    /// Kernel ABI (unchanged): RDI = interrupted normalized frame; publishes
    /// the next frame in `kernel_scheduler_switch_frame`.
    ///
    /// # Safety
    /// Vector 32 on the BSP after `kernel_scheduler_init`.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_scheduler_tick(frame: u64) {
        preserving_shim!(tick_body)
    }

    /// Kernel ABI (unchanged): RDI = 16-byte-aligned `AP_TRAMPOLINE_CPU_LOCAL*`;
    /// EAX = 0 or a nonzero failure code.
    ///
    /// # Safety
    /// As for [`super::ap_init`]; on the AP with IF clear.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_scheduler_ap_init(record: u64) -> u32 {
        preserving_shim!(ap_init_body)
    }

    /// Kernel ABI (unchanged): RDI = normalized vector-33 frame.
    ///
    /// # Safety
    /// Vector 33 on an online AP.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_scheduler_ap_timer_tick(frame: u64) {
        preserving_shim!(ap_timer_body)
    }

    /// The AP idle thread, entered by IRETQ with RDI = CPU-local record, IF
    /// clear and RSP = stack top - 8. R12 holds the record for the AP timer
    /// for as long as interrupts can be enabled.
    ///
    /// # Safety
    /// Entered only through the frame built by `kernel_scheduler_ap_init`.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn kernel_scheduler_ap_idle(record: u64) -> ! {
        naked_asm!(
            "mov r12, rdi",
            "sub rsp, 8",
            "call {admit}",
            "test eax, eax",
            "jnz 3f",
            "2:",
            "sti",
            "or dword ptr [r12 + {flags}], {interrupts_enabled}",
            "mfence",
            "hlt",
            "jmp 2b",
            "3:",
            "cli",
            "hlt",
            "jmp 3b",
            admit = sym admit_body,
            flags = const local::SCHEDULER_FLAGS,
            interrupts_enabled = const super::FLAG_INTERRUPTS_ENABLED,
        )
    }

    /// AP worker A: counts its runs and waits; R12 = CPU-local record.
    ///
    /// # Safety
    /// Entered only through the frame built by `kernel_scheduler_ap_init`.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn kernel_scheduler_ap_thread_a(record: u64) -> ! {
        naked_asm!(
            "mov r12, rdi",
            "2:",
            "cli",
            "inc qword ptr [r12 + {runs}]",
            "sti",
            "hlt",
            "jmp 2b",
            runs = const local::THREAD_A_RUNS,
        )
    }

    /// AP worker B: counts its runs and waits; R12 = CPU-local record.
    ///
    /// # Safety
    /// Entered only through the frame built by `kernel_scheduler_ap_init`.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn kernel_scheduler_ap_thread_b(record: u64) -> ! {
        naked_asm!(
            "mov r12, rdi",
            "2:",
            "cli",
            "inc qword ptr [r12 + {runs}]",
            "sti",
            "hlt",
            "jmp 2b",
            runs = const local::THREAD_B_RUNS,
        )
    }

    const _: () = assert!(local::SIZE == 336);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(16))]
    struct Record([u8; 336]);

    struct Ap {
        record: Box<Record>,
        stack: Vec<u64>,
    }

    impl Ap {
        fn new() -> Self {
            let mut ap = Ap { record: Box::new(Record([0; 336])), stack: vec![0; (SCHEDULER_STACK_BYTES / 8) as usize + 2] };
            let top = (ap.stack.as_ptr() as u64 + SCHEDULER_STACK_BYTES + 15) & !15;
            let l = ap.local();
            l.set64(local::STACK_TOP, top);
            l.set32(local::CACHE_STATE, CACHE_READY);
            l.set32(local::DESCRIPTOR_STATE, DESCRIPTOR_READY);
            l.set32(local::APIC_ID, 3);
            let _ = &mut ap.stack;
            ap
        }
        fn local(&self) -> Local {
            Local(&*self.record as *const Record as u64)
        }
    }

    const ENTRIES: ApEntries = ApEntries { idle: 0x100, thread_a: 0x200, thread_b: 0x300 };

    fn frame_at(address: u64) -> IrqFrame {
        // SAFETY: a frame written by `ap_init` inside the test stack.
        unsafe { core::ptr::read(address as *const IrqFrame) }
    }

    #[test]
    fn ap_init_builds_idle_and_worker_frames() {
        let ap = Ap::new();
        let l = ap.local();
        let top = l.get64(local::STACK_TOP);
        // SAFETY: the test record and its stack pages.
        assert_eq!(unsafe { ap_init(l.0, false, ENTRIES) }, AP_OK);
        assert_eq!((l.get32(local::SCHEDULER_STATE), l.get32(local::SCHEDULER_FLAGS)), (STATE_READY, FLAG_OFFLINE));
        let idle = frame_at(l.get64(local::CURRENT_THREAD));
        assert_eq!(l.get64(local::CURRENT_THREAD), top - STACK_SLICE);
        assert_eq!((idle.rip, idle.rdi, idle.rsp, idle.cs, idle.ss, idle.rflags), (0x100, l.0, top - 8, KERNEL_CS, KERNEL_DS, 2));
        let a = frame_at(l.get64(local::THREAD_A_FRAME));
        assert_eq!((a.rip, a.rsp), (0x200, top - THREAD_A_STACK_OFFSET - 8));
        assert_eq!(l.get64(local::THREAD_B_FRAME), top - THREAD_B_STACK_OFFSET - STACK_SLICE);
        assert_eq!(l.get32(local::CURRENT_INDEX), u32::MAX);
        // SAFETY: as above.
        assert_eq!(unsafe { ap_init(l.0, false, ENTRIES) }, AP_BAD_STATE);
        assert_eq!(l.get32(local::SCHEDULER_STATE), STATE_FAILED);
    }

    #[test]
    fn ap_init_rejects_unready_cpus() {
        let ap = Ap::new();
        // SAFETY: test records.
        unsafe {
            assert_eq!(ap_init(ap.local().0, true, ENTRIES), AP_IF_ENABLED);
            assert_eq!(ap_init(ap.local().0 + 8, false, ENTRIES), AP_INVALID);
        }
        assert_eq!(ap.local().get32(local::SCHEDULER_ERROR), AP_IF_ENABLED);
        let ap = Ap::new();
        ap.local().set32(local::CACHE_STATE, 1);
        // SAFETY: test record.
        assert_eq!(unsafe { ap_init(ap.local().0, false, ENTRIES) }, AP_CACHE_NOT_READY);
        let ap = Ap::new();
        ap.local().set64(local::STACK_TOP, 0x1008);
        // SAFETY: test record.
        assert_eq!(unsafe { ap_init(ap.local().0, false, ENTRIES) }, AP_BAD_STACK);
    }

    struct Admit<'a> {
        l: Local,
        statuses: [u32; 3],
        online: Vec<(u32, u64, u64)>,
        pauses: u32,
        _ap: &'a Ap,
    }

    impl AdmitPlatform for Admit<'_> {
        fn enable_local_apic(&mut self) -> u32 {
            self.statuses[0]
        }
        fn cr3(&self) -> u64 {
            0x9018
        }
        fn cpu_online(&mut self, id: u32, root: u64, generation: u64) -> u32 {
            self.online.push((id, root, generation));
            self.statuses[1]
        }
        fn start_local_timer(&mut self) -> u32 {
            self.statuses[2]
        }
        fn pause(&mut self) {
            self.pauses += 1;
            if self.pauses == 3 {
                self.l.set32(local::SCHEDULER_FLAGS, FLAG_OFFLINE | FLAG_ADMIT_REQUEST);
            }
        }
    }

    #[test]
    fn idle_admission_waits_for_the_bsp_then_goes_online() {
        let ap = Ap::new();
        let l = ap.local();
        // SAFETY: test record.
        unsafe { ap_init(l.0, false, ENTRIES) };
        l.set64(local::ROOT_GENERATION, 7);
        let mut p = Admit { l, statuses: [0; 3], online: Vec::new(), pauses: 0, _ap: &ap };
        assert_eq!(ap_admit(&mut p, l), 0);
        assert_eq!(p.pauses, 3);
        assert_eq!(p.online, vec![(3, 0x9000, 7)]);
        assert_eq!((l.get32(local::SCHEDULER_STATE), l.get32(local::SCHEDULER_FLAGS)), (STATE_RUNNING, FLAG_ONLINE));
        assert_eq!(l.get64(local::CURRENT_THREAD), 0);

        let ap = Ap::new();
        let l = ap.local();
        // SAFETY: test record.
        unsafe { ap_init(l.0, false, ENTRIES) };
        let mut p = Admit { l, statuses: [0, 0, 5], online: Vec::new(), pauses: 0, _ap: &ap };
        assert_eq!(ap_admit(&mut p, l), 5);
        assert_eq!((l.get32(local::SCHEDULER_STATE), l.get32(local::SCHEDULER_ERROR)), (STATE_FAILED, 5));
    }

    #[test]
    fn ap_ticks_alternate_workers_once_dispatch_opens() {
        let ap = Ap::new();
        let l = ap.local();
        // SAFETY: test record.
        unsafe { ap_init(l.0, false, ENTRIES) };
        let (a, b) = (l.get64(local::THREAD_A_FRAME), l.get64(local::THREAD_B_FRAME));
        ap_tick(0xF000, l.0, 3, 0);
        assert_eq!((l.get64(local::TICK_COUNT), l.get64(local::SWITCH_COUNT)), (1, 0), "dispatch still parked");
        l.set32(local::DISPATCH_ENABLED, 1);
        ap_tick(0xF000, l.0, 3, 0);
        assert_eq!((l.get64(local::CURRENT_THREAD), l.get32(local::CURRENT_INDEX)), (a, 0));
        ap_tick(0xA000, l.0, 3, 0);
        assert_eq!((l.get64(local::CURRENT_THREAD), l.get64(local::THREAD_A_FRAME)), (b, 0xA000));
        ap_tick(0xB000, l.0, 3, 0);
        assert_eq!((l.get64(local::CURRENT_THREAD), l.get64(local::THREAD_B_FRAME)), (0xA000, 0xB000));
        assert_eq!(l.get64(local::SWITCH_COUNT), 3);
        ap_tick(0xC000, l.0, 4, 0);
        assert_eq!(l.get32(local::SCHEDULER_ERROR), TICK_BAD_CPU);
        let other = Ap::new();
        ap_tick(0xC000, 0, 3, other.local().0);
        assert_eq!(other.local().get32(local::SCHEDULER_ERROR), TICK_NO_LOCAL);
    }

    #[test]
    fn bsp_ticks_alternate_and_ready_reports_once() {
        let mut s = BspScheduler { frames: [0xA0, 0xB0], ..BspScheduler::new() };
        assert_eq!(s.tick(0x1), 0xA0);
        assert_eq!(s.tick(0xA1), 0xB0);
        assert_eq!(s.tick(0xB1), 0xA1);
        assert_eq!(s.frames, [0xA1, 0xB1]);
        let ready: Vec<bool> = [0, 1, 0, 1, 0, 1].iter().map(|&id| s.note_and_check_ready(id)).collect();
        assert_eq!(ready, [false, false, false, true, false, false]);
        assert_eq!(s.note_output(1), 0, "a repeated line restarts the run");
        assert_eq!(s.note_output(7), 0, "unknown ids are ignored");
    }
}

#[cfg(test)]
mod readiness_message_tests {
    use super::*;

    #[test]
    fn bsp_readiness_messages_keep_the_serial_protocol() {
        assert_eq!(
            BSP_SCHEDULER_READY_MESSAGE,
            b"Project Assembly: two kernel threads alternated output A-B-A-B\r\n\0"
        );
        assert_eq!(
            BSP_KERNEL_IDLE_MESSAGE,
            b"Project Assembly: kernel reached idle loop\r\n\0"
        );
    }
}

