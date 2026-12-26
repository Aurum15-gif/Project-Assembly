//! The processors of the real machine.
//!
//! Every way from a program into the kernel begins with `enter` and ends with `leave`. What a
//! processor knows about its program stays in its registers and tables until then; only the
//! variables of the thread are in one place, for the thread that is `Table::current`.

use super::*;
use crate::cpu::{apic_ipi::kernel::send_program_ipi, program_processor as hardware};
use crate::cpu::bsp_descriptors::{BSP_TIMER_VECTOR, PROGRAM_IPI_VECTOR};
use crate::cpu::bsp_timer::kernel::{rest_user_turns, start_user_turns, stop_user_turns};
use crate::cpu::cpuid::paging_smp_current_apic_id;
use crate::elf64::process_map::{exit_dispatch::kernel_user_exit_handler, kernel::kernel_elf64_process_state, ProcessState};
use crate::irq_frame::IrqFrame;
use crate::mm::user_memory::kernel as memory;
use crate::process::{kernel::{first_root, table, time}, Process, Table};
use core::arch::asm;
use core::hint::spin_loop;

#[no_mangle]
pub static PROCESSORS: [Processor; MOST] = [Processor::NEW; MOST];

/// What the processors share. Only who has the lock uses the rest, unless it says otherwise.
struct Shared {
    lock: Lock,
    /// Who has the lock.
    owner: AtomicUsize,
    /// How many may take part. 1 until `start`; zero means 1 too.
    count: AtomicUsize,
    /// Whether the others may run programs. Everybody reads it.
    runs: AtomicBool,
    /// The memory of the second processor, before that of the third.
    memory: AtomicU64,
    /// Of those with nothing to do, one looks for work all the time: its place plus 1, or zero.
    poller: AtomicUsize,
    /// When a processor last looked for work and took all that there was. Zero if it left some.
    looked: AtomicU64,
    /// The number of the last pause.
    pauses: AtomicU32,
    /// `Table::sent` when the processors were last called because of it.
    told: AtomicU32,
}

static SHARED: Shared = Shared {
    lock: Lock::FREE, owner: AtomicUsize::new(0), count: AtomicUsize::new(0), runs: AtomicBool::new(false),
    memory: AtomicU64::new(0), poller: AtomicUsize::new(0), looked: AtomicU64::new(0),
    pauses: AtomicU32::new(0), told: AtomicU32::new(0),
};

fn shared() -> &'static Shared {
    // SAFETY: a resident static that is only used atomically.
    unsafe { &*address!(SHARED, *const Shared) }
}

fn all() -> &'static [Processor] {
    // SAFETY: as above.
    let all = unsafe { &*address!(PROCESSORS, *const [Processor; MOST]) };
    all.get(..shared().count.load(Relaxed).max(1)).unwrap_or(all)
}

/// The others that take part.
fn others() -> impl Iterator<Item = &'static Processor> {
    let own = current();
    all().iter().enumerate().filter(move |(index, _)| *index != own).map(|(_, processor)| processor)
}

/// The number of the processor in the kernel.
pub fn current() -> usize {
    shared().owner.load(Relaxed)
}

fn own() -> &'static Processor {
    let [first, ..] = all() else { unreachable() };
    all().get(current()).unwrap_or(first)
}

fn unreachable() -> ! {
    // SAFETY: stops this processor for good. There is always a first one.
    unsafe { crate::serial::hardware::kernel_halt() }
}

/// Whether the processors run programs, so that a timer only ends turns.
pub fn is_running() -> bool {
    shared().count.load(Relaxed) > 1
}

/// How many processors run programs.
pub fn active() -> usize {
    active_mask().count_ones() as usize
}

/// The numbers of those, as bits.
pub fn active_mask() -> u64 {
    all().iter().enumerate().skip(1).filter(|(_, processor)| processor.is_active.load(Relaxed))
        .fold(1, |mask, (index, _)| mask | 1 << index)
}

/// The number that the hardware gives a processor. It tells what this one shares with others.
pub fn hardware_number(index: usize) -> u32 {
    if all().len() == 1 {
        return paging_smp_current_apic_id();
    }
    all().get(index).map_or(0, |processor| processor.apic_id.load(Relaxed))
}

/// The page tables of the kernel itself.
fn kernel_root() -> u64 {
    // SAFETY: a program has been loaded, so the record is filled in and stays.
    unsafe { (&raw const (*address!(kernel_elf64_process_state, *const ProcessState)).kernel_root_physical).read_volatile() }
}

/// Use these page tables, without what the processor remembers of others.
///
/// # Safety
/// They map the kernel like the present ones.
unsafe fn load_root(root: u64) {
    // SAFETY: the caller's promise.
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
}

/// Interrupt these processors.
fn interrupt(processors: impl Iterator<Item = &'static Processor>) {
    let root = memory::current_root();
    let mut is_away = false;
    for processor in processors {
        if !is_away {
            // The registers for it may only be there.
            // SAFETY: the kernel's own page tables.
            unsafe { load_root(kernel_root()) };
            is_away = true;
        }
        // SAFETY: on the kernel's page tables, with interrupts off.
        unsafe { send_program_ipi(processor.apic_id.load(Relaxed)) };
    }
    if is_away {
        // SAFETY: the page tables from before.
        unsafe { load_root(root) };
    }
}

/// Let the processors that use these page tables pause until `leave`, except this one.
pub fn pause(root: u64) {
    if root != 0 {
        pause_those(|processor| processor.root.load(Relaxed) == root);
    }
}

/// The same for all that run programs.
pub fn pause_all() {
    pause_those(|processor| processor.root.load(Relaxed) != 0);
}

fn pause_those(is_meant: impl Fn(&Processor) -> bool + Copy) {
    if all().len() == 1 {
        return;
    }
    let runs = |processor: &&Processor| is_meant(processor) && !processor.is_paused();
    let mut number = 0;
    for processor in others().filter(runs) {
        if number == 0 {
            number = shared().pauses.fetch_add(1, Relaxed).wrapping_add(1).max(1);
        }
        processor.want_pause(number);
    }
    if number != 0 {
        interrupt(others().filter(runs));
        while others().any(|processor| processor.is_pause_wanted() && !processor.is_paused()) {
            spin_loop();
        }
    }
}

/// An entry of page tables is about to change, in those of the current thread.
pub fn note(old: u64, new: u64) {
    if old & 1 == 0 || all().len() == 1 {
        return;
    }
    match Change::new(old, new) {
        Change::Unseen => {}
        Change::Wider => {
            let root = memory::current_root();
            for processor in others().filter(|processor| processor.root.load(Relaxed) == root) {
                processor.is_stale.store(true, Relaxed);
            }
        }
        Change::Other => pause(memory::current_root()),
    }
}

/// Call the processors whose threads may not use them any more. Each saves its thread, so
/// that it can go on elsewhere.
pub fn call_excluded(table: &Table) {
    let own = current();
    for (index, processor) in all().iter().enumerate() {
        let is_running = index != own && processor.root.load(Relaxed) != 0;
        let thread = table.entry(processor.thread.load(Relaxed)).filter(|_| is_running);
        if thread.is_some_and(|thread| !Table::may_run_on(index, &thread)) {
            processor.is_called.store(true, SeqCst);
            interrupt(core::iter::once(processor));
        }
    }
}

/// Take the threads for which this holds away from the other processors. They never go on:
/// what is in the registers of those processors is lost.
pub fn evict(table: &mut Table, is_meant: impl Fn(&Process) -> bool) {
    let own = current();
    for (index, processor) in all().iter().enumerate() {
        if index == own || processor.root.load(Relaxed) == 0 {
            continue;
        }
        let place = processor.thread.load(Relaxed);
        if !table.entry(place).is_some_and(|thread| is_meant(&thread)) {
            continue;
        }
        pause_those(|other| core::ptr::eq(other, processor));
        processor.is_evicted.store(true, Relaxed);
        processor.root.store(0, Relaxed);
        let now = time();
        table.stop(place, now.saturating_sub(processor.turn_start.load(Relaxed)), now);
    }
}

/// The time that the threads for which this holds have run in their present turns.
pub fn running_time(table: &Table, is_meant: impl Fn(&Process) -> bool) -> u64 {
    let (own, now) = (current(), time());
    all().iter().enumerate().map(|(index, processor)| {
        let place = if index == own { Some(table.place()) } else {
            (processor.root.load(Relaxed) != 0).then(|| processor.thread.load(Relaxed))
        };
        let is_meant = place.and_then(|place| table.entry(place)).is_some_and(|thread| is_meant(&thread));
        if is_meant { now.saturating_sub(processor.turn_start.load(Relaxed)) } else { 0 }
    }).sum()
}

/// When the turn of the running thread began.
pub fn turn_start() -> u64 {
    own().turn_start.load(Relaxed)
}

pub fn start_turn() {
    own().turn_start.store(time(), Relaxed);
}

/// Whether another processor runs a program.
pub fn others_run() -> bool {
    others().any(|processor| processor.root.load(Relaxed) != 0)
}

/// Whether another processor looks all the time for what has happened.
pub fn is_looked_after() -> bool {
    shared().poller.load(Relaxed) != 0
}

/// How a processor goes on that has entered the kernel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Entrance {
    /// Nobody wants anything any more.
    Return,
    /// For its own thread.
    Own,
    /// Its thread was taken away, so it needs another one.
    Other,
}

/// Which processor's stack this frame is on.
fn index_of(frame: &IrqFrame) -> usize {
    let first = shared().memory.load(Relaxed);
    let distance = (frame as *const IrqFrame as u64).wrapping_sub(first);
    if first != 0 && distance < hardware::BYTES * (MOST as u64 - 1) { (distance / hardware::BYTES) as usize + 1 } else { 0 }
}

/// Wait a moment before the next look, `last` is when it last did. In a virtual machine, many
/// `pause` instructions within 128 cycles of each other leave it, which takes longer than what
/// this waits for.
fn relax(last: &mut u64) {
    const APART: u64 = 1 << 8;
    let now = time();
    if now.wrapping_sub(*last) > APART {
        spin_loop();
        *last = time();
    }
}

/// Wait for the lock. Returns whether the processor had to leave its program's page tables.
fn take_lock(index: usize, processor: &Processor) -> bool {
    /// Almost all calls end sooner than these about 25 microseconds. To wake up takes a few.
    const PATIENCE: u64 = 1 << 16;
    /// About 100 microseconds.
    const LONG: u64 = 1 << 18;
    let mut is_away = false;
    let first = time();
    let mut began = first;
    let mut last = first;
    let lock = &shared().lock;
    // Nobody looks at this before `waiting` counts.
    processor.since.store(first, Relaxed);
    lock.take(index, || {
        if time().wrapping_sub(first) > LONG {
            lock.reserve(index);
        }
        if processor.is_pause_wanted() {
            if !is_away {
                // SAFETY: the kernel's own page tables.
                unsafe { load_root(kernel_root()) };
                is_away = true;
            }
            processor.keep_pause();
        } else if time().wrapping_sub(began) > PATIENCE {
            if !is_away {
                // The interrupt can only be acknowledged there.
                // SAFETY: the kernel's own page tables.
                unsafe { load_root(kernel_root()) };
                is_away = true;
            }
            // SAFETY: as for `sleep`.
            processor.park(lock, index, || unsafe { asm!("sti", "hlt", "cli", options(nostack)) });
            began = time();
        }
        relax(&mut last);
    });
    processor.since.store(0, Relaxed);
    shared().owner.store(index, Relaxed);
    table().processor = index;
    is_away
}

/// A program was interrupted or makes a system call.
pub fn enter(frame: &IrqFrame) -> Entrance {
    let index = index_of(frame);
    let Some(processor) = all().get(index) else { unreachable() };
    if frame.vector == PROGRAM_IPI_VECTOR as u64 && !processor.has_reason_to_enter() {
        return Entrance::Return;
    }
    if frame.vector == BSP_TIMER_VECTOR as u64 && !processor.has_reason_to_enter() && is_looked_after()
        && !crate::process::kernel::is_tick_due(processor.turn_start.load(Relaxed))
    {
        return Entrance::Return;
    }
    come_in(index, processor)
}

/// Whether another processor waits for the kernel.
pub fn is_wanted() -> bool {
    shared().lock.is_wanted()
}

/// The thread makes its call again. Let those in first who wait for the kernel.
pub fn let_others_in() -> Entrance {
    if !is_wanted() {
        return Entrance::Own;
    }
    let (index, processor) = (current(), own());
    let waits = |&(_, other): &(usize, &Processor)| other.since.load(Relaxed) != 0;
    if let Some((next, _)) = all().iter().enumerate().filter(waits).min_by_key(|(_, other)| other.since.load(Relaxed)) {
        shared().lock.reserve(next);
    }
    leave();
    come_in(index, processor)
}

fn come_in(index: usize, processor: &'static Processor) -> Entrance {
    let is_away = take_lock(index, processor);
    processor.is_called.store(false, Relaxed);
    let is_stale = processor.is_stale.swap(false, Relaxed);
    if processor.is_evicted.swap(false, Relaxed) {
        begin_to_look(index, processor);
        return Entrance::Other;
    }
    if is_away || is_stale {
        // SAFETY: the page tables of its thread, which it still has.
        unsafe { load_root(processor.root.load(Relaxed)) };
    }
    if all().len() > 1 {
        crate::process::kernel::take_variables(table(), processor.thread.load(Relaxed));
    }
    Entrance::Own
}

/// This processor has no thread now: take the page tables for looking around. Others may have
/// changed them. If the programs are over, it does not come back from here.
fn begin_to_look(index: usize, processor: &'static Processor) {
    if index != 0 && !shared().runs.load(Relaxed) {
        depart(processor);
    }
    // SAFETY: both map the kernel, and the first process's stay until all others are gone.
    unsafe {
        load_root(kernel_root());
        load_root(first_root());
    }
}

/// Let the others go on.
fn release(processor: &Processor, root: u64, table: &mut Table) {
    processor.root.store(root, Relaxed);
    if all().len() > 1 {
        if shared().told.swap(table.sent, Relaxed) != table.sent {
            let called = |other: &&Processor| {
                other.root.load(Relaxed) != 0 && table.is_wanted(other.thread.load(Relaxed))
            };
            others().filter(called).for_each(|other| other.is_called.store(true, SeqCst));
            interrupt(others().filter(called));
        }
        if shared().poller.load(Relaxed) == 0 {
            // Somebody has to see when there is something to do.
            let is_asleep = |(_, other): &(usize, &Processor)| other.is_asleep.load(Relaxed);
            if let Some((index, other)) = all().iter().enumerate().find(is_asleep) {
                shared().poller.store(index + 1, Relaxed);
                other.is_asleep.store(false, SeqCst);
                interrupt(core::iter::once(other));
            }
        }
        let poller = shared().poller.load(Relaxed);
        if table.has_exclusions && poller != 0 {
            // The one that looks for work may not be allowed to do all of it.
            let is_asleep = |(_, other): &(usize, &Processor)| other.is_asleep.load(Relaxed);
            let asleep = all().iter().enumerate().filter(is_asleep).fold(0, |bits, (index, _)| bits | 1 << index);
            let needed = if asleep == 0 { 0 } else { table.needed(asleep, poller - 1, time()) };
            for (_, other) in all().iter().enumerate().filter(|(index, _)| needed >> index & 1 != 0) {
                other.is_asleep.store(false, SeqCst);
                interrupt(core::iter::once(other));
            }
        }
        others().for_each(Processor::end_pause);
    }
    let next = shared().lock.release(all());
    // From here on, somebody else may be the current one.
    interrupt(next.and_then(|index| all().get(index)).into_iter());
}

/// The current thread goes on in its program.
pub fn leave() {
    let (processor, table) = (own(), table());
    processor.thread.store(table.place(), Relaxed);
    release(processor, memory::current_root(), table);
}

/// The first process has ended. Take the threads away from the others, which leave.
pub fn end_all(table: &mut Table) {
    shared().runs.store(false, SeqCst);
    evict(table, |_| true);
}

/// The first processor goes back to the loader.
pub fn leave_programs() {
    own().thread.store(0, Relaxed);
    release(own(), 0, table());
}

/// Nothing can run on this processor at the moment. The current thread is saved. Give the
/// others the kernel for a while, and come back with nothing from before.
///
/// `began` says when this processor last began to look around.
pub fn rest(began: u64) {
    /// About one microsecond and 400. In an emulator it takes far longer to look.
    const SHORTEST: u64 = 1 << 12;
    const LONGEST: u64 = 1 << 20;
    let (index, processor) = (current(), own());
    let poller = &shared().poller;
    // SAFETY: the kernel's own page tables, which nobody frees.
    unsafe { load_root(kernel_root()) };
    if index == 0 || matches!(poller.load(Relaxed), 0) || poller.load(Relaxed) == index + 1 {
        poller.store(index + 1, Relaxed);
        release(processor, 0, table());
        let now = time();
        let pause = (now.wrapping_sub(began) * 4).clamp(SHORTEST, LONGEST);
        // Whoever does something in the kernel goes first.
        let is_looked_after = || time().saturating_sub(shared().looked.load(Relaxed)) < pause;
        let is_early = |waited| waited < pause || waited < LONGEST && !shared().lock.is_free() || is_looked_after();
        let mut last = now;
        while is_early(time().wrapping_sub(now)) {
            relax(&mut last);
        }
    } else {
        processor.is_asleep.store(true, SeqCst);
        release(processor, 0, table());
        sleep(processor);
    }
    take_lock(index, processor);
    begin_to_look(index, processor);
}

/// This processor has found a thread, so it does not look for one any more. `leaves_work` says
/// that there are others.
pub fn stop_looking(leaves_work: bool) {
    shared().looked.store(if leaves_work { 0 } else { time() }, Relaxed);
    if shared().poller.load(Relaxed) == current() + 1 {
        shared().poller.store(0, Relaxed);
    }
}

/// Wait until somebody clears `is_asleep`.
fn sleep(processor: &Processor) {
    // SAFETY: on the kernel's page tables, with interrupts off. The handler of the interrupt
    // that ends it only acknowledges it, and it cannot come between `sti` and `hlt`.
    unsafe {
        rest_user_turns(true);
        while processor.is_asleep.load(SeqCst) {
            asm!("sti", "hlt", "cli", options(nostack));
        }
        rest_user_turns(false);
    }
}

/// The programs are over: go back to where this processor came from.
fn depart(processor: &'static Processor) -> ! {
    extern "sysv64" {
        fn leave_programs(outer: *const AtomicU64) -> !;
    }
    stop_looking(true);
    // SAFETY: the kernel's own page tables, which map the stack to which this goes back.
    unsafe {
        load_root(kernel_root());
        release(processor, 0, table());
        leave_programs(&raw const processor.outer);
    }
}

/// The first thing on a started processor's new stack: fill in a frame that looks as if a
/// program had been taken away, and find another one.
///
/// # Safety
/// `frame` is room for a frame on that stack.
#[no_mangle]
unsafe extern "sysv64" fn first_program_frame(frame: *mut IrqFrame) {
    // SAFETY: the caller's room; all zero is a valid frame.
    let index = unsafe {
        frame.write_bytes(0, 1);
        (*frame).vector = PROGRAM_IPI_VECTOR as u64;
        (*frame).cs = crate::cpu::user_descriptors::USER_CS_SELECTOR.into();
        index_of(&*frame)
    };
    let Some(processor) = all().get(index) else { unreachable() };
    sleep(processor);
    // SAFETY: a whole frame on the stack for programs.
    if unsafe { kernel_user_exit_handler(frame) } != 0 {
        unreachable();
    }
}

/// A started processor waits for its next task. If there are programs, run them until they end.
pub fn run_here() {
    extern "sysv64" {
        fn enter_programs(outer: *const AtomicU64, stack: u64);
    }
    if !shared().runs.load(Acquire) {
        return;
    }
    let id = paging_smp_current_apic_id();
    let Some((index, processor)) = all().iter().enumerate().skip(1)
        .find(|(_, processor)| processor.apic_id.load(Relaxed) == id) else { return };
    let memory = shared().memory.load(Relaxed) + (index as u64 - 1) * hardware::BYTES;
    // SAFETY: a started processor with interrupts off, and memory that only it has. The stack
    // on which it returns is that of the kernel's page tables, as before.
    unsafe {
        let root = memory::current_root();
        hardware::join(index, memory);
        load_root(kernel_root());
        start_user_turns();
        processor.is_evicted.store(true, Relaxed);
        processor.is_asleep.store(true, Relaxed);
        processor.is_active.store(true, SeqCst);
        enter_programs(&raw const processor.outer, processor.stack_top.load(Relaxed));
        stop_user_turns();
        // Take the interrupts that are still on their way: they mean something else afterwards.
        asm!("sti", "nop", "cli", options(nostack));
        load_root(root);
        hardware::leave(memory);
    }
    processor.is_active.store(false, SeqCst);
}

/// Take this memory for the started processors, `MEMORY_BYTES` at an address that all page
/// tables have.
pub fn give_memory(address: u64) {
    shared().memory.store(address, Relaxed);
}

pub const MEMORY_BYTES: u64 = hardware::BYTES * (MOST as u64 - 1);

/// Wait up to about a second.
fn wait(is_done: impl Fn() -> bool) -> bool {
    let start = time();
    while !is_done() {
        if time().wrapping_sub(start) >> 32 != 0 {
            return false;
        }
        spin_loop();
    }
    true
}

/// Let the started processors run programs, whose APIC numbers these are. Returns how many
/// processors there are for programs, this one included.
///
/// # Safety
/// The first processor, on the kernel's page tables, while no program runs but after one did.
pub unsafe fn start(numbers: impl Iterator<Item = u32>) -> usize {
    let shared = shared();
    let memory = shared.memory.load(Relaxed);
    // SAFETY: a resident static.
    let all = unsafe { &*address!(PROCESSORS, *const [Processor; MOST]) };
    if memory == 0 {
        return 1;
    }
    hardware::note_registers();
    let mut count = 1;
    for ((index, processor), number) in all.iter().enumerate().skip(1).zip(numbers) {
        processor.apic_id.store(number, Relaxed);
        processor.stack_top.store(memory + (index as u64 - 1) * hardware::BYTES + hardware::STACK, Relaxed);
        count = index + 1;
    }
    if let Some(first) = all.first() {
        first.apic_id.store(paging_smp_current_apic_id(), Relaxed);
    }
    shared.owner.store(0, Relaxed);
    shared.count.store(count, Relaxed);
    shared.runs.store(true, Release);
    wait(|| active() == count);
    active()
}

/// End what `start` began. Returns false if a processor does not come back.
///
/// # Safety
/// As for `start`; the last program has ended.
pub unsafe fn stop() -> bool {
    shared().runs.store(false, SeqCst);
    let [processor, ..] = all() else { unreachable() };
    take_lock(0, processor);
    shared().poller.store(0, Relaxed);
    // This wakes one of those that sleep, and each that leaves wakes the next.
    release(processor, 0, table());
    if !wait(|| active() == 1) {
        return false;
    }
    shared().poller.store(0, Relaxed);
    shared().count.store(1, Relaxed);
    true
}
