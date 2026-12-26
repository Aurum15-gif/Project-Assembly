//! Processes on the real machine: their registers, memory and variables.

use super::load::{Load, PERIOD};
use super::processors::kernel as processors;
use super::fault::{self, Fault, SIGSEGV};
use super::narrow_frame::{self, Delivery};
use super::segments::{kernel as segment_registers, Segments};
use super::signal_frame::{information, places, SignalFrame, FRAME_SIZE};
use super::*;
use crate::syscall::mapping::Records;
use crate::syscall::arch_prctl::{read_base, write_base, Base};
use crate::syscall::poll::Look;
use crate::syscall::{crash_report, i386};
use crate::syscall::seccomp::{self, Verdict};
use crate::syscall::user_dispatch::{self, Fate};
use crate::fs::ext4_user::save_in_background;
use crate::irq_frame::IrqFrame;
use crate::mm::user_memory::{kernel as memory, FileSet, Outcome, PAGE};
use crate::namespaces::{Network, NEW_IPC, NEW_MOUNTS, NEW_NETWORK, NEW_PROCESSES, NEW_USERS};
use crate::syscall::{credentials, event_files, fd_table, getrusage, itimer, named_pipes, namespace, nr, robust_list, rseq, semaphores, shared_segments, sigaltstack, signal_state, terminal, timers, umask, view, plan_query::{kernel_user_range_readable, kernel_user_range_writable}, set_tid_address};
use core::arch::asm;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EINTR: i64 = -4;
const ETIMEDOUT: i64 = -110;

/// About ten milliseconds on the target. A process that keeps making system
/// calls gives way to others after this long.
const TURN: u64 = 1 << 25;

/// Whether the timer has to end a turn that began then, or to look at the limits of its
/// processor time, while another processor has nothing to do and looks at all the rest.
pub fn is_tick_due(turn_start: u64) -> bool {
    let used = time().wrapping_sub(turn_start);
    // Of the others, about one in four.
    used >= TURN || used % (TURN / 4) < TURN / 16
}

/// When somebody last looked around.
static LAST_LOOK: AtomicU64 = AtomicU64::new(0);

fn last_look() -> &'static AtomicU64 {
    // SAFETY: a resident static that is only used atomically.
    unsafe { &*address!(LAST_LOOK, *const AtomicU64) }
}

/// What the current system call wants to happen when it returns.
#[derive(Clone, Copy)]
pub(super) enum Request {
    None,
    /// Make the call again after something has changed, or at this time.
    Again(u64),
    /// As `Again`, but once this block of the disk has arrived.
    Disk(u64),
    Sleep(u64),
    /// Wait for a wake-up of this futex with one of these bits.
    Futex(Word, u32, u64),
    /// The same for any of these futexes.
    Futexes(u64, u32, u64),
    /// Wait for a lock with priority inheritance, which this thread owns.
    Lock(Word, u32, u64),
    Yield,
    Lend(u32),
}

static mut TABLE: Table = Table::EMPTY;
static mut REQUEST: Request = Request::None;
/// What the call in progress waits for, if it is made again.
static mut AWAITED: Awaited = Awaited::Anything;
static mut LOAD: Load = Load::NONE;
/// When the wait of the call in progress ends; zero if it has not waited.
#[link_section = ".bss.thread_state"]
static mut WAIT_END: u64 = 0;
/// When the time limit of a socket ends for the call in progress; zero if the call has
/// not waited for it.
#[link_section = ".bss.thread_state"]
static mut LIMIT_END: u64 = 0;
/// What a call that copies between files has done before it was made again.
#[link_section = ".bss.thread_state"]
static mut DONE: u64 = 0;
/// Where in its file a call has begun to read before it was made again.
#[link_section = ".bss.thread_state"]
static mut PLACE: u64 = 0;
/// The block that the running thread needs, unless it is zero.
static mut NEEDED_BLOCK: u64 = 0;
/// The reads that this thread began since it last got what it needed.
#[link_section = ".bss.thread_state"]
static mut DISK_ATTEMPTS: u32 = 0;

/// The root the first process was loaded into. The paging code knows only this
/// one, so it stays until the first process ends.
pub(super) fn first_root() -> u64 {
    use crate::elf64::process_map::kernel::kernel_elf64_process_state;
    // SAFETY: the loader filled in this record before any process ran.
    unsafe {
        let state = address!(kernel_elf64_process_state)
            as *const crate::elf64::process_map::ProcessState;
        core::ptr::addr_of!((*state).root_physical).read_volatile()
    }
}

/// Give the running process a new address space for `execve`, and make it the
/// active one.
///
/// # Safety
/// `root` is a complete root made from the current one, and the caller has
/// finished with the process's old memory.
pub unsafe fn replace_memory(root: u64) {
    let table = table();
    threads::end_others(table);
    table.lead_process();
    timers::stop(table.current().pid);
    let old = match table.current().root {
        0 => first_root(),
        old => old,
    };
    if let Some(process) = table.current_mut() {
        process.root = root;
        process.exit_signal = SIGCHLD;
    }
    table.return_memory();
    // SAFETY: guaranteed by the caller.
    unsafe { memory::set_root(root) };
    if !table.memory_in_use(old) {
        release_memory(old);
    }
}

fn release_memory(root: u64) {
    if root == first_root() {
        memory::empty_space(root);
    } else {
        memory::free_space(root);
    }
}

/// Start a new program's floating-point registers.
///
/// # Safety
/// `area` is the kernel address of a zeroed page.
pub unsafe fn reset_floating_point(area: u64) {
    // The defaults of the x87 control word and MXCSR: no exceptions.
    // SAFETY: a page is large enough and aligned for the whole area.
    unsafe {
        (area as *mut u16).write(0x37F);
        ((area + 24) as *mut u32).write(0x1F80);
        load_floating_point(&*(area as *const FloatingPoint));
    }
}

use crate::storage::{kernel_user_cwd_node, kernel_user_root_node};
extern "C" {
    static mut kernel_user_process_state_start: u8;
    static mut kernel_user_thread_state_end: u8;
    static mut kernel_user_process_state_end: u8;
}

/// The saved registers and variables of a thread that is not running, in one
/// frame. The variables of its process are in another one. The
/// floating-point area starts at a multiple of 64, as `xsave` needs.
#[repr(C, align(64))]
struct Registers {
    frame: IrqFrame,
    bases: Bases,
    floating_point: FloatingPoint,
    variables: [u8; THREAD_VARIABLES],
    /// What it waits for in `State::Futexes`.
    futexes: [Name; MOST_FUTEXES],
}

/// The linker script checks that the variables of a thread fit.
const THREAD_VARIABLES: usize = 256;

/// Room for x87, SSE, AVX and AVX-512 state.
#[repr(C, align(64))]
struct FloatingPoint([u8; 2752]);

/// The parts of the extended state that fit into `FloatingPoint`.
const STATE_PARTS: u32 = 0xE7;

const _: () = assert!(size_of::<Registers>() <= PAGE as usize);

pub(crate) fn table() -> &'static mut Table {
    // SAFETY: system calls run one at a time with interrupts off. Every
    // caller finishes with this reference before another one is taken.
    let table = unsafe { &mut *(address!(TABLE, *mut Table)) };
    if !table.is_ready() {
        table.reset();
    }
    table
}

pub(super) fn request(value: Request) {
    // SAFETY: only the system call in progress uses this word.
    unsafe { (address!(REQUEST, *mut Request)).write(value) }
}

/// Whether the call in progress has asked for something else than to return.
pub fn is_waiting() -> bool {
    // SAFETY: as for `request`.
    !matches!(unsafe { &*address!(REQUEST, *const Request) }, Request::None)
}

fn take_request() -> Request {
    // SAFETY: as for `request`.
    let value = unsafe { (address!(REQUEST, *const Request)).read() };
    request(Request::None);
    value
}

pub fn time() -> u64 {
    // SAFETY: RDTSC only reads the processor's counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The processor time that the running thread and its process have used.
pub fn used_time() -> (u64, u64) {
    let table = table();
    let (own, all) = table.used_time();
    let pid = table.current().pid;
    (own + time().wrapping_sub(processors::turn_start()),
        all + processors::running_time(table, |thread| thread.pid == pid))
}

/// The processor time of a thread of the running process or of any process, now.
pub fn time_used_by(number: u32, is_thread: bool) -> Option<u64> {
    let table = table();
    let own = table.current();
    let used = table.time_used_by(number, is_thread)?;
    Some(used + if is_thread {
        let number = if number == 0 { own.thread } else { number };
        processors::running_time(table, |thread| thread.thread == number)
    } else {
        let pid = if number == 0 || number == own.thread { own.pid } else { number };
        processors::running_time(table, |thread| thread.pid == pid)
    })
}

/// The processor time of the children that the running process has waited for.
pub fn time_of_children() -> u64 {
    table().time_of_children()
}

/// The average load, and `Table::numbers`.
pub fn average_load() -> ([u32; 3], (u64, u64, u32)) {
    // SAFETY: only `look_around` changes it.
    (unsafe { (address!(LOAD, *const Load)).read() }.averages, table().numbers())
}

/// The processor time that the threads on this processor have used.
pub fn busy_time(processor: usize) -> u64 {
    let table = table();
    table.busy.get(processor).copied().unwrap_or(0)
        + processors::running_time(table, |thread| usize::from(thread.on) == processor + 1)
}

/// Somebody has said on which processors a thread may run.
pub fn obey_exclusions() {
    let table = table();
    processors::call_excluded(table);
    if table.must_go() {
        request(Request::Yield);
    }
}

/// The variables that belong to the running thread.
fn thread_variables() -> (*mut u8, usize) {
    let start = address!(kernel_user_process_state_start);
    let end = address!(kernel_user_thread_state_end);
    (start as *mut u8, (end.saturating_sub(start) as usize).min(THREAD_VARIABLES))
}

/// The variables that belong to the running process.
fn variables() -> (*mut u8, usize) {
    let start = address!(kernel_user_thread_state_end);
    let end = address!(kernel_user_process_state_end);
    // The linker script keeps this range no longer than a page.
    (start as *mut u8, end.saturating_sub(start).min(PAGE) as usize)
}

fn extended_state() -> bool {
    let cr4: u64;
    // SAFETY: reads a control register at CPL0.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    cr4 & (1 << 18) != 0
}

fn save_floating_point(area: &mut FloatingPoint) {
    let area = core::ptr::addr_of_mut!(area.0);
    // SAFETY: the area is aligned and large enough for the selected parts.
    // The kernel uses no floating point, so the registers are the process's.
    unsafe {
        if extended_state() {
            asm!("xsave64 [{}]", in(reg) area, in("eax") STATE_PARTS, in("edx") 0, options(nostack));
        } else {
            asm!("fxsave64 [{}]", in(reg) area, options(nostack));
        }
    }
}

fn load_floating_point(area: &FloatingPoint) {
    let area = core::ptr::addr_of!(area.0);
    // SAFETY: `save_floating_point` wrote this area on this machine.
    unsafe {
        if extended_state() {
            asm!("xrstor64 [{}]", in(reg) area, in("eax") STATE_PARTS, in("edx") 0, options(nostack));
        } else {
            asm!("fxrstor64 [{}]", in(reg) area, options(nostack));
        }
    }
}

/// Whether a program has used GS, or a 32-bit one its segment registers, since the start. Until
/// then, every thread has 0 there, and a change of threads takes no time for it.
static IS_GS_USED: AtomicBool = AtomicBool::new(false);

fn is_gs_used() -> bool {
    // SAFETY: a flag that is only used atomically.
    unsafe { &*address!(IS_GS_USED, *const AtomicBool) }.load(Ordering::Relaxed)
}

pub fn use_gs() {
    // SAFETY: as above.
    unsafe { &*address!(IS_GS_USED, *const AtomicBool) }.store(true, Ordering::Relaxed);
}

/// Where a thread finds its own data.
#[derive(Clone, Copy)]
pub struct Bases {
    pub fs: u64,
    pub gs: u64,
    pub segments: Segments,
}

fn read_bases() -> Bases {
    // SAFETY: this is kernel mode.
    unsafe {
        let fs = read_base(Base::Fs);
        if is_gs_used() {
            Bases { fs, gs: read_base(Base::Gs), segments: segment_registers::read() }
        } else {
            Bases { fs, gs: 0, segments: Segments::new(false) }
        }
    }
}

fn write_bases(bases: Bases) {
    // SAFETY: this is kernel mode, and the values were read from these registers or checked by
    // the caller to be user addresses.
    unsafe {
        // The registers change the bases, so they go first.
        if is_gs_used() && segment_registers::read() != bases.segments {
            segment_registers::write(&bases.segments);
        }
        write_base(Base::Fs, bases.fs);
        if is_gs_used() {
            write_base(Base::Gs, bases.gs);
        }
    }
}

/// Save the variables of the running process.
fn save_variables(process: &Process) {
    let copy = memory::alias(process.variables) as *mut u8;
    let (start, length) = variables();
    // SAFETY: the resident range fits into the frame, which belongs to this
    // process alone, and does not overlap it.
    unsafe { core::ptr::copy_nonoverlapping(start, copy, length) };
}

/// Save the running thread as it will continue: with `frame`, and with its
/// variables and floating-point registers as they are now.
fn save(process: &Process, frame: &IrqFrame, bases: Bases) {
    // SAFETY: a whole frame that belongs to this thread alone, seen through
    // the direct map.
    let registers = unsafe { &mut *(memory::alias(process.registers) as *mut Registers) };
    registers.frame = *frame;
    registers.bases = bases;
    save_floating_point(&mut registers.floating_point);
    save_variables(process);
    save_thread_variables(process);
}

/// Save the variables of the running thread.
fn save_thread_variables(thread: &Process) {
    let copy = memory::alias(thread.registers) + core::mem::offset_of!(Registers, variables) as u64;
    let (own, length) = thread_variables();
    // SAFETY: as in `save_variables`.
    unsafe { core::ptr::copy_nonoverlapping(own, copy as *mut u8, length) };
}

fn load_variables(process: &Process) {
    let copy = memory::alias(process.variables) as *const u8;
    let (start, length) = variables();
    // SAFETY: as in `save_variables`, which filled the frame.
    unsafe { core::ptr::copy_nonoverlapping(copy, start, length) };
}

fn load_thread_variables(thread: &Process) {
    let copy = memory::alias(thread.registers) + core::mem::offset_of!(Registers, variables) as u64;
    let (own, length) = thread_variables();
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(copy as *const u8, own, length) };
}

/// Whether the variables are those of `Table::current`. Only after its end they are not.
static IS_LOADED: AtomicBool = AtomicBool::new(false);

fn is_loaded() -> &'static AtomicBool {
    // SAFETY: a flag that is only used atomically.
    unsafe { &*address!(IS_LOADED, *const AtomicBool) }
}

/// Copy the variables of the running thread, and those of its process unless `next` is
/// about the same one, to where others look for them.
fn put_variables(table: &mut Table, next: Option<&Process>) {
    if !is_loaded().load(Ordering::Relaxed) {
        return;
    }
    publish(table);
    let own = table.current();
    save_thread_variables(&own);
    if next.is_none_or(|next| next.pid != own.pid) {
        save_variables(&own);
    }
}

/// The thread at this place, which this processor runs, uses the kernel now. Another one may
/// have used it before.
pub(super) fn take_variables(table: &mut Table, place: usize) {
    let was_loaded = is_loaded().load(Ordering::Relaxed);
    if was_loaded && table.place() == place {
        return;
    }
    let Some(next) = table.entry(place) else { return };
    let before = table.current();
    put_variables(table, Some(&next));
    if !was_loaded || before.pid != next.pid {
        load_variables(&next);
    }
    load_thread_variables(&next);
    table.take_over(place);
    is_loaded().store(true, Ordering::Relaxed);
}

fn load(process: &Process, frame: &mut IrqFrame) {
    // SAFETY: as for `save`, which filled the frame.
    let registers = unsafe { &*(memory::alias(process.registers) as *const Registers) };
    *frame = registers.frame;
    write_bases(registers.bases);
    load_floating_point(&registers.floating_point);
    load_variables(process);
    load_thread_variables(process);
    is_loaded().store(true, Ordering::Relaxed);
    // SAFETY: a live process's root, which maps the kernel like every other.
    unsafe { memory::set_root(process.root) };
}

/// Forget all processes but the first, before a new program starts.
pub fn reset() {
    let table = table();
    table.reset();
    if let Some(first) = table.current_mut() {
        first.started = time();
    }
    itimer::reset();
    timers::reset();
    crate::syscall::locks::reset();
    semaphores::reset();
    shared_segments::reset();
    request(Request::None);
    is_loaded().store(true, Ordering::Relaxed);
    write_bases(Bases { gs: 0, segments: Segments::new(false), ..read_bases() });
}

/// Give a new program the segment registers it starts with.
pub fn start_segments(is_narrow: bool) {
    if is_narrow {
        use_gs();
    }
    if is_gs_used() {
        segment_registers::write(&Segments::new(is_narrow));
    }
}

/// The running process, or the one with this pid.
pub fn find(pid: u32) -> Option<Process> {
    table().find(pid)
}

/// The living thread with this number.
pub fn find_thread(thread: u32) -> Option<Process> {
    table().find_thread(thread)
}

/// The page-table root the running process should be on. The first process
/// uses the root its loader made until another process exists.
pub fn current_root(first: u64) -> u64 {
    match table().current().root {
        0 => first,
        root => root,
    }
}

/// Whether a living process maps file contents in this physical range.
pub fn maps_file(start: u64, end: u64) -> bool {
    memory::is_borrowed(start, end)
}

/// The contents of a file have moved in physical memory, and the mappings of all
/// processes follow.
pub fn move_mappings(old: core::ops::Range<u64>, new: u64) {
    let first = first_root();
    let own = current_root(first);
    // Threads and a `vfork` child share an address space, so go by the addresses of
    // the roots. The running process comes first, as it has most likely mapped it.
    let after = move |last: u64| {
        (0..PROCESSES).filter_map(|place| table().entry(place)).filter(|process| process.alive())
            .map(|process| if process.root == 0 { first } else { process.root })
            .filter(|&root| root > last && root != own).min()
    };
    let others = core::iter::successors(after(0), move |&last| after(last));
    let roots = core::iter::once(own).chain(others);
    memory::move_borrowed(old, new, roots);
}

/// The contents of a file on the disk are in memory as a whole now, and the shared mappings
/// that read it from there follow.
pub fn show_contents(file: u16) {
    let first = first_root();
    for process in (0..PROCESSES).filter_map(|place| table().entry(place)).filter(|process| process.alive()) {
        let root = if process.root == 0 { first } else { process.root };
        for (part, from) in records_of(&process).into_iter().flat_map(|records| records.shared_parts(file)) {
            memory::show_contents(root, part, (file, from / PAGE));
        }
    }
}

/// These pages of a file on the disk have changed. Shared mappings that read them from
/// there do so again.
pub fn read_again(file: u16, pages: core::ops::Range<u64>) {
    let first = first_root();
    for process in (0..PROCESSES).filter_map(|place| table().entry(place)).filter(|process| process.alive()) {
        let root = if process.root == 0 { first } else { process.root };
        for (part, from) in records_of(&process).into_iter().flat_map(|records| records.shared_parts(file)) {
            let mapped = from / PAGE;
            let start = pages.start.max(mapped);
            let end = pages.end.min(mapped + (part.end - part.start) / PAGE);
            if start < end {
                let address = |page| part.start + (page - mapped) * PAGE;
                memory::read_again(root, address(start)..address(end), (file, start));
            }
        }
    }
}

/// Whether any living process runs the program in this file or has private
/// mappings of it, or shared ones of a file in memory.
pub fn maps_file_of(node_index: u16) -> bool {
    (0..PROCESSES).filter_map(|place| table().entry(place)).any(|process| {
        process.alive() && records_of(&process).is_some_and(|records| records.use_file(node_index))
    })
}

/// The same for all files at once.
pub fn mapped_files() -> FileSet {
    let mut found = FileSet::EMPTY;
    for process in (0..PROCESSES).filter_map(|place| table().entry(place)) {
        if let Some(records) = records_of(&process).filter(|_| process.alive()) {
            records.add_files(&mut found);
        }
    }
    found
}

/// How often a file in memory is mapped. Threads have their mappings together.
pub fn attachments(file: u16) -> usize {
    let entry = |place| table().entry(place).filter(|process| process.alive() && process.records != 0);
    (0..PROCESSES).filter(|&place| {
        let records = entry(place).map(|process| process.records);
        records.is_some() && !(0..place).any(|before| entry(before).map(|process| process.records) == records)
    }).filter_map(|place| records_of(&entry(place)?)).map(|records| records.attachments(file)).sum()
}

/// The records of the running process. `None` if there is no memory for them.
pub(crate) fn records() -> Option<&'static mut Records> {
    let process = table().current_mut()?;
    if process.records == 0 {
        process.records = memory::zero_frame();
    }
    if process.records == 0 {
        return None;
    }
    // SAFETY: the frame belongs to this process alone, zeros are valid records,
    // and system calls run one at a time.
    Some(unsafe { &mut *(memory::alias(process.records) as *mut Records) })
}

/// The records of any living process.
pub(crate) fn records_of(process: &Process) -> Option<&'static Records> {
    // SAFETY: as for `records`.
    (process.records != 0).then(|| unsafe { &*(memory::alias(process.records) as *const Records) })
}

/// Copy what a living process has in one of the kernel's variables for each
/// process or thread. `address` is that of the running one's.
///
/// # Safety
/// The variable is plain data of this type.
pub unsafe fn variable<T: Copy>(process: &Process, address: u64) -> Option<T> {
    let of_thread = address!(kernel_user_process_state_start);
    let of_process = address!(kernel_user_thread_state_end);
    let end = address!(kernel_user_process_state_end);
    if address < of_thread || address.checked_add(size_of::<T>() as u64)? > end {
        return None;
    }
    let own = table().current();
    let place = if address < of_process {
        if process.thread == own.thread {
            address
        } else {
            let registers = memory::alias(Some(process.registers).filter(|&frame| frame != 0)?);
            registers + core::mem::offset_of!(Registers, variables) as u64 + (address - of_thread)
        }
    } else if process.pid == own.pid {
        address
    } else {
        memory::alias(Some(process.variables).filter(|&frame| frame != 0)?) + (address - of_process)
    };
    // SAFETY: the variable lies in this copy, and its type is the caller's
    // promise.
    Some(unsafe { (place as *const T).read_unaligned() })
}

pub fn running() -> Process {
    table().current()
}

/// The entry at a place in the table; see `Table::entry`.
pub fn entry(place: usize) -> Option<Process> {
    table().entry(place)
}

/// See `Table::uses_namespace`.
pub fn uses_namespace(users: u32) -> bool {
    table().uses_namespace(users)
}

/// See `Table::uses_view`.
pub fn uses_view(mounts: u32) -> bool {
    table().uses_view(mounts)
}

/// See `Table::count_waiting`.
pub fn count_waiting(is_wanted: impl Fn(&Wish) -> bool) -> i64 {
    table().count_waiting(is_wanted) as i64
}

/// The namespace of processes that the running one is in.
pub fn own_space() -> u32 {
    table().current().space
}

/// Whether the running process is the first one of a namespace that began later.
pub fn leads_space() -> bool {
    let table = table();
    table.leads_space(&table.current())
}

/// See `Table::has_ended`.
pub fn has_ended(process: &Process) -> bool {
    table().has_ended(process)
}

/// See `Table::add_space`.
pub fn add_space(number: u32) -> Result<(), i64> {
    table().add_space(number, |space| space == namespaces::own().processes)
}

/// See `Table::has_other_threads`.
pub fn has_other_threads() -> bool {
    table().has_other_threads()
}

/// See `Table::find_listed`.
pub fn listed(thread: u32) -> Option<Process> {
    table().find_listed(thread)
}

/// The working and root directories of the processes that are not running.
pub fn parked_directories() -> impl Iterator<Item = u64> {
    let table = table();
    let own = table.current().pid;
    table.parked().filter(move |process| process.pid != own).flat_map(|process| [process.directory, process.top])
}

/// Give the processes that share them the directories of the running one and its
/// mask for new files.
pub fn tell_sharers() {
    let words = [address!(kernel_user_cwd_node), address!(kernel_user_root_node)];
    // SAFETY: the running process's own words.
    let [directory, top] = words.map(|word| unsafe { (word as *const u64).read() });
    let mask = umask::address();
    let start = address!(kernel_user_thread_state_end);
    for process in table().sharers() {
        put_directories(process, directory, top);
        if process.variables == 0 {
            continue;
        }
        // SAFETY: the variables of a process that does not run are in this
        // frame, in the same order.
        unsafe {
            let copy = memory::alias(process.variables) + (mask - start);
            core::ptr::copy_nonoverlapping(mask as *const u8, copy as *mut u8, 4);
        }
    }
}

/// Set the working and the root directory of a process that does not run.
fn put_directories(process: &mut Process, directory: u64, top: u64) {
    (process.directory, process.top) = (directory, top);
    if process.variables == 0 {
        return;
    }
    let copy = memory::alias(process.variables);
    let start = address!(kernel_user_thread_state_end);
    for (address, value) in [(address!(kernel_user_cwd_node), directory), (address!(kernel_user_root_node), top)] {
        // SAFETY: the variables of a process that does not run are in this frame, in
        // the same order.
        unsafe { ((copy + (address - start)) as *mut u64).write(value) };
    }
}

/// Change the working and root directories of the other processes with the running
/// one's view of the files.
pub fn move_viewers(moved: impl Fn(u64) -> u64) {
    for process in table().viewers() {
        let (directory, top) = (moved(process.directory), moved(process.top));
        put_directories(process, directory, top);
    }
}

/// `unshare` for what `tell_sharers` is about.
pub fn leave_view() {
    table().leave_view();
}

pub fn set_group(pid: u32, group: i32) -> i64 {
    table().set_group(pid, group)
}

pub fn new_session() -> i64 {
    table().new_session()
}

/// Make this system call again after another process has done something. The
/// call must not have changed anything yet; what it returns now counts only
/// if no other process is alive, as then nothing could ever end the wait.
pub fn wait_for_others() {
    if table().parked().next().is_some() {
        request(Request::Again(u64::MAX));
    }
}

/// Those who wait for a change look again, although the call in progress goes
/// on waiting.
pub fn note_change() {
    let table = table();
    table.changes = table.changes.wrapping_add(1);
}

/// The call in progress waits only for this.
pub fn wait_only_for(awaited: Awaited) {
    // SAFETY: only the system call in progress uses this word.
    unsafe { (address!(AWAITED, *mut Awaited)).write(awaited) }
}

/// See what has happened, and which waiting calls can go on because of it.
fn look_around() {
    last_look().store(time(), Ordering::Relaxed);
    if terminal::poll_in_time() | event_files::poll() {
        note_change();
    }
    note_arrivals(table());
    let mut look = Look::new();
    let now = time();
    let (_, hz, _) = crate::syscall::clock_entry::clock_snapshot();
    // SAFETY: only this function changes it, and nothing below uses it.
    let load = unsafe { &mut *address!(LOAD, *mut Load) };
    if load.is_due(now, hz.saturating_mul(PERIOD)) {
        load.note(table().numbers().0);
    }
    for place in 0..table().places() {
        let Some((awaited, has_signals)) = table().awaited(place, now) else { continue };
        let is_due = match awaited {
            Awaited::Anything => true,
            Awaited::Files(files) => look.is_due(&files, has_signals),
            Awaited::Child => table().has_news_of_children(place),
            Awaited::Semaphore(wish) => semaphores::may_go_on(&wish, table().semaphores_of(place)),
            Awaited::Partner(partner) => partner.came(),
        };
        if !is_due {
            table().keep_waiting(place);
        }
    }
}

/// A word that belongs to the running thread and is zero when a system call
/// begins. It keeps its value while the call is made again.
pub fn wait_word() -> &'static mut u64 {
    // SAFETY: the running thread's own word, used by one call at a time.
    unsafe { &mut *(address!(WAIT_END, *mut u64)) }
}

/// As `wait_word`, for calls that read and write in turn.
pub fn done_word() -> &'static mut u64 {
    // SAFETY: as above.
    unsafe { &mut *(address!(DONE, *mut u64)) }
}

/// As `wait_word`, for the place of what has been read.
pub fn place_word() -> &'static mut u64 {
    // SAFETY: as above.
    unsafe { &mut *(address!(PLACE, *mut u64)) }
}

/// Make this system call again after others had their turn.
pub fn call_again() {
    request(Request::Again(0));
}

/// Make this system call again when the disk may have answered. Others run
/// meanwhile.
pub fn wait_for_disk() {
    request(Request::Disk(needed_block()));
}

/// Keep which block the running thread needs before it can go on.
pub fn need_block(block: u64) {
    // SAFETY: the BSP owns the word.
    unsafe { (address!(NEEDED_BLOCK, *mut u64)).write(block) };
}

fn needed_block() -> u64 {
    // SAFETY: as above.
    unsafe { (address!(NEEDED_BLOCK, *const u64)).read() }
}

/// See which blocks have arrived. Returns whether a thread waits to use one.
fn note_arrivals(table: &mut Table) -> bool {
    if !table.waits_for_disk() {
        return false;
    }
    crate::fs::ext4_user::poll_reads();
    table.note_arrivals(crate::bus::nvme::kernel::is_reading) == Some(true)
}

/// How often the running thread has asked the disk for what it needs now.
pub fn disk_attempts() -> &'static mut u32 {
    // SAFETY: the running thread's own word, used by one read at a time.
    unsafe { &mut *(address!(DISK_ATTEMPTS, *mut u32)) }
}

/// Make this system call again when something has changed, for at most this
/// many ticks since it first waited. Returns false once they have passed.
pub fn wait_for(ticks: Option<u64>) -> bool {
    wait_until(address!(WAIT_END, *mut u64), ticks)
}

/// As `wait_for`, for a call that keeps something else in its word.
pub fn wait_within(ticks: u64) -> bool {
    wait_until(address!(LIMIT_END, *mut u64), Some(ticks))
}

fn wait_until(word: *mut u64, ticks: Option<u64>) -> bool {
    let now = time();
    // SAFETY: the running process's own word.
    let end = unsafe {
        if word.read() == 0 {
            word.write(ticks.map_or(u64::MAX, |ticks| now.saturating_add(ticks)));
        }
        word.read()
    };
    if now < end {
        request(Request::Again(end));
    }
    now < end
}

/// The session a process group belongs to.
pub fn session_of_group(group: u32) -> Option<u32> {
    table().session_of_group(group)
}

/// Let this system call return no earlier than this processor time.
pub fn sleep_until(deadline: u64) {
    request(Request::Sleep(deadline));
}

pub fn give_way() -> i64 {
    request(Request::Yield);
    0
}

/// `pause` and `rt_sigsuspend`: only a signal ends them.
pub fn pause() -> i64 {
    wait_for(None);
    EINTR
}

/// `kill` and its relatives, with the `si_code` that names the call and a value.
pub fn send_signal(receivers: Selection, signal: u32, code: i32, status: u64) -> i64 {
    let sender = Sender { code, pid: table().current().pid, uid: credentials::users()[0], status, is_timer: false };
    send_signal_as(receivers, signal, sender)
}

/// The same with everything that the receiver gets to know.
pub fn send_signal_as(receivers: Selection, signal: u32, sender: Sender) -> i64 {
    const CAP_KILL: u32 = 5;
    let [real, effective, _] = credentials::users();
    let caller = credentials::caller();
    let table = table();
    table.send(receivers, signal, sender, |process| {
        [real, effective].iter().any(|user| *user == process.real_user || *user == process.saved_user)
            || namespaces::has(&caller, process.namespaces.users, CAP_KILL)
    })
}

/// Deliver the terminal hangup signals to its foreground process group.
pub fn vhangup_group(group: u32) {
    if group == 0 {
        return;
    }
    let table = table();
    for signal in [1, 18] { // SIGHUP, SIGCONT
        table.send(Selection::Group(group), signal, Sender::KERNEL, |_| true);
    }
}

/// The signals waiting for the running thread.
pub fn pending_signals() -> u64 {
    table().pending_signals()
}

/// The number of the running process.
pub fn current_pid() -> u32 {
    table().current().pid
}

/// How many signals were ever sent.
pub fn sent_signals() -> u32 {
    table().sent
}

/// Take a waiting signal that is in `wanted`, with its `siginfo_t`.
pub fn take_signal(wanted: u64) -> Option<(u32, [u32; 32])> {
    let (signal, sender) = take_from(table(), wanted)?;
    Some((signal, information(signal, sender)))
}

/// A timer that sent a signal goes on when the process takes it, and tells how often it
/// has ended meanwhile.
fn take_from(table: &mut Table, wanted: u64) -> Option<(u32, Sender)> {
    let (signal, mut sender) = table.take_signal(wanted)?;
    if sender.is_timer {
        sender.uid = timers::taken(sender.pid);
    }
    Some((signal, sender))
}

/// Take back the signals of this timer.
pub fn withdraw_signals(timer: u32) {
    table().withdraw(timer);
}

/// What to do after a system call.
pub enum Next {
    /// Return to user mode with the frame.
    Return,
    /// Run the system call in the frame.
    Call,
    /// The first process has ended.
    Stop,
}

/// How a thread ends: its status for `wait4`, and whether the rest of its
/// process goes on.
struct End {
    status: u32,
    alone: bool,
}

pub fn has_no_new_privs() -> bool {
    table().current().no_new_privs
}

pub fn set_no_new_privs() {
    if let Some(running) = table().current_mut() {
        running.no_new_privs = true;
    }
}

/// Set how soon a process should end when memory runs out.
pub fn set_expendable(pid: u32, wanted: i16, may_lower: bool) -> Result<(), i64> {
    table().set_expendable(pid, wanted, may_lower)
}

/// Set the filter for the system calls of the running thread.
pub fn set_filter(number: u8) {
    if let Some(running) = table().current_mut() {
        running.filter = number;
    }
}

/// Another thread of the running process for which this holds.
pub fn find_other_thread(holds: impl Fn(&Process) -> bool) -> Option<u32> {
    table().find_other_thread(holds)
}

/// Whether this holds for the filter of some living thread.
pub fn any_filter(holds: impl Fn(u8) -> bool) -> bool {
    table().any_filter(holds)
}

/// Give the filter of the running thread to the others of its process.
pub fn share_filter() {
    table().share_filter();
}

/// The running thread wants to make the system call in the frame. It may have asked for
/// a signal instead, and its filter decides whether it may.
pub fn begin_call(frame: &mut IrqFrame) -> Next {
    /// `SYS_SECCOMP` and `SYS_USER_DISPATCH`.
    const FILTERED: i32 = 1;
    const WANTED: i32 = 2;
    match user_dispatch::fate(frame.rip) {
        Fate::Call => {}
        Fate::Signal => return refuse_call(frame, WANTED, 0),
        Fate::End(signal) => return end_at_call(frame, End { status: signal, alone: false }),
    }
    let table = table();
    let filter = table.current().filter;
    if filter == 0 {
        return Next::Call;
    }
    match seccomp::kernel::judge(filter, frame) {
        Verdict::Allow => Next::Call,
        Verdict::Return(result) => {
            frame.rax = result as u64;
            Next::Return
        }
        Verdict::Trap(detail) => refuse_call(frame, FILTERED, detail),
        Verdict::End { signal, alone } => end_at_call(frame, End { status: signal, alone }),
    }
}

/// Send `SIGSYS` instead of making the call in the frame.
fn refuse_call(frame: &mut IrqFrame, code: i32, detail: u32) -> Next {
    const SIGSYS: u32 = 31;
    let fault = Fault {
        signal: SIGSYS, code, address: frame.rip, trap: 0, error: 0, page_address: 0,
        call: Some([detail, frame.rax as u32]),
    };
    match take_fault(frame, &fault) {
        Some(next) => next,
        None => end_at_call(frame, End { status: SIGSYS, alone: false }),
    }
}

fn end_at_call(frame: &mut IrqFrame, end: End) -> Next {
    frame.rdi = 128 + u64::from(end.status);
    go_on(table(), frame, Err(end), false)
}

/// Finish the system call `number` and choose who runs next. `ended` says
/// that the call ended its process; the frame then holds the reason.
pub fn finish_call(frame: &mut IrqFrame, number: u64, ended: bool) -> Next {
    let wanted = take_request();
    let table = table();
    // SAFETY: only the system call in progress uses this word.
    let awaited = unsafe { (address!(AWAITED, *const Awaited)).read() };
    wait_only_for(Awaited::Anything);
    let call = i386::wide_number(frame, number);
    // How the process goes on, or the status it ends with.
    let fate = if ended {
        // An exit call gives a code. Anything else was a fatal signal, which
        // the call reported the way a shell does.
        Err(End {
            status: if matches!(call, nr::EXIT | nr::EXIT_GROUP) {
                (frame.rdi as u32 & 0xff) << 8
            } else {
                frame.rdi as u32 & 0x7f
            },
            alone: call == nr::EXIT,
        })
    } else {
        Ok(match wanted {
            Request::Again(until) => {
                frame.rax = number;
                if let Some(process) = table.current_mut() {
                    process.awaited = awaited;
                }
                State::Retry(table.changes, until)
            }
            Request::Disk(block) => {
                frame.rax = number;
                State::Disk(block, true)
            }
            Request::Sleep(deadline) => State::Sleeping(deadline, i386::rest_of_sleep(frame, number)),
            Request::Futex(futex, bits, until) => {
                // The result is known when the wait ends.
                frame.rax = number;
                State::Futex(futex, bits, until)
            }
            Request::Futexes(names, count, until) => {
                frame.rax = number;
                State::Futexes(names, count, until)
            }
            Request::Lock(lock, owner, until) => {
                frame.rax = number;
                State::Lock(lock, owner, until)
            }
            Request::Lend(child) => State::Lent(child),
            Request::Yield => {
                table.give_way(time());
                State::Ready
            }
            Request::None => State::Ready,
        })
    };
    if !ended && !matches!(wanted, Request::Again(_) | Request::Disk(_)) {
        // SAFETY: the running process's own word.
        unsafe {
            (address!(WAIT_END, *mut u64)).write(0);
            (address!(LIMIT_END, *mut u64)).write(0);
            (address!(DONE, *mut u64)).write(0);
            (address!(PLACE, *mut u64)).write(0);
        }
        signal_state::restore_mask();
        table.changes = table.changes.wrapping_add(1);
    }
    let may_go_on = matches!(wanted, Request::None) && time().wrapping_sub(processors::turn_start()) < TURN;
    go_on(table, frame, fate, may_go_on)
}

/// The timer interrupted the running thread between two instructions, as it does
/// every millisecond. Let others run if this one had its turn, or if one that has
/// waited can go on.
pub fn end_turn(frame: &mut IrqFrame) -> Next {
    rseq::leave_sequence(frame);
    // The others may have ticks at almost the same time.
    if !processors::is_looked_after() && time().wrapping_sub(last_look().load(Ordering::Relaxed)) > TURN / 16 {
        look_around();
    }
    let now = time();
    let may_go_on = now.wrapping_sub(processors::turn_start()) < TURN && !table().has_one_before(now);
    go_on(table(), frame, Ok(State::Ready), may_go_on)
}

/// The running thread needs a page that is on its way from the disk. Let others
/// run before it tries again.
pub fn wait_for_page(frame: &mut IrqFrame) -> Next {
    rseq::leave_sequence(frame);
    go_on(table(), frame, Ok(State::Disk(needed_block(), false)), false)
}

/// The running process used a page that has no frame yet, or one that it shares.
/// Give it the page, or tell what is wrong.
pub fn provide_page(frame: &IrqFrame) -> Outcome {
    const WRITE: u64 = 2;
    const RESERVED_BIT: u64 = 8;
    const EXECUTE: u64 = 16;
    if frame.vector != fault::PAGE_FAULT || frame.error & RESERVED_BIT != 0 {
        return Outcome::Denied;
    }
    memory::provide(fault_address(), frame.error & WRITE != 0, frame.error & EXECUTE != 0)
}

fn fault_address() -> u64 {
    let cr2: u64;
    // SAFETY: reads a control register at CPL0. No page fault has happened
    // since the one of the program.
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
    cr2
}

/// Describe the exception that the running process caused, or return `None`
/// if it is not the process's fault.
pub fn read_fault(frame: &IrqFrame) -> Option<Fault> {
    let address = fault_address();
    Fault::new(
        frame, address, memory::is_mapped(address & !(PAGE - 1), PAGE), raised_math_exceptions(frame.vector),
    )
}

/// The floating-point exceptions behind this vector that are not masked.
fn raised_math_exceptions(vector: u64) -> u32 {
    // The masks are in the order of the status bits.
    match vector {
        fault::X87 => {
            let (mut control, mut status) = (0u16, 0u16);
            // SAFETY: these forms do not wait for the pending exception and
            // write one word each.
            unsafe {
                asm!("fnstcw word ptr [{}]", "fnstsw word ptr [{}]", in(reg) &raw mut control,
                    in(reg) &raw mut status, options(nostack, preserves_flags));
            }
            u32::from(status & !control & 0x3f)
        }
        fault::SIMD => {
            let mut word = 0u32;
            // SAFETY: writes one doubleword.
            unsafe {
                asm!("stmxcsr dword ptr [{}]", in(reg) &raw mut word,
                    options(nostack, preserves_flags));
            }
            word & !(word >> 7) & 0x3f
        }
        _ => 0,
    }
}

/// The running process cannot continue at its instruction: run its handler,
/// or end it and choose who runs next. Without a handler the first process
/// cannot be ended; then the frame is unchanged and the result is `None`.
pub fn take_fault(frame: &mut IrqFrame, fault: &Fault) -> Option<Next> {
    let table = table();
    let mut ending = fault.signal;
    // The signal cannot wait, so one that is blocked or ignored ends the process.
    let blocked = signal_state::blocked() >> (fault.signal - 1) & 1 != 0;
    if let (signal_state::Response::Run(action), false) = (signal_state::response(fault.signal), blocked) {
        let sender = Sender { code: fault.code, ..Sender::KERNEL };
        if prepare_to_switch(table)
            && start_handler(&table.current(), frame, fault.signal, sender, action, Some(fault))
        {
            return Some(Next::Return);
        }
        ending = SIGSEGV;
    }
    if table.current().pid == INIT {
        return None;
    }
    if fault.call.is_none() {
        crash_report::report(fault, frame.rip);
    }
    Some(go_on(table, frame, Err(End { status: ending, alone: false }), false))
}

/// The registers with which a thread that is not running will go on, where it finds its
/// own data, and the part of the floating-point registers that has a fixed form.
pub fn saved_registers(thread: &Process) -> (&'static IrqFrame, Bases, &'static [u8; 512]) {
    // SAFETY: the frame of a thread that was parked, which `save` or `create` has
    // filled. It does not run before the system call in progress has ended.
    let registers = unsafe { &*(memory::alias(thread.registers) as *const Registers) };
    let floating_point = registers.floating_point.0.first_chunk().unwrap_or(&[0; 512]);
    (&registers.frame, registers.bases, floating_point)
}

/// Let the running process go on in this state, or end it with this status,
/// and choose who runs next. `may_go_on` says that its turn is not over.
fn go_on(
    table: &mut Table, frame: &mut IrqFrame, mut fate: Result<State, End>, mut may_go_on: bool,
) -> Next {
    loop {
        send_kernel_signals(table);
        // Here, the present turn is not yet part of the time that the table holds.
        itimer::expire_used(|pid, signal| {
            table.send(Selection::Pid(pid), signal, Sender::KERNEL, |_| true);
        });
        timers::expire_used(|due| send_from_timer(table, due));
        if let Ok(state) = &mut fate {
            if let Some(signal) = act_on_signals(table, frame, state) {
                frame.rdi = 128 + u64::from(signal);
                fate = Err(End { status: signal, alone: false });
            }
        }
        may_go_on &= !table.must_go();
        let running = table.current();
        if !(may_go_on && matches!(fate, Ok(State::Ready))) {
            let now = time();
            table.charge(now.wrapping_sub(processors::turn_start()), now);
        }
        match fate {
            Err(End { status, alone: true }) if table.has_other_threads() => {
                // The other threads find what this one has changed.
                publish(table);
                save_variables(&running);
                threads::end_one(table, &running, status);
                is_loaded().store(false, Ordering::Relaxed);
            }
            Err(_) if running.pid == INIT => {
                end_all(table);
                return Next::Stop;
            }
            Err(End { status, alone }) => {
                // A leader that ended earlier has left the status.
                let status = table.leader_status().filter(|_| alone).unwrap_or(status);
                end(table, &running, status);
                is_loaded().store(false, Ordering::Relaxed);
            }
            Ok(State::Ready) if may_go_on => return Next::Return,
            Ok(state) => {
                table.current_mut().into_iter().for_each(|process| process.state = state);
                publish(table);
                if let State::Lock(_, owner, _) = state {
                    table.lend(owner);
                }
            }
        }
        let before = choose(table, frame, fate.is_ok());
        match state_after(before, frame) {
            Some(state) => fate = Ok(state),
            None => return Next::Call,
        }
        may_go_on = true;
    }
}

/// Another processor has taken the running thread away from this one. Choose another.
pub fn run_other(frame: &mut IrqFrame) -> Next {
    let table = table();
    let before = choose(table, frame, false);
    match state_after(before, frame) {
        Some(state) => go_on(table, frame, Ok(state), true),
        None => Next::Call,
    }
}

/// Wait for a thread that can go on here, and make it the running one. `is_parked` says that
/// the one that ran until now goes on later, with `frame`. Returns the state that the
/// new one was in.
fn choose(table: &mut Table, frame: &mut IrqFrame, is_parked: bool) -> State {
    // SAFETY: as below.
    unsafe { save_in_background(time(), false) };
    let running = table.current();
    let mut must_save = is_parked;
    let mut began = time();
    let (last, before) = loop {
        look_around();
        send_kernel_signals(table);
        if !must_save && is_loaded().load(Ordering::Relaxed) {
            // It belongs to another processor, or was saved, and somebody may look for it.
            publish(table);
        }
        let last = table.current();
        if let Some(before) = table.switch(time()) {
            break (last, before);
        }
        // SAFETY: no system call is in progress, and a living process's
        // page tables are active.
        unsafe { save_in_background(time(), !processors::others_run()) };
        if processors::active() == 1 || must_save && !prepare_to_switch(table) {
            core::hint::spin_loop();
            continue;
        }
        if must_save {
            save(&table.current(), frame, read_bases());
            table.park();
            must_save = false;
        }
        processors::rest(began);
        began = time();
    };
    processors::stop_looking(table.leaves_work);
    processors::start_turn();
    let next = table.current();
    if !must_save || next.thread != running.thread {
        if must_save {
            save(&running, frame, read_bases());
        } else if is_loaded().load(Ordering::Relaxed) {
            save_thread_variables(&last);
            save_variables(&last);
        }
        load(&next, frame);
        let place = processors::current() as u8 + 1;
        if next.last_on != place {
            table.current_mut().into_iter().for_each(|thread| thread.last_on = place);
            rseq::tell_processor();
        }
    }
    before
}

/// How the thread that was in this state goes on now, or `None` if it makes its call again.
fn state_after(before: State, frame: &mut IrqFrame) -> Option<State> {
    Some(match before {
        State::Retry(..) | State::Arrived(true) => return None,
        State::Woken(place) => {
            frame.rax = place.into();
            State::Ready
        }
        State::Arrived(_) => State::Ready,
        State::Futex(_, _, until) | State::Futexes(_, _, until) | State::Lock(_, _, until) if time() >= until => {
            frame.rax = ETIMEDOUT as u64;
            State::Ready
        }
        before => before,
    })
}

/// Copy what others need to know about the running process into the table.
fn publish(table: &mut Table) {
    let Some(process) = table.current_mut() else { return };
    let before = process.common();
    describe(process);
    if process.common() != before {
        table.publish();
    }
}

/// Note in this entry what the variables say about the running process.
fn describe(process: &mut Process) {
    // SAFETY: the running process's own word.
    process.directory = unsafe { (address!(kernel_user_cwd_node, *const u64)).read() };
    // SAFETY: as above.
    process.top = unsafe { (address!(kernel_user_root_node, *const u64)).read() };
    [process.real_user, _, process.saved_user] = credentials::users();
    process.blocked = signal_state::blocked();
    process.forgets_children = signal_state::forgets_children();
    process.namespaces = namespaces::own();
}

/// Let a timer send its signal. Says whether someone gets it.
fn send_from_timer(table: &mut Table, due: timers::Due) -> bool {
    const SI_TIMER: i32 = -2;
    let receiver = if due.thread == 0 { Selection::Pid(due.pid) } else { Selection::Thread(due.thread) };
    let sender = Sender { code: SI_TIMER, pid: due.timer, uid: 0, status: due.value, is_timer: true };
    table.send(receiver, due.signal, sender, |_| true) == 0
}

/// Characters like Ctrl-C signal the foreground group.
fn send_kernel_signals(table: &mut Table) {
    const SIGALRM: u32 = 14;
    itimer::expire(|pid| {
        table.send(Selection::Pid(pid), SIGALRM, Sender::KERNEL, |_| true);
    });
    timers::expire(|due| send_from_timer(table, due));
    let (group, mut signals) = terminal::take_signals();
    while signals != 0 {
        let signal = signals.trailing_zeros() + 1;
        signals &= signals - 1;
        table.send(Selection::Group(group), signal, Sender::KERNEL, |_| true);
    }
}

/// Act on the signals that wait for the running process, which would go on in
/// this state. Returns the signal that ends it, if one does.
fn act_on_signals(table: &mut Table, frame: &mut IrqFrame, state: &mut State) -> Option<u32> {
    // It shares its memory until the child is done, or needs the disk. As on
    // Linux, nothing interrupts that.
    if matches!(state, State::Lent(_) | State::Disk(..)) {
        return None;
    }
    let saves = [nr::FSYNC, nr::FDATASYNC, nr::SYNC, nr::SYNCFS, nr::MSYNC, nr::SYNC_FILE_RANGE];
    if matches!(state, State::Retry(..)) && saves.iter().any(|&number| number == frame.rax) {
        return None;
    }
    loop {
        let own = table.current();
        let first = own.pid == INIT;
        let (signal, sender) = take_from(table, !signal_state::blocked())?;
        let action = match signal_state::response(signal) {
            signal_state::Response::Ignore => continue,
            // Nothing ends the first process but itself. That of a namespace can be
            // killed, but only from outside.
            signal_state::Response::End if first || signal != spaces::SIGKILL && table.leads_space(&own) => continue,
            signal_state::Response::End => return Some(signal),
            signal_state::Response::Run(action) => action,
        };
        interrupt(frame, *state, action.restarts_calls());
        *state = State::Ready;
        if !prepare_to_switch(table) || !start_handler(&table.current(), frame, signal, sender, action, None) {
            return Some(SIGSEGV);
        }
    }
}

/// Give up waiting in a system call, because a handler runs instead.
fn interrupt(frame: &mut IrqFrame, state: State, restart: bool) {
    match state {
        State::Retry(..) => {
            let written = core::mem::take(wait_word());
            let done = core::mem::take(done_word());
            *place_word() = 0;
            // SAFETY: the running process's own word.
            let limit = unsafe { (address!(LIMIT_END, *mut u64)).replace(0) };
            let call = i386::wide_number(frame, frame.rax);
            if written != 0 && matches!(call, nr::WRITE | nr::WRITEV | nr::SENDTO | nr::SENDMSG) {
                frame.rax = written;
                return;
            }
            if matches!(call, nr::OPEN | nr::OPENAT | nr::OPENAT2) {
                named_pipes::give_up(written);
            }
            if done != 0 {
                frame.rax = done;
                return;
            }
            let restartable = matches!(
                call,
                nr::READ | nr::WRITE | nr::READV | nr::WRITEV | nr::WAIT4 | nr::WAITID | nr::OPEN
                    | nr::OPENAT | nr::IOCTL | nr::FLOCK | nr::FCNTL
                    | nr::SENDTO | nr::SENDMSG | nr::RECVFROM | nr::RECVMSG | nr::ACCEPT | nr::ACCEPT4
                    | nr::CONNECT | nr::SENDFILE | nr::COPY_FILE_RANGE
                    | nr::SPLICE | nr::TEE
            );
            // As on Linux, a call on a socket with a time limit does not start again.
            let restartable = restartable && limit == 0;
            if restart && restartable {
                // Both forms of the system call instruction have two bytes.
                frame.rip = frame.rip.wrapping_sub(2);
            } else {
                frame.rax = EINTR as u64;
            }
        }
        State::Futex(_, _, u64::MAX) if restart => frame.rip = frame.rip.wrapping_sub(2),
        // Its time limit is a point in time, so that it can start again.
        State::Lock(..) => frame.rip = frame.rip.wrapping_sub(2),
        State::Futexes(..) if restart => frame.rip = frame.rip.wrapping_sub(2),
        State::Futex(..) | State::Futexes(..) => frame.rax = EINTR as u64,
        State::Sleeping(until, rest) => {
            frame.rax = EINTR as u64;
            let left = crate::syscall::sleep::time_until(until);
            if rest & i386::NARROW_TIME != 0 {
                let rest = rest & !i386::NARROW_TIME;
                if kernel_user_range_writable(rest, 8) != 0 {
                    // SAFETY: as below.
                    unsafe { (rest as *mut [u32; 2]).write_unaligned(left.map(|part| part as u32)) };
                }
            } else if rest != 0 && kernel_user_range_writable(rest, 16) != 0 {
                // SAFETY: just checked; user memory may be unaligned.
                unsafe { (rest as *mut [u64; 2]).write_unaligned(left) };
            }
        }
        _ => {}
    }
}

/// The page that holds the registers of a process while it does not run is
/// free for the kernel while it does.
fn spare_area(process: &Process) -> &'static mut FloatingPoint {
    // SAFETY: a whole frame of this process, seen through the direct map and
    // used by one function at a time.
    unsafe { &mut (*(memory::alias(process.registers) as *mut Registers)).floating_point }
}

/// How much of `FloatingPoint` this processor uses.
fn state_size() -> u64 {
    if !extended_state() {
        return 512;
    }
    let used = core::arch::x86_64::__cpuid_count(0xD, 0).ebx;
    u64::from(used).clamp(576, size_of::<FloatingPoint>() as u64)
}

/// The parts of the state that the operating system has turned on.
fn enabled_parts() -> u64 {
    let low: u32;
    // SAFETY: called only when CR4 allows this instruction.
    unsafe {
        asm!("xgetbv", in("ecx") 0, out("eax") low, out("edx") _,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(low & STATE_PARTS)
}

/// Build the stack of a signal handler and let the process continue there.
fn start_handler(
    process: &Process, frame: &mut IrqFrame, signal: u32, sender: Sender,
    action: signal_state::SignalAction, fault: Option<&Fault>,
) -> bool {
    if action.expects_narrow_frame() {
        return start_narrow_handler(process, frame, signal, sender, action, fault).is_some();
    }
    /// Below the stack pointer a function may keep data of this size.
    const RED_ZONE: u64 = 128;
    let Some((handler, restorer)) = action.entry(crate::mm::user_memory::USER_END) else {
        return false;
    };
    let top = Some(frame.rsp).filter(|_| action.uses_own_stack()).and_then(sigaltstack::top)
        .unwrap_or(frame.rsp.wrapping_sub(RED_ZONE));
    let size = state_size();
    let Some((state, address)) = places(top, size + MAGIC_SIZE) else { return false };
    if kernel_user_range_writable(address, top.wrapping_sub(address)) == 0 {
        return false;
    }

    let area = spare_area(process);
    give_floating_point(area, state, size, 0);
    let mask = signal_state::enter_handler(signal, action);
    let mut saved = SignalFrame::new(
        signal, sender, frame, restorer, mask, sigaltstack::record(frame.rsp), state,
    );
    if let Some(fault) = fault {
        saved.describe(fault);
    }
    // SAFETY: inside the range that was checked.
    unsafe { (address as *mut SignalFrame).write_unaligned(saved) };
    SignalFrame::enter(frame, address, handler, signal);
    usual_floating_point(area);
    true
}

/// Marks a floating-point state that is larger than what `fxsave` writes, and its end.
const MAGIC_START: u32 = 0x4650_5853;
const MAGIC_END: u32 = 0x4650_5845;
const MAGIC_SIZE: u64 = 4;

/// Write the floating-point registers of the running thread to `state`, which has `size` bytes
/// and room for a magic number. There are `before` bytes in front that belong to it.
fn give_floating_point(area: &mut FloatingPoint, state: u64, size: u64, before: u64) {
    save_floating_point(area);
    let source = core::ptr::addr_of_mut!(area.0) as *mut u8;
    // SAFETY: both ranges have `size` bytes and the magic number: `area` is
    // larger, and the caller has checked the stack. Offset 464 is free for software.
    unsafe {
        let note = source.add(464) as *mut u32;
        if extended_state() {
            let whole = before + size + MAGIC_SIZE;
            (note as *mut [u32; 5]).write([MAGIC_START, whole as u32, enabled_parts() as u32, 0, size as u32]);
            ((state + size) as *mut u32).write_unaligned(MAGIC_END);
        } else {
            note.write(0);
        }
        core::ptr::copy_nonoverlapping(source, state as *mut u8, size as usize);
    }
}

/// The same for a 32-bit program.
fn start_narrow_handler(
    process: &Process, frame: &mut IrqFrame, signal: u32, sender: Sender,
    action: signal_state::SignalAction, fault: Option<&Fault>,
) -> Option<()> {
    let (handler, restorer) = action.entry(1 << 32)?;
    let stack = frame.rsp & 0xffff_ffff;
    let top = Some(stack).filter(|_| action.uses_own_stack()).and_then(sigaltstack::top).unwrap_or(stack);
    let size = state_size();
    let is_informed = action.wants_information();
    let (state, address) = narrow_frame::places(top, size + MAGIC_SIZE, is_informed)?;
    if kernel_user_range_writable(address, top.checked_sub(address)?) == 0 {
        return None;
    }
    let area = spare_area(process);
    give_floating_point(area, state + narrow_frame::OLD_STATE, size, narrow_frame::OLD_STATE);
    let old = narrow_frame::old_state(area.0.first_chunk()?);
    // SAFETY: inside the range that was checked.
    unsafe { (state as *mut [u8; narrow_frame::OLD_STATE as usize]).write_unaligned(old) };
    let segments = segment_registers::read();
    let delivery = Delivery {
        signal, sender, fault, restorer, mask: signal_state::enter_handler(signal, action),
        stack: sigaltstack::record(stack), floating_point: state, is_informed,
    };
    let words = narrow_frame::build(frame, &segments, address, &delivery);
    let length = narrow_frame::frame_size(is_informed) as usize;
    // SAFETY: as above, and `words` has as many bytes.
    unsafe { core::ptr::copy_nonoverlapping((&raw const words).cast::<u8>(), address as *mut u8, length) };
    narrow_frame::enter(frame, address, handler, &delivery);
    segment_registers::write(&narrow_frame::segments_of_handler(segments));
    usual_floating_point(area);
    Some(())
}

/// `sigreturn` and `rt_sigreturn` of a 32-bit program.
pub fn return_from_narrow_handler(frame: &mut IrqFrame, is_informed: bool) -> bool {
    // The handler has taken the return address, and the code there the number of the signal
    // from a plain frame.
    let taken = if is_informed { 4 } else { 8 };
    let address = (frame.rsp & 0xffff_ffff).wrapping_sub(taken);
    let length = narrow_frame::frame_size(is_informed);
    let table = table();
    if !prepare_to_switch(table) || kernel_user_range_readable(address, length) == 0 {
        return false;
    }
    let mut words: narrow_frame::Words = [0; _];
    // SAFETY: checked, and `words` has at least as many bytes.
    unsafe { core::ptr::copy_nonoverlapping(address as *const u8, (&raw mut words).cast::<u8>(), length as usize) };
    let Some(restored) = narrow_frame::restore(&words, frame, is_informed) else { return false };
    let state = match restored.floating_point {
        0 => 0,
        old => old + narrow_frame::OLD_STATE,
    };
    if !restore_floating_point(spare_area(&table.current()), state) {
        return false;
    }
    segment_registers::write(&Segments { selectors: restored.selectors, ..segment_registers::read() });
    signal_state::set_blocked(restored.mask);
    if let Some(stack) = restored.stack {
        sigaltstack::set(stack);
    }
    true
}

/// Load the floating-point registers a program starts with.
fn usual_floating_point(area: &mut FloatingPoint) {
    let start = core::ptr::addr_of_mut!(area.0) as *mut u8;
    // SAFETY: the whole area is this function's.
    unsafe {
        core::ptr::write_bytes(start, 0, size_of::<FloatingPoint>());
        reset_floating_point(start as u64);
    }
}

/// `rt_sigreturn`: continue where a signal handler interrupted the process.
/// Returns false if its stack no longer says where.
pub fn return_from_handler(frame: &mut IrqFrame) -> bool {
    const RETURN_ADDRESS: u64 = 8;
    let table = table();
    let address = frame.rsp.wrapping_sub(RETURN_ADDRESS);
    if !prepare_to_switch(table) || kernel_user_range_readable(address, FRAME_SIZE) == 0 {
        return false;
    }
    // SAFETY: checked; the record holds only integers.
    let saved = unsafe { (address as *const SignalFrame).read_unaligned() };
    let area = spare_area(&table.current());
    if !saved.restore(frame) || !restore_floating_point(area, saved.floating_point) {
        return false;
    }
    signal_state::set_blocked(saved.mask);
    sigaltstack::set(saved.stack);
    true
}

fn restore_floating_point(area: &mut FloatingPoint, source: u64) -> bool {
    if source == 0 {
        usual_floating_point(area);
        return true;
    }
    let size = state_size();
    if kernel_user_range_readable(source, size) == 0 {
        return false;
    }
    save_floating_point(area); // Tells which bits MXCSR has.
    let start = core::ptr::addr_of_mut!(area.0) as *mut u8;
    // SAFETY: the source was checked and the area is larger than `size`. The
    // program may have changed everything, so whatever the processor would
    // refuse to load is cleared.
    unsafe {
        let mxcsr = start.add(24) as *mut u32;
        let bits = match (start.add(28) as *const u32).read() {
            0 => 0xffbf,
            bits => bits,
        };
        core::ptr::copy_nonoverlapping(source as *const u8, start, size as usize);
        mxcsr.write(mxcsr.read() & bits);
        if extended_state() {
            let header = start.add(512) as *mut u64;
            header.write(header.read() & enabled_parts());
            core::ptr::write_bytes(header.add(1), 0, 7);
        }
    }
    load_floating_point(area);
    true
}

/// The first process has ended: free the memory of all processes. Its own
/// address space and the shared files are cleared before the next one starts.
fn end_all(table: &mut Table) {
    processors::end_all(table);
    // SAFETY: the first root is live until the next program is loaded, and
    // the way back to the loader needs it.
    unsafe { memory::set_root(first_root()) };
    while let Some((thread, memory_in_use, process_goes_on)) = table.take_any() {
        if !memory_in_use && thread.root != 0 && thread.root != first_root() {
            memory::free_space(thread.root);
        }
        if !process_goes_on {
            // Those of the first process are closed when the next one starts.
            if thread.pid != INIT {
                free_descriptors(&thread);
            }
            memory::free_frame(thread.variables);
            memory::free_frame(thread.records);
        }
        memory::free_frame(thread.registers);
    }
    table.reset();
}

/// Free the table of descriptors of a process that does not run.
fn free_descriptors(process: &Process) {
    if let Some(parts) = fd_table::whole::of(process) {
        fd_table::whole::free(parts);
    }
}

/// Close what the running process holds and leave a zombie.
fn end(table: &mut Table, running: &Process, status: u32) {
    threads::end_others(table);
    itimer::stop(running.pid);
    timers::stop(running.pid);
    semaphores::end(running.pid);
    // Other processes may share the memory of these locks.
    threads::give_up_locks(table, running);
    let mut first = 0;
    while let Some(fd) = fd_table::next_open(first) {
        fd_table::kernel_user_fd_release_impl(fd);
        first = fd + 1;
    }
    fd_table::whole::free(fd_table::whole::replace([0; fd_table::PARTS]));
    // Leave the page tables before their frames are freed. The first process
    // is always there.
    if let Some(first) = table.find(INIT) {
        // SAFETY: a live process's root.
        unsafe { memory::set_root(first.root) };
    }
    if !table.memory_in_use(running.root) {
        release_memory(running.root);
    }
    memory::free_frame(running.registers);
    memory::free_frame(running.variables);
    memory::free_frame(running.records);
    if let Some(group) = terminal::leader_ended(running.pid) {
        const SIGHUP: u32 = 1;
        const SIGCONT: u32 = 18;
        for signal in [SIGHUP, SIGCONT] {
            table.send(Selection::Group(group), signal, Sender::KERNEL, |_| true);
        }
    }
    if let Some(process) = table.current_mut() {
        [process.real_user, _, process.saved_user] = credentials::users();
    }
    table.end_current(status);
    if running.namespaces.mounts != Network::FIRST {
        view::forget_unused(uses_view);
    }
    if running.namespaces.ipc != 0 {
        semaphores::forget_unused(|ipc| table.uses_semaphores(ipc));
        shared_segments::forget_unused(|ipc| table.uses_semaphores(ipc));
    }
    crate::mm::user_memory::memory_files::kernel::free_closed();
}

const CLONE_SIGNAL: u64 = 0xff;
const CLONE_VM: u64 = 0x100;
/// The working directory, the root and the mask for new files are shared.
const CLONE_FS: u64 = 0x200;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_THREAD: u64 = 0x1_0000;
/// Threads share the working directory, the open files and signal handlers,
/// whose flags therefore come together. The last two flags change nothing.
const CLONE_THREAD_SHARES: u64 = CLONE_VM | CLONE_FS | 0x400 | 0x800;
const CLONE_THREAD_ACCEPTED: u64 = CLONE_THREAD | CLONE_THREAD_SHARES | 0x4_0000 | 0x40_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
/// The low byte is the signal for the parent; the others change nothing for
/// a new process or are hints.
const CLONE_ACCEPTED: u64 = CLONE_SIGNAL | CLONE_VM | CLONE_FS | CLONE_VFORK | CLONE_SETTLS | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | NEW_USERS | NEW_NETWORK | NEW_IPC | NEW_PROCESSES
    | NEW_MOUNTS;

/// `fork`, `vfork` and `clone`.
pub fn create(frame: &IrqFrame) -> i64 {
    let (flags, stack, parent_tid, child_tid, tls) = match frame.rax {
        nr::FORK => (u64::from(SIGCHLD), 0, 0, 0, 0),
        nr::VFORK => (CLONE_VM | CLONE_VFORK | u64::from(SIGCHLD), 0, 0, 0, 0),
        // For a 32-bit program the last two are the other way round.
        _ if i386::is_narrow(frame) => (frame.rdi, frame.rsi, frame.rdx, frame.r8, frame.r10),
        _ => (frame.rdi & 0xffff_ffff, frame.rsi, frame.rdx, frame.r10, frame.r8),
    };
    let thread = flags & CLONE_THREAD != 0;
    // Processes can share memory only while the parent waits for the child.
    let possible = if thread {
        flags & !(CLONE_ACCEPTED | CLONE_THREAD_ACCEPTED) == 0 && flags & (NEW_USERS | NEW_NETWORK | NEW_IPC | NEW_PROCESSES | NEW_MOUNTS) == 0
            && flags & (CLONE_THREAD_SHARES | CLONE_VFORK) == CLONE_THREAD_SHARES
    } else {
        flags & !CLONE_ACCEPTED == 0 && flags & (CLONE_VM | CLONE_VFORK) != CLONE_VM
            // With its new rights the child could change the root of its parent.
            && (flags & CLONE_FS == 0 || flags & (NEW_USERS | NEW_MOUNTS) == 0)
    };
    if !possible {
        return EAGAIN;
    }
    let is_narrow = i386::is_narrow(frame);
    let mut bases = read_bases();
    if flags & CLONE_SETTLS != 0 {
        if is_narrow {
            if kernel_user_range_readable(tls, 16) == 0 {
                return EFAULT;
            }
            // SAFETY: just checked; user memory may be unaligned.
            let wanted = unsafe { (tls as *const super::segments::Description).read_unaligned() };
            if bases.segments.describe(wanted).is_err() {
                return EINVAL;
            }
            let [fs, gs] = bases.segments.bases();
            (bases.fs, bases.gs) = (fs.unwrap_or(bases.fs), gs.unwrap_or(bases.gs));
        } else if tls >= crate::mm::user_memory::USER_END {
            return EPERM;
        } else {
            bases.fs = tls;
        }
    }
    if flags & CLONE_PARENT_SETTID != 0 && kernel_user_range_writable(parent_tid, 4) == 0 {
        return EFAULT;
    }
    let own_namespaces = namespaces::own();
    if thread && own_namespaces.processes != own_space() {
        return EINVAL;
    }
    let child_namespaces = match namespace::new_namespaces(flags) {
        Ok(new) => new,
        Err(error) => return error,
    };
    let table = table();
    if !table.has_room() {
        return EAGAIN;
    }
    if !table.takes_processes(child_namespaces.processes) {
        return ENOMEM;
    }
    if !prepare_to_switch(table) {
        return ENOMEM;
    }

    let borrowed = flags & CLONE_VM != 0;
    // A new process does not get the number of a directory in use.
    publish(table);
    let own = table.current();
    let mut child = Process { pid: if thread { own.pid } else { 0 }, ..Process::NONE };
    child.registers = memory::zero_frame();
    child.started = time();
    [child.variables, child.records] = if thread {
        [own.variables, own.records]
    } else {
        [memory::zero_frame(), memory::zero_frame()]
    };
    let descriptors = if thread { None } else { fd_table::whole::copy() };
    let root = if borrowed { Some(own.root) } else { memory::copy_space() };
    let pid = match root {
        Some(root) if child.registers != 0 && child.variables != 0 && child.records != 0 && (thread || descriptors.is_some()) => {
            if !thread {
                memory::copy_frame(own.records, child.records);
            }
            child.root = root;
            child.exit_signal = if !thread && flags & CLONE_SIGNAL <= 64 { (flags & CLONE_SIGNAL) as u32 } else { 0 };
            describe(&mut child);
            child.namespaces = child_namespaces;
            table.add_child(child)
        }
        _ => None,
    };
    let Some(pid) = pid else {
        if let (Some(root), false) = (root, borrowed) {
            memory::free_space(root);
        }
        memory::free_frame(child.registers);
        if !thread {
            memory::free_frame(child.variables);
            fd_table::whole::free(descriptors.unwrap_or([0; fd_table::PARTS]));
            memory::free_frame(child.records);
        }
        return ENOMEM;
    };

    if !thread && flags & CLONE_FS != 0 {
        table.share_view(pid);
    }

    let mut start = if is_narrow { i386::original(frame) } else { *frame };
    start.rax = 0;
    if stack != 0 {
        start.rsp = stack;
    }
    let clear_tid = if flags & CLONE_CHILD_CLEARTID != 0 { child_tid } else { 0 };
    let (variables, length) = thread_variables();
    let mut kept = [0u8; THREAD_VARIABLES];
    let capabilities = crate::user_capabilities::current_sets();
    namespace::enter(child_namespaces);
    // SAFETY: the running thread's own variables, which fit. They are changed
    // to what the child starts with and then restored.
    unsafe {
        core::ptr::copy_nonoverlapping(variables, kept.as_mut_ptr(), length);
        set_tid_address::replace(clear_tid);
        robust_list::kernel_user_set_robust_list(0, robust_list::ROBUST_LIST_HEAD_SIZE);
        user_dispatch::reset();
        if thread {
            sigaltstack::reset();
            rseq::reset();
        }
        let own_descriptors = descriptors.map(fd_table::whole::replace);
        save(&child, &start, bases);
        own_descriptors.map(fd_table::whole::replace);
        core::ptr::copy_nonoverlapping(kept.as_ptr(), variables, length);
    }
    namespaces::set_own(own_namespaces);
    crate::user_capabilities::publish_sets(capabilities);
    let mut first = 0;
    while let Some(fd) = fd_table::next_open(first).filter(|_| !thread) {
        fd_table::kernel_user_fd_acquire_impl(fd, fd_table::kernel_user_fd_state_impl(fd));
        first = fd + 1;
    }

    if flags & CLONE_CHILD_SETTID != 0 {
        // As on Linux, a bad address is ignored.
        let space = if thread { own.space } else { child_namespaces.processes };
        memory::write_word(child.root, child_tid, table.shown_in(pid, space));
    }
    // The process shares its frames now, so it may need a new one to write to.
    if flags & CLONE_PARENT_SETTID != 0 && kernel_user_range_writable(parent_tid, 4) != 0 {
        // SAFETY: just checked.
        unsafe { (parent_tid as *mut u32).write_unaligned(table.shown(pid)) };
    }
    if flags & CLONE_VFORK != 0 {
        request(Request::Lend(pid));
    }
    i64::from(pid)
}

const ENOMEM: i64 = -12;

/// Where the running thread keeps the names of the futexes that it waits for.
pub(super) fn futex_names() -> Option<&'static mut [Name; MOST_FUTEXES]> {
    let table = table();
    if !prepare_to_switch(table) {
        return None;
    }
    let registers = memory::alias(table.current().registers) as *mut Registers;
    // SAFETY: the thread's own frame, of which only a waiting thread uses this part.
    Some(unsafe { &mut (*registers).futexes })
}

/// Give the running process what it needs to be switched away from. Only the
/// first process can lack it.
fn prepare_to_switch(table: &mut Table) -> bool {
    let Some(process) = table.current_mut() else { return false };
    if process.root == 0 {
        process.root = memory::current_root();
    }
    if process.registers == 0 {
        process.registers = memory::zero_frame();
    }
    if process.variables == 0 {
        process.variables = memory::zero_frame();
    }
    if process.records == 0 {
        process.records = memory::zero_frame();
    }
    process.registers != 0 && process.variables != 0 && process.records != 0
}

const WNOHANG: u32 = 1;
const WEXITED: u32 = 4;
const WNOWAIT: u32 = 0x0100_0000;
const RUSAGE_BYTES: u64 = getrusage::RUSAGE_SIZE as u64;
const SIGINFO_BYTES: u64 = 128;

fn clear(address: u64, length: u64) {
    // SAFETY: the caller has checked that the process may write the range.
    unsafe { core::ptr::write_bytes(address as *mut u8, 0, length as usize) };
}

/// `wait4`, after its options were checked.
pub fn wait4(pid: i32, status: u64, options: u32, usage: u64) -> i64 {
    let table = table();
    let children = Selection::from_argument(pid, table.current().group);
    let found = match table.wait(children, false) {
        Ok(Some(found)) => found,
        Ok(None) if options & WNOHANG != 0 => return 0,
        Ok(None) => {
            wait_only_for(Awaited::Child);
            wait_for_others();
            return EINTR;
        }
        Err(error) => return error,
    };
    if (status != 0 && kernel_user_range_writable(status, 4) == 0)
        || (usage != 0 && kernel_user_range_writable(usage, RUSAGE_BYTES) == 0)
    {
        return EFAULT;
    }
    if status != 0 {
        // SAFETY: checked above; user memory may be unaligned.
        unsafe { (status as *mut u32).write_unaligned(found.1) };
    }
    if usage != 0 {
        // SAFETY: checked above.
        unsafe { getrusage::write(usage, table.time_of_child(found.0)) };
    }
    let shown = table.shown(found.0);
    let _ = table.wait(Selection::Pid(found.0), true);
    i64::from(shown)
}

/// `waitid`, after its options were checked. `info` receives a `siginfo_t`.
pub fn waitid(kind: u32, id: u32, info: u64, options: u32, usage: u64) -> i64 {
    const CLD_EXITED: u32 = 1;
    const CLD_KILLED: u32 = 2;
    const CLD_TRAPPED: u32 = 4;
    let is_stop = |&(_, status): &(u32, u32)| status & 0xff == 0x7f;
    let table = table();
    let children = match kind {
        0 => Selection::Any,
        1 => Selection::Pid(id),
        2 => Selection::Group(if id == 0 { table.current().group } else { id }),
        _ => return EINVAL,
    };
    let found = match table.wait(children, false) {
        Ok(found) if options & WEXITED != 0 => found,
        // Who stops a thread is told in any case.
        Ok(found) => found.filter(is_stop),
        Err(error) => return error,
    };
    if found.is_none() && options & WNOHANG == 0 {
        wait_only_for(Awaited::Child);
        wait_for_others();
        return EINTR;
    }
    if (info != 0 && kernel_user_range_writable(info, SIGINFO_BYTES) == 0)
        || (usage != 0 && kernel_user_range_writable(usage, RUSAGE_BYTES) == 0)
    {
        return EFAULT;
    }
    if usage != 0 {
        // SAFETY: checked above.
        unsafe { getrusage::write(usage, found.map_or(0, |(pid, _)| table.time_of_child(pid))) };
    }
    if info != 0 {
        clear(info, SIGINFO_BYTES);
        if let Some((pid, status)) = found {
            let signal = status & 0x7f;
            let (code, value) = match signal {
                0 => (CLD_EXITED, status >> 8),
                0x7f => (CLD_TRAPPED, status >> 8),
                _ => (CLD_KILLED, signal),
            };
            for (offset, word) in [(0, SIGCHLD), (8, code), (16, table.shown(pid)), (24, value)] {
                // SAFETY: inside the record checked above.
                unsafe { (info.wrapping_add(offset) as *mut u32).write_unaligned(word) };
            }
        }
    }
    if let Some((pid, _)) = found.filter(|_| options & WNOWAIT == 0) {
        let _ = table.wait(Selection::Pid(pid), true);
    }
    0
}
