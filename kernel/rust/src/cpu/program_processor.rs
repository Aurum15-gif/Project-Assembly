//! What a started processor needs of its own while it runs programs: descriptor tables, stacks,
//! the registers that the first processor has, and an entry for system calls.
//!
//! Its memory begins with the stack for the kernel, then come those for double faults, NMIs and
//! machine checks, and a page with the tables. No stack is ever full, so nothing guards them.

use super::bsp_descriptors::{kernel::load_tables, tss, tss_descriptor};
use super::descriptor_storage::gdt64;
use super::syscall_msr::{kernel as msr, *};
use super::user_descriptors::{GDT_BYTES, GDT_TSS_OFFSET, TSS_SELECTOR};
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const PAGE: u64 = 4096;
pub const STACK: u64 = 4 * PAGE;
pub const BYTES: u64 = 8 * PAGE;
const TABLES: u64 = 7 * PAGE;
const TSS: u64 = TABLES + 256;
const OLD_GDTR: u64 = TABLES + 512;

/// `SYSCALL` exists, and pages can forbid execution.
const EFER_TAKEN: u64 = EFER_SCE | 1 << 11;

/// CR0, CR4, XCR0 and EFER of the first processor.
static REGISTERS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

fn registers() -> &'static [AtomicU64; 4] {
    // SAFETY: a resident static that is only used atomically.
    unsafe { &*address!(REGISTERS, *const [AtomicU64; 4]) }
}

const OSXSAVE: u64 = 1 << 18;
const FIVE_LEVELS: u64 = 1 << 12;

/// CR4, for the bits that the firmware chose and nobody changes. It is read only once: in a
/// virtual machine on an AMD processor, every reading of the register goes to the host.
#[inline]
fn choices() -> u64 {
    static CHOICES: AtomicU64 = AtomicU64::new(0);
    // SAFETY: a resident static that is only used atomically.
    let choices = unsafe { &*address!(CHOICES, *const AtomicU64) };
    match choices.load(Relaxed) {
        // It is never zero in long mode.
        0 => note_choices(choices),
        cr4 => cr4,
    }
}

#[cold]
#[inline(never)]
fn note_choices(choices: &AtomicU64) -> u64 {
    let cr4: u64;
    // SAFETY: reads a control register at CPL0.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    choices.store(cr4, Relaxed);
    cr4
}

/// Whether the processors save the extended state of programs with `xsave`.
#[inline]
pub fn has_extended_state() -> bool {
    choices() & OSXSAVE != 0
}

/// How many levels the page tables have.
#[inline]
pub fn page_table_levels() -> u32 {
    if choices() & FIVE_LEVELS != 0 { 5 } else { 4 }
}

/// Note the registers that the others take over.
pub fn note_registers() {
    let (cr0, cr4): (u64, u64);
    // SAFETY: reads control registers at CPL0; XCR0 exists when CR4 says so.
    let values = unsafe {
        asm!("mov {}, cr0", "mov {}, cr4", out(reg) cr0, out(reg) cr4, options(nomem, nostack, preserves_flags));
        let (mut low, mut high) = (0u32, 0u32);
        if cr4 & OSXSAVE != 0 {
            asm!("xgetbv", in("ecx") 0, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
        }
        [cr0, cr4, u64::from(high) << 32 | u64::from(low), msr::read_msr(MSR_EFER)]
    };
    for (word, value) in registers().iter().zip(values) {
        word.store(value, Relaxed);
    }
}

/// The addresses of processor `number`'s entries for system calls, the one for 32-bit code second.
fn entries(number: usize) -> [u64; 2] {
    extern "sysv64" {
        fn program_entries();
    }
    let first = address!(program_entries) + (number as u64 - 1) * 128;
    [first, first + 64]
}

/// Make this processor ready for programs. `memory` has `BYTES` bytes, only for it.
///
/// # Safety
/// This is started processor `number`, not the first, with interrupts off. `note_registers`
/// has run, and `memory` is mapped wherever the kernel is.
pub unsafe fn join(number: usize, memory: u64) {
    // SAFETY: the caller's memory, the registers of a processor like this one, and tables
    // that stay until `leave`.
    unsafe {
        let (gdt, own_tss) = (memory + TABLES, memory + TSS);
        core::ptr::copy_nonoverlapping(address!(gdt64, *const u8), gdt as *mut u8, GDT_BYTES as usize);
        ((gdt + GDT_TSS_OFFSET as u64) as *mut [u8; 16]).write(tss_descriptor(own_tss));
        let top = memory + STACK;
        (own_tss as *mut [u8; 104]).write(tss(top, [top + PAGE, top + 2 * PAGE, top + 3 * PAGE]));
        asm!("sgdt [{}]", in(reg) memory + OLD_GDTR, options(nostack, preserves_flags));
        load_tables(gdt, TSS_SELECTOR);

        let [cr0, cr4, xcr0, efer] = registers().each_ref().map(|word| word.load(Relaxed));
        asm!("mov cr0, {}", "mov cr4, {}", in(reg) cr0, in(reg) cr4, options(nostack, preserves_flags));
        if cr4 & OSXSAVE != 0 {
            asm!("xsetbv", in("ecx") 0, in("eax") xcr0 as u32, in("edx") (xcr0 >> 32) as u32,
                options(nostack, preserves_flags));
        }
        msr::write_msr(MSR_EFER, msr::read_msr(MSR_EFER) | efer & EFER_TAKEN);
        let [entry, narrow_entry] = entries(number);
        msr::set_entries(entry, narrow_entry);
    }
}

/// Go back to the tables from before `join`.
///
/// # Safety
/// As for `join`, after it, on the stack that the processor had then.
pub unsafe fn leave(memory: u64) {
    const OLD_TSS: u16 = 0x28;
    const BUSY: u8 = 2;
    // SAFETY: `join` stored the old table's place. Its task segment may only be loaded
    // when it is not marked as in use.
    unsafe {
        let old = ((memory + OLD_GDTR + 2) as *const u64).read_unaligned();
        let access = (old + u64::from(OLD_TSS) + 5) as *mut u8;
        access.write_volatile(access.read_volatile() & !BUSY);
        load_tables(old, OLD_TSS);
        asm!("lgdt [{}]", in(reg) memory + OLD_GDTR, options(nostack, preserves_flags));
    }
}
