//! Boot-processor driver for the interrupt check.

use super::Returned;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::{asm, global_asm};
use core::mem::{offset_of, zeroed};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

// SAFETY: the record holds only integers.
static mut RETURNED: Returned = unsafe { zeroed() };

extern "sysv64" {
    static kernel_breakpoint_count: AtomicU64;
    static kernel_irq_smoke_count: AtomicU64;
    static kernel_irq_smoke_frame_error: AtomicU64;
    static kernel_apic_timer_ticks: AtomicU64;
    fn kernel_irq_smoke_handler(frame: u64);
    fn arch_register_timer_irq_handler(handler: u64) -> u32;
    fn kernel_measure_bsp_timer(probe: u32) -> u32;
    fn interrupt_check_breakpoint();
}

// Fill every register, run a breakpoint, and record what came back. RSP is
// restored from memory before the stack is used again.
global_asm!(
    ".global interrupt_check_breakpoint",
    ".type interrupt_check_breakpoint,@function",
    "interrupt_check_breakpoint:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov rax, 0x01010101",
    "mov rbx, 0x02020202",
    "mov rcx, 0x03030303",
    "mov rdx, 0x04040404",
    "mov rbp, 0x05050505",
    "mov rsi, 0x06060606",
    "mov rdi, 0x07070707",
    "mov r8, 0x08080808",
    "mov r9, 0x09090909",
    "mov r10, 0x0a0a0a0a",
    "mov r11, 0x0b0b0b0b",
    "mov r12, 0x0c0c0c0c",
    "mov r13, 0x0d0d0d0d",
    "mov r14, 0x0e0e0e0e",
    "mov r15, 0x0f0f0f0f",
    "mov qword ptr [rip + {returned} + {rsp_before}], rsp",
    "std",
    "int3",
    "mov qword ptr [rip + {returned} + {rsp}], rsp",
    "mov rsp, qword ptr [rip + {returned} + {rsp_before}]",
    "pushfq",
    "pop qword ptr [rip + {returned} + {rflags}]",
    "cld",
    "mov qword ptr [rip + {returned} + 0], rax",
    "mov qword ptr [rip + {returned} + 8], rbx",
    "mov qword ptr [rip + {returned} + 16], rcx",
    "mov qword ptr [rip + {returned} + 24], rdx",
    "mov qword ptr [rip + {returned} + 32], rbp",
    "mov qword ptr [rip + {returned} + 40], rsi",
    "mov qword ptr [rip + {returned} + 48], rdi",
    "mov qword ptr [rip + {returned} + 56], r8",
    "mov qword ptr [rip + {returned} + 64], r9",
    "mov qword ptr [rip + {returned} + 72], r10",
    "mov qword ptr [rip + {returned} + 80], r11",
    "mov qword ptr [rip + {returned} + 88], r12",
    "mov qword ptr [rip + {returned} + 96], r13",
    "mov qword ptr [rip + {returned} + 104], r14",
    "mov qword ptr [rip + {returned} + 112], r15",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    ".size interrupt_check_breakpoint, .-interrupt_check_breakpoint",
    returned = sym RETURNED,
    rsp = const offset_of!(Returned, rsp),
    rflags = const offset_of!(Returned, rflags),
    rsp_before = const offset_of!(Returned, rsp_before),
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

macro_rules! count {
    ($symbol:path) => {{
        let counter = address!($symbol) as *const AtomicU64;
        // SAFETY: the symbol names a resident counter.
        unsafe { &*counter }.load(Relaxed)
    }};
}

fn print(text: &'static core::ffi::CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn breakpoint_returns() -> bool {
    let record = address!(RETURNED) as *const Returned;
    // SAFETY: the interrupt table is loaded, and only this processor runs.
    let returned = unsafe {
        interrupt_check_breakpoint();
        record.read_volatile()
    };
    returned.intact() && count!(kernel_breakpoint_count) == 1
}

/// Register the timer callback, and check that it cannot be replaced and that
/// a software interrupt reaches it once with a correct frame.
fn callback_runs() -> bool {
    let handler = address!(kernel_irq_smoke_handler);
    // SAFETY: the handler is resident kernel code for this vector.
    if unsafe { arch_register_timer_irq_handler(handler) } != 0 {
        return false;
    }
    // SAFETY: as above; the second registration must fail.
    if unsafe { arch_register_timer_irq_handler(handler) } != 1 {
        return false;
    }
    // SAFETY: the vector restores all registers and flags.
    unsafe { asm!("int 0x20") };
    count!(kernel_irq_smoke_count) == 1 && count!(kernel_irq_smoke_frame_error) == 0
}

/// Check the interrupt path and leave the timer running with interrupts off,
/// or report the failure and halt. `probe` is the APIC discovery status.
///
/// # Safety
/// Only the boot processor runs, on the kernel root with the interrupt table
/// loaded and interrupts off, once per boot.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_interrupts_check(probe: u32) {
    let failed = if !breakpoint_returns() {
        c"Project Assembly: recoverable breakpoint exception smoke failed\r\n"
    } else {
        print(c"Project Assembly: recoverable breakpoint exception preserved all GPRs, RSP, and DF/IF RFLAGS through IRETQ\r\n");
        if !callback_runs() {
            c"Project Assembly: software interrupt vector 32 dispatch smoke failed\r\n"
        } else {
            print(c"Project Assembly: software interrupt vector 32 frame, error-code, IF-clear, dispatch, duplicate-registration, and IRET smoke passed\r\n");
            // SAFETY: the callback is registered. The measurement rejects a
            // missing or unmapped APIC and returns with interrupts off.
            let status = unsafe { kernel_measure_bsp_timer(probe) };
            let ticks = count!(kernel_apic_timer_ticks);
            if status == 0 && ticks != 0 {
                print(c"Project Assembly: APIC timer ticks counted on serial for 1 s: ");
                // SAFETY: the serial port is ready.
                unsafe { arch_serial_write_hex64(ticks) };
                return;
            }
            c"Project Assembly: APIC timer failed to deliver ticks during the one-second test\r\n"
        }
    };
    print(failed);
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() };
}
