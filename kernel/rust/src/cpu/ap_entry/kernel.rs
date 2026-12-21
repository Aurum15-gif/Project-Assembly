//! AP long-mode landing continuation. The trampoline transfers control
//! here only after validating the per-CPU record, code pages and private stack.

use super::{
    entry_inputs_valid,
    ApCpuLocal,
    AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY,
    AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED,
    AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY,
    AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY,
    AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED,
};
use core::ptr;
use core::sync::atomic::{fence, Ordering};

extern "sysv64" {
    fn arch_init_ap_descriptors(cpu_local: u64, stack_top: u64) -> u32;
    fn ap_trampoline_validate_local_cache(context: u64) -> u32;
    fn kernel_scheduler_ap_init(cpu_local: u64) -> u32;
}

extern "C" {
    static mut ap_startup_local_cache_stage: u32;
    static mut ap_startup_local_cache_context: u8;
}

macro_rules! address_of {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: RIP-relative LEA materializes a linked kernel data symbol
        // without a GOT reference or memory access.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) value,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }};
}

#[cold]
fn halt_ap() -> ! {
    // SAFETY: this is the fail-closed AP stop path; it disables interrupts
    // and halts forever without touching memory or returning to the caller.
    unsafe {
        core::arch::asm!(
            "cli",
            "2:",
            "hlt",
            "jmp 2b",
            options(noreturn)
        );
    }
}

/// RDI=CPU-local record, RSI=APIC ID, RDX=launch generation, RCX=root generation.
///
/// # Safety
/// The trampoline must have validated and mapped the complete CPU-local record,
/// kernel entry code and private AP stack before transferring control here.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_ap_entry_rust(
    cpu_local: u64,
    apic_id: u32,
    launch_generation: u64,
    root_generation: u64,
) -> ! {
    // SAFETY: CLI/CLD only update local processor flags. The AP must remain
    // interrupt-disabled until its private descriptors and scheduler frame exist.
    unsafe {
        core::arch::asm!("cli", "cld", options(nostack));
    }

    if !entry_inputs_valid(cpu_local, launch_generation, root_generation) {
        halt_ap();
    }

    let record = cpu_local as *mut ApCpuLocal;
    // SAFETY: the entry contract guarantees a mapped, aligned ApCpuLocal
    // record; compile-time layout assertions bind its Rust fields to the
    // shared trampoline ABI. Volatile writes publish AP-owned identity.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*record).apic_id), apic_id);
        ptr::write_volatile(ptr::addr_of_mut!((*record).launch_generation), launch_generation);
        ptr::write_volatile(ptr::addr_of_mut!((*record).root_generation), root_generation);
    }

    // SAFETY: the same validated record remains mapped for the entire AP entry.
    let stack_top = unsafe { ptr::read_volatile(ptr::addr_of!((*record).stack_top)) };
    if stack_top == 0 {
        halt_ap();
    }

    // SAFETY: the trampoline supplied the mapped CPU-local record and its
    // private stack; this legacy descriptor installer consumes that ABI pair.
    if unsafe { arch_init_ap_descriptors(cpu_local,stack_top) } != 0 {
        halt_ap();
    }

    // SAFETY: the record is AP-owned and mapped by the trampoline contract.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY);
    }

    let context = address_of!(ap_startup_local_cache_context);
    // SAFETY: the exported context is a BSP-published, immutable cache-check
    // record whose full mapping is retained until all APs finish qualification.
    if unsafe { ap_trampoline_validate_local_cache(context) } == 0 {
        // SAFETY: the cache stage is a linked, aligned u32 diagnostic updated
        // by the validator before it returns failure.
        let stage = unsafe {
            ptr::read_volatile(address_of!(ap_startup_local_cache_stage) as *const u32)
        };

        // SAFETY: the AP owns this mapped CPU-local record and publishes the
        // diagnostic before the FAILED state, matching the existing ABI order.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*record).cache_error), stage);
            ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED);
        }
        fence(Ordering::SeqCst);
        halt_ap();
    }

    // SAFETY: the AP owns the live record; publish READY only after successful
    // local PAT/MTRR qualification and clear any stale diagnostic.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY);
        ptr::write_volatile(ptr::addr_of_mut!((*record).cache_error), 0);
    }
    fence(Ordering::SeqCst);

    // SAFETY: the AP owns this mapped record; the scheduler may observe
    // descriptor readiness only after the preceding cache gate has passed.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*record).descriptor_state),AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY);
    }
    fence(Ordering::SeqCst);

    // SAFETY: kernel_scheduler_ap_init receives the mapped per-CPU record and
    // constructs its first scheduler frame on the already reserved AP stack.
    if unsafe { kernel_scheduler_ap_init(cpu_local) } != 0 {
        fence(Ordering::SeqCst);
        halt_ap();
    }

    // SAFETY: the scheduler publishes this field before reporting success;
    // the validated CPU-local record remains mapped and AP-owned.
    let frame = unsafe {
        ptr::read_volatile(ptr::addr_of!((*record).scheduler_current_thread))
    };
    if frame == 0 {
        fence(Ordering::SeqCst);
        halt_ap();
    }

    fence(Ordering::SeqCst);
    // SAFETY: publish ARRIVED only after descriptors, cache qualification and
    // a nonzero initial scheduler frame are ready for the trampoline observer.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*record).state),AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED);
    }
    fence(Ordering::SeqCst);

    // SAFETY: the scheduler frame is nonzero and points to the complete
    // register/IRETQ frame it just initialized on the private mapped stack.
    // The restore sequence deliberately does not return to this function.
    unsafe {
        core::arch::asm!(
            "mov rsp, {frame}",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rbp",
            "pop rdx",
            "pop rcx",
            "pop rbx",
            "pop rax",
            "add rsp, 16",
            "iretq",
            frame = in(reg) frame,
            options(noreturn)
        );
    }
}
