# BSP preemptive scheduler (Milestone 187)

The Stage 2 scheduler is a small, preemptive round-robin scheduler for the
bootstrap processor. It starts two kernel threads on separate 16-KiB stacks
and alternates them on the existing periodic local-APIC vector-32 timer.

Each timer interrupt creates the normalized 176-byte IRQ frame. In
64-bit mode the processor always saves RIP, CS, RFLAGS, RSP and SS, even
without a privilege or IST stack switch. The callback counts the tick and
sends the mode-specific local-APIC EOI before selecting a thread. It saves the
interrupted thread's complete frame pointer and publishes the next thread's
complete frame. The timer ISR changes its restore stack to that frame before
restoring registers and executing IRETQ.

The first timer interrupt switches from the bootstrap HLT loop to thread A.
Subsequent ticks alternate between A and B. Synthetic frames use the shared
IRQ_FRAME offsets, kernel CS selector, and RFLAGS with IF clear so a new
thread starts without an interrupt window before its first operation. Each
thread bootstrap explicitly selects its private 16-KiB stack and reserves the
SysV call-alignment slot before using the stack. Threads write one character
per time slice, then execute STI/HLT. The QEMU gate
requires the actual serial sequence A-B-A-B before the scheduler-ready marker.

The scheduler is BSP-only. It does not start APs, add user mode, use
floating-point/SIMD state, or allocate memory dynamically. The periodic timer
adds interrupt overhead; later stages must measure and tune its period before
latency-sensitive work is scheduled on dedicated cores.

## AP-local scheduler preparation (Milestone 197)

After the first AP installs its private descriptors and passes AP-local cache
qualification, `kernel_scheduler_ap_init` initializes scheduler metadata in
the AP's CPU-local record. It requires IF clear, cache-ready and
descriptor-ready state, an EMPTY scheduler context, and a nonzero 16-byte-
aligned retained AP stack. It publishes the idle-entry address and stack top,
clears the current-thread and tick fields, and marks the context READY with the
OFFLINE flag. BSP checks the complete context and matching APIC ID before
accepting ARRIVED. This is preparation only: the AP still has no runnable
thread, receives no scheduler timer, remains absent from the SMP online count,
and stays parked with IF clear. No per-CPU dispatch is enabled yet.
