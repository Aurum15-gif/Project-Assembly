## AP-local preemptive dispatch (Milestone 202)

M202 gives the first admitted AP two private kernel threads. The AP resource
stack grows to six 4-KiB pages: the existing top four pages retain RSP0 and
the three IST stacks, while the two pages below them are private worker stacks.
The 320-byte CPU-local record holds both normalized thread-frame pointers,
the current-thread index, a pending switch-frame pointer, and per-thread run
counters.

kernel_scheduler_ap_init constructs both frames before AP launch. After
online admission and timer programming, the AP clears the already-validated
initial idle-frame pointer and enables interrupts. Timer interrupts count while
BSP completes the remote GLOBAL TLB barrier, but the CPU-local dispatch-enabled
flag remains clear. BSP opens that flag only after the shootdown acknowledgement
and empty pending barrier are verified. The first vector-33 tick
switches from the idle context to thread A. Later ticks save the interrupted
frame into the current thread's CPU-local slot and publish the other thread's
frame. The vector-33 ISR reads the CPU-local pointer from the saved R12 slot,
consumes only that CPU's pending frame, and never reads or clears the BSP's
global kernel_scheduler_switch_frame.

Each AP worker increments its own CPU-local run counter and waits for the next
local timer tick. BSP waits with a finite budget for both counters to become
nonzero and for at least two AP-local switches. QEMU requires the reported APIC
ID to match online admission and verifies both counters and the switch count.
This proves actual preemptive execution on the first AP; the BSP retains its
independent vector-32 scheduler and switch-frame state.

## AP-local timer delivery (Milestone 201)

M201 uses a dedicated local-APIC timer vector 33 on the first admitted AP.
The AP programs its own timer after publishing ONLINE and before STI. The
vector-33 ISR uses a separate restore path so it cannot consume the BSP's
shared scheduler switch-frame slot. Its callback validates the current APIC
ID against the retained CPU-local record, increments the AP CPU-local
scheduler tick counter, and sends a mode-specific EOI. BSP waits with a finite
budget for a nonzero tick and requires QEMU to report the same APIC ID as the
online and remote-TLB markers. M202 uses this timer for per-CPU preemptive dispatch between two AP-local
worker threads.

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

Before this scheduler starts, the same timer ends the turns of user programs
about every ten milliseconds. A tick from user mode goes to the process table
in `kernel/rust/src/process/kernel.rs` instead of the kernel threads. Kernel
code runs with interrupts off, so a tick during a system call waits for its end.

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
leaves the current-thread field empty, and marks the context READY with the
OFFLINE flag.

## AP initial idle thread (Milestone 198)

M198 constructs the shared 176-byte `IRQ_FRAME` ABI at
`stack_top - AP_TRAMPOLINE_STACK_SLICE_SIZE`, at the bottom of the AP's
ordinary RSP0 stack page and above the three dedicated IST slices. Keeping
the frame at the bottom of that page prevents it from overwriting the AP
startup call frames still active near `stack_top`. The frame starts
`kernel_scheduler_ap_idle` with the AP-local record in RDI, kernel CS/SS,
RFLAGS=2 (IF clear), and RSP=`stack_top - 8`. After publishing ARRIVED, AP
entry restores the frame and executes IRETQ. The idle-thread entry verifies
READY, publishes RUNNING, and executes CLI/HLT without enabling interrupts.
BSP waits for RUNNING and independently validates the saved frame, stack,
selectors, and APIC identity before accepting startup. The AP remains OFFLINE,
outside the SMP online count, and without a local scheduler timer or
preemptive dispatch.


## AP online admission (Milestone 199)

The AP idle thread publishes RUNNING after IRETQ, then waits with IF clear for the BSP's admission request. The AP first enables and verifies its local APIC software interface (TPR=0, SVR=0x1FF), without enabling a timer. The BSP sends the admission request only after installing the immutable TLB-IPI callback and passing its real self-delivery smoke. The AP calls `paging_smp_cpu_online` on itself with its current CR3 and the startup root generation; that routine verifies the active root descriptor, current APIC ID, global mutation lock, IPI transport, and empty shootdown mailbox before publishing its CPU record ONLINE. Only after the API succeeds does the AP set its local ONLINE flag, program its periodic local-APIC timer on vector 33, and execute STI. It then records interrupt readiness and parks in an STI/HLT loop. BSP requires both local flags and `PAGING_SMP_INFO.online_count == 2`. M201 requires the AP-local tick counter to become nonzero before BSP scheduler startup; the AP still does not context-switch.


## Remote TLB invalidation before scheduler startup (Milestone 200)

Once M199 has admitted the AP and enabled its local APIC/IF, BSP acquires the owner-aware mutation lock and issues a bounded GLOBAL invalidation through `paging_smp_tlb_shootdown`. The BSP's local mailbox is serviced synchronously; the AP receives the real 0xF1 fixed IPI, validates the request and root-set generation, invalidates its local TLB (including global translations), and publishes the matching acknowledgement generation. BSP verifies the AP's request/ack generation and zero last_error, confirms the pending barrier is clear, then releases the lock and starts the BSP scheduler. This is a global TLB synchronization barrier after AP startup; future PTE mutations will use the same protocol before reclaiming pages. At M200 the AP had no timer or preemptive dispatch; M201 adds AP-local timer delivery but still does not enable AP preemption.
