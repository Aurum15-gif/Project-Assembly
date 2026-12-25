# Processors, interrupts and errors

## Interrupts

Every processor has its own GDT and TSS; all share one IDT. The vectors:

| Vector | Use |
|---|---|
| 0–31 | Processor exceptions |
| 32 | Timer of the first processor |
| 33 | Timer of the other processors |
| `0x80` | The only one that programs may call themselves |
| `0xF1` | "Forget old mappings", from another processor |

The table of the first processor has the entries of Linux at the same places, as Wine and 32-bit programs expect: `0x23` is code of
32-bit programs, `0x2B` data and `0x33` code of 64-bit programs. Entries 12 to 14 belong to the running thread.

64-bit programs normally use `SYSCALL`, 32-bit programs `int 0x80`. `SYSCALL` in a 32-bit program is `SIGILL`, and
`SYSENTER` is `SIGSEGV`. All ways into the kernel build the same 176-byte frame
(`irq_frame.rs`) and share one way back (`cpu/interrupt_entry.rs`).

Kernel code runs with interrupts off. A timer interrupt during a system call waits for
its end, so a system call must be short. The kernel has one 16 KiB stack for system
calls and does not switch processes within one.

Double faults, NMIs and machine checks have their own stacks (IST 1 to 3), so that they
also work when the normal stack is damaged.

## Errors of a program

An exception in a program becomes a signal (`process/fault.rs`):

| Vector | Signal | `si_code` |
|---|---|---|
| 0 (#DE) | `SIGFPE` | `FPE_INTDIV` |
| 1 (#DB) | `SIGTRAP` | `TRAP_TRACE` |
| 3 (#BP) | `SIGTRAP` | `SI_KERNEL` |
| 5 (#BR), 13 (#GP) | `SIGSEGV` | `SI_KERNEL` |
| 6 (#UD) | `SIGILL` | `ILL_ILLOPN` |
| 11 (#NP), 12 (#SS) | `SIGBUS` | `SI_KERNEL` |
| 14 (#PF) | `SIGSEGV` | `SEGV_ACCERR` for a mapped user page, else `SEGV_MAPERR` |
| 16 (#MF), 19 (#XM) | `SIGFPE` | the unmasked cause |
| 17 (#AC) | `SIGBUS` | `BUS_ADRALN` |

A page fault that only means that a page has no memory yet is not an error, and `SIGBUS`
stands for a page that cannot be provided. A handler finds the address, the vector, the
error code and CR2 in its `siginfo_t` and context, and the instruction runs again when
it returns, except `INT3`, after which the program goes on. Without a handler the process ends.

## Errors that stop the computer

These halt everything: an exception in the kernel except a breakpoint, an NMI, double
fault or machine check, a page fault with a reserved bit, and an error of the first
process that it does not handle. The kernel prints the vector, the error code and the
registers on the serial port. The code and data for this are mapped in every page table.
Each character waits only a limited time, so a missing serial port does not prevent the
halt.

## The other processors

They start only after `/init` has ended, and do not run programs yet. One after another,
each

1. gets a stack and a private page in the kernel's page tables,
2. is woken with INIT and SIPI on the low page of the loader (`boot/ap_trampoline.rs`),
   whose mailbox names its stack and page tables,
3. takes over the cache settings of the first processor and proves that it sees the same
   memory,
4. loads its own descriptor tables, reports itself online and starts its timer.

The page serves one processor at a time. Every wait has a limit. If a processor does not
answer in time, the kernel says so and halts.

## Turns

All programs run on the first processor. The thread that has used the least processor
time runs next (`Table::next` in `process.rs`), so one that mostly waits, for input or
for sound, goes before those that compute. After a long wait it is at most about 5 ms of
processor time ahead of the others.

Programs can change this order as on Linux (`process/schedule.rs`). Threads with a
real-time policy (`SCHED_FIFO`, `SCHED_RR`) go before all others, the highest priority
first, and those of the same priority take turns of about 10 ms with both policies. After
each second in which they used more than 95 %, they count as ordinary threads for the rest of it,
so that one that never waits cannot hold up the computer. Among ordinary threads the time counts
less or more with the `nice` value, with the weights of Linux, and `SCHED_IDLE` gets almost
nothing while others compute. Raising a priority needs `CAP_SYS_NICE`, or
the limits `RLIMIT_RTPRIO` and `RLIMIT_NICE`, which `pam_limits` sets at login.

The timer interrupts the running thread every millisecond, and the kernel then looks at
the devices. The thread gives way if another one can go on that has a higher priority or had used less time when
its turn began, and otherwise after about 10 ms. So a thread that mostly waits runs no more than
about 1 ms after what it waited for, even if programs compute all the time. This costs
1000 short interrupts a second while a program runs.

A thread that waits in `poll`, `select`, `epoll_wait`, `wait4` or a read says what it
waits for (`Awaited`), and the kernel looks at that itself after every change
(`look_around` in `process/kernel.rs`). Only when there is something does it switch to
the thread, which then makes its call again. Other waiting calls, such as writes and those with
more than eight files, are made again after every change.

After the programs have ended, `scheduler.rs` runs two small kernel
threads on each processor, which proves that each timer and each switch works. They are
a test and not the scheduler for programs.

## Tests

`make boot-test` requires every processor of QEMU to come online and to switch between
its threads. `tools/qemu_fault_delivery_test.py` causes NMIs, machine checks and double
faults. `make busybox-test` runs a program that ends by each kind of error and repairs
one in a handler.
