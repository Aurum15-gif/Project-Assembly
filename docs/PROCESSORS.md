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

Programs normally use `SYSCALL`. All ways into the kernel build the same 176-byte frame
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
| 5 (#BR), 13 (#GP) | `SIGSEGV` | `SI_KERNEL` |
| 6 (#UD) | `SIGILL` | `ILL_ILLOPN` |
| 11 (#NP), 12 (#SS) | `SIGBUS` | `SI_KERNEL` |
| 14 (#PF) | `SIGSEGV` | `SEGV_ACCERR` for a mapped user page, else `SEGV_MAPERR` |
| 16 (#MF), 19 (#XM) | `SIGFPE` | the unmasked cause |
| 17 (#AC) | `SIGBUS` | `BUS_ADRALN` |

A page fault that only means that a page has no memory yet is not an error, and `SIGBUS`
stands for a page that cannot be provided. A handler finds the address, the vector, the
error code and CR2 in its `siginfo_t` and context, and the instruction runs again when
it returns. Without a handler the process ends. `INT3` in a program gives `SIGSEGV`,
because gate 3 is closed to it.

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

While `/init` and its programs run, the first processor's timer ends a program's turn
about every 10 ms (`process.rs`). Afterwards `scheduler.rs` runs two small kernel
threads on each processor, which proves that each timer and each switch works. They are
a test and not the scheduler for programs.

## Tests

`make boot-test` requires every processor of QEMU to come online and to switch between
its threads. `tools/qemu_fault_delivery_test.py` causes NMIs, machine checks and double
faults. `make busybox-test` runs a program that ends by each kind of error and repairs
one in a handler.
