# Processors, interrupts and errors

## Interrupts

Every processor has its own GDT and TSS; all share one IDT. The vectors:

| Vector | Use |
|---|---|
| 0–31 | Processor exceptions |
| 32 | Timer while programs run, and of the first processor |
| 33 | Timer of the other processors for the kernel threads |
| `0x80` | The only one that programs may call themselves |
| `0xF1` | "Forget old mappings", from another processor |
| `0xF2` | "Come into the kernel" or "wake up", from another processor that runs programs |

The table of a processor that runs programs has the entries of Linux at the same places, as Wine and 32-bit programs expect: `0x23` is code of
32-bit programs, `0x2B` data and `0x33` code of 64-bit programs. Entries 12 to 14 belong to the running thread.

64-bit programs normally use `SYSCALL`, 32-bit programs `int 0x80`. `SYSCALL` in a 32-bit program is `SIGILL`, and
`SYSENTER` is `SIGSEGV`. All ways into the kernel build the same 176-byte frame
(`irq_frame.rs`) and share one way back (`cpu/interrupt_entry.rs`).

Kernel code runs with interrupts off. A timer interrupt during a system call waits for
its end, so a system call must be short. Each processor has one 16 KiB stack for system
calls, and the kernel does not switch processes within one.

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

They start before `/init`, one after another. Each

1. gets a stack and a private page in the kernel's page tables,
2. is woken with INIT and SIPI on the low page of the loader (`boot/ap_trampoline.rs`),
   whose mailbox names its stack and page tables,
3. takes over the cache settings of the first processor and proves that it sees the same
   memory,
4. loads its own descriptor tables and waits.

Then they run programs. If `/init` ends, they come back from that, report themselves online
and start their timers for the kernel threads.

The page serves one processor at a time. Every wait has a limit. If a processor does not
answer in time, the kernel says so and halts.

## Programs on several processors

Programs run at the same time, but only one processor at a time is in the kernel for them
(`process/processors.rs`). It holds a lock. When it lets go, whoever is awake and asks first is
next, so the kernel is never idle until somebody has woken up. So the tables of the kernel need no locks of their own, and every system call sees
the finished work of the one before.

- **Cost.** A call that meets no other waits for nothing and does one more locked
  instruction. One that meets another waits for its end. That is short, because no call waits
  for a device while it has the lock, except those that read what is not in memory yet.
  Long work, such as `fsync`, is done in steps of at most 250 µs, and the others are let in after each.
  Who waits for the disk lets go of the lock as soon as another one wants it.
- **Long waits.** A processor that has waited about 25 µs for the lock sleeps. It is woken when the
  lock becomes free and nobody awake waits for it, which takes a few microseconds. In a virtual machine with too few real
  processors, the one that has the lock could otherwise not run because of those that wait.
  The next turn belongs to one that has waited for 100 µs, or to the one that has waited longest
  when a long call lets others in, so nobody waits forever.
  Who waits awake looks all the time, but tells the processor with `pause` only every 256 cycles:
  in a virtual machine, pauses closer to each other go to the host, which takes far longer.
- **Page tables.** Before a page is taken away or gets fewer rights, the processors that use
  the same page tables are called with `0xF2` and wait on the kernel's page tables until the
  change is done. For more rights nobody is called: a processor that still knows the old ones
  faults once and tries again. Entries that were empty need nothing.
- **Another's thread.** A signal calls the processor that runs the thread. If a thread ends or
  replaces its process, the other threads of it are taken away from their processors first.
- **The same place read twice.** A thread can change memory while the kernel reads it for another
  one. So the kernel copies lists and sizes first and checks its copy. Words of
  locks are only changed with a compare-and-exchange.
- **Nothing to do.** One processor looks for work and at the devices all the time, which finds
  what has happened within microseconds. While others are in the kernel or wait for it, it
  stays away for up to about 400 µs. Whoever chooses its next thread looks at the same things. If it left
  no work behind, that counts as a look: the one that looks all the time does not take the lock again so soon.
  Two programs that answer each other therefore take turns on one processor undisturbed. The others sleep until they are called, and use no
  power for it. The first processor always looks when it has nothing to do.
- **Placement.** Every free processor takes the next thread. `sched_setaffinity` keeps a thread away
  from processors, and calls the one that runs it if need be. A sleeping processor is called for a thread
  only if the one that looks for work may not run it. `getcpu` and the memory of `rseq` tell where it is. The first process always runs
  on the first processor, because its end leads back to the loader.

The processors have their stacks, descriptor tables and entries for `SYSCALL` for themselves
(`cpu/program_processor.rs`). The registers of the running thread that are not in the frame
stay in the processor until another thread needs it.

## Turns

Up to 16 processors run programs, all from the same table of threads. The thread that has used the least processor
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
the devices. While an idle processor does that, only about every fourth tick takes the lock. The thread gives way if another one can go on that has a higher priority or had used less time when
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

`make boot-test` requires every processor of QEMU to run programs, to come online and to switch between
its threads. `make busybox-test` runs threads that can only end if they run at the same time. `tools/qemu_fault_delivery_test.py` causes NMIs, machine checks and double
faults. `make busybox-test` runs a program that ends by each kind of error and repairs
one in a handler.
