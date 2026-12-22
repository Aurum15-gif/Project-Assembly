# x86-64 Descriptor Tables and Early Exception Handling

## Descriptor installation and entry

The kernel installs a private flat GDT containing a null descriptor, ring-0
and ring-3 code and data descriptors, and a 64-bit TSS descriptor. The GDT and TSS
addresses are populated at runtime with RIP-relative calculations because the
bootstrap kernel is loaded at a runtime-selected physical address. The kernel
loads the TSS with `LTR` after reloading its code and data segments.

The 104-byte TSS currently contains a ring-transition `RSP0`, an I/O-map base
that points just beyond the TSS limit (so no I/O bitmap is present), and three
IST stack pointers. The bootstrap allocates distinct 16 KiB stacks for the
privilege-transition stack, double faults, NMIs, and machine-check exceptions.
The BSP stacks are page-aligned Rust statics. Each AP installs a private TSS
and stack set before loading the shared IDT.

A 256-entry IDT is allocated in kernel BSS. Each entry is a 16-byte 64-bit
interrupt gate with selector `0x08`. All vectors initially target a fatal
default handler. Vectors 0 through 31 are replaced with dedicated exception
stubs; vector `0x80` is the sole DPL3 gate (attributes `0xEE`), while every
other gate remains a present ring-0 interrupt gate (attributes `0x8E`).

The IDT assigns IST1 to double fault (vector 8), IST2 to NMI (vector 2), and
IST3 to machine check (vector 18). These faults therefore switch to a known
emergency stack even if the interrupted stack is damaged. Other exceptions
continue to use the current ring-0 stack. This is not a general nested-NMI
stacking design; the present handlers are fatal and halt immediately.

The exception stubs account for the CPU error-code distinction. The current
error-code vector set is 8, 10, 11, 12, 13, 14, 17, 21, 29, and 30. All other
architectural exception stubs push a synthetic zero error code. The common
entry saves the general-purpose registers, aligns the stack for the System V
AMD64 call convention, and passes a pointer to the saved frame in `RDI`.
The SYSCALL entry switches from user RSP to TSS.RSP0 before building the
same frame from RCX, R11 and the saved user stack pointer. Vector 32
consumes the BSP scheduler publication. Vector 33 can only consume the
interrupted AP's pending frame through saved R12. Either timer resumes its
current frame when its slot is empty. All three paths share the IRETQ
register restore sequence in `cpu::interrupt_entry`.

The common saved-frame offsets are:

| Offset | Field |
|---:|---|
| 0 | R15 |
| 8 | R14 |
| 16 | R13 |
| 24 | R12 |
| 32 | R11 |
| 40 | R10 |
| 48 | R9 |
| 56 | R8 |
| 64 | RDI |
| 72 | RSI |
| 80 | RBP |
| 88 | RDX |
| 96 | RCX |
| 104 | RBX |
| 112 | RAX |
| 120 | Exception vector |
| 128 | Error code or synthetic zero |
| 136 | Saved RIP |
| 144 | Saved CS |
| 152 | Saved RFLAGS |
| 160 | Previous RSP (present in the long-mode interrupt frame) |
| 168 | Previous SS (present in the long-mode interrupt frame) |

Fatal exceptions record the exception vector, error code, saved RIP, CS,
RFLAGS, and CR2 register value in kernel data symbols, then halt. Breakpoint
vector 3 is the sole resumable exception in kernel mode and returns through IRETQ. CR2 is most
useful for page faults; for other exceptions it is retained as a raw register
snapshot rather than interpreted. No recovery or resume is attempted for fatal exceptions.

## Faults of a program

An exception with a ring-3 CS goes to the same handler as a system call. If
the frame belongs to the active process, `process::fault` turns it into a
signal:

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

A handler runs at once and finds the address, the vector, the error code and
CR2 in its `siginfo_t` and context. Returning from it makes the instruction
again. If the signal has no handler, is blocked or is ignored, the process
ends with it and another process continues.

These stay fatal for the whole system: every exception in kernel mode; NMI,
double fault and machine check in any mode; a page fault with a reserved-bit
error or without the user bit; and a fault of the first process that it does
not handle, because nothing can run without that process. `INT3` in a program
raises #GP, as gate 3 is not open to ring 3, and so gives `SIGSEGV`.

`make busybox-test` runs `tools/fixtures/fault_probe.rs`, which ends by each
kind of fault and repairs one in a handler. The negative boot tests below
cover the first process.

## M211/M212 CPL3 bootstrap write and exit

Vector `0x80` is the only gate callable from CPL3. M211 introduced a
fixed user-to-kernel exit path. M212 extends that one-shot fixture protocol
with exactly two accepted operations: write the known `hello\r\n` buffer
from the user RX load segment, then exit with status 42.

The first call is accepted only at the exact expected post-INT RIP, with the
validated user CS/SS, fixed initial RSP, process-root CR3, exact buffer VA and
length, and exact NUL-terminated contents. It emits the buffer through the
bounded COM1 serial writer, increments a one-write counter, and returns the
byte count in the saved RAX slot so IRETQ resumes the user fixture.
The CPL3 instruction stream compares EAX against seven and executes `UD2` on
a mismatch; only that exact return value reaches the exit request. Repeated
writes, arbitrary pointers, changed bytes, and mismatched lengths are rejected.

The exit call is accepted only at its own expected post-INT RIP, with the
expected exit number/status and exactly one earlier successful write. The
handler does not acquire the global page-table mutation lock. It rewrites
the saved CS/RIP/RFLAGS to a CPL0 continuation; IRETQ first leaves interrupt
context and resumes that continuation on the TSS RSP0 stack. The continuation
then uses the BSP-only root-set switch to return to the kernel root, including
the PCID-0 CR3 reload, CR4.PGE global-translation flush when required, and BSP
root-inventory handoff.

This remains a bounded boot-fixture ABI, not Linux `write(1,...)`, a general
syscall dispatcher, a general user-buffer copy routine, or process scheduling.
Exceptions of this first process remain fatal and AP/SMP process-root
switching is not
supported. QEMU readiness requires the actual `hello\r\n` serial bytes
before the successful CPL3/exit markers.

## M214 QEMU negative test for the CPL3 write-return check

The negative test boots a temporary copy of the normal ESP after changing the
fixture's `cmp eax,7` immediate to six. The kernel still returns seven, so
the CPL3 branch must execute UD2. The harness requires the hello output before
the common fatal marker, exception vector 6, and saved user RIP `0x400016`.
It rejects the CPL3/exit success markers and verifies that QEMU remains active
in the fatal halt loop. The patcher accepts exactly one known instruction
signature, changes only the comparison immediate, and never modifies the
normal `build/esp` tree. This exercises the existing fatal user-exception
policy; it does not add a recovery path.

M215 extends the negative gate with the saved code-segment selector. The
common dispatcher emits the selector from the same normalized frame as the
saved vector and RIP. The test requires exactly `0x23`, the BSP user-code
selector with RPL 3; a kernel selector such as `0x08` is rejected. The
diagnostic string is verified as supervisor read-only/NX in the candidate
process root, so the fatal path remains mapped while the process root is
active. The normal CPL3 syscall/exit flow is unchanged.

## M216 invalid CPL3 exit-status negative boot

The M216 harness makes a private ESP copy and changes the static fixture's
exit argument from 42 to 43. The write-return check still succeeds and the
user fixture emits `hello\r\n`; the kernel's exit handler must reject the
unsupported status without redirecting the saved frame to the kernel
continuation. IRETQ therefore resumes CPL3 at the trailing UD2. The test
requires vector 6 at RIP `0x400024` with saved CS `0x23`, no successful
exit markers, and QEMU still running in the fatal HLT loop. The normal ESP
and production exit-status constant remain unchanged. This is a controlled
negative test of the fixed bootstrap ABI, not a general process-exit policy.



## Explicit limitations

- Hardware interrupts remain disabled; `STI` is not executed.
- PIC/APIC/x2APIC programming and interrupt routing are not implemented.
- The current TSS and IST stacks are for the bootstrap processor only. Each
  additional logical processor will require its own TSS and stack allocation.
- Kernel exceptions remain fatal except for breakpoint vector 3. The
  one-shot vector-0x80 bootstrap exit is the only user-callable gate; it does
  not establish a general user syscall ABI. NMI nesting
  and recoverable machine checks remain unsupported.
- The kernel has not yet installed paging or established a higher-half virtual
  memory layout; TSS and IST pointers are currently physical/identity addresses.
- Fatal diagnostics are stored in memory and a generic message is sent to the
  optional COM1 console, followed by hexadecimal fault details.

Before general user-mode execution, the kernel still needs a syscall ABI,
process lifecycle and scheduler integration, and per-CPU address-space
activation. The current M211 path is restricted to
one online BSP and one test exit.

## Validation status

Source-structure checks verify GDT/TSS/IDT setup, the three IST assignments, all
32 exception stubs, and the selected error-code vector set. GitHub Actions run
#466 assembles and links the module, boots the ordinary kernel path under
QEMU/OVMF, and then uses separate QEMU runs to verify NMI vector-2/IST2 delivery,
synthetic uncorrected machine-check vector-18/IST3 delivery, and generated
double-fault vector-8/IST1 delivery. The double-fault test uses a private
QMP/GDB session and a one-shot test-armed NMI return to wake the BSP from HLT;
the trigger then sets a non-canonical RSP and causes #SS delivery to escalate
to #DF. Passing requires the vector-8 diagnostic, the common fatal marker,
and a QEMU process that remains active in the terminal HLT loop.

These are emulated delivery tests, not physical-hardware qualification. The
machine-check test does not decode MCA banks or implement recovery; NMI
nesting, external-interrupt routing, and AP-local TSS/IST state remain
unimplemented. The one-shot NMI return is armed only through the isolated
test VM and is cleared before IRETQ; ordinary unarmed NMI delivery remains
fatal. These isolated NMI/MCE/double-fault injection paths do not change CR3.
The ordinary boot path separately runs the M211 BSP-only user-root round trip
described above.


## Fatal diagnostic output

The Rust dispatcher in `kernel/rust/src/cpu/exception.rs` resumes a
breakpoint, a validated user call or fault, a TLB interrupt or the single test-armed
NMI. The TLB path records the receiving CPU's mailbox status before EOI,
including a missing-CPU error. A self-IPI consumes the test flag only on the
BSP and bypasses the mailbox.

Fatal delivery records vector, error, RIP, CS, RFLAGS, CR2, RBP, interrupted
RSP, RSI and RAX in ten aligned debugger slots. The reporter uses the local
frame for serial output so simultaneous faults do not change the values it
prints. Each COM1 character has a finite polling limit. A missing or stalled
UART cannot prevent the terminal halt.

## Candidate-root fault-path continuity

`address_space_build_verify_fault_path` first checks the descriptor state,
including all 256 IDT gates and the full RSP0 and IST stack extents. The
linker supplies bounds for the common exception entry, Rust dispatcher,
string and hexadecimal UART output, diagnostic labels and markers, the
one-shot NMI flag, the ten fault slots and the UART-ready byte.

The dependencies are deliberately matched to linker protection classes:
exception stubs, common entry, dispatcher, and serial writer are supervisor
read-only executable text; the fatal message is read-only/NX; diagnostic slots
and serial-ready state are writable/NX. The linker collects these objects into
`.text`, `.rdata`, and `.bss`; the boot-map planner emits the complete kernel
text, rodata, data, and BSS extents and its verifier re-walks every planned page.
The serial writer uses bounded polling through COM1 I/O ports, not MMIO.

The dispatcher executes `CLI`, records vector/error/RIP/CS/RFLAGS and raw CR2,
attempts the optional bounded serial message, and halts in a non-returning
`HLT` loop. It does not decode IA32_MCG_STATUS or machine-check bank registers,
attempt recovery, or return with IRETQ. NMI and machine-check delivery are not
masked by IF=0. No NMI-nesting protocol, recoverable machine-check design, AP
TSS, or external-interrupt routing is implemented.

This API is not called by startup, the build seal, or activation READY. The
normal QEMU boot does not call it and does not inject these events. The audit
adds no CR/MSR writes, page-table writes, TLB invalidations, or CR3 switch.


## QEMU NMI delivery smoke test — Milestone 153

After the normal boot test reaches READY and all ordered startup milestones,
`tools/qemu_fault_delivery_test.py` opens a private QEMU HMP Unix monitor
socket and issues the `nmi` command. The dispatcher emits
`Project Assembly: NMI vector 2 dispatched` only when the saved exception
vector is 2, then emits the common fatal message and remains in its HLT loop.
The test requires those markers in order and verifies that QEMU remains active
after the halt marker.

The test exercises QEMU's emulated NMI delivery through the installed IDT
entry and IST2 path. It does not generate an actual double fault or machine
check, does not test NMI nesting or machine-check recovery, and does not prove
physical-hardware NMI routing. It is a separate CI gate after normal QEMU boot;
normal kernel startup is unchanged.


## QEMU machine-check delivery smoke test — Milestone 154

M154 adds a vector-18-specific diagnostic emitted only when the saved exception
vector equals 18. A separate boot with `tools/qemu_fault_delivery_test.py --fault mce` uses a
private QEMU HMP Unix monitor and injects one uncorrected machine-check event
into CPU 0, bank 0 after the ordinary startup sequence reaches READY. The test
requires the vector-18 marker followed by the common fatal halt marker and
checks that QEMU remains active in the fatal HLT loop.

The test exercises QEMU's synthetic machine-check delivery through the
installed IDT entry and IST3 path. It does not enable CR4.MCE or program MCE
MSRs in normal startup; it depends on the emulated CPU and firmware-provided
MCE state accepting the injection. A rejected or reset-producing injection
fails the gate. It does not represent physical machine-check hardware,
decode MCG_STATUS or MCA banks, implement recovery, or validate AP-local MCE
handling. No CR3 transition occurs.


## Double-fault fatal-path diagnostic contract — Milestone 156

M156 adds a vector-8-specific fatal diagnostic. The dispatcher emits
`Project Assembly: double-fault vector 8 dispatched` only when the saved
exception vector is 8, then emits the existing common fatal marker and remains
in the non-returning HLT loop. The double-fault gate remains assigned to IST1;
its dedicated stack and all IDT gate/handler mappings remain covered by the
descriptor-state verifier. The new message is included in the standalone
candidate-root fault-path range audit as supervisor RO/NX.

This makes a future QEMU double-fault experiment distinguish vector-8 delivery
from unrelated fatal exceptions. It is a diagnostic and mapping-contract
change, not a double-fault injection test. No new fault is triggered during
normal startup, and the code does not change the IDT, TSS, IST pointers,
control registers, MSRs, paging structures, TLB state, or CR3.



## QEMU double-fault delivery smoke test — Milestone 157

M157 adds an isolated QEMU/GDB test that generates a real architectural
double fault without modifying normal startup. After a separate OVMF boot
reaches READY, the harness connects to private QMP and GDB Unix sockets, pauses the
BSP through QMP, matches the guest RIP bytes against the loaded flat KERNEL.BIN to derive
the runtime image base, and resolves the test trigger from kernel.map.

The harness arms one test-only NMI return, then redirects RIP to
`double_fault_test_trigger` while leaving the interrupted RSP valid. QMP injects
one NMI to wake the halted BSP. The NMI dispatcher consumes the one-shot flag
and returns through IRETQ; the trigger then moves RSP to a non-canonical address.
Its `PUSH` causes a stack-segment fault while trying to use that stack; delivery
of the stack-segment fault fails on the same invalid stack, causing the processor
to raise #DF. The vector-8 IDT gate
must switch to the existing IST1 stack. CI requires the vector-8-only serial
marker followed by the common fatal marker and verifies QEMU remains active
in the terminal HLT loop.

This is a controlled emulator test of architectural #DF delivery and IST1
selection, not a physical-hardware test or recovery design. The GDB socket
exists only for this private test VM; only that VM's RIP/RSP are changed. The
test does not load CR3, change paging structures, or add a trigger to normal
startup. The candidate-root verifier remains opt-in.


## Recoverable breakpoint exception — Milestone 185

The common exception dispatcher now treats architectural breakpoint vector 3
(#BP) as a resumable kernel exception. The CPU records the instruction pointer
following INT3, so the dispatcher increments a dedicated diagnostic counter
and returns to the common entry, which restores the saved registers and
executes IRETQ. Other exception vectors retain the existing fatal policy,
including the one-shot test-only NMI return used by the isolated double-fault
harness.

Normal startup executes one INT3 after the kernel-root handoff with distinct
sentinel values in every general-purpose register and DF set while IF remains
clear. After IRETQ it verifies every GPR and the exact RSP, then captures
RFLAGS before executing CLD and requires DF to be restored, IF to remain clear,
and the architectural reserved bit to remain set. It also requires the
breakpoint counter to equal exactly one. The QEMU/OVMF boot gate requires the
serial marker emitted only after all of these runtime checks pass. This
exercises the real exception stub, normalized frame, dispatcher, register
restore, and architectural return rather than a source-text-only assertion.
It does not enable external interrupt routing or alter the existing NMI,
machine-check, or double-fault paths.
