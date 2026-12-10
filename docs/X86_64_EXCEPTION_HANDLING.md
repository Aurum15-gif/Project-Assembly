# x86-64 Descriptor Tables and Early Exception Handling

## Implemented in the source milestone

The kernel now installs its own three-entry flat GDT: null, ring-0 64-bit code,
and ring-0 data. The descriptor-table base is written at runtime using RIP-
relative address calculation because the bootstrap kernel is loaded at a
runtime-selected address.

A 256-entry IDT is allocated in kernel BSS. Each entry is a 16-byte 64-bit
interrupt gate with selector `0x08`, IST index zero, and present interrupt-gate
attributes (`0x8E`). All vectors initially target a fatal default handler.
Vectors 0 through 31 are then replaced with dedicated exception stubs.

The exception stubs account for the CPU error-code distinction. The current
error-code vector set is 8, 10, 11, 12, 13, 14, 17, 21, 29, and 30. All other
architectural exception stubs push a synthetic zero error code. The common
entry saves the general-purpose registers, aligns the stack for the System V
AMD64 call convention, and passes a pointer to the saved frame in `RDI`.

The saved-frame offsets are:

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

The fatal path records the exception vector, error code, and saved RIP in
kernel data symbols and halts. It does not attempt to recover or resume.

## Explicit limitations

- Hardware interrupts remain disabled; `STI` is not executed.
- PIC/APIC/x2APIC programming and interrupt routing are not implemented.
- There is no TSS or Interrupt Stack Table (IST) configuration. In particular,
  the double-fault path does not yet have an independent emergency stack.
- The frame layout currently documents same-privilege ring-0 exceptions. User
  mode and privilege-transition frames are not supported.
- Fatal diagnostics are stored in memory only. Serial output and graphical
  panic reporting are future work.

Before enabling external interrupts or entering user mode, the kernel must add
TSS setup, IST stacks (at minimum for double fault and NMI), interrupt-controller
configuration, proper IRQ handlers, and validated interrupt return paths.

## Validation status

Source-structure checks verify the GDT/IDT setup, all 32 exception stubs, and
the selected error-code vector set. NASM is unavailable in the current
workspace, so this module has not yet been assembled, linked, or executed.
