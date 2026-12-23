# Project Rust vision and owner decisions

These are the owner's decisions. They are fixed rules for every contributor and
AI agent. Do not change them without the owner's explicit instruction.

## Target machine — the only supported computer

Project Rust runs on exactly one PC. Support nothing else.

| Part | Exact hardware |
|---|---|
| Computer | HP Pavilion Gaming Desktop TG01-2260xt |
| CPU | Intel Core i5-11400 (Rocket Lake, 6 cores / 12 threads) |
| GPU | NVIDIA GeForce GTX 1660 SUPER (Turing, TU116) |
| Memory | 16 GB DDR4-3200 |
| Storage | 256 GB KIOXIA M.2 NVMe SSD (no HDD) |
| Wireless | None installed (no WLAN card) |
| Ethernet | Realtek RTL8111/8168 family, PCI ID `10ec:8168`, rev 0x16 (wired, used for all networking) |
| Monitor | onn 24" 100027813: 1920×1080, 165 Hz, 1 ms, FreeSync (use as G-SYNC Compatible over DisplayPort) |

## Supported accessories — the only devices

| Device | How it connects | Driver needed |
|---|---|---|
| Dell Alienware SK-8165 keyboard | USB wired | xHCI + USB HID keyboard |
| Alienware AW720M mouse | USB cable or its 2.4 GHz USB dongle | xHCI + USB HID mouse |
| ASUS ROG Pelta headset | Its 2.4 GHz USB dongle | xHCI + USB Audio Class (playback and mic) |

## Hard exclusions

- No Bluetooth support, ever (the mouse and headset use their USB dongles).
- No Wi-Fi support, ever.
- No USB hubs: every device is plugged straight into the computer (owner
  decision, December 2026).
- No terminal window on the desktop, and no text-only screens (virtual
  terminals) unless the desktop cannot run without them (owner decision,
  December 2026).
- No drivers for hardware not listed above. Do not add generic or
  "just in case" device support.

## Priorities

1. **Lowest possible end-to-end system latency** — from a mouse click or key
   press to the resulting pixel on the monitor ("click-to-photon"), and from
   an application's sound to the headset. This outranks every other goal,
   including throughput, power saving, generality, and visual polish. Every
   design choice must state its latency cost; when in doubt, pick the
   lower-latency option.
2. Highest performance (frame rate, frame-time consistency).
3. Correctness and stability while gaming.
4. Everything else.

## Latency rules (apply to every subsystem)

- **Input path:** USB HID interrupts are delivered immediately to the CPU
  handling input; events go straight to the focused application with a
  hardware timestamp. Never batch, coalesce, smooth, or accelerate input.
- **Scheduling:** fully preemptive kernel; the foreground game and its input
  and audio threads get the highest priority and dedicated cores; background
  work never preempts them. No periodic housekeeping on those cores
  (tickless/no-hz on game cores).
- **Interrupts:** route GPU, USB, and audio interrupts to fixed cores; keep
  interrupt handlers short and defer nothing the user is waiting for.
- **Display:** variable refresh rate on; fullscreen games use direct scan-out
  (no compositor copy); no frame queueing beyond one frame; tear-free VRR
  instead of fixed vsync.
- **Power:** while a game runs, CPU and GPU stay at full clocks; no deep CPU
  sleep states on game cores. Power saving only when idle on the desktop.
- **Measure, don't guess:** the kernel records timestamps at input arrival,
  application delivery, frame submission, and scan-out. A latency change must
  show before/after numbers from these timestamps in its PR.

## Performance targets

- Display: 1920×1080 at 165 Hz (6.06 ms frame budget) with variable refresh
  rate enabled; no compositor-added frame of latency in fullscreen games.
- Input: mouse and keyboard events reach the focused application within one
  USB poll interval; never batch or coalesce input for efficiency.
- Audio: low-latency path for the ROG Pelta (target ≤ 10 ms buffer). The USB
  controller reads programs' sound buffers directly (see [SOUND.md](SOUND.md)).

## 1.0 definition

Installable on the target machine and usable as a daily desktop: Firefox,
Discord, Steam, and Aim Lab work. See [STATUS.md](../STATUS.md).

## Graphics path

The GTX 1660 SUPER is a Turing GPU, which NVIDIA's open-source kernel modules
(`open-gpu-kernel-modules`) support. Their core is OS-independent behind a
small OS-interface layer (FreeBSD uses NVIDIA's driver the same way), so the
plan is to port that interface layer to Project Rust and run NVIDIA's
Linux user-space driver through the Linux ABI. Until then the UEFI GOP
framebuffer provides the display.

## Languages

**All code is Rust** (owner decision, December 2026): the kernel, the UEFI
loader (built for the `x86_64-unknown-uefi` target), the page on which the
other processors start, and the test programs. The few instructions Rust
cannot express as ordinary code (port I/O, control registers,
`iretq`/`sysretq`, interrupt and syscall entry, context switching, real-mode
AP startup) live inside Rust files as `asm!`, `global_asm!` or naked
functions, as in every other Rust kernel. C is allowed only for large reused
components that are written in C (for example NVIDIA's open kernel modules
and their OS-interface layer). The host tools and tests are Python and shell
scripts.

**Formal verification is not required** (owner decision, December 2026).
Correctness rests on Rust's type and memory-safety guarantees, Rust tests
that run the real kernel code, and the QEMU tests.

## Installation

**No dual boot.** Project Rust replaces the existing operating system and
uses the whole 256 GB SSD.

## Applications

Only Firefox, Discord, Steam, and Aim Lab are required for now. Do not add
support work for other applications unless the owner asks.

## Desktop design

Project Rust has **its own visual identity**, not a copy of Windows or
macOS, but with a layout a Windows user understands immediately. Rules:

- Layout: one bottom taskbar with a launcher button, pinned apps, open windows,
  and a clock; windows with title bar and close/maximize/minimize at top right.
- Style: dark theme by default, one accent color, flat surfaces, no blur or
  transparency effects that cost GPU time or add latency.
- Performance over decoration: no animations longer than 100 ms; fullscreen
  games bypass the compositor (direct scan-out).
- Consistency: one font family, one icon style, an 8-pixel spacing grid,
  everything sized for 1920×1080.
- Any new screen or visual change must be described with a mockup or
  screenshot in its PR before it is merged.

