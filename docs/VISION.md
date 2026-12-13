# Project Assembly vision and owner decisions

These are the owner's decisions. They are fixed rules for every contributor and
AI agent. Do not change them without the owner's explicit instruction.

## Target machine — the only supported computer

Project Assembly runs on exactly one PC. Support nothing else.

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
- No drivers for hardware not listed above. Do not add generic or
  "just in case" device support.

## Priorities

1. **Lowest possible input and audio latency, highest performance.** The owner
   is a gamer. When a design choice trades latency or performance against
   generality, choose latency and performance.
2. Correctness and safety, so the system is stable while gaming.
3. Everything else.

## Performance targets

- Display: 1920×1080 at 165 Hz (6.06 ms frame budget) with variable refresh
  rate enabled; no compositor-added frame of latency in fullscreen games.
- Input: mouse and keyboard events reach the focused application within one
  USB poll interval; never batch or coalesce input for efficiency.
- Audio: low-latency path for the ROG Pelta (target ≤ 10 ms buffer).

## 1.0 definition

Installable on the target machine and usable as a daily desktop: Firefox,
Discord, Steam, and Aim Lab work. See [ROADMAP.md](../ROADMAP.md).

## Graphics path

The GTX 1660 SUPER is a Turing GPU, which NVIDIA's open-source kernel modules
(`open-gpu-kernel-modules`) support. Their core is OS-independent behind a
small OS-interface layer (FreeBSD uses NVIDIA's driver the same way), so the
plan is to port that interface layer to Project Assembly and run NVIDIA's
Linux user-space driver through the Linux ABI. Until then the UEFI GOP
framebuffer provides the display.

## Languages

Assembly remains the core language, but **C is allowed** where it makes the
goal reachable: the Linux ABI layer, ported drivers (NVIDIA open kernel
modules), and other large reused components.

## Installation

**No dual boot.** Project Assembly replaces the existing operating system and
uses the whole 256 GB SSD.

## Applications

Only Firefox, Discord, Steam, and Aim Lab are required for now. Do not add
support work for other applications unless the owner asks.

## Desktop design

Project Assembly has **its own visual identity**, not a copy of Windows or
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
