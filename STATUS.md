# Project Assembly status

This file is the single list of what exists in Project Assembly, what is
being built now, and what still has to be made. Work items have names, not
numbers. When something is added, finished or found missing, update this file
in the same pull request. Git history and pull requests record when and how
each change happened.

An item counts as **done** only when its test passes in GitHub Actions (or on
the target PC, where the item says so). An open pull request or a stub does
not count.

## The 1.0 goal

Install Project Assembly on the HP Pavilion Gaming Desktop TG01-2260xt and use
it as a normal desktop. Firefox, Discord, Steam and Aim Lab must work. The
kernel implements the Linux system-call ABI, so stock Linux programs run
unmodified. Hardware scope, exclusions and priorities are in
[docs/VISION.md](docs/VISION.md).

## What exists

Each area lists what works today and the test that shows it.

| Area | What works | Proven by |
|---|---|---|
| Boot | UEFI loader reads the kernel, exits boot services and hands over a validated boot information block; the kernel builds its own page tables | `make boot-test` (QEMU + OVMF) |
| Firmware discovery | ACPI (RSDP/XSDT), MADT, FADT, MCFG and a bounded AML inventory; UEFI memory map inventory and usable-memory plan | host reference-model tests, boot test |
| CPU and interrupts | GDT, IDT, TSS with IST stacks, exception handling, CPUID discovery, local APIC and timer | boot test counts timer ticks; fault-delivery QEMU tests |
| Memory management | Physical page allocator, cache/PAT policy, direct map, page-table commit and unmap, MMIO registry, address-space build and teardown | host model tests, boot test |
| Scheduler | Kernel threads that take turns on each CPU | boot test (two threads alternate output) |
| Multicore | AP startup through the real-mode trampoline, per-CPU state, TLB shootdown | boot test (all QEMU vCPUs come online) |
| User mode | Ring 3 entry, `syscall`/`sysret`, static ELF loading | `make qemu-user-write-return-test`, `make qemu-user-exit-status-test` |
| Storage | NVMe and PCI discovery; ext4 reading and in-place overwrite with on-demand inode, directory, extent and symlink reads | `make qemu-ext4-test` |
| Linux syscalls | Files, directories, paths, symlinks, `stat` family, memory mapping, process identity, enough to run a BusyBox shell script | `make busybox-test` |
| Dynamic executables (partial) | Loads a PIE main program and its `PT_INTERP` interpreter, builds the initial stack with `AT_BASE`/`AT_ENTRY`, applies `R_X86_64_RELATIVE` relocations | boot test (synthetic interpreter fixture) |
| Rust | Kernel crate `kernel/rust` linked into the kernel image alongside the remaining assembly (see the Rust port below) | `cargo test` in `make check-boot`, boot test |
| CI | Path-selected host checks, native build and QEMU boot tests on every PR; auto-merge on a green exact-head run | GitHub Actions |

## Being built now: the Rust port

All kernel code moves from NASM to Rust before other new work resumes (owner
decision). The kernel must keep booting and every existing test must keep
passing after each step.

**Done when:** no `.asm` file remains (the user-space test programs under
`tools/fixtures/` may stay), NASM is not needed to build the kernel, every
existing test passes and `make busybox-test` passes. Instructions Rust cannot
express (port I/O, control registers, interrupt and syscall entry, context
switch, the real-mode AP trampoline) live in Rust files as `asm!`,
`global_asm!` or naked functions.

**Already Rust:** physical page allocator initialization, transactional claims,
aligned first-fit allocation, release, owner validation, table allocation
and rollback, process-root release, writable identity and direct-map alias
verification, access-registry refresh, and the allocator, inactive-root and
four-page inactive-mapping startup checks. Also ported are page-access ledger checks, verified mappings and owned-page zeroing,
ACPI, MCFG, FADT and MADT parsers; AML inventory; UEFI memory
inventory and usable-memory planner; COM1 serial output; CPUID discovery and current-CPU APIC ID selection; APIC
startup command planning; owner-aware SMP global page-table mutation lock;
write-once BSP installation of the TLB IPI sender; page-table alias guard and firmware manifest;
PCI enumeration and NVMe PCI helpers; every PCIe
ECAM helper (address, width, UC aperture, ownership, authorization, checked
reads and probes); LAPIC ownership; mapping publication policy; page-table
commits (4-KiB, missing-path and 2-MiB, guarded); single-page unmap; local TLB invalidation for page, root and global shootdowns;
shootdown initiation, bounded polling, late acknowledgement collection and the TLB IPI handler; address-space teardown; ext4 directory
validation and lookup; ext4 extent lookup, inode
reader and block cache; exclusive MMIO claim registry and mapping authorization;
PAT and MTRR capture, live snapshot validation and WB and UC range checks;
the UEFI identity-map page-table resolver; paging-mode capture, the
page-table walker and the 4-KiB/2-MiB mapping planner; the direct-map
layout planner, page-table resolver, plan address translation, write-back
cache validation, and the direct-map installer (preflight, budget estimate,
leaf target validator and verified leaf commits into an inactive root); the
whole page-table root inventory (firmware owner check, initialization,
locked validation, inactive-root registration, retirement, removal and
finalization, and the BSP CR3 handoffs to and between kernel roots); the
paging-space pair, live-snapshot, owned-table resolver and disjointness checks,
and the paging-space lifecycle (initialization, ledger validation, verified
registration, absent-page removal and sealing). The NASM paging-space source is retired. The AP stack guard registry storage, integrity validator and public entry point, canonical-range
validator, lifecycle-ledger overlap validator, range-conflict reader, root-retirement pruning operation, and AP guard reserve/release transactions, plus the sparse firmware page-table aperture registry validator, storage, range-conflict reader, root query, reserve/release transactions, and manifest-leaf plan/commit authorization, full-aperture verifier, and verified table resolver are also Rust.

SMP paging coordination is Rust, including initialization from the MADT,
CPU inventory lookup, AP admission and removal, BSP root handoff,
online CPU root changes, root quiescence check and shootdown address
canonicality checks.

Rust also resolves the active SMP paging record under the mutation lock and
validates idle CPU membership before mapping changes or physical reuse.

The BSP two-thread demonstration scheduler and the per-AP scheduler (frame
setup, idle-thread admission, vector-33 worker dispatch) are Rust.

The AP trampoline mailbox preparer (request, image, APIC, SIPI sequence and
MADT revalidation, provenance callbacks, READY publication) is Rust, and so
are the AP trampoline page and target-root validators (boot-owned SIPI page
proof, stack, CPU-local and entry-code mapping, ownership and WB checks) and the AP-local cache gate that installs the
BSP's PAT/MTRR state on each AP and reruns the root proof there. The AP
stack and CPU-local physical reservation transaction (first-fit claims with
rollback and recovery states) and the bind step that installs a READY
allocation in the validation context behind the root proof are Rust too, as
The per-page active-root alias PTE evidence policy (exact physical translation, supervisor RW permissions, supported leaf size and PAT index zero) is Rust; NASM retains the page walk and WB cache-policy query. Existing access-registry row range checks and exact-idempotent virtual/physical overlap classification are also Rust. The complete existing-row scan and exact stack/local reuse summary are Rust. The existing-row-aware registry capacity admission check is Rust. Stack/CPU-local page-count derivation, request geometry and mapping/ledger progress validation are Rust. Candidate alias-vs-metadata, registry-array, call-stack and scratch-frame disjointness is Rust. Metadata buffer-vs-control-record, caller-stack and scratch-frame disjointness is Rust. Backing-array-vs-control-block and array-vs-scratch-frame separation is Rust.
is the journaled stack/CPU-local mapping transaction with its mapping, ledger
and rollback recovery entry points, and the lifecycle begin and
begin-teardown transitions and the success-path phase advancement, including monotonic completion bits and reverse-order unmap cursors. Lifecycle-step context, phase-mask, pending-operation and generation preflight is also Rust. Resource identity, launch-generation and map-journal state validation is now Rust too. Paging-space root identity, destroyed-root release checks, APIC binding and reverse-unmap cursor validation are Rust. Callback DONE/ALREADY, RETRY, UNCERTAIN and FATAL result publication is Rust; NASM still executes callbacks and audits postconditions. Coordinator journal snapshot capture, callback-context immutability and post-callback journal comparison are Rust. Post-callback object identity, launch-generation, APIC binding and live/destroyed-root verification are Rust. Successful ALLOCATE/MAP/BIND/INITIALIZE/RETIRE_ROOT/FINALIZE_ROOT side-effect validation and complete ledgered-journal preservation are Rust. Concrete lifecycle dispatcher adapter, APIC and teardown-child preflight validation is now Rust; NASM retains operation routing and callback execution. The dispatcher enforces exact active/quiesced callback-context mode. Rust invokes the authoritative never-launched proof callback with the adapter cookie. The per-page unmap gate verifies the exact mapping-ledger row and 4-KiB PTE in Rust. Rust also classifies post-unmap DONE, ALREADY, RETRY and FATAL outcomes after rechecking detached-table release failures. The complete MAP-completion audit, bounded stack/CPU-local per-page loop, exact owner/ledger key checks, and independent present-page callbacks run in Rust. The already-retiring root inventory proof now runs in Rust. Finalized-root absence checks before page release also run in Rust. Allocator owner/free reconciliation for AP extent release is Rust too. The final AP stack/CPU-local page-allocator release invocation is Rust. The exact destroyed-space release barrier is Rust as well. Rust classifies bounded root-teardown statuses into complete, retry and fatal outcomes. READY allocation replay identity and both exact AP page-owner extents are verified by Rust. ALLOCATE/INITIALIZE retry and BIND success result classification are Rust. Map transaction LEDGERED/RECOVERY/retry/fatal routing is now Rust. Root-retirement LOCKED-versus-fatal status classification is Rust. Dispatcher and runtime-smoke IF-clear lock acquisition and paired release are Rust. BSP APIC discovery (`apic_probe_bsp`) and local
APIC enable and timer programming are Rust, as is the APIC transport (TLB
shootdown IPI and its EOI, INIT and SIPI sequences); `kernel/cpu/apic.asm`
is retired. The ext4 snapshot's row queries (inode find, canonical entry
resolution, disk-read policies, symlink target check) and its on-disk directory block,
canonical-entry, full-directory validation, name lookup and symlink-target
reads are Rust.

The address-space ledger owner callback is Rust. It checks allocator and
user-image claims, LAPIC and NVMe pages, and boot-continuity ranges.

The complete boot-continuity planner and inactive-root installer are Rust. Descriptor lookup, BootInfo/memory-map validation, linker-bound verification, kernel/AP/ACPI/framebuffer emission, target paging/cache policy, normalization, table estimation, per-page ownership validation, page commits, independent rewalk verification and partial-failure diagnostics are implemented in kernel/rust/src/boot_map.rs. The former NASM boot-map translation unit is removed from the build.

**Still assembly**, in the order to port them (leaf modules first, so each
step links against callers that are still NASM):

| # | File | Lines |
|---|---|---|
| 5 | `kernel/mm/address_space_build.asm` | 3,652 |
| 8 | `kernel/cpu/ap_trampoline_resources.asm` | 2,646 |
| 10 | `kernel/fs/ext4_namespace.asm` | 2,056 |
| 11 | `kernel/elf64.asm` | 6,631 |
| 13 | `kernel/arch/x86_64/descriptors.asm` | 1,189 |
| 14 | `kernel/entry.asm` (syscalls, processes, startup) | 23,565 |
| 15 | `boot/uefi/bootloader.asm` → Rust `x86_64-unknown-uefi` program | 698 |
| 16 | `boot/ap_trampoline.asm` → `global_asm!` in a Rust file | 442 |

Large files are ported in pieces, one coherent group of functions per pull
request. Remove a row when its file is deleted.

## Still to build, in order

Each item starts when the one before it is done. Where an item needs
something from a later item, build that piece as part of the current item.

### 1. Debian userland boots to a login shell

**Test:** `make debian-test` boots a pinned, unmodified Debian root filesystem
under QEMU, logs in on the serial console and checks a shell command's output
([docs/DEBIAN_TEST.md](docs/DEBIAN_TEST.md)). Today the run stops while
starting `/sbin/init` (serial status `0x58F`), before any login prompt.

Already in place: the test and its pinned image; on-demand ext4 metadata and
data reads at Debian scale; PIE and interpreter loading with `AT_BASE`;
`R_X86_64_RELATIVE` relocations; a single init-task identity record.

Still missing:

- **Dynamic linking:** symbol lookup, `GLOB_DAT`, `JUMP_SLOT`, `IRELATIVE`
  and `RELR` relocations, thread-local storage, and mapping shared libraries
  (Debian's init needs `libselinux.so.1` and `libc.so.6`); file-backed
  `mmap` (`MAP_PRIVATE`, `MAP_SHARED`, `PROT_EXEC`), `mprotect`, and `munmap`
  that frees pages.
- **Processes:** `fork`/`vfork`/`clone` with copied or copy-on-write address
  spaces and descriptor tables; `execve` from a running process; `wait4`,
  `waitid` and `exit_group` reaping; real PIDs and `getppid`; user processes
  on the scheduler.
- **Signals and terminals:** signal frames and `rt_sigreturn`, `SIGCHLD`,
  `SIGINT`/`SIGTSTP` from the console, process groups, sessions and a
  controlling terminal.
- **`/dev`, `/proc`, `/sys`:** console, tty, `null`, `zero`, `urandom` and
  `ptmx`; `/proc/self`, per-PID directories, `mounts`, `cpuinfo`, `meminfo`
  and `stat`; a minimal `/sys`; `mount` for all three.
- **Threads and futex:** `clone` with `CLONE_VM`/`CLONE_THREAD`/
  `CLONE_SETTLS`, real futex wait and wake, `set_tid_address` clearing on
  exit.
- **ext4 writes that change size:** create, extend and truncate files on disk
  (only in-place overwrite exists).

### 2. Input and display

xHCI and USB HID for the SK-8165 keyboard and AW720M mouse, `/dev/input`, DRM
dumb buffers. **Test:** a Wayland compositor (cage or weston) shows a window.

### 3. Networking

virtio-net, then the target PC's Realtek RTL8111/8168 (`10ec:8168`); TCP/IP,
sockets, DNS, TLS-capable. No Wi-Fi or Bluetooth. **Test:**
`curl https://example.com` succeeds.

### 4. Firefox

**Test:** Firefox loads a page in QEMU (virtio-gpu, software rendering).

### 5. Audio

USB Audio Class for the ROG Pelta dongle, PipeWire-compatible. **Test:** a
test tone plays through virtio-sound, then on the Pelta.

### 6. Discord

**Test:** Discord (Electron) reaches its login screen.

### 7. GPU acceleration

virtio-gpu Venus in QEMU, then NVIDIA's open kernel modules ported for the GTX
1660 SUPER. **Test:** `vkcube` renders and Mesa reports a hardware device.

### 8. Steam and Proton

**Test:** Steam starts and a Proton test game reaches its menu.

### 9. Target PC and installer

**Test:** Project Assembly installs from USB and boots to the desktop on the
HP Pavilion TG01-2260xt.

### 10. 1.0

**Test:** Aim Lab runs on the target PC.

## Known problems

- ext4 metadata reservation does not account for path depth. Syscall-entry
  reclamation keeps only a small fixed reserve, so a deep path or a
  multi-path operation can fill the 128-row table before the next clean
  boundary.
