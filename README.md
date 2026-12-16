# Project Assembly

An x86-64 operating-system project targeting the HP Pavilion Gaming Desktop TG01-2260xt. The project combines a custom UEFI boot path and kernel with a Linux x86-64 syscall ABI as the route to running unmodified Linux applications.

## Current status

**Stage 6 — Linux syscall ABI core.** The latest merged milestone on `main` is **M387**; this branch contains the proposed M388 ext4 directory-validation change.

Stages 0–5 are complete. Stage 6 is not: the kernel has a SYSCALL entry and dispatcher, but much of the syscall surface is still argument validation and error returns. The completion test is a static BusyBox shell running its scripted commands under QEMU.

M384 added a pinned static BusyBox fixture and a separate ext4 NVMe test image. M385–M387 added bounded CPL3 open/read, regular-file seeking, and inode metadata through `fstat` for ext4 `/hello.txt`. M388 extracts a bounded ext4 directory-entry parser, verifies the root inode type and checks the complete first-block record chain before accepting the boot-time `/hello.txt` entry. This still is not recursive path traversal.

**The BusyBox test is not passing yet.** `make busybox-test` must continue to report `BUSYBOX_NOT_RUN` until the kernel can resolve the BusyBox executable and script paths and execute the program. Multi-block directory walking, general path traversal, directory descriptors, `execve`, process creation/reaping, and signal delivery remain outstanding.

## Where to look

- [`ROADMAP.md`](ROADMAP.md) — current stage, completion test, and implementation order.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities, and 1.0 scope.
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the complete milestone index, with links to per-milestone implementation and validation records.
- [`docs/`](docs/) — subsystem contracts and design documents.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`; the bootloader and kernel share its magic, version and field offsets. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`; the Stage 6 shell target is `make busybox-test`. A test is complete only when its actual local result satisfies the target's stated assertions.
