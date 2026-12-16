# Project Assembly

An x86-64 operating-system project targeting the HP Pavilion Gaming Desktop TG01-2260xt. The project combines a custom UEFI boot path and kernel with a Linux x86-64 syscall ABI as the route to running unmodified Linux applications.

## Current status

**Stage 6 — Linux syscall ABI core, through M393.** Stages 0–5 are complete. The kernel boots under QEMU, reads and overwrites `/hello.txt` on ext4, and runs an embedded CPL3 program that opens the root directory, enumerates an entry, and reads the file. The [ext4 reader](docs/EXT4.md) walks inline and indexed extent trees. The syscall cache currently holds one directory block and one file.

The Stage 6 completion test requires a static BusyBox shell to run its script. The pinned BusyBox 1.37.0 image boots through kernel readiness. `make busybox-test` still reports `BUSYBOX_NOT_RUN` because nested path resolution and ext4-backed execution are missing. Multi-block directories, process creation and reaping, and signal delivery remain open.

## Where to look

- [`ROADMAP.md`](ROADMAP.md) — current stage, completion test, and implementation order.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities, and 1.0 scope.
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the complete milestone index, with links to per-milestone implementation and validation records.
- [`docs/`](docs/) — subsystem contracts and design documents.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`; the bootloader and kernel share its magic, version and field offsets. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`; the Stage 6 shell target is `make busybox-test`. Use `make qemu-ext4-test` with e2fsprogs to boot a valid indexed directory and check rejection of a damaged index. A test is complete only when its actual local result satisfies the target's stated assertions.
