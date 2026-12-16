# Project Assembly

An x86-64 operating-system project targeting the HP Pavilion Gaming Desktop TG01-2260xt. The project combines a custom UEFI boot path and kernel with a Linux x86-64 syscall ABI as the route to running unmodified Linux applications.

## Current status

**Stage 6 — Linux syscall ABI core.** The filesystem progress recorded here reaches M391; the static BusyBox shell completion test remains outstanding.

Stages 0–5 are complete. Stage 6 is not: the kernel has a SYSCALL entry and dispatcher, but much of the syscall surface is still argument validation and error returns. The completion test is a static BusyBox shell running its scripted commands under QEMU.

M384 added a pinned static BusyBox fixture and a separate ext4 NVMe test image. M385–M387 added bounded CPL3 open/read, regular-file seeking, and inode metadata through `fstat` for ext4 `/hello.txt`. M388 validates the root inode type and every record in the first directory block before accepting a dirent. M389 maps logical blocks across multiple initialized extents in an inline depth-zero extent leaf, including sparse holes. M390 adds path-based `stat`, `lstat`, and nonempty-path `newfstatat` for the cached `/hello.txt` inode, including root-relative and absolute spellings. `AT_EMPTY_PATH` works for open descriptors and accepts a NULL pathname; its `AT_FDCWD` form is not implemented. M391 adds a reference-counted root directory descriptor, `openat` relative to it, root-path `stat`/`newfstatat`/`statx`, and `getdents64` and directory `lseek` over the first root block.

**The BusyBox test is not passing yet.** `make busybox-test` must continue to report `BUSYBOX_NOT_RUN` until the kernel can resolve the BusyBox executable and script paths and execute the program. Multi-block directory walking, indexed extent trees, path-component traversal below the root, `execve`, process creation/reaping, and signal delivery remain outstanding.

## Where to look

- [`ROADMAP.md`](ROADMAP.md) — current stage, completion test, and implementation order.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities, and 1.0 scope.
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the complete milestone index, with links to per-milestone implementation and validation records.
- [`docs/`](docs/) — subsystem contracts and design documents.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`; the bootloader and kernel share its magic, version and field offsets. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`; the Stage 6 shell target is `make busybox-test`. A test is complete only when its actual local result satisfies the target's stated assertions.
