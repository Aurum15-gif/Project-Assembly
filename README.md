# Project Assembly

An x86-64 operating-system project targeting the HP Pavilion Gaming Desktop TG01-2260xt. The project combines a custom UEFI boot path and kernel with a Linux x86-64 syscall ABI as the route to running unmodified Linux applications.

## Current status

**Stage 6 — Linux syscall ABI core, through M423 (mapped regular-file writeback).** Stages 0–5 are complete. The kernel boots in QEMU, reads and overwrites `/hello.txt`, and loads a [bounded ext4 snapshot](docs/EXT4.md). An embedded CPL3 program enumerates the root through a duplicated descriptor and reads the file from the snapshot.

The pinned BusyBox 1.37.0 image loads all eight inodes, including the shell binary and script. The stat-family syscalls resolve nested paths and symbolic links in the snapshot. M398 implements read-only regular-file opens and positional reads at nested snapshot paths; M399 adds nested directory descriptors and relative lookup, enumeration, seek and stat; M400 adds a working directory, `chdir`, `fchdir` and `getcwd`; M401 adds volatile writes; M402 supports bounded file growth, zero-filled gaps and truncation. M403 creates regular files in existing directory-record slack using open/openat with O_CREAT and creat. M404 expands full directories within the existing arena and preserves open-directory cookies and child references. M405 unlinks individual regular-file and symlink names while retaining open inode descriptions. M406 creates directories with mkdir/mkdirat, dot entries, and shared parent link counts. M407 removes empty directories with rmdir and unlinkat(AT_REMOVEDIR), retaining detached open nodes. M408 reuses detached inode slots once no descriptor, cwd or directory ancestry pins them. M409 reuses the backing of detached inode rows, zero-filling newly exposed data. M410 reclaims superseded relocation ranges for later file and directory growth. M411 allocates new directory backing from reclaimed ranges and preflights combined parent/child allocation. M412 moves regular-file and symlink names with rename/renameat and renameat2 (zero flags or RENAME_NOREPLACE), retaining open inode identities. M413 moves directories with stable cwd and descriptor identities, updates parent links and rejects ancestry cycles. M414 creates hard links with shared inode identity and link counts, including linkat symlink following and capability-checked empty-path linking. M415 creates symbolic links with transactional backing allocation and readlink/readlinkat target retrieval. M416 implements access/faccessat/faccessat2 checks on final snapshot inodes. M417 modifies shared inode modes via chmod/fchmod/fchmodat/fchmodat2 with ownership and capability checks. M418 changes shared inode ownership with chown/fchown/lchown/fchownat and capability checks. M419 enforces final-inode permissions for open, truncate and cwd changes, plus parent permissions for open-create. M420 enforces search permission on containing directories during path resolution, including expanded symlinks. M421 checks parent write/search and sticky-directory ownership for namespace mutations. M422 synchronizes same-length writes to the original boot file with NVMe force-unit-access and readback. M423 extends synchronous in-place writeback to multiple initialized-extent regular files, with a preflight plan and nested QEMU disk verification. Persistent size changes, allocation, metadata writeback, timestamps, ACLs, compaction and execution remain to be implemented. The Stage 6 completion test, `make busybox-test`, reports `BUSYBOX_NOT_RUN` until nested lookup and execution from disk work. Process creation, reaping and signal delivery remain open.

## Where to look

- [`ROADMAP.md`](ROADMAP.md) — current stage, completion test, and implementation order.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities, and 1.0 scope.
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the complete milestone index, with links to per-milestone implementation and validation records.
- [`docs/`](docs/) — subsystem contracts and design documents.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`; the bootloader and kernel share its magic, version and field offsets. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`; the Stage 6 shell target is `make busybox-test`. Use `make qemu-ext4-test` with e2fsprogs to boot a valid indexed directory and check rejection of a damaged index. The authoritative PR gate is the self-hosted Native build and UEFI boot validation workflow. A test is complete only when an actual run satisfies the target's stated assertions.
