# Project Assembly

An x86-64 operating-system project targeting the HP Pavilion Gaming Desktop TG01-2260xt. The project combines a custom UEFI boot path and kernel with a Linux x86-64 syscall ABI as the route to running unmodified Linux applications.

## Current status

**Stage 6 — Linux syscall ABI core.** The latest merged milestone on `main` is **M387**; the current working branch contains M388.

Stages 0–5 are complete. Stage 6 is not: the kernel has a SYSCALL entry and dispatcher, but most of the syscall surface is still argument validation and error returns. The Stage 6 completion test is a static BusyBox shell running its scripted commands under QEMU.

M384 added a pinned static BusyBox fixture and a separate ext4 NVMe test image. M385–M387 added a bounded CPL3 read-only open/read path for ext4 `/hello.txt`, regular-file seeking, and inode metadata through `fstat`. M388 adds an openable cached ext4 root directory and relative `openat(rootfd, "hello.txt")`, including bounded normalization of repeated slashes and root-relative `.`/`..` components; path-based `stat`/`lstat` and nonempty `newfstatat` for `/` and `/hello.txt` (absolute paths ignore `dirfd`, and relative paths accept the cached root descriptor); root-only `chdir`/`fchdir`; read-only ext4 metadata/sync behavior; cached-file `fadvise64`/`readahead`; validated inline extent roots whose first physical extent range is bounded by superblock `s_blocks_count`; NVMe Identify Namespace NSZE/NCAP/NUSE and THINP validation, with address ranges bounded by NSZE; shared ext4 block read/write wrappers that reject filesystem-range violations and 64-bit LBA-shift overflow; dirent scanning that distinguishes malformed records (`EIO`) from missing names (`ENOENT`); root/file metadata through `fstat`, `stat`/`lstat`, `newfstatat`, and `statx`; Linux-creator-validated full 32-bit ext4 UID/GID and 48-bit `i_blocks` metadata (including `HUGE_FILE` unit conversion) through `fstat`/`statx(AT_EMPTY_PATH)`; a bounded ext4 feature gate requiring `EXTENTS`, rejecting cluster-addressed `BIGALLOC`, permitting `CSUM_SEED` only with `METADATA_CSUM`, and leaving metadata-checksum verification unsupported; shared ext4 open-description status flags through `fcntl(F_GETFL/F_SETFL)`; and directory-descriptor lifecycle, `getdents64`, and validated directory-`lseek` checks. The cache remains limited to one root directory block and the existing `hello.txt` file; nested directories, arbitrary inode-backed reads, and general filesystem traversal remain unsupported.

**The BusyBox test is not passing yet.** `make busybox-test` must continue to report `BUSYBOX_NOT_RUN` until the kernel can resolve the BusyBox executable and script paths and execute the program. Nested directory traversal, arbitrary inode-backed file reads, nonempty-path `statx`, `execve`, process creation/reaping, and signal delivery remain outstanding.

## Where to look

- [`ROADMAP.md`](ROADMAP.md) — current stage, completion test, and implementation order.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities, and 1.0 scope.
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the complete milestone index, with links to surviving detailed records.
- [`docs/`](docs/) — subsystem contracts and design documents.

Per-milestone implementation and validation notes are kept under `docs/progress/` and linked from the milestone index.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`; the Stage 6 shell target is `make busybox-test`. A test is complete only when its actual local result satisfies the target's stated assertions.
