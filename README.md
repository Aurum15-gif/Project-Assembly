# Project Assembly

An x86-64 operating system for one computer: the HP Pavilion Gaming Desktop TG01-2260xt. It has its own UEFI boot path and kernel, and implements the Linux x86-64 system-call ABI so that unmodified Linux applications (Firefox, Discord, Steam) can run on it.

## Where things stand

[`STATUS.md`](STATUS.md) lists what exists, what is being built now and what is still missing, with the test that decides each item. In short: the kernel boots under QEMU, runs on all CPUs, loads programs from ext4 and runs a BusyBox shell script. The current work is rewriting the remaining assembly in Rust. After that comes booting a Debian userland to a login shell.

## Where to look

- [`STATUS.md`](STATUS.md) — what exists, what is in progress, what still needs to be built.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities and 1.0 scope.
- [`AGENTS.md`](AGENTS.md) — rules for the AI agents that develop the project.
- [`docs/`](docs/) — subsystem contracts and design documents.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`; the bootloader and kernel share its magic, version and field offsets. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`. `make busybox-test` runs the BusyBox shell test. The Debian login test uses `make debian-fixture` (requires root and snapshot access) followed by `make debian-test`. `make qemu-ext4-test` (needs e2fsprogs) boots a valid indexed directory and checks rejection of a damaged index. `make qemu-init-test` (needs nasm and e2fsprogs) boots a probe executable stored as `/init`.

The authoritative gate for every pull request is the GitHub-hosted "Assemble, link, and boot with OVMF" check. It selects steps by changed paths, so a green run can mean that no build was needed; check the individual steps before citing a build or boot result.
