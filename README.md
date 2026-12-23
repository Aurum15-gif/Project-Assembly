# Project Rust

An x86-64 operating system for one computer: the HP Pavilion Gaming Desktop TG01-2260xt. It has its own UEFI boot path and kernel, and implements the Linux x86-64 system-call ABI so that unmodified Linux applications (Firefox, Discord, Steam) can run on it.

## Where things stand

[`STATUS.md`](STATUS.md) lists what exists, what is being built now and what is still missing, with the test that decides each item. In short: the kernel boots under QEMU, runs on all CPUs, loads programs from ext4 and runs a BusyBox shell script. It also boots an unmodified Debian to a login shell on the serial console. Remaining userland memory and process features precede keyboard, mouse and display.

## Where to look

- [`STATUS.md`](STATUS.md) — what exists, what is in progress, what still needs to be built.
- [`docs/VISION.md`](docs/VISION.md) — target hardware, exclusions, priorities and 1.0 scope.
- [`AGENTS.md`](AGENTS.md) — rules for the AI agents that develop the project.
- [`docs/`](docs/) — how each part works and the rules for changing it.

## Boot protocol

The boot information block is defined in `kernel/rust/src/boot_info.rs`, which the bootloader and the kernel both compile. The kernel entry convention is `RDI = boot information pointer`.

## Build and validation

Use `make doctor` to inspect local prerequisites. The main validation targets are `make check` and `make native-build`. `make busybox-test` runs the BusyBox shell test. The Debian login test uses `make debian-fixture` (requires root and snapshot access) followed by `make debian-test`. `make qemu-ext4-test` (needs e2fsprogs) boots a valid indexed directory and checks rejection of a damaged index. `make qemu-init-test` (needs e2fsprogs) boots a probe executable stored as `/init`. `make qemu-power-test` lets a program restart the computer and turn it off. `make qemu-save-test` checks that a slow disk does not hold up programs while others read and save files.

The authoritative gate for every pull request is the GitHub-hosted "Assemble, link, and boot with OVMF" check. It selects steps by changed paths, so a green run can mean that no build was needed; check the individual steps before citing a build or boot result.
