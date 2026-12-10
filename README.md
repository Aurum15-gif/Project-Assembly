# Project Assembly

Project Assembly is a custom x86-64 desktop operating system project. The initial source milestone implements a UEFI boot application and a minimal kernel handoff in NASM Assembly.

## Current milestone

- UEFI x64 application entry point (`boot/uefi/bootloader.asm`).
- Loads `EFI/PROJECT/KERNEL.BIN` from the same FAT filesystem as the bootloader.
- Captures the UEFI memory map, validates a usable GOP framebuffer, and discovers the ACPI 2.0 RSDP when present.
- Validates the kernel image header, entry offset, and complete runtime footprint (including BSS).
- Closes filesystem handles, captures the final memory map, exits UEFI boot services, and transfers control to the kernel.
- Kernel validates the versioned boot information block, records basic CPUID information, clears BSS including its private stack, and draws a basic status screen using the correct RGB/BGR palette.

**Validation status:** the project source has not yet been assembled or executed. NASM and QEMU are unavailable in the current build workspace. Structural checks passed, and the linker configuration was smoke-tested with temporary stub objects, but that is not a boot test. Do not use this source on the target PC yet.

This is a minimal boot milestone, not a usable desktop operating system. It has no scheduler, interrupt descriptor table, device drivers, filesystem implementation, graphics driver, networking, audio, installer, or application support yet.

## Build

Build on a host with:

- NASM
- LLVM `lld-link` and `ld.lld`
- Python 3 and Bash

QEMU with x86-64 UEFI firmware is also required for virtual boot testing; the current workspace does not have it installed.

Run the structural checks, then build:

```sh
python3 tools/check_source.py
./build.sh
```

The build script runs source checks, assembles and links both images, then validates the PE32+ EFI subsystem and kernel image header/footprint. It creates a UEFI system-partition directory tree under `build/esp`. Copy its contents to the root of a FAT32-formatted UEFI boot device. The bootloader path is `EFI/BOOT/BOOTX64.EFI`; the kernel path is `EFI/PROJECT/KERNEL.BIN`.

The current build script does not format USB drives or write to physical storage.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`. Its magic value, version, size, and field offsets are shared by the bootloader and kernel. The kernel totals UEFI conventional-memory descriptors for an initial RAM-capacity measurement. The kernel entry convention is `RDI = boot information pointer`.

The `KERNEL.BIN` format is a temporary flat, position-independent bootstrap image. It begins with a 32-byte versioned header containing a magic value, entry offset, and complete in-memory size including BSS; the loader validates these fields before transferring control. Both the file and its runtime footprint must fit within the 4 MiB allocation. The long-term executable format and relocation model remain open engineering decisions.

## Safety

Do not use this build on a computer containing important data without first testing it in a virtual machine and using a separate, disposable USB device. The current code has not been validated on physical hardware. Secure Boot must be disabled for this unsigned custom EFI application.
