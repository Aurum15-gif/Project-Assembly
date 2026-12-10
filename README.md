# Project Assembly

Project Assembly is a custom x86-64 desktop operating system project. The initial source milestone implements a UEFI boot application and a minimal kernel handoff in NASM Assembly.

## Current milestone

- UEFI x64 application entry point (`boot/uefi/bootloader.asm`).
- Loads `EFI/PROJECT/KERNEL.BIN` from the same FAT filesystem as the bootloader.
- Captures the UEFI memory map, Graphics Output Protocol framebuffer information, and ACPI 2.0 RSDP pointer when available.
- Kernel records basic CPUID vendor, signature, feature flags, and logical-processor hint in the boot information block.
- Exits UEFI boot services and transfers control to the loaded kernel.
- Kernel validates the versioned boot information block, establishes a private stack, clears the framebuffer, and draws a basic status screen.

**Validation status:** the project source has not yet been assembled or executed. NASM and QEMU are unavailable in the current build workspace. Structural checks passed, and the linker configuration was smoke-tested with temporary stub objects, but that is not a boot test. Do not use this source on the target PC yet.

This is a minimal boot milestone, not a usable desktop operating system. It has no scheduler, interrupt descriptor table, device drivers, filesystem implementation, graphics driver, networking, audio, installer, or application support yet.

## Build

Build on a host with:

- NASM
- LLVM `lld-link`
- LLVM `ld.lld`

Run the structural checks, then build:

```sh
python3 tools/check_source.py
./build.sh
```

The script creates a UEFI system-partition directory tree under `build/esp`. Copy its contents to the root of a FAT32-formatted UEFI boot device. The bootloader path is `EFI/BOOT/BOOTX64.EFI`; the kernel path is `EFI/PROJECT/KERNEL.BIN`.

The current build script does not format USB drives or write to physical storage.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`. Its magic value, version, size, and field offsets are shared by the bootloader and kernel. The kernel totals UEFI conventional-memory descriptors for an initial RAM-capacity measurement. The kernel entry convention is `RDI = boot information pointer`.

The `KERNEL.BIN` format is a temporary flat, position-independent bootstrap image, limited to less than 4 MiB. It begins with a 32-byte versioned header containing a magic value and entry offset; the loader validates this header before transferring control. The long-term executable format and relocation model remain open engineering decisions.

## Safety

Do not use this build on a computer containing important data without first testing it in a virtual machine and using a separate, disposable USB device. The current code has not been validated on physical hardware. Secure Boot must be disabled for this unsigned custom EFI application.
