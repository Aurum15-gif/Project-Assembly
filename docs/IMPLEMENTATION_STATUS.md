# Implementation Status

## Milestone 1 — UEFI loader and kernel handoff

**Source drafted:** yes  
**Assembled:** not yet  
**Linked:** not yet  
**Boot-tested in a VM:** not yet  
**Tested on target hardware:** not yet

### Implemented in source

1. UEFI x64 application entry using the Microsoft x64 calling convention.
2. Loaded-image protocol lookup and boot-volume filesystem lookup.
3. Loading a bounded kernel binary from `EFI/PROJECT/KERNEL.BIN`.
4. GOP framebuffer and ACPI 2.0 RSDP discovery.
5. Boot information block construction.
6. UEFI memory-map capture and `ExitBootServices` retry loop.
7. Kernel handoff using `RDI` for the boot information pointer.
8. Kernel-side validation, CPUID capture, conventional-memory map scan, private bootstrap stack, framebuffer clear, and status banner.

### Known limitations and follow-up work

- The project NASM source has not yet been assembled or linked in this environment because NASM is not installed. A package-manager toolchain installation attempt timed out.
- Linker-script and EFI PE-link flag smoke tests passed using tiny temporary GNU/COFF assembly stubs; these do not validate the NASM source or the bootloader behavior.
- QEMU is not installed, so virtual boot testing is not currently available.
- The bootloader uses a provisional flat kernel image format and a 4 MiB maximum image size.
- The first kernel only supports standard 32-bit RGB/BGR GOP pixel formats.
- No IDT is installed and interrupts remain disabled.
- The memory-map buffer and bootloader allocations need review under real UEFI firmware.
- ACPI discovery only passes the RSDP pointer; it does not parse ACPI tables yet.
- Physical hardware testing is required before using this on the target PC.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed.
- `bash -n build.sh` — passed.
- `python3 -m py_compile tools/check_source.py` — passed.
- Kernel linker-script smoke test with a temporary non-project object — passed.
- UEFI PE linker-flag smoke test with a temporary COFF stub — passed.

These checks do not compile the project NASM files and do not demonstrate that the firmware can boot the image.
