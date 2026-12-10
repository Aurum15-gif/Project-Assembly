# Implementation Status

## Current milestone

Milestone 5 — CPU capability discovery integrated into kernel startup. The detector is called after descriptor-table initialization and records a bounded CPUID capability snapshot in kernel BSS.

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
8. Kernel-side validation, CPUID capture, conventional-memory map scan, explicit BSS clearing (including the bootstrap stack), framebuffer clear, and RGB/BGR-correct status banner.
9. Kernel header declares its complete runtime footprint, including BSS; loader rejects footprints larger than its 4 MiB allocation.
10. Loader closes open filesystem handles before its final memory-map query and rejects absent/unsupported GOP framebuffers.
11. Kernel installs a private GDT, 64-bit TSS, 256-entry IDT, and separate IST stacks for double fault, NMI, and machine check; fatal diagnostics retain vector, error code, RIP, CS, RFLAGS, and CR2.
12. Optional COM1 16550 UART diagnostics configure 115200 8N1, keep UART interrupts disabled, and bound transmit polling so an absent or wedged UART cannot block boot indefinitely.
13. Kernel startup emits a serial marker after descriptor initialization; fatal exception dispatch emits a generic fatal-exception message when COM1 is available.
14. Kernel startup calls `cpu_detect` and stores its 64-byte CPU_INFO record; the module checks the maximum CPUID leaf before querying optional leaves and does not enable optional CPU state.

### Known limitations and follow-up work

- The project NASM source has not yet been assembled or linked in this environment because NASM is not installed. A package-index refresh was attempted; it failed because DNS resolution for the configured Debian mirrors is unavailable from this workspace.
- Linker-script and EFI PE-link flag smoke tests passed using tiny temporary GNU/COFF assembly stubs; these do not validate the NASM source or the bootloader behavior.
- QEMU is not installed, so virtual boot testing is not currently available.
- The bootloader uses a provisional flat kernel image format and a 4 MiB maximum image size.
- The first kernel only supports standard 32-bit RGB/BGR GOP pixel formats.
- A private GDT, TSS, IDT, and three IST stacks are present in source. Hardware interrupts remain disabled, and there is no PIC/APIC/x2APIC routing or IRQ handling.
- The TSS/IST stack set is for the bootstrap processor only; SMP requires one per logical processor.
- The COM1 serial code probes only for an unmapped-port read of `0xFF`; legacy UART hardware with unusual port behavior may not be detected correctly. Serial output is diagnostic only and is not a persistent log.
- The memory-map buffer and bootloader allocations need review under real UEFI firmware.
- ACPI discovery only passes the RSDP pointer; it does not parse ACPI tables yet.
- The CPU capability record is discovery data, not an enablement policy. AVX/AVX2 must not be used until OSXSAVE/XCR0 state is deliberately configured and validated. The OSXSAVE bit reported by CPUID is state-dependent. The logical-processor count is a CPUID topology hint, not an enumeration of online processors.
- Physical hardware testing is required before using this on the target PC.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed (including structural checks for bounded optional serial output and integrated CPU capability discovery).
- `bash -n build.sh` — passed.
- `python3 -m py_compile tools/check_source.py tools/verify_artifacts.py` — passed.
- `bash -n build.sh tools/run_qemu.sh` — passed.
- Kernel linker-script smoke test with a temporary non-project object, including the new BSS footprint field — passed.
- UEFI PE linker-flag smoke test with a temporary COFF stub, confirming AMD64 PE32+ and EFI Application subsystem — passed.
- Artifact-verifier logic is included in the build pipeline; it can only validate the actual image after NASM is available.

These checks do not compile the project NASM files and do not demonstrate that the firmware can boot the image. No claim is made that the current bootloader or kernel is bootable yet.
