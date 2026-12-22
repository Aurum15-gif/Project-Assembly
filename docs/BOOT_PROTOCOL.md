# Project Assembly Bootstrap Protocol

This document describes the first implementation's handoff. It is intentionally versioned and may be extended only with an explicit version/size policy.

## Kernel image container

`KERNEL.BIN` is a temporary flat x86-64 image. The loader reads it into a UEFI-allocated region and validates the header before jumping to the entry point.

| Offset | Size | Field | Value / meaning |
|---:|---:|---|---|
| 0 | 8 | Magic | `PASKERN1` |
| 8 | 4 | Version | `1` |
| 12 | 4 | Header size | `32` bytes |
| 16 | 8 | Entry offset | Byte offset from image base |
| 24 | 8 | Image memory size | Complete runtime footprint including BSS; must not exceed the loader allocation limit |

The loader reads the file in a bounded loop until `EFI_FILE_PROTOCOL.Read` reports zero bytes (EOF), accumulating successful short reads at the next unwritten address. A firmware response larger than the requested chunk is rejected. The entry offset must be at least the header size and less than the total number of bytes read. The declared image memory size must be at least the complete file size and no more than 4 MiB. The loader allocates a 4 MiB region, rejects a file that reaches that entire limit, and the kernel clears its BSS range (including its bootstrap stack) before using it. A future image format may replace this container.

## Entry convention

After successful `ExitBootServices`, the loader disables interrupts, clears the direction flag, places the boot information pointer in `RDI`, and jumps to `image_base + entry_offset`.

The kernel must establish its own stack before using stack memory. The current kernel does this with a small bootstrap stack included in its BSS reservation. The kernel now installs a private GDT, TSS, IDT, and bootstrap IST stacks during early initialization. External interrupts remain disabled until interrupt-controller routing and validated IRQ handlers are implemented.

## Boot information block, version 2

The block is little-endian, naturally aligned, and currently 176 bytes. The exact offsets are defined in `kernel/rust/src/boot_info.rs`, which the loader and the kernel both compile.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic `PRJ-ASM1` |
| 8 | 4 | Version |
| 12 | 4 | Structure size |
| 16 | 8 | Flags |
| 24 | 8 | UEFI memory-map pointer |
| 32 | 8 | Memory-map byte length |
| 40 | 8 | Memory descriptor size |
| 48 | 4 | Memory descriptor version |
| 56 | 8 | GOP framebuffer base |
| 64 | 8 | GOP framebuffer byte length |
| 72 | 4 | Framebuffer width |
| 76 | 4 | Framebuffer height |
| 80 | 4 | Pixels per scan line |
| 84 | 4 | GOP pixel format |
| 88 | 8 | ACPI 2.0 RSDP pointer, if found |
| 96 | 8 | Kernel image base |
| 104 | 8 | Kernel complete in-memory footprint, including BSS |
| 112 | 12 | CPUID vendor string, filled by kernel |
| 124 | 4 | CPUID leaf 1 signature |
| 128 | 4 | CPUID leaf 1 ECX feature bits |
| 132 | 4 | CPUID leaf 1 EDX feature bits |
| 136 | 4 | CPUID leaf 7 subleaf 0 EBX feature bits |
| 140 | 4 | CPUID logical-processor hint |
| 144 | 8 | Total bytes in UEFI conventional-memory descriptors |
| 152 | 4 | Number of conventional-memory descriptors |
| 156 | 4 | Reserved, zero |
| 160 | 8 | Physical base of the loaded AP SIPI page, constrained to `0x1000..0xFF000` and 4-KiB aligned |
| 168 | 8 | AP SIPI image size, exactly 4096 bytes |

Before switching roots, the BSP checks the GOP base, nonzero dimensions,
stride, format and the entire byte range it will clear. The stride includes
padding. A pixel count that overflows the byte size or a wrapping end
address fails before any framebuffer write. The renderer accepts the two
32-bit GOP RGB and BGR formats. Screens smaller than 704 by 147 receive only
the background clear.

The memory-map pointer remains valid after `ExitBootServices`. The kernel validates the map metadata and builds a bounded typed-range inventory. It records up to 512 descriptor details while counting all valid entries, classifies only `EfiConventionalMemory` (type 7) as a future allocator candidate, and treats all other types as reserved. Five explicit reservation overlays describe the kernel image's complete in-memory footprint, boot information block, full 1 MiB UEFI map-buffer allocation, GOP framebuffer, and the low AP SIPI page. The overlay ranges are not assumed to be disjoint; a future allocator must page-round and subtract them before allocating. ACPI discovery independently checks firmware table ranges against ACPI Reclaim/NVS descriptors before dereference. This is not yet a physical-memory manager. The CPUID fields are diagnostic information and do not authorize use of every reported CPU feature.

## Ownership and lifetime

- The loader owns all UEFI protocol calls and memory allocation until `ExitBootServices` succeeds. It opens `EFI/PROJECT/APTRAMP.BIN`, allocates one `EfiLoaderData` page with `AllocateMaxAddress`, reads exactly 4096 bytes (including a one-byte EOF probe), validates the immutable image header and empty mailbox, and closes the image handle before the final memory-map/exit sequence. The page remains reserved as loader data and is also recorded as an explicit boot overlay.
- The boot information block, kernel image buffer, and memory-map buffer are allocated as UEFI loader data and remain available to the kernel after the handoff. The kernel trusts this bootloader-produced buffer but bounds its advertised length and descriptor stride before scanning it.
- The GOP framebuffer and ACPI RSDP are borrowed firmware-discovered resources; the kernel must validate them before use.
- No UEFI boot-service function may be called after a successful `ExitBootServices`.
