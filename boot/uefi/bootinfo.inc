; Project Assembly boot protocol, version 2.
; All fields are naturally aligned and use little-endian x86-64 values.

%define BOOTINFO_MAGIC                 0x314D53412D4A5250 ; "PRJ-ASM1"

; Flat kernel image header, located at byte offset zero in KERNEL.BIN.
; Offset +24 is the total in-memory footprint, including the NOLOAD BSS.
%define KERNEL_IMAGE_MAGIC             0x314E52454B534150 ; "PASKERN1"
%define KERNEL_IMAGE_VERSION           1
%define KERNEL_IMAGE_HEADER_SIZE       32
%define BOOTINFO_VERSION               2
%define BOOTINFO_SIZE                  176

%define BI_MAGIC                       0
%define BI_VERSION                     8       ; u32
%define BI_SIZE                        12      ; u32
%define BI_FLAGS                       16      ; u64
%define BI_MEMORY_MAP                  24      ; pointer
%define BI_MEMORY_MAP_SIZE             32      ; u64, bytes
%define BI_MEMORY_DESCRIPTOR_SIZE      40      ; u64, bytes
%define BI_MEMORY_DESCRIPTOR_VERSION   48      ; u32
%define BI_FRAMEBUFFER_BASE            56      ; u64
%define BI_FRAMEBUFFER_SIZE            64      ; u64
%define BI_FRAMEBUFFER_WIDTH           72      ; u32
%define BI_FRAMEBUFFER_HEIGHT          76      ; u32
%define BI_FRAMEBUFFER_STRIDE           80      ; u32, pixels
%define BI_FRAMEBUFFER_PIXEL_FORMAT    84      ; u32, EFI GOP PixelFormat
%define BI_ACPI_RSDP                   88      ; pointer, ACPI 2.0 RSDP when found
%define BI_KERNEL_BASE                 96      ; pointer
%define BI_KERNEL_SIZE                 104     ; u64, complete in-memory footprint including BSS
%define BI_CPU_VENDOR                  112     ; 12 bytes, CPUID vendor string
%define BI_CPU_SIGNATURE               124     ; u32, CPUID leaf 1 EAX
%define BI_CPU_FEATURES_ECX            128     ; u32, CPUID leaf 1 ECX
%define BI_CPU_FEATURES_EDX            132     ; u32, CPUID leaf 1 EDX
%define BI_CPU_EXT_FEATURES_EBX        136     ; u32, CPUID leaf 7 subleaf 0 EBX
%define BI_CPU_LOGICAL_HINT            140     ; u32, leaf 1 EBX[23:16]
%define BI_CONVENTIONAL_MEMORY_BYTES   144     ; u64, memory-map type 7 page total
%define BI_CONVENTIONAL_DESC_COUNT     152     ; u32, matching descriptor count
%define BI_RESERVED                    156     ; u32, reserved; must be zero
%define BI_AP_TRAMPOLINE_BASE          160     ; u64, physical SIPI page, below 1 MiB
%define BI_AP_TRAMPOLINE_SIZE          168     ; u64, exactly one 4 KiB page

%define BOOTINFO_FLAG_FRAMEBUFFER      0x01
%define BOOTINFO_FLAG_ACPI_20          0x02
%define BOOTINFO_FLAG_AP_TRAMPOLINE    0x04
