#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$ROOT/build"
ESP="$BUILD/esp"

require_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf 'Missing required build tool: %s\n' "$1" >&2
        exit 127
    fi
}

require_tool python3
python3 "$ROOT/tools/check_build_manifest.py"
python3 "$ROOT/tools/check_source.py"
python3 "$ROOT/tools/check_environment.py" --require-build

require_tool nasm
require_tool lld-link
require_tool ld.lld

rm -rf "$BUILD"
mkdir -p "$BUILD/obj" "$ESP/EFI/BOOT" "$ESP/EFI/PROJECT"

printf '[1/4] Assembling UEFI bootloader...\n'
nasm -f win64 -I "$ROOT/boot/uefi/" \
    "$ROOT/boot/uefi/bootloader.asm" \
    -o "$BUILD/obj/bootloader.obj"

printf '[2/4] Linking UEFI application...\n'
lld-link /nologo /subsystem:efi_application /entry:efi_main \
    /machine:x64 /nodefaultlib /fixed:no \
    /out:"$ESP/EFI/BOOT/BOOTX64.EFI" "$BUILD/obj/bootloader.obj"

printf '[3/4] Assembling kernel...\n'
nasm -f elf64 -I "$ROOT/" -I "$ROOT/boot/uefi/" \
    "$ROOT/kernel/entry.asm" \
    -o "$BUILD/obj/kernel-entry.o"
nasm -f elf64 \
    "$ROOT/kernel/arch/x86_64/descriptors.asm" \
    -o "$BUILD/obj/kernel-descriptors.o"
nasm -f elf64 \
    "$ROOT/kernel/arch/x86_64/serial.asm" \
    -o "$BUILD/obj/kernel-serial.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/cpuid.asm" \
    -o "$BUILD/obj/kernel-cpuid.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/memory_map.asm" \
    -o "$BUILD/obj/kernel-memory-map.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/page_allocator.asm" \
    -o "$BUILD/obj/kernel-page-allocator.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/page_access.asm" \
    -o "$BUILD/obj/kernel-page-access.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/direct_map.asm" \
    -o "$BUILD/obj/kernel-direct-map.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/direct_map_install.asm" \
    -o "$BUILD/obj/kernel-direct-map-install.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/cache_policy.asm" \
    -o "$BUILD/obj/kernel-cache-policy.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging.asm" \
    -o "$BUILD/obj/kernel-paging.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_commit.asm" \
    -o "$BUILD/obj/kernel-paging-commit.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_commit_full.asm" \
    -o "$BUILD/obj/kernel-paging-commit-full.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_space.asm" \
    -o "$BUILD/obj/kernel-paging-space.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_unmap.asm" \
    -o "$BUILD/obj/kernel-paging-unmap.o"
nasm -f elf64 -I "$ROOT/" -I "$ROOT/boot/uefi/" \
    "$ROOT/kernel/mm/boot_map.asm" \
    -o "$BUILD/obj/kernel-boot-map.o"
nasm -f elf64 -I "$ROOT/" -I "$ROOT/boot/uefi/" \
    "$ROOT/kernel/mm/address_space_build.asm" \
    -o "$BUILD/obj/kernel-address-space-build.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/acpi.asm" \
    -o "$BUILD/obj/kernel-acpi.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/fadt.asm" \
    -o "$BUILD/obj/kernel-fadt.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/pci.asm" \
    -o "$BUILD/obj/kernel-pci.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/madt.asm" \
    -o "$BUILD/obj/kernel-madt.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/aml.asm" \
    -o "$BUILD/obj/kernel-aml.o"

printf '[4/5] Linking flat kernel image...\n'
ld.lld -T "$ROOT/kernel/linker.ld" --oformat=binary \
    -Map "$BUILD/kernel.map" \
    -o "$ESP/EFI/PROJECT/KERNEL.BIN" \
    "$BUILD/obj/kernel-entry.o" "$BUILD/obj/kernel-descriptors.o" "$BUILD/obj/kernel-serial.o" \
    "$BUILD/obj/kernel-cpuid.o" "$BUILD/obj/kernel-memory-map.o" \
    "$BUILD/obj/kernel-page-allocator.o" "$BUILD/obj/kernel-page-access.o" "$BUILD/obj/kernel-direct-map.o" "$BUILD/obj/kernel-direct-map-install.o" "$BUILD/obj/kernel-cache-policy.o" "$BUILD/obj/kernel-paging.o" \
    "$BUILD/obj/kernel-paging-commit.o" "$BUILD/obj/kernel-paging-commit-full.o" \
    "$BUILD/obj/kernel-paging-space.o" "$BUILD/obj/kernel-paging-unmap.o" "$BUILD/obj/kernel-boot-map.o" "$BUILD/obj/kernel-address-space-build.o" \
    "$BUILD/obj/kernel-acpi.o" "$BUILD/obj/kernel-fadt.o" \
    "$BUILD/obj/kernel-pci.o" "$BUILD/obj/kernel-madt.o" "$BUILD/obj/kernel-aml.o"

printf '[5/5] Linking relocation-preserving kernel ELF...\n'
ld.lld -T "$ROOT/kernel/linker.ld" --emit-relocs \
    -Map "$BUILD/kernel-reloc.map" \
    -o "$BUILD/kernel-reloc.elf" \
    "$BUILD/obj/kernel-entry.o" "$BUILD/obj/kernel-descriptors.o" "$BUILD/obj/kernel-serial.o" \
    "$BUILD/obj/kernel-cpuid.o" "$BUILD/obj/kernel-memory-map.o" \
    "$BUILD/obj/kernel-page-allocator.o" "$BUILD/obj/kernel-page-access.o" "$BUILD/obj/kernel-direct-map.o" "$BUILD/obj/kernel-direct-map-install.o" "$BUILD/obj/kernel-cache-policy.o" "$BUILD/obj/kernel-paging.o" \
    "$BUILD/obj/kernel-paging-commit.o" "$BUILD/obj/kernel-paging-commit-full.o" \
    "$BUILD/obj/kernel-paging-space.o" "$BUILD/obj/kernel-paging-unmap.o" "$BUILD/obj/kernel-boot-map.o" "$BUILD/obj/kernel-address-space-build.o" \
    "$BUILD/obj/kernel-acpi.o" "$BUILD/obj/kernel-fadt.o" \
    "$BUILD/obj/kernel-pci.o" "$BUILD/obj/kernel-madt.o" "$BUILD/obj/kernel-aml.o"
python3 "$ROOT/tools/check_relocations.py" "$BUILD/kernel-reloc.elf"

KERNEL_BYTES="$(wc -c < "$ESP/EFI/PROJECT/KERNEL.BIN")"
if (( KERNEL_BYTES == 0 || KERNEL_BYTES >= 4 * 1024 * 1024 )); then
    printf 'Kernel image size is outside the bootloader limit: %s bytes\n' "$KERNEL_BYTES" >&2
    exit 1
fi

printf '\nBuild output: %s\n' "$ESP"
printf 'UEFI loader:  %s\n' "$ESP/EFI/BOOT/BOOTX64.EFI"
printf 'Kernel image: %s (%s bytes)\n' "$ESP/EFI/PROJECT/KERNEL.BIN" "$KERNEL_BYTES"
python3 "$ROOT/tools/verify_artifacts.py"
printf '\nCopy the contents of build/esp to the root of a FAT32 UEFI boot device.\n'
