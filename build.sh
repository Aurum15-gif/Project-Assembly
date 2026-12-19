#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FINAL_BUILD="$ROOT/build"
BUILD=""
ESP=""
STAGING_DIR=""
BACKUP_DIR="$ROOT/.build-backup.$$"
BACKUP_ACTIVE=0
LOCK_DIR="$ROOT/.build.lock"

cleanup() {
    local status=$?
    trap - EXIT INT TERM

    if [[ -n "$STAGING_DIR" && -d "$STAGING_DIR" ]]; then
        rm -rf "$STAGING_DIR" || printf 'Warning: could not remove incomplete staging directory %s\n' "$STAGING_DIR" >&2
    fi

    # If promotion was interrupted after moving the old build aside but before
    # publishing the verified staging tree, restore the previous build.
    if (( BACKUP_ACTIVE )) && [[ ! -e "$FINAL_BUILD" && ! -L "$FINAL_BUILD" && -d "$BACKUP_DIR" ]]; then
        if mv "$BACKUP_DIR" "$FINAL_BUILD"; then
            BACKUP_ACTIVE=0
        else
            printf 'ERROR: previous build remains at %s and could not be restored automatically.\n' "$BACKUP_DIR" >&2
        fi
    fi

    if [[ -d "$LOCK_DIR" ]]; then
        rm -f "$LOCK_DIR/pid"
        rmdir "$LOCK_DIR" 2>/dev/null || printf 'Warning: build lock remains at %s\n' "$LOCK_DIR" >&2
    fi
    exit "$status"
}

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
require_tool cargo

# Refuse ambiguous output paths and serialize builds. The existing build tree
# is not touched until the complete staged build passes post-link validation.
if [[ -L "$FINAL_BUILD" || ( -e "$FINAL_BUILD" && ! -d "$FINAL_BUILD" ) ]]; then
    printf 'Refusing to replace non-directory or symbolic-link build path: %s\n' "$FINAL_BUILD" >&2
    exit 1
fi
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    if [[ -r "$LOCK_DIR/pid" ]]; then
        printf 'Another native build appears to be active (PID %s; lock: %s).\n' "$(cat "$LOCK_DIR/pid")" "$LOCK_DIR" >&2
    else
        printf 'Another native build or cleanup operation appears to be active (lock: %s).\n' "$LOCK_DIR" >&2
    fi
    exit 1
fi
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' "$$" > "$LOCK_DIR/pid"

if [[ -e "$BACKUP_DIR" || -L "$BACKUP_DIR" ]]; then
    printf 'Refusing to use existing build backup path: %s\n' "$BACKUP_DIR" >&2
    exit 1
fi
STAGING_DIR="$(mktemp -d "$ROOT/.build-staging.XXXXXX")"
BUILD="$STAGING_DIR"
ESP="$BUILD/esp"
mkdir -p "$BUILD/obj" "$ESP/EFI/BOOT" "$ESP/EFI/PROJECT"

printf '[1/7] Assembling UEFI bootloader...\n'
nasm -f win64 -I "$ROOT/boot/uefi/" -I "$ROOT/" \
    "$ROOT/boot/uefi/bootloader.asm" \
    -o "$BUILD/obj/bootloader.obj"

printf '[2/7] Assembling the standalone AP trampoline image...\n'
nasm -f bin -I "$ROOT/" \
    "$ROOT/boot/ap_trampoline.asm" \
    -o "$BUILD/obj/ap-trampoline.bin"
TRAMPOLINE_BYTES="$(wc -c < "$BUILD/obj/ap-trampoline.bin")"
if (( TRAMPOLINE_BYTES != 4096 )); then
    printf 'AP trampoline must be exactly one 4 KiB SIPI page: %s bytes\n' "$TRAMPOLINE_BYTES" >&2
    exit 1
fi
cp "$BUILD/obj/ap-trampoline.bin" "$ESP/EFI/PROJECT/APTRAMP.BIN"

printf '[3/7] Linking UEFI application...\n'
lld-link /nologo /subsystem:efi_application /entry:efi_main \
    /machine:x64 /nodefaultlib /fixed:no \
    /out:"$ESP/EFI/BOOT/BOOTX64.EFI" "$BUILD/obj/bootloader.obj"

printf '[4/7] Assembling kernel...\n'
nasm -f elf64 -I "$ROOT/" -I "$ROOT/boot/uefi/" \
    "$ROOT/kernel/entry.asm" \
    -o "$BUILD/obj/kernel-entry.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/arch/x86_64/descriptors.asm" \
    -o "$BUILD/obj/kernel-descriptors.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/scheduler.asm" \
    -o "$BUILD/obj/kernel-scheduler.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/elf64.asm" \
    -o "$BUILD/obj/kernel-elf64.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/fs/ext4_extents.asm" \
    -o "$BUILD/obj/kernel-ext4-extents.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/fs/ext4_directory.asm" \
    -o "$BUILD/obj/kernel-ext4-directory.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/fs/ext4_namespace.asm" \
    -o "$BUILD/obj/kernel-ext4-namespace.o"
nasm -f elf64 \
    "$ROOT/kernel/arch/x86_64/serial.asm" \
    -o "$BUILD/obj/kernel-serial.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/cpuid.asm" \
    -o "$BUILD/obj/kernel-cpuid.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/apic.asm" \
    -o "$BUILD/obj/kernel-apic.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/ap_trampoline_prepare.asm" \
    -o "$BUILD/obj/kernel-ap-trampoline-prepare.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/ap_trampoline_validate.asm" \
    -o "$BUILD/obj/kernel-ap-trampoline-validate.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/cpu/ap_trampoline_resources.asm" \
    -o "$BUILD/obj/kernel-ap-trampoline-resources.o"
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
    "$ROOT/kernel/mm/paging_alias_guard.asm" \
    -o "$BUILD/obj/kernel-paging-alias-guard.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_root_set.asm" \
    -o "$BUILD/obj/kernel-paging-root-set.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_smp.asm" \
    -o "$BUILD/obj/kernel-paging-smp.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_map_policy.asm" \
    -o "$BUILD/obj/kernel-paging-map-policy.o"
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
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/paging_teardown.asm" \
    -o "$BUILD/obj/kernel-paging-teardown.o"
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
    "$ROOT/kernel/bus/pcie_ecam_address.asm" \
    -o "$BUILD/obj/kernel-pcie-ecam-address.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/pcie_ecam_uc.asm" \
    -o "$BUILD/obj/kernel-pcie-ecam-uc.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/pcie_ecam_ownership.asm" \
    -o "$BUILD/obj/kernel-pcie-ecam-ownership.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/lapic_ownership.asm" \
    -o "$BUILD/obj/kernel-lapic-ownership.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/mm/mmio_registry.asm" \
    -o "$BUILD/obj/kernel-mmio-registry.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/pcie_ecam_auth.asm" \
    -o "$BUILD/obj/kernel-pcie-ecam-auth.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/bus/pcie_ecam_read.asm" \
    -o "$BUILD/obj/kernel-pcie-ecam-read.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/madt.asm" \
    -o "$BUILD/obj/kernel-madt.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/mcfg.asm" \
    -o "$BUILD/obj/kernel-mcfg.o"
nasm -f elf64 -I "$ROOT/" \
    "$ROOT/kernel/firmware/aml.asm" \
    -o "$BUILD/obj/kernel-aml.o"

printf '[5/7] Building the Rust kernel crate...\n'
# rust-toolchain.toml in kernel/rust pins the compiler; rustup selects it from
# the working directory, so build from there.
(
    cd "$ROOT/kernel/rust"
    CARGO_TARGET_DIR="$BUILD/rust-target" cargo build --release --locked \
        --target x86_64-unknown-none
)
cp "$BUILD/rust-target/x86_64-unknown-none/release/libproject_assembly_kernel.a" \
    "$BUILD/obj/kernel-rust.a"

printf '[6/7] Linking flat kernel image...\n'
ld.lld -T "$ROOT/kernel/linker.ld" --oformat=binary \
    -Map "$BUILD/kernel.map" \
    -o "$ESP/EFI/PROJECT/KERNEL.BIN" \
    "$BUILD/obj/kernel-entry.o" "$BUILD/obj/kernel-descriptors.o" "$BUILD/obj/kernel-serial.o" "$BUILD/obj/kernel-scheduler.o" "$BUILD/obj/kernel-elf64.o" "$BUILD/obj/kernel-ext4-extents.o" "$BUILD/obj/kernel-ext4-directory.o" "$BUILD/obj/kernel-ext4-namespace.o" \
    "$BUILD/obj/kernel-cpuid.o" "$BUILD/obj/kernel-apic.o" "$BUILD/obj/kernel-ap-trampoline-prepare.o" "$BUILD/obj/kernel-ap-trampoline-validate.o" "$BUILD/obj/kernel-ap-trampoline-resources.o" "$BUILD/obj/kernel-memory-map.o" \
    "$BUILD/obj/kernel-page-allocator.o" "$BUILD/obj/kernel-page-access.o" "$BUILD/obj/kernel-direct-map.o" "$BUILD/obj/kernel-direct-map-install.o" "$BUILD/obj/kernel-cache-policy.o" "$BUILD/obj/kernel-paging.o" "$BUILD/obj/kernel-paging-alias-guard.o" "$BUILD/obj/kernel-paging-root-set.o" "$BUILD/obj/kernel-paging-smp.o" "$BUILD/obj/kernel-paging-map-policy.o" \
    "$BUILD/obj/kernel-paging-commit.o" "$BUILD/obj/kernel-paging-commit-full.o" \
    "$BUILD/obj/kernel-paging-space.o" "$BUILD/obj/kernel-paging-unmap.o" "$BUILD/obj/kernel-paging-teardown.o" "$BUILD/obj/kernel-boot-map.o" "$BUILD/obj/kernel-address-space-build.o" \
    "$BUILD/obj/kernel-acpi.o" "$BUILD/obj/kernel-fadt.o" \
    "$BUILD/obj/kernel-pci.o" "$BUILD/obj/kernel-pcie-ecam-address.o" "$BUILD/obj/kernel-pcie-ecam-uc.o" "$BUILD/obj/kernel-pcie-ecam-ownership.o" "$BUILD/obj/kernel-lapic-ownership.o" "$BUILD/obj/kernel-mmio-registry.o" "$BUILD/obj/kernel-pcie-ecam-auth.o" "$BUILD/obj/kernel-pcie-ecam-read.o" "$BUILD/obj/kernel-madt.o" "$BUILD/obj/kernel-mcfg.o" "$BUILD/obj/kernel-aml.o" \
    "$BUILD/obj/kernel-rust.a"

printf '[7/7] Linking relocation-preserving kernel ELF...\n'
ld.lld -T "$ROOT/kernel/linker.ld" --emit-relocs \
    -Map "$BUILD/kernel-reloc.map" \
    -o "$BUILD/kernel-reloc.elf" \
    "$BUILD/obj/kernel-entry.o" "$BUILD/obj/kernel-descriptors.o" "$BUILD/obj/kernel-serial.o" "$BUILD/obj/kernel-scheduler.o" "$BUILD/obj/kernel-elf64.o" "$BUILD/obj/kernel-ext4-extents.o" "$BUILD/obj/kernel-ext4-directory.o" "$BUILD/obj/kernel-ext4-namespace.o" \
    "$BUILD/obj/kernel-cpuid.o" "$BUILD/obj/kernel-apic.o" "$BUILD/obj/kernel-ap-trampoline-prepare.o" "$BUILD/obj/kernel-ap-trampoline-validate.o" "$BUILD/obj/kernel-ap-trampoline-resources.o" "$BUILD/obj/kernel-memory-map.o" \
    "$BUILD/obj/kernel-page-allocator.o" "$BUILD/obj/kernel-page-access.o" "$BUILD/obj/kernel-direct-map.o" "$BUILD/obj/kernel-direct-map-install.o" "$BUILD/obj/kernel-cache-policy.o" "$BUILD/obj/kernel-paging.o" "$BUILD/obj/kernel-paging-alias-guard.o" "$BUILD/obj/kernel-paging-root-set.o" "$BUILD/obj/kernel-paging-smp.o" "$BUILD/obj/kernel-paging-map-policy.o" \
    "$BUILD/obj/kernel-paging-commit.o" "$BUILD/obj/kernel-paging-commit-full.o" \
    "$BUILD/obj/kernel-paging-space.o" "$BUILD/obj/kernel-paging-unmap.o" "$BUILD/obj/kernel-paging-teardown.o" "$BUILD/obj/kernel-boot-map.o" "$BUILD/obj/kernel-address-space-build.o" \
    "$BUILD/obj/kernel-acpi.o" "$BUILD/obj/kernel-fadt.o" \
    "$BUILD/obj/kernel-pci.o" "$BUILD/obj/kernel-pcie-ecam-address.o" "$BUILD/obj/kernel-pcie-ecam-uc.o" "$BUILD/obj/kernel-pcie-ecam-ownership.o" "$BUILD/obj/kernel-lapic-ownership.o" "$BUILD/obj/kernel-mmio-registry.o" "$BUILD/obj/kernel-pcie-ecam-auth.o" "$BUILD/obj/kernel-pcie-ecam-read.o" "$BUILD/obj/kernel-madt.o" "$BUILD/obj/kernel-mcfg.o" "$BUILD/obj/kernel-aml.o" \
    "$BUILD/obj/kernel-rust.a"
python3 "$ROOT/tools/check_relocations.py" "$BUILD/kernel-reloc.elf"

KERNEL_BYTES="$(wc -c < "$ESP/EFI/PROJECT/KERNEL.BIN")"
if (( KERNEL_BYTES == 0 || KERNEL_BYTES >= 4 * 1024 * 1024 )); then
    printf 'Kernel image size is outside the bootloader limit: %s bytes\n' "$KERNEL_BYTES" >&2
    exit 1
fi

python3 "$ROOT/tools/verify_artifacts.py" --build-dir "$BUILD"

# Promote only a fully assembled, linked, and verified build. Keep the prior
# output as a rollback copy until the new tree is in its final location.
if [[ -e "$FINAL_BUILD" || -L "$FINAL_BUILD" ]]; then
    if [[ -L "$FINAL_BUILD" || ! -d "$FINAL_BUILD" ]]; then
        printf 'Refusing to replace non-directory or symbolic-link build path: %s\n' "$FINAL_BUILD" >&2
        exit 1
    fi
    # Mark the rollback path active before mv so a signal arriving immediately
    # after the rename cannot strand the previous build in the backup path.
    BACKUP_ACTIVE=1
    if ! mv "$FINAL_BUILD" "$BACKUP_DIR"; then
        BACKUP_ACTIVE=0
        printf 'Failed to move existing build to rollback path: %s\n' "$BACKUP_DIR" >&2
        exit 1
    fi
fi
if ! mv "$STAGING_DIR" "$FINAL_BUILD"; then
    printf 'Failed to promote verified build from %s to %s.\n' "$STAGING_DIR" "$FINAL_BUILD" >&2
    exit 1
fi
STAGING_DIR=""
BUILD="$FINAL_BUILD"
ESP="$BUILD/esp"
if (( BACKUP_ACTIVE )); then
    if rm -rf "$BACKUP_DIR"; then
        BACKUP_ACTIVE=0
    else
        printf 'Warning: new build is active; previous build backup remains at %s\n' "$BACKUP_DIR" >&2
    fi
fi

printf '\nBuild output: %s\n' "$ESP"
printf 'UEFI loader:  %s\n' "$ESP/EFI/BOOT/BOOTX64.EFI"
printf 'Kernel image: %s (%s bytes)\n' "$ESP/EFI/PROJECT/KERNEL.BIN" "$KERNEL_BYTES"
printf '\nCopy the contents of build/esp to the root of a FAT32 UEFI boot device.\n'
