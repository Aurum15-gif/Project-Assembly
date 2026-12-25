#!/usr/bin/env bash
# Build the driver of the graphics card: NVIDIA's open source for its core, at a fixed
# version, and Project Rust's layer around it. NVIDIA's part is kept in .nvidia-driver.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="595.112.07"
COMMIT="d8257d95ae5fed364163e4df51db66df8b1ee0d2"
LAYER="$ROOT/drivers/nvidia"
OUTPUT="$ROOT/build/nvidia.ko"
# Which parts of the core are linked depends on the entries that the layer uses.
CACHE="$ROOT/.nvidia-driver/$VERSION-$(sha256sum < "$LAYER/entries.txt" | cut -c1-16)"
SOURCE="$CACHE/source"
CORE="$CACHE/core.o"
# The part that shows pictures on monitors.
SCREENS="$CACHE/screens.o"

if [[ ! -f "$CORE" ]]; then
    rm -rf "$CACHE"
    mkdir -p "$SOURCE"
    git -C "$SOURCE" init --quiet
    git -C "$SOURCE" fetch --quiet --depth 1 https://github.com/NVIDIA/open-gpu-kernel-modules "$COMMIT"
    git -C "$SOURCE" -c advice.detachedHead=false checkout --quiet "$COMMIT"
    # The time and the names in the binary would differ with every build.
    make -s -C "$SOURCE/src/nvidia" -j"$(nproc)" DATE=true NV_BUILD_USER=root NV_BUILD_HOST=project-rust \
        EXPORTS_LINK_COMMAND="$LAYER/entries.txt" > "$CACHE/build.log" 2>&1 || { tail -n 40 "$CACHE/build.log"; exit 1; }
    cp "$SOURCE"/src/nvidia/_out/Linux_x86_64/nv-kernel.o "$CACHE/core.part"
    make -s -C "$SOURCE/src/nvidia-modeset" -j"$(nproc)" DATE=true NV_BUILD_USER=root NV_BUILD_HOST=project-rust \
        >> "$CACHE/build.log" 2>&1 || { tail -n 40 "$CACHE/build.log"; exit 1; }
    # Both parts have functions with the same names, so only those that the layer calls keep theirs.
    # .eh_frame would keep the unused ones.
    ld -r --force-group-allocation -o "$SCREENS" "$SOURCE"/src/nvidia-modeset/_out/Linux_x86_64/nv-modeset-kernel.o
    objcopy --remove-section=.eh_frame --keep-global-symbol=nvKmsModuleLoad --keep-global-symbol=nvKmsOpen --keep-global-symbol=nvKmsClose \
        --keep-global-symbol=nvKmsIoctl "$SCREENS"
    # Only the headers are needed from now on.
    rm -rf "$SOURCE"/src/nvidia{,-modeset}/_out "$SOURCE/.git" "$SOURCE/kernel-open" "$SOURCE/nouveau"
    mv "$CACHE/core.part" "$CORE"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FLAGS=(-O2 -std=gnu11 -Wall -Werror -ffreestanding -fno-pic -mcmodel=kernel -mno-red-zone -mgeneral-regs-only
    -fno-stack-protector -fno-builtin -fcf-protection=none -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections
    "-DNV_VERSION_STRING=\"$VERSION\"")
INCLUDES=(-I "$SOURCE/src/nvidia/arch/nvalloc/unix/include" -I "$SOURCE/src/nvidia/arch/nvalloc/common/inc"
    -I "$SOURCE/src/nvidia/interface" -I "$SOURCE/src/nvidia/inc" -I "$SOURCE/src/nvidia/inc/kernel"
    -I "$SOURCE/src/nvidia/inc/libraries" -I "$SOURCE/src/common/sdk/nvidia/inc" -I "$SOURCE/src/common/inc" -I "$SOURCE/src/common/shared/inc"
    -I "$SOURCE/src/common/unix/common/inc" -I "$SOURCE/src/nvidia-modeset/interface" -I "$SOURCE/src/nvidia-modeset/os-interface/include" -I "$SOURCE/src/nvidia-modeset/kapi/interface")
for file in os check programs card start map shared work later screen memory text; do
    gcc "${FLAGS[@]}" "${INCLUDES[@]}" -c "$LAYER/$file.c" -o "$WORK/$file.o"
done
# NVIDIA's code jumps to these to hide jumps from guesses of older processors.
for register in rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15; do
    printf '.globl __x86_indirect_thunk_%s\n__x86_indirect_thunk_%s: jmp *%%%s\n' $register $register $register
done > "$WORK/jumps.s"
gcc -c "$WORK/jumps.s" -o "$WORK/jumps.o"
mkdir -p "$(dirname "$OUTPUT")"
ld -static --wrap=osVerifySystemEnvironment -z max-page-size=4096 -z noexecstack --gc-sections --build-id=none --strip-all -T "$ROOT/drivers/driver.ld" \
    -o "$OUTPUT" "$WORK"/{os,check,programs,card,start,map,shared,work,later,screen,memory,text,jumps}.o "$CORE" "$SCREENS"
printf 'Created %s (%s bytes)\n' "$OUTPUT" "$(stat -c '%s' "$OUTPUT")"
