#!/usr/bin/env bash
# Build the program for Windows that the Debian test runs with Wine. A program for UEFI has
# the same object files, so the kernel's toolchain is enough.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# Name the functions that the program takes from a library of Windows.
library() {
    local name="$1"
    shift
    { printf 'LIBRARY %s.dll\nEXPORTS\n' "$name"; printf '%s\n' "$@"; } > "$WORK/$name.def"
    lld-link /lib /machine:x64 "/def:$WORK/$name.def" "/out:$WORK/$name.lib"
}
library kernel32 ExitProcess
library user32 RegisterClassExA DefWindowProcA CreateWindowExA PeekMessageA DispatchMessageA
library d3d11 D3D11CreateDeviceAndSwapChain
library d3dcompiler_47 D3DCompile
# Compile from kernel/rust, where rust-toolchain.toml pins the compiler.
cd "$ROOT/kernel/rust"
rustc --edition=2021 --crate-type=bin --target=x86_64-unknown-uefi -Dwarnings \
    -Cpanic=abort -Copt-level=s -Ccodegen-units=1 --emit=obj \
    "$ROOT/tools/fixtures/direct3d_probe.rs" -o "$WORK/program.obj"
core="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-uefi/lib"
lld-link /subsystem:windows /entry:start /nodefaultlib "/out:$WORK/triangle.exe" \
    "$WORK/program.obj" "$core"/lib{core,compiler_builtins}-*.rlib "$WORK"/*.lib
mkdir -p "$ROOT/build"
mv "$WORK/triangle.exe" "$ROOT/build/triangle.exe"
printf 'Created %s\n' "$ROOT/build/triangle.exe"
