#!/usr/bin/env python3
"""Audit the compile and link steps in build.sh before a native build is attempted."""
from __future__ import annotations

import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRAMPOLINE_OBJECT = "$BUILD/obj/ap-trampoline.o"
RUST_ARCHIVE = "$BUILD/obj/kernel-rust.a"
TOOLS = ("rustc ", "ld.lld ")


def shell_commands(script: str) -> list[list[str]]:
    """Extract the small set of multiline tool invocations used by build.sh."""
    lines = script.splitlines()
    commands: list[list[str]] = []
    index = 0
    while index < len(lines):
        command = lines[index].lstrip()
        if not command.startswith(TOOLS):
            index += 1
            continue
        while command.rstrip().endswith("\\"):
            command = command.rstrip()[:-1] + " "
            index += 1
            if index >= len(lines):
                raise ValueError("continued tool command ends at end of build.sh")
            command += lines[index].strip()
        commands.append(shlex.split(command))
        index += 1
    return commands


def audit_build_manifest(root: Path, build_text: str) -> list[str]:
    errors: list[str] = []
    try:
        commands = shell_commands(build_text)
    except ValueError as exc:
        return [f"cannot parse build commands: {exc}"]

    compiles = [tokens for tokens in commands if tokens[0] == "rustc"]
    links = [tokens for tokens in commands if tokens[0] == "ld.lld"]
    for source, required in (
        ("boot/uefi/main.rs", {"--crate-type=bin", "--target=x86_64-unknown-uefi", "$BUILD/obj/BOOTX64.EFI"}),
        ("boot/ap_trampoline.rs", {"--target=x86_64-unknown-none", TRAMPOLINE_OBJECT}),
    ):
        matching = [tokens for tokens in compiles if f"$ROOT/{source}" in tokens]
        if len(matching) != 1 or not required <= set(matching[0]):
            errors.append(f"build.sh must compile {source} exactly once with: {', '.join(sorted(required))}")
        if not (root / source).is_file():
            errors.append(f"{source} is missing")
    if len(compiles) != 2:
        errors.append(f"expected exactly two rustc invocations, found {len(compiles)}")

    trampoline_links = [tokens for tokens in links if TRAMPOLINE_OBJECT in tokens]
    if len(trampoline_links) != 1 or not {
        "--oformat=binary", "-Ttext=0", "$BUILD/obj/ap-trampoline.bin"
    } <= set(trampoline_links[0]):
        errors.append("build.sh must link the AP trampoline as a flat image at address zero")
    if '"$BUILD/obj/ap-trampoline.bin" "$ESP/EFI/PROJECT/APTRAMP.BIN"' not in build_text:
        errors.append("build.sh does not package the AP trampoline image on the ESP")
    if "TRAMPOLINE_BYTES != 4096" not in build_text:
        errors.append("build.sh does not enforce an exact 4 KiB AP trampoline image")
    if '"$BUILD/obj/BOOTX64.EFI" "$ESP/EFI/BOOT/BOOTX64.EFI"' not in build_text:
        errors.append("build.sh does not package the UEFI loader on the ESP")

    kernel_links = [tokens for tokens in links if tokens not in trampoline_links]
    if len(kernel_links) != 2:
        errors.append(f"expected exactly two kernel ELF/flat link invocations, found {len(kernel_links)}")
    for tokens in kernel_links:
        inputs = [token for token in tokens if token.startswith("$BUILD/obj/")]
        if inputs != [RUST_ARCHIVE]:
            errors.append(f"kernel link must include only the Rust kernel archive, once: {' '.join(tokens)}")

    if "cargo build --release --locked" not in build_text or "--target x86_64-unknown-none" not in build_text:
        errors.append("build.sh does not build the pinned Rust kernel crate for x86_64-unknown-none")
    if not (root / "kernel/rust/Cargo.toml").is_file() or not (root / "kernel/rust/rust-toolchain.toml").is_file():
        errors.append("kernel/rust crate or its pinned rust-toolchain.toml is missing")
    if not (root / "kernel/linker.ld").is_file():
        errors.append("kernel/linker.ld is missing")
    if 'python3 "$ROOT/tools/verify_artifacts.py"' not in build_text:
        errors.append("build.sh does not run the generated-artifact verifier")
    if "KERNEL.BIN" not in build_text:
        errors.append("build.sh does not emit the kernel image")
    return errors


def main() -> int:
    errors = audit_build_manifest(ROOT, (ROOT / "build.sh").read_text())
    if errors:
        for error in errors:
            print(f"[FAIL] {error}")
        return 1
    print("Build manifest: the UEFI loader, the AP trampoline and both kernel links are built once, packaged and verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
