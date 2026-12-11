#!/usr/bin/env python3
"""Report native-build and virtual-boot prerequisites without changing the host."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

BUILD_TOOLS = {
    "nasm": "nasm",
    "lld-link": "lld",
    "ld.lld": "lld",
    "python3": "python3",
}
VM_TOOLS = {"qemu-system-x86_64": "qemu-system-x86"}

# Common Debian/Ubuntu and EDK2 firmware locations. Explicit environment
# variables take precedence; an explicitly invalid path is never ignored.
OVMF_CODE_CANDIDATES = (
    Path("/usr/share/OVMF/OVMF_CODE.fd"),
    Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
    Path("/usr/share/edk2/ovmf/OVMF_CODE.fd"),
    Path("/usr/share/edk2/x64/OVMF_CODE.4m.fd"),
    Path("/usr/share/qemu/OVMF_CODE.fd"),
)
OVMF_VARS_CANDIDATES = (
    Path("/usr/share/OVMF/OVMF_VARS.fd"),
    Path("/usr/share/OVMF/OVMF_VARS_4M.fd"),
    Path("/usr/share/edk2/ovmf/OVMF_VARS.fd"),
    Path("/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
    Path("/usr/share/qemu/OVMF_VARS.fd"),
)


def _readable_file(path: str | Path) -> bool:
    candidate = Path(path)
    return candidate.is_file() and os.access(candidate, os.R_OK)


def _firmware_path(
    variable: str,
    env: dict[str, str],
    candidates: tuple[Path, ...],
) -> tuple[bool, str]:
    configured = env.get(variable, "").strip()
    if configured:
        if _readable_file(configured):
            return True, configured
        return False, f"configured path is not a readable file: {configured} (Debian package: ovmf)"

    for candidate in candidates:
        if _readable_file(candidate):
            return True, str(candidate)
    return False, "not found in standard locations or environment (Debian package: ovmf)"


def inspect_environment(
    environ: dict[str, str] | None = None,
) -> tuple[list[tuple[str, bool, str]], bool, bool]:
    env = os.environ if environ is None else environ
    rows: list[tuple[str, bool, str]] = []
    build_ready = True
    vm_ready = True

    for tool, package in BUILD_TOOLS.items():
        path = shutil.which(tool)
        ready = path is not None
        detail = path or f"not found (Debian package: {package})"
        rows.append((tool, ready, detail))
        build_ready &= ready

    for variable, candidates in (
        ("OVMF_CODE", OVMF_CODE_CANDIDATES),
        ("OVMF_VARS", OVMF_VARS_CANDIDATES),
    ):
        ready, detail = _firmware_path(variable, env, candidates)
        rows.append((variable, ready, detail))
        vm_ready &= ready

    for tool, package in VM_TOOLS.items():
        path = shutil.which(tool)
        ready = path is not None
        detail = path or f"not found (Debian package: {package})"
        rows.append((tool, ready, detail))
        vm_ready &= ready
    return rows, build_ready, vm_ready


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-build", action="store_true", help="return failure when native-build tools are missing")
    parser.add_argument("--require-vm", action="store_true", help="return failure when QEMU/OVMF tools are missing")
    args = parser.parse_args()

    rows, build_ready, vm_ready = inspect_environment()
    print("Project Assembly environment report")
    print("------------------------------------")
    for name, ready, detail in rows:
        status = "OK" if ready else "MISSING"
        print(f"[{status:7}] {name:20} {detail}")
    print(f"\nNative build readiness: {'READY' if build_ready else 'BLOCKED'}")
    print(f"Virtual boot readiness: {'READY' if vm_ready else 'BLOCKED'}")

    if not build_ready or not vm_ready:
        print("\nDebian/Ubuntu package command (installs the missing build and VM tools):")
        print("  sudo apt-get install nasm lld qemu-system-x86 ovmf")
        print("Set OVMF_CODE and OVMF_VARS only when firmware is installed outside standard locations.")

    if args.require_build and not build_ready:
        return 1
    if args.require_vm and not vm_ready:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
