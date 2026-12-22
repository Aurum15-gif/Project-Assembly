#!/usr/bin/env python3
"""Report native-build and virtual-boot prerequisites without changing the host."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from ovmf_firmware import resolve_ovmf_pair

BUILD_TOOLS = {
    "lld-link": "lld",
    "ld.lld": "lld",
    "python3": "python3",
}
# The /init probe used by the QEMU tests is the only NASM program.
VM_TOOLS = {"nasm": "nasm", "qemu-system-x86_64": "qemu-system-x86"}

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

    code, variables, firmware_detail = resolve_ovmf_pair(env=env)
    rows.append(("OVMF_CODE", code is not None, str(code) if code is not None else firmware_detail))
    rows.append(("OVMF_VARS", variables is not None, str(variables) if variables is not None else firmware_detail))
    vm_ready &= code is not None and variables is not None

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
        print("\nOn Debian/Ubuntu, use the guarded toolchain bootstrap from the project root:")
        print("  sudo tools/bootstrap_toolchain.sh --apply")
        print("It bounds repository access and verifies package candidates before installation.")
        print("Set OVMF_CODE and OVMF_VARS only when firmware is installed outside standard locations.")

    if args.require_build and not build_ready:
        return 1
    if args.require_vm and not vm_ready:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
