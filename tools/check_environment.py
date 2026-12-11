#!/usr/bin/env python3
"""Report native build and virtual-boot prerequisites without changing the host."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

BUILD_TOOLS = ("nasm", "lld-link", "ld.lld", "python3")
VM_TOOLS = ("qemu-system-x86_64",)


def inspect_environment(environ: dict[str, str] | None = None) -> tuple[list[tuple[str, bool, str]], bool, bool]:
    env = os.environ if environ is None else environ
    rows: list[tuple[str, bool, str]] = []
    build_ready = True
    vm_ready = True

    for tool in BUILD_TOOLS:
        path = shutil.which(tool)
        ready = path is not None
        rows.append((tool, ready, path or "not found"))
        build_ready &= ready

    for variable in ("OVMF_CODE", "OVMF_VARS"):
        value = env.get(variable, "")
        valid = bool(value) and Path(value).is_file() and os.access(value, os.R_OK)
        rows.append((variable, valid, value if valid else "unset or not a readable file"))
        vm_ready &= valid

    for tool in VM_TOOLS:
        path = shutil.which(tool)
        ready = path is not None
        rows.append((tool, ready, path or "not found"))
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
    if args.require_build and not build_ready:
        return 1
    if args.require_vm and not vm_ready:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
