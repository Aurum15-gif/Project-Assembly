#!/usr/bin/env python3
"""Report the actual dynamic ELF contract of the pinned Debian init image."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from elf64_model import ELF64_ET_DYN, ELF64_ET_EXEC, ElfPlanError, inspect_elf64_metadata
from dynamic_elf_inspector import inspect_dynamic_contract


MAX_IMAGE_BYTES = 64 * 1024 * 1024


def _resolve_inside(root: Path, absolute_path: str) -> Path:
    """Resolve a guest absolute path with chroot semantics and bounded symlinks."""
    if not absolute_path.startswith("/") or "\x00" in absolute_path:
        raise ValueError("ELF path is not an absolute NUL-free path")
    current = root
    pending = absolute_path.split("/")
    symlink_count = 0
    while pending:
        component = pending.pop(0)
        if component in ("", "."):
            continue
        if component == "..":
            if current == root:
                raise ValueError("ELF path escapes the Debian root")
            current = current.parent
            continue
        candidate = current / component
        metadata = candidate.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            symlink_count += 1
            if symlink_count > 40:
                raise ValueError("ELF path exceeds the symlink-resolution limit")
            target = os.readlink(candidate)
            if os.path.isabs(target):
                current = root
            pending = target.split("/") + pending
            continue
        current = candidate
    try:
        current.relative_to(root)
    except ValueError as exc:
        raise ValueError("ELF path resolves outside the Debian root") from exc
    if not current.is_file():
        raise ValueError("ELF path does not resolve to a regular file")
    return current


def _read_inside(root: Path, absolute_path: bytes) -> tuple[Path, bytes]:
    try:
        text = absolute_path.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("ELF interpreter path is not ASCII") from exc
    candidate = _resolve_inside(root, text)
    size = candidate.stat().st_size
    if size < 64 or size > MAX_IMAGE_BYTES:
        raise ValueError(f"ELF image size {size} is outside the inspection bound")
    return candidate, candidate.read_bytes()


def inspect_debian_root(root_path: Path) -> tuple[str, str]:
    root = root_path.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Debian root is not a directory")
    init_path, init_bytes = _read_inside(root, b"/sbin/init")
    init = inspect_elf64_metadata(init_bytes)
    if init.elf_type not in (ELF64_ET_EXEC, ELF64_ET_DYN):
        raise ValueError("/sbin/init is neither ET_EXEC nor ET_DYN")
    if init.interpreter_path is None or not init.has_dynamic_segment:
        raise ValueError("/sbin/init does not declare a dynamic interpreter")
    loader_path, loader_bytes = _read_inside(root, init.interpreter_path)
    loader = inspect_elf64_metadata(loader_bytes)
    if loader.elf_type != ELF64_ET_DYN or not loader.has_dynamic_segment:
        raise ValueError("the declared ELF interpreter is not a dynamic ET_DYN image")
    if loader.interpreter_path is not None:
        raise ValueError("the dynamic linker unexpectedly declares another interpreter")

    init_contract = inspect_dynamic_contract(init_bytes)
    loader_contract = inspect_dynamic_contract(loader_bytes)
    init_kind = "ET_EXEC" if init.elf_type == ELF64_ET_EXEC else "ET_DYN"
    init_report = (
        f"/sbin/init: {init_kind} entry=0x{init.entry_point:x} "
        f"PT_LOAD={init.load_segment_count} PT_DYNAMIC=yes "
        f"PT_INTERP={init.interpreter_path.decode('ascii')} "
        f"{init_contract.report()}"
    )
    loader_report = (
        f"{init.interpreter_path.decode('ascii')}: ET_DYN "
        f"entry=0x{loader.entry_point:x} PT_LOAD={loader.load_segment_count} "
        f"PT_DYNAMIC=yes PT_INTERP=none {loader_contract.report()}"
    )
    return init_report, loader_report


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(f"usage: {Path(sys.argv[0]).name} DEBIAN_ROOT", file=sys.stderr)
        return 2
    try:
        reports = inspect_debian_root(Path(args[0]))
    except (OSError, ValueError, ElfPlanError) as exc:
        print(f"Debian ELF inspection failed: {exc}", file=sys.stderr)
        return 1
    for report in reports:
        print(f"Debian ELF inspection: {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
