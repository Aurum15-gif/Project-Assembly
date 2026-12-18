#!/usr/bin/env python3
"""Decide which CI checks a commit can affect.

Compare a PR merge or dispatched squash with its first parent. A push
can contain several commits, so compare with the pre-push tree. Missing
history selects every group.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

CHECKS = ("host", "boot", "lean")

# Paths whose change can alter what the QEMU boot tests observe.
BOOT_PREFIXES = ("kernel/", "boot/", "include/", ".github/workflows/")
# qemu_init_test builds fixture assembly and imports the ELF test
# generators, which also load the Debian ELF inspection modules.
BOOT_FILES = {
    "build.sh", "Makefile", "tools/test_elf64.py", "tools/elf64_model.py",
    "tools/inspect_debian_elf.py", "tools/dynamic_elf_inspector.py",
    "tools/fixtures/init_probe.asm", "tools/fixtures/dynamic_interpreter_entry.asm",
}
BOOT_TOOL_PREFIXES = ("tools/qemu_", "tools/run_qemu", "tools/ovmf_", "tools/make_",
                      "tools/bootstrap_toolchain", "tools/check_ci_outcomes",
                      "tools/native_validation_report", "tools/ci_scope")
# Paths whose change can alter the Lean proof build.
LEAN_FILES = {"lakefile.lean", "lean-toolchain", "lake-manifest.json", "tools/formal_audit_fixture.py"}


def _documentation(path: str) -> bool:
    return path.startswith("docs/") or path.endswith(".md")


def _lean_only(path: str) -> bool:
    return (path.startswith("formal/") and path.endswith(".lean")) or path in LEAN_FILES


def classify(paths: list[str]) -> dict[str, bool]:
    """Return which checks the changed paths can affect."""
    host = any(not _documentation(p) and not _lean_only(p) for p in paths)
    boot = any(p.startswith(BOOT_PREFIXES) or p in BOOT_FILES or p.startswith(BOOT_TOOL_PREFIXES)
               for p in paths)
    lean = any(
        p in LEAN_FILES or p.startswith(("formal/", ".github/workflows/"))
        or p in {"tools/ci_scope.py", "tools/invalidate_certificate_modules.py"}
        for p in paths
    )
    return {"host": host, "boot": boot, "lean": lean}


def binding_only(paths: list[str]) -> bool:
    """A certificate PR needs the linked verifier, without unrelated host suites."""
    native = [p for p in paths if not _documentation(p) and not _lean_only(p)]
    return bool(native) and all(
        (p.startswith("formal/") and p.endswith(".hex"))
        or p in {"tools/verify_artifacts.py", "tools/test_artifact_verifier.py"}
        for p in native
    )


def changed_paths() -> list[str] | None:
    base = "HEAD^1"
    if os.getenv("GITHUB_EVENT_NAME") == "push":
        base = os.getenv("PUSH_BEFORE", "")
        if not re.fullmatch("[0-9a-f]{40}", base):
            return None
    try:
        out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"],
                             capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [os.fsdecode(path) for path in out.split(b"\0") if path]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github-output", help="append name=true/false lines to this file")
    args = parser.parse_args(argv)
    paths = changed_paths()
    scope = {name: True for name in CHECKS} if paths is None else classify(paths)
    scope["binding_only"] = paths is not None and binding_only(paths)
    print("changed paths:" if paths is not None else "changed paths unavailable; running every check")
    for path in paths or []:
        print(f"  {path!r}")
    lines = [f"{name}={'true' if scope[name] else 'false'}" for name in (*CHECKS, "binding_only")]
    print("\n".join(lines))
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
