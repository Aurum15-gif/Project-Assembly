#!/usr/bin/env python3
"""Drop cached Lean results for modules that embed a changed certificate.

Certificates (*.hex) are read with include_str, which Lake does not track as
an input. For each certificate changed by this commit, delete the cached
build outputs of every module whose source names it, so Lake re-checks it.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / ".lake" / "build"


def changed_certificates() -> list[str] | None:
    try:
        out = subprocess.run(["git", "diff", "--name-only", "HEAD^1", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [Path(p).name for p in out.split() if p.startswith("formal/") and p.endswith(".hex")]


def modules_embedding(names: list[str]) -> list[str]:
    modules = []
    for source in sorted((ROOT / "formal").rglob("*.lean")):
        text = source.read_text(encoding="utf-8")
        if any(f'include_str "{name}"' in text for name in names):
            modules.append(".".join(source.relative_to(ROOT / "formal").with_suffix("").parts))
    return modules


def main() -> int:
    names = changed_certificates()
    if names is None:
        # Changes cannot be listed: drop the whole cache rather than trust it.
        for path in BUILD.rglob("*") if BUILD.exists() else []:
            if path.is_file():
                path.unlink()
        print("changed paths unavailable; cleared cached Lean build outputs")
        return 0
    removed = 0
    for module in modules_embedding(names):
        stem = Path(*module.split("."))
        for path in BUILD.rglob(f"{stem.name}.*") if BUILD.exists() else []:
            if path.parent.as_posix().endswith(stem.parent.as_posix()):
                path.unlink()
                removed += 1
        print(f"re-check {module}")
    print(f"{len(names)} changed certificate(s); removed {removed} cached file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
