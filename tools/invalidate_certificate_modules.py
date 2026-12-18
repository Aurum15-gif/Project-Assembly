#!/usr/bin/env python3
"""Compare include_str inputs against the actual restored Lake cache."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / ".lake" / "build"


def inputs(formal: Path) -> dict[str, dict[str, str]]:
    records = {}
    for source in formal.rglob("*.lean"):
        text = source.read_text(encoding="utf-8")
        if "include_str" not in text:
            continue
        names = re.findall(r'include_str\s+"([^"\\]+)"', text)
        if len(names) != text.count("include_str"):
            # Never reuse a result for a computed or unrecognized include.
            raise ValueError(f"untracked include_str syntax in {source}")
        module = source.relative_to(formal).with_suffix("").as_posix()
        records[module] = {
            name: hashlib.sha256((source.parent / name).read_bytes()).hexdigest()
            for name in names
        }
    return records


def invalidate(formal: Path, build: Path) -> None:
    manifest = build / "certificate-inputs.json"
    try:
        current = inputs(formal)
    except (ValueError, OSError) as exc:
        print(f"Cannot track certificate inputs: {exc}. Rebuilding cleanly.")
        if build.exists():
            shutil.rmtree(build)
        return
    try:
        previous = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(previous, dict):
            raise ValueError("invalid certificate manifest")
    except (OSError, ValueError):
        if build.exists():
            shutil.rmtree(build)
        previous = {}
    # A restore prefix can select a different branch revision or an older
    # successful run. The parent of HEAD says nothing about those inputs.
    for module in sorted(current.keys() | previous.keys()):
        if previous.get(module) == current.get(module):
            continue
        stem = Path(module)
        print(f"Re-check {module}")
        for path in build.rglob(f"{stem.name}.*"):
            if path.is_file() and (len(stem.parts) == 1 or path.parent.parts[1-len(stem.parts):] == stem.parts[:-1]):
                path.unlink()
    # Actions only saves this directory after all proof gates succeed.
    build.mkdir(parents=True, exist_ok=True)
    manifest.write_text(json.dumps(current, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    invalidate(ROOT / "formal", BUILD)
