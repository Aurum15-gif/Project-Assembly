#!/usr/bin/env python3
"""Check direct NASM local-label branches stay within their nonlocal scope.

This is a conservative source audit, not an assembler replacement. Macro bodies
are skipped because their local names are expanded in the invocation context.
Numeric local labels and indirect branches are intentionally outside its scope.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LABEL_RE = re.compile(r"^\s*([A-Za-z_.$?][A-Za-z0-9_.$?@]*):(?:\s|$)")
BRANCH_RE = re.compile(
    r"^\s*(?:j[a-z]+|call|loop|loope|loopne)\s+"
    r"(?:(?:short|near|far)\s+)?(\.[A-Za-z_?$][A-Za-z0-9_.$?@]*)"
    r"(?:\s|,|$)", re.IGNORECASE
)
MACRO_START_RE = re.compile(r"^\s*%macro\b", re.IGNORECASE)
MACRO_END_RE = re.compile(r"^\s*%endmacro\b", re.IGNORECASE)


def strip_comment(line: str) -> str:
    """Remove NASM semicolon comments without treating quoted semicolons as comments."""
    quote = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
        elif char == ";":
            return line[:index]
    return line


def unresolved_local_branches(source: str) -> list[tuple[int, str, str]]:
    """Return (line, scope, target) for local branch labels missing in that scope."""
    scope = None
    definitions: set[tuple[str, str]] = set()
    references: list[tuple[int, str, str]] = []
    in_macro = False

    for line_number, original in enumerate(source.splitlines(), 1):
        line = strip_comment(original).strip()
        if not line:
            continue
        if MACRO_START_RE.match(line):
            in_macro = True
            continue
        if MACRO_END_RE.match(line):
            in_macro = False
            continue
        if in_macro:
            continue

        label = LABEL_RE.match(line)
        if label:
            name = label.group(1)
            if name.startswith("."):
                if scope is not None:
                    definitions.add((scope, name))
            else:
                scope = name
            # NASM permits an instruction after a label on the same line.
            line = line[label.end():].strip()
            if not line:
                continue

        branch = BRANCH_RE.match(line)
        if branch:
            target = branch.group(1)
            if scope is not None:
                references.append((line_number, scope, target))

    return [ref for ref in references if (ref[1], ref[2]) not in definitions]


def main() -> int:
    files = sorted((ROOT / "kernel").rglob("*.asm")) + sorted((ROOT / "boot").rglob("*.asm"))
    failures = []
    for path in files:
        source = path.read_text(errors="replace")
        for line, scope, target in unresolved_local_branches(source):
            failures.append(f"{path.relative_to(ROOT)}:{line}: {scope} branches to out-of-scope {target}")
    if failures:
        print("NASM local-label scope audit failed:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"NASM local-label scope audit: PASS ({len(files)} assembly sources)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
