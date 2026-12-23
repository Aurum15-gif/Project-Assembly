#!/usr/bin/env python3
"""Check exported symbols and the stack alignment of `global_asm!` entry points.

This reads the source. It does not replace the build, relocation inspection
or running the code.
"""
from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

RUST_SOURCES = ROOT / "kernel" / "rust" / "src"
_RUST_EXPORT = re.compile(
    r'#\[no_mangle\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+(?:unsafe\s+)?extern\s+"sysv64"\s+fn|(?:pub\s+)?static(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)'
)


def rust_global_asm_blocks(
    root: Path = RUST_SOURCES,
) -> list[tuple[Path, list[str], list[str]]]:
    """Extract exported labels and instruction lines from Rust global_asm! blocks."""
    blocks: list[tuple[Path, list[str], list[str]]] = []
    invocation = re.compile(r"\b(?:core::arch::)?global_asm!\s*\(")
    string_pattern = re.compile(r'"(?:\\.|[^"\\])*"')
    export_pattern = re.compile(r"^\s*\.(?:global|globl)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$")

    for source in sorted(root.rglob("*.rs")) if root.is_dir() else ():
        contents = source.read_text(encoding="utf-8")
        search_from = 0
        while match := invocation.search(contents, search_from):
            body_start = match.end()
            depth = 1
            in_string = False
            escaped = False
            cursor = body_start
            while cursor < len(contents) and depth:
                char = contents[cursor]
                if in_string:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == '"':
                        in_string = False
                elif char == '"':
                    in_string = True
                elif char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                cursor += 1
            search_from = cursor
            if depth:
                continue

            body = contents[body_start:cursor - 1]
            lines: list[str] = []
            for literal in string_pattern.findall(body):
                try:
                    value = ast.literal_eval(literal)
                except (SyntaxError, ValueError):
                    continue
                if isinstance(value, str):
                    lines.extend(value.splitlines() or [""])
            exports = [
                export.group(1)
                for line in lines
                if (export := export_pattern.match(line))
            ]
            if exports:
                blocks.append((source, lines, exports))
    return blocks


def rust_exports(root: Path = RUST_SOURCES) -> dict[str, list[Path]]:
    """Symbols the Rust kernel crate exports (System V ABI)."""
    exports: dict[str, list[Path]] = defaultdict(list)
    for source in sorted(root.rglob("*.rs")) if root.is_dir() else ():
        for name in _RUST_EXPORT.findall(source.read_text(encoding="utf-8")):
            exports[name].append(source)
    for source, _lines, names in rust_global_asm_blocks(root):
        for name in names:
            exports[name].append(source)
    return exports


@dataclass(frozen=True)
class CallSite:
    source: Path
    line: int
    routine: str
    instruction: str
    rsp_mod16: int | None


def _labels(lines: list[str]) -> dict[str, int]:
    labels = {}
    for index, line in enumerate(lines):
        match = re.match(r"^([A-Za-z_][\w$]*):$", line.strip())
        if match:
            labels[match.group(1)] = index
    return labels


def _first_call_site(source: Path, lines: list[str], start: int, routine: str) -> CallSite | None:
    """Find the first call after a label, and how the stack is aligned there."""
    ends = [position for position in _labels(lines).values() if position > start]
    end = min(ends) if ends else len(lines)
    rsp_mod16: int | None = 8

    for index in range(start + 1, end):
        raw = lines[index].strip()
        if re.match(r"^call\s+", raw, re.IGNORECASE):
            return CallSite(source, index + 1, routine, raw, rsp_mod16)
        change = None
        if re.match(r"^push(?:f|fd|fq)?(?:\s+|$)", raw, re.IGNORECASE):
            change = -8
        elif re.match(r"^pop(?:f|fd|fq)?(?:\s+|$)", raw, re.IGNORECASE):
            change = 8
        elif match := re.match(r"^(sub|add)\s+rsp\s*,\s*(.+)$", raw, re.IGNORECASE):
            try:
                amount = int(match.group(2), 0)
            except ValueError:
                rsp_mod16 = None
                continue
            change = -amount if match.group(1).lower() == "sub" else amount
        elif re.match(r"^and\s+rsp\s*,\s*-16\b", raw, re.IGNORECASE):
            rsp_mod16 = 0
            continue
        # LEA adjusts the stack where condition flags must survive.
        elif match := re.match(r"^lea\s+rsp\s*,\s*\[rsp\s*([+-])\s*(0x[0-9a-f]+|\d+)\]$", raw, re.IGNORECASE):
            change = int(match.group(1) + match.group(2), 0)
        if change is not None and rsp_mod16 is not None:
            rsp_mod16 = (rsp_mod16 + change) % 16
    return None


def audit() -> tuple[list[str], int, int]:
    errors: list[str] = []
    all_globals: dict[str, list[Path]] = defaultdict(list)
    # `host` stands in for the hardware in the tests; the kernel does not have it.
    host = RUST_SOURCES / "host"
    for symbol, owners in sorted(rust_exports().items()):
        if kernel := [owner for owner in owners if host not in owner.parents]:
            all_globals[symbol] = kernel

    for symbol, owners in sorted(all_globals.items()):
        if len(owners) > 1:
            names = ", ".join(str(item.relative_to(ROOT)) for item in owners)
            errors.append(f"duplicate GLOBAL symbol {symbol}: {names}")

    checked_calls = 0
    # global_asm! blocks are kernel entry points. The first call in each one
    # must be reached with an aligned stack.
    for source, lines, symbols in rust_global_asm_blocks():
        labels = _labels(lines)
        for symbol in symbols:
            start = labels.get(symbol)
            if start is None:
                errors.append(f"{source.relative_to(ROOT)}: global_asm! export {symbol} has no matching label")
                continue
            call = _first_call_site(source, lines, start, symbol)
            if call is None:
                continue
            checked_calls += 1
            if call.rsp_mod16 is None:
                errors.append(f"{source.relative_to(ROOT)}:global_asm!:{call.line}: cannot prove stack alignment in {symbol} before {call.instruction}")
            elif call.rsp_mod16 != 0:
                errors.append(f"{source.relative_to(ROOT)}:global_asm!:{call.line}: {symbol} has RSP % 16 = {call.rsp_mod16} before {call.instruction}")

    return errors, len(all_globals), checked_calls


def main() -> int:
    errors, global_count, checked_calls = audit()
    if errors:
        for error in errors:
            print(f"ABI/LINKAGE ERROR: {error}", file=sys.stderr)
        print(f"ABI/linkage audit failed: {len(errors)} error(s)", file=sys.stderr)
        return 1
    print(f"ABI/linkage audit passed: {global_count} exported symbols, none defined twice, {checked_calls} call-entry stack checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
