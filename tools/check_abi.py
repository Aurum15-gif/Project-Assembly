#!/usr/bin/env python3
"""Audit assembly symbol linkage and first-call x86-64 ABI stack alignment.

This is a source-level gate. It does not replace NASM assembly, relocation
inspection, or runtime validation.
"""
from __future__ import annotations

import ast
import operator
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINKER_SCRIPT = ROOT / "kernel" / "linker.ld"
BOOTLOADER = ROOT / "boot" / "uefi" / "bootloader.asm"

_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
}
_UNARY_OPS = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}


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
    """Symbols the Rust kernel crate exports to NASM callers (System V ABI)."""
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
    stack_depth: int | None


def _code(line: str) -> str:
    return line.split(";", 1)[0].strip()


def _eval_integer(expression: str, defines: dict[str, int]) -> int:
    """Evaluate the arithmetic subset used in stack-frame NASM constants."""
    node = ast.parse(expression, mode="eval").body

    def visit(item: ast.AST) -> int:
        if isinstance(item, ast.Constant) and isinstance(item.value, int):
            return item.value
        if isinstance(item, ast.Name) and item.id.lower() in defines:
            return defines[item.id.lower()]
        if isinstance(item, ast.BinOp) and type(item.op) in _BINARY_OPS:
            return _BINARY_OPS[type(item.op)](visit(item.left), visit(item.right))
        if isinstance(item, ast.UnaryOp) and type(item.op) in _UNARY_OPS:
            return _UNARY_OPS[type(item.op)](visit(item.operand))
        raise ValueError(f"unsupported integer expression: {expression}")

    return visit(node)


def _defines(lines: list[str]) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in lines:
        match = re.match(r"^%define\s+(\w+)\s+(.+?)\s*$", _code(line), re.IGNORECASE)
        if not match:
            continue
        name, expression = match.groups()
        try:
            result[name.lower()] = _eval_integer(expression, result)
        except (SyntaxError, ValueError, ZeroDivisionError):
            continue
    return result


def _declarations(lines: list[str]) -> tuple[list[str], list[str]]:
    globals_found: list[str] = []
    externs_found: list[str] = []
    for line in lines:
        match = re.match(r"^(global|extern)\s+(.+)$", _code(line), re.IGNORECASE)
        if not match:
            continue
        kind, value = match.groups()
        symbols = [part.strip() for part in value.split(",") if part.strip()]
        (globals_found if kind.lower() == "global" else externs_found).extend(symbols)
    return globals_found, externs_found


def _labels(lines: list[str]) -> tuple[dict[str, int], dict[str, int]]:
    top_level: dict[str, int] = {}
    local: dict[str, int] = {}
    parent = ""
    # Single-parameter macros whose body defines a `prefix%1:` label export
    # that label at each invocation, as the ISR stub macros do.
    label_macros: dict[str, list[str]] = {}
    current_macro = ""
    for line in lines:
        value = _code(line)
        start = re.match(r"^%macro\s+(\w+)\s+1\b", value, re.IGNORECASE)
        if start:
            current_macro = start.group(1).lower()
            continue
        if re.match(r"^%endmacro\b", value, re.IGNORECASE):
            current_macro = ""
            continue
        generated = re.match(r"^([A-Za-z_$?@][\w$?@]*)%1:$", value)
        if current_macro and generated:
            label_macros.setdefault(current_macro, []).append(generated.group(1))
    for index, line in enumerate(lines):
        value = _code(line)
        invocation = re.match(r"^(\w+)\s+(\w+)$", value)
        if invocation and invocation.group(1).lower() in label_macros:
            for prefix in label_macros[invocation.group(1).lower()]:
                top_level.setdefault(f"{prefix}{invocation.group(2)}", index)
            continue
        match = re.match(r"^([A-Za-z_.$?@][\w.$?@]*):$", value)
        if not match:
            continue
        name = match.group(1)
        if name.startswith("."):
            if parent:
                local[f"{parent}{name}"] = index
        else:
            parent = name
            top_level[name] = index
    return top_level, local


def _macro_callers(lines: list[str]) -> dict[str, list[str]]:
    """Return macros containing CALL and their names, case-insensitively."""
    result: dict[str, list[str]] = {}
    index = 0
    while index < len(lines):
        match = re.match(r"^%macro\s+(\w+)\b", _code(lines[index]), re.IGNORECASE)
        if not match:
            index += 1
            continue
        name = match.group(1)
        body: list[str] = []
        index += 1
        while index < len(lines) and not re.match(r"^%endmacro\b", _code(lines[index]), re.IGNORECASE):
            body.append(_code(lines[index]))
            index += 1
        if any(re.match(r"^call\s+", item, re.IGNORECASE) for item in body):
            result[name.lower()] = body
        index += 1
    return result


def _first_call_site(
    source: Path,
    lines: list[str],
    start: int,
    defines: dict[str, int],
    macro_callers: dict[str, list[str]],
    abi: str,
    routine: str,
    *,
    stop_at_return: bool = False,
) -> CallSite | None:
    """Check the first call in one routine's label scope.

    Local labels are also used as callable helpers. For those helpers, stop at
    their first RET so sequential source text belonging to the next helper is
    not incorrectly attributed to the previous entry point.
    """
    top_level, _ = _labels(lines)
    ends = [position for position in top_level.values() if position > start]
    end = min(ends) if ends else len(lines)
    rsp_mod16: int | None = 8
    stack_depth: int | None = 0
    in_macro = False

    for index in range(start + 1, end):
        raw = _code(lines[index])
        if not raw:
            continue
        if re.match(r"^%macro\b", raw, re.IGNORECASE):
            in_macro = True
            continue
        if in_macro:
            if re.match(r"^%endmacro\b", raw, re.IGNORECASE):
                in_macro = False
            continue

        is_call = bool(re.match(r"^call\s+", raw, re.IGNORECASE))
        mnemonic = raw.split(None, 1)[0].lower()
        if not is_call and mnemonic in macro_callers:
            is_call = True
        if is_call:
            return CallSite(
                source=source,
                line=index + 1,
                routine=routine,
                instruction=raw,
                rsp_mod16=rsp_mod16,
                stack_depth=stack_depth,
            )

        if stop_at_return and re.match(r"^ret(?:f)?(?:\s+|$)", raw, re.IGNORECASE):
            break

        if re.match(r"^push(?:f|fd|fq)?(?:\s+|$)", raw, re.IGNORECASE):
            if rsp_mod16 is not None:
                rsp_mod16 = (rsp_mod16 - 8) % 16
            if stack_depth is not None:
                stack_depth += 8
            continue
        if re.match(r"^pop(?:f|fd|fq)?(?:\s+|$)", raw, re.IGNORECASE):
            if rsp_mod16 is not None:
                rsp_mod16 = (rsp_mod16 + 8) % 16
            if stack_depth is not None:
                stack_depth -= 8
            continue

        adjustment = re.match(r"^(sub|add)\s+rsp\s*,\s*(.+)$", raw, re.IGNORECASE)
        if adjustment:
            operation, expression = adjustment.groups()
            try:
                amount = _eval_integer(expression.strip(), defines)
            except (SyntaxError, ValueError, ZeroDivisionError):
                rsp_mod16 = None
                stack_depth = None
                continue
            if rsp_mod16 is not None:
                rsp_mod16 = (rsp_mod16 - amount if operation.lower() == "sub" else rsp_mod16 + amount) % 16
            if stack_depth is not None:
                stack_depth += amount if operation.lower() == "sub" else -amount
            continue

        if re.match(r"^and\s+rsp\s*,\s*-16\b", raw, re.IGNORECASE):
            rsp_mod16 = 0
            stack_depth = None
            continue

        # LEA stack unwind/adjustment used where condition flags must survive.
        lea = re.match(r"^lea\s+rsp\s*,\s*\[rsp\s*([+-])\s*(0x[0-9a-f]+|\d+)\]$", raw, re.IGNORECASE)
        if lea:
            sign, amount_text = lea.groups()
            amount = int(amount_text, 0)
            amount = amount if sign == "+" else -amount
            if rsp_mod16 is not None:
                rsp_mod16 = (rsp_mod16 + amount) % 16
            if stack_depth is not None:
                stack_depth -= amount

    return None


def audit() -> tuple[list[str], int, int]:
    errors: list[str] = []
    sources = [BOOTLOADER, *sorted((ROOT / "kernel").rglob("*.asm"))]
    all_globals: dict[str, list[Path]] = defaultdict(list)
    all_externs: dict[str, list[Path]] = defaultdict(list)
    source_details: dict[Path, tuple[list[str], dict[str, int], dict[str, int], dict[str, list[str]]]] = {}

    for source in sources:
        lines = source.read_text(encoding="utf-8").splitlines()
        globals_found, externs_found = _declarations(lines)
        top_level, local = _labels(lines)
        macro_callers = _macro_callers(lines)
        source_details[source] = (lines, _defines(lines), top_level, macro_callers)
        for symbol in globals_found:
            all_globals[symbol].append(source)
            if symbol not in top_level:
                errors.append(f"{source.relative_to(ROOT)}: GLOBAL {symbol} has no matching label")
        for symbol in externs_found:
            all_externs[symbol].append(source)

    for symbol, owners in sorted(rust_exports().items()):
        all_globals[symbol].extend(owners)

    for symbol, owners in sorted(all_globals.items()):
        if len(owners) > 1:
            names = ", ".join(str(item.relative_to(ROOT)) for item in owners)
            errors.append(f"duplicate GLOBAL symbol {symbol}: {names}")

    linker_text = LINKER_SCRIPT.read_text(encoding="utf-8")
    linker_symbols = set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)", linker_text, re.MULTILINE))
    for symbol, owners in sorted(all_externs.items()):
        if symbol not in all_globals and symbol not in linker_symbols:
            names = ", ".join(str(item.relative_to(ROOT)) for item in owners)
            errors.append(f"unresolved EXTERN symbol {symbol}, referenced by {names}")

    checked_calls = 0
    checked_routines = 0
    # Public entry points are the ABI boundary. Their first call exercises the
    # complete prologue and catches stack-frame setup errors before runtime.
    for source, (lines, defines, top_level, macro_callers) in source_details.items():
        globals_found, _ = _declarations(lines)
        for symbol in globals_found:
            start = top_level.get(symbol)
            if start is None:
                continue
            abi = "win64" if source == BOOTLOADER and symbol == "efi_main" else "sysv"
            call = _first_call_site(source, lines, start, defines, macro_callers, abi, symbol)
            if call is None:
                continue
            checked_calls += 1
            checked_routines += 1
            if call.rsp_mod16 is None:
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: cannot prove stack alignment in {symbol} before {call.instruction}")
            elif call.rsp_mod16 != 0:
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: {symbol} has RSP % 16 = {call.rsp_mod16} before {call.instruction}")
            if abi == "win64" and (call.stack_depth is None or call.stack_depth < 32):
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: Win64 call in {symbol} lacks 32-byte shadow space")

        # Validate callable, non-exported top-level helpers and local helpers
        # too. This is especially important for helpers that themselves call
        # another routine after establishing a private frame.
        call_targets: set[str] = set()
        for index, line in enumerate(lines):
            raw = _code(line)
            match = re.match(r"^call\s+([A-Za-z_.$?@][\w.$?@]*)$", raw, re.IGNORECASE)
            if not match:
                continue
            target = match.group(1)
            if target.startswith("."):
                parent = ""
                for prior in range(index - 1, -1, -1):
                    label = re.match(r"^([A-Za-z_][\w.$?@]*):$", _code(lines[prior]))
                    if label:
                        parent = label.group(1)
                        break
                if parent:
                    call_targets.add(parent + target)
            else:
                call_targets.add(target)
        _, local_labels = _labels(lines)
        for target in sorted(call_targets):
            if target in all_globals:
                continue
            if target in top_level:
                start = top_level[target]
            elif target in local_labels:
                start = local_labels[target]
            else:
                continue  # external symbol resolution is checked above
            helper_abi = "win64" if source == BOOTLOADER else "sysv"
            call = _first_call_site(
                source,
                lines,
                start,
                defines,
                macro_callers,
                helper_abi,
                target,
                stop_at_return=target in local_labels,
            )
            if call is None:
                continue
            checked_calls += 1
            if call.rsp_mod16 is None:
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: cannot prove stack alignment in helper {target}")
            elif call.rsp_mod16 != 0:
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: helper {target} has RSP % 16 = {call.rsp_mod16} before {call.instruction}")
            if helper_abi == "win64" and (call.stack_depth is None or call.stack_depth < 32):
                errors.append(f"{source.relative_to(ROOT)}:{call.line}: Win64 helper {target} lacks 32-byte shadow space")

    # Rust's global_asm! blocks are real kernel entry points too. Check
    # their exported labels and first call sites with the same stack-alignment
    # analysis used for NASM-defined public routines.
    for source, lines, symbols in rust_global_asm_blocks():
        top_level, _local = _labels(lines)
        for symbol in symbols:
            start = top_level.get(symbol)
            if start is None:
                errors.append(f"{source.relative_to(ROOT)}: global_asm! export {symbol} has no matching label")
                continue
            call = _first_call_site(source, lines, start, {}, {}, "sysv", symbol)
            if call is None:
                continue
            checked_calls += 1
            checked_routines += 1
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
    print(f"ABI/linkage audit passed: {global_count} exported symbols, all EXTERNs resolved, {checked_calls} call-entry stack checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
