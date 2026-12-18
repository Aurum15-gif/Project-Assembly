#!/usr/bin/env python3
"""Audit the kernel's source-level position-independent addressing contract.

This is a static NASM-source audit. It does not inspect generated ELF
relocations or replace a native NASM/LLD build and runtime relocation test.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KERNEL_DIR = ROOT / "kernel"
LINKER_SCRIPT = KERNEL_DIR / "linker.ld"
BUILD_SCRIPT = ROOT / "build.sh"

IDENTIFIER = re.compile(r"[A-Za-z_.$?@][\w.$?@]*")
LABEL = re.compile(r"^([A-Za-z_.$?@][\w.$?@]*):\s*$")
SECTION = re.compile(r"^section\s+([^\s,]+)", re.IGNORECASE)
ABSOLUTE_LINKER_VALUES = {"__kernel_memory_size"}
HEADER_OFFSET_FIELDS = {
    "kernel_entry",          # image-relative entry offset (link base is zero)
    "__kernel_memory_size",  # scalar runtime footprint, not an address
}


@dataclass(frozen=True)
class AuditSummary:
    errors: tuple[str, ...]
    source_count: int
    checked_symbol_operands: int
    header_offset_fields: int


def _strip_comment(line: str) -> str:
    """Remove NASM ';' comments without truncating quoted string data."""
    quote = ""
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
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
        elif char == ";":
            return line[:index].strip()
    return line.strip()


def _without_strings(value: str) -> str:
    return re.sub(r"'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\"", "", value)


def _split_operands(value: str) -> list[str]:
    """Split instruction/data operands at commas outside [] and ()."""
    result: list[str] = []
    start = 0
    square = round_depth = 0
    quote = ""
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "[":
            square += 1
        elif char == "]":
            square = max(0, square - 1)
        elif char == "(":
            round_depth += 1
        elif char == ")":
            round_depth = max(0, round_depth - 1)
        elif char == "," and square == 0 and round_depth == 0:
            result.append(value[start:index].strip())
            start = index + 1
    result.append(value[start:].strip())
    return [part for part in result if part]


def _symbol_terms(expression: str, known_symbols: set[str]) -> list[tuple[str, int]]:
    """Return referenced symbols and their +/- base-address coefficients.

    The simple expression grammar intentionally handles the forms used by the
    project. Expressions with unsupported operators that reference symbols are
    treated conservatively by callers as unsafe.
    """
    cleaned = _without_strings(expression).replace(" ", "")
    terms: list[tuple[str, int]] = []
    cursor = 0
    sign = 1
    expect_term = True
    while cursor < len(cleaned):
        char = cleaned[cursor]
        if char == "+":
            sign = 1
            cursor += 1
            expect_term = True
            continue
        if char == "-":
            sign = -1
            cursor += 1
            expect_term = True
            continue
        if char == "*":
            # Multiplication is outside the address-expression grammar. Be
            # conservative whenever a known image symbol participates.
            if any(name != "<unsupported-expression>" for name, _ in terms):
                return terms + [("<unsupported-expression>", 1)]
            cursor += 1
            expect_term = True
            continue
        # NASM's current-location tokens must be handled before the generic
        # identifier matcher, which also accepts '$' in label spellings.
        if cleaned.startswith("$$", cursor):
            terms.append(("<section-base>", sign))
            cursor += 2
            sign = 1
            expect_term = False
            continue
        if char == "$":
            terms.append(("<current-location>", sign))
            cursor += 1
            sign = 1
            expect_term = False
            continue
        match = IDENTIFIER.match(cleaned, cursor)
        if match:
            name = match.group(0)
            if name in known_symbols:
                terms.append((name, sign))
            cursor = match.end()
            sign = 1
            expect_term = False
            continue
        if cleaned.startswith("0x", cursor) or cleaned[cursor].isdigit():
            number = re.match(r"(?:0x[0-9a-f]+|\d+)", cleaned[cursor:], re.IGNORECASE)
            if number:
                cursor += len(number.group(0))
                sign = 1
                expect_term = False
                continue
        # NASM's current-location tokens carry the same image load base as
        # labels. Their signed coefficients therefore cancel in differences.
        if cleaned.startswith("$$", cursor):
            terms.append(("<section-base>", sign))
            cursor += 2
            sign = 1
            expect_term = False
            continue
        if char == "$":
            terms.append(("<current-location>", sign))
            cursor += 1
            sign = 1
            expect_term = False
            continue
        if char in "()":
            cursor += 1
            continue
        # Any unmodelled operator makes the address coefficient unknowable.
        if expect_term:
            return [(name, 1) for name in IDENTIFIER.findall(cleaned) if name in known_symbols] + [("<unsupported-expression>", 1)]
        cursor += 1
    return terms


def _coefficient(expression: str, known_symbols: set[str]) -> tuple[int, set[str], bool]:
    terms = _symbol_terms(expression, known_symbols)
    names = {
        name for name, _ in terms
        if name not in {"<unsupported-expression>", "<current-location>", "<section-base>"}
    }
    unsupported = any(name == "<unsupported-expression>" for name, _ in terms)
    return sum(value for name, value in terms if name != "<unsupported-expression>"), names, unsupported


def scan_sources(source_texts: dict[str, str]) -> AuditSummary:
    errors: list[str] = []
    labels: set[str] = set()
    externs: set[str] = set()
    parsed: dict[str, list[str]] = {}

    for path, text in sorted(source_texts.items()):
        lines = text.splitlines()
        parsed[path] = lines
        has_bits64 = False
        has_default_rel = False
        for index, raw in enumerate(lines):
            line = _strip_comment(raw)
            if not line:
                continue
            if re.match(r"^bits\s+64\b", line, re.IGNORECASE):
                has_bits64 = True
            if re.match(r"^default\s+rel\b", line, re.IGNORECASE):
                has_default_rel = True
            label_match = LABEL.match(line)
            if label_match:
                # Keep local-label spellings too: an accidental immediate
                # reference to one is still an absolute image-offset hazard.
                labels.add(label_match.group(1))
            declaration = re.match(r"^extern\s+(.+)$", line, re.IGNORECASE)
            if declaration:
                externs.update(part.strip() for part in declaration.group(1).split(",") if part.strip())

        if not has_bits64:
            errors.append(f"{path}: missing BITS 64")
        if not has_default_rel:
            errors.append(f"{path}: missing DEFAULT REL")
        else:
            rel_index = next(
                (i for i, raw in enumerate(lines) if re.match(r"^\s*default\s+rel\b", _strip_comment(raw), re.IGNORECASE)),
                len(lines),
            )
            first_instruction = next(
                (i for i, raw in enumerate(lines) if re.match(r"^\s*[A-Za-z][A-Za-z0-9]*\s+", _strip_comment(raw)) and not re.match(r"^\s*(bits|default|section|global|extern|%|align|times|equ|struc|endstruc)\b", _strip_comment(raw), re.IGNORECASE)),
                len(lines),
            )
            if rel_index > first_instruction:
                errors.append(f"{path}: DEFAULT REL appears after the first instruction")

        for index, raw in enumerate(lines, 1):
            line = _strip_comment(raw)
            if not line:
                continue
            if re.match(r"^default\s+abs\b", line, re.IGNORECASE):
                errors.append(f"{path}:{index}: DEFAULT ABS overrides the kernel's RIP-relative addressing policy")
            if re.match(r"^org\b", line, re.IGNORECASE):
                errors.append(f"{path}:{index}: ORG introduces a fixed-origin assumption in the flat kernel")
            if re.search(r"\[\s*abs\b", line, re.IGNORECASE):
                errors.append(f"{path}:{index}: explicit ABS memory operand is not position-independent")

    known_symbols = labels | externs | {"__bss_start", "__bss_end", "__kernel_memory_size", "__image_start", "__image_file_end", "__kernel_memory_end"}
    checked = 0
    header_fields = 0

    for path, lines in sorted(parsed.items()):
        current_section = ""
        for index, raw in enumerate(lines, 1):
            line = _strip_comment(raw)
            if not line:
                continue
            section_match = SECTION.match(line)
            if section_match:
                current_section = section_match.group(1).lower()
                continue

            directive = re.match(r"^(db|dw|dd|dq)\s+(.+)$", line, re.IGNORECASE)
            if directive:
                kind, value = directive.groups()
                for operand in _split_operands(value):
                    coefficient, symbols, unsupported = _coefficient(operand, known_symbols)
                    if not symbols or (coefficient == 0 and not unsupported):
                        continue  # numeric data or a base-cancelling symbol difference
                    checked += 1
                    normalized = re.sub(r"\s+", "", _without_strings(operand))
                    if current_section == ".kernel_header" and kind.lower() == "dq" and normalized in HEADER_OFFSET_FIELDS:
                        header_fields += 1
                        continue
                    if normalized == "__kernel_memory_size" and kind.lower() == "dq":
                        errors.append(
                            f"{path}:{index}: {kind.upper()} __kernel_memory_size is permitted only in .kernel_header"
                        )
                        continue
                    errors.append(
                        f"{path}:{index}: address-bearing {kind.upper()} initializer {operand!r} is outside the allowed image-header offsets"
                    )
                continue

            # A symbol used as an immediate operand embeds its link-time
            # address rather than forming a RIP-relative reference. CALL/JMP
            # targets are PC-relative by ISA encoding and are intentionally
            # excluded. Memory operands are governed by DEFAULT REL above.
            instruction = re.match(r"^([A-Za-z][A-Za-z0-9.]*)\s+(.+)$", line)
            if not instruction:
                continue
            mnemonic, operands_text = instruction.groups()
            if mnemonic.lower() in {"call", "jmp", "jcc", "loop", "loope", "loopne", "jecxz", "jrcxz"}:
                continue
            operands = _split_operands(operands_text)
            if len(operands) < 2:
                continue

            # DEFAULT REL makes symbol-only memory operands RIP-relative. It
            # cannot make a symbol+GPR base/index expression RIP-relative; a
            # register in the same address expression would leave the image
            # offset as an absolute displacement. Require LEA into a register
            # followed by ordinary register arithmetic for that case.
            for operand in operands:
                for memory in re.finditer(r"\[([^\]]+)\]", operand):
                    expression = memory.group(1)
                    coefficient, symbols, unsupported = _coefficient(expression, known_symbols)
                    if not symbols or (coefficient == 0 and not unsupported):
                        continue
                    if re.search(r"\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh])\b", expression, re.IGNORECASE):
                        errors.append(
                            f"{path}:{index}: symbol-plus-register memory operand {expression!r} cannot use the kernel's RIP-relative image addressing"
                        )

            source_operand = operands[-1]
            if "[" in source_operand or re.fullmatch(r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5])|e(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh]|[cdefgs]s|[0-9]+|0x[0-9a-f]+)", source_operand, re.IGNORECASE):
                continue
            coefficient, symbols, unsupported = _coefficient(source_operand, known_symbols)
            if not symbols or (coefficient == 0 and not unsupported):
                continue
            if symbols <= ABSOLUTE_LINKER_VALUES:
                continue  # linker exports this as a scalar image-size value
            checked += 1
            errors.append(
                f"{path}:{index}: symbol-valued immediate {source_operand!r} embeds an image address; use RIP-relative LEA or a relative branch/call"
            )

    return AuditSummary(tuple(errors), len(source_texts), checked, header_fields)


def audit() -> AuditSummary:
    sources = sorted(KERNEL_DIR.rglob("*.asm"))
    source_texts = {
        str(source.relative_to(ROOT)): source.read_text(encoding="utf-8")
        for source in sources
    }
    result = scan_sources(source_texts)
    errors = list(result.errors)

    linker = LINKER_SCRIPT.read_text(encoding="utf-8")
    build = BUILD_SCRIPT.read_text(encoding="utf-8")
    if not re.search(r"(?m)^\s*\.\s*=\s*0\s*;", linker):
        errors.append("kernel/linker.ld: flat image link origin must remain zero for header entry-offset semantics")
    if not re.search(r"(?m)^\s*ENTRY\s*\(\s*kernel_entry\s*\)", linker):
        errors.append("kernel/linker.ld: ENTRY(kernel_entry) is required")
    if "--oformat=binary" not in build or "kernel/linker.ld" not in build:
        errors.append("build.sh: kernel must be linked as the zero-origin flat image described by kernel/linker.ld")
    if "g_kernel_base" not in (ROOT / "boot" / "uefi" / "bootloader.asm").read_text(encoding="utf-8") or "g_kernel_entry_offset" not in (ROOT / "boot" / "uefi" / "bootloader.asm").read_text(encoding="utf-8"):
        errors.append("boot/uefi/bootloader.asm: kernel base plus image-relative entry offset handoff is missing")

    return AuditSummary(tuple(errors), result.source_count, result.checked_symbol_operands, result.header_offset_fields)


def main() -> int:
    result = audit()
    if result.errors:
        for error in result.errors:
            print(f"[FAIL] {error}")
        return 1
    print(
        "Kernel position-independence source contract: "
        f"{result.source_count} NASM modules use BITS 64 / DEFAULT REL; "
        f"{result.header_offset_fields} intentional image-header offset/size fields checked; "
        f"{result.checked_symbol_operands} address-bearing expressions inspected."
    )
    print("Zero-origin link and UEFI base-plus-entry-offset handoff contract: PASS.")
    print("Note: source-level only; emitted ELF relocations and runtime relocation still require native assembly/link and VM execution.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
