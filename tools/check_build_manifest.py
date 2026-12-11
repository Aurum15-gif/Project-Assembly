#!/usr/bin/env python3
"""Audit NASM source/object wiring before a native build is attempted."""
from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def shell_commands(script: str) -> list[list[str]]:
    """Extract the small set of multiline tool invocations used by build.sh."""
    lines = script.splitlines()
    commands: list[list[str]] = []
    index = 0
    while index < len(lines):
        stripped = lines[index].lstrip()
        if not (stripped.startswith("nasm ") or stripped.startswith("lld-link ") or stripped.startswith("ld.lld ")):
            index += 1
            continue
        command = stripped
        while command.rstrip().endswith("\\"):
            command = command.rstrip()[:-1] + " "
            index += 1
            if index >= len(lines):
                raise ValueError("continued tool command ends at end of build.sh")
            command += lines[index].strip()
        commands.append(shlex.split(command))
        index += 1
    return commands


def _resolve_root_path(value: str, root: Path) -> Path:
    prefix = "$ROOT/"
    if value.startswith(prefix):
        return root / value[len(prefix):]
    if value.startswith("$"):
        raise ValueError(f"unsupported variable in source path: {value}")
    return root / value


def _include_directives(path: Path) -> list[str]:
    """Return literal quoted NASM %include operands in a source file."""
    text = path.read_text(errors="replace")
    return re.findall(r"^\s*%include\s+[\"']([^\"']+)[\"']", text, re.IGNORECASE | re.MULTILINE)


def audit_include_graph(root: Path, nasm_commands: list[list[str]]) -> list[str]:
    """Resolve every literal include reachable from each assembled source."""
    errors: list[str] = []
    for tokens in nasm_commands:
        source_tokens = [token for token in tokens if token.endswith(".asm")]
        if len(source_tokens) != 1:
            continue
        source = _resolve_root_path(source_tokens[0], root)
        include_dirs: list[Path] = []
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == "-I" and index + 1 < len(tokens):
                include_dirs.append(_resolve_root_path(tokens[index + 1], root))
                index += 2
                continue
            if token.startswith("-I") and len(token) > 2:
                include_dirs.append(_resolve_root_path(token[2:], root))
            index += 1

        visited: set[Path] = set()
        pending = [source]
        while pending:
            current = pending.pop()
            try:
                canonical = current.resolve(strict=True)
            except OSError:
                continue  # The main source existence error is reported separately.
            if canonical in visited:
                continue
            visited.add(canonical)
            try:
                operands = _include_directives(canonical)
            except OSError as exc:
                errors.append(f"cannot read NASM source {canonical}: {exc}")
                continue
            for operand in operands:
                candidates = [directory / operand for directory in include_dirs]
                resolved = next((candidate for candidate in candidates if candidate.is_file()), None)
                if resolved is None:
                    errors.append(
                        f"NASM include not found from {canonical}: {operand}"
                    )
                else:
                    pending.append(resolved)
    return errors


def audit_build_manifest(root: Path, build_text: str) -> list[str]:
    errors: list[str] = []
    try:
        commands = shell_commands(build_text)
    except ValueError as exc:
        return [f"cannot parse build commands: {exc}"]

    nasm_commands = [tokens for tokens in commands if tokens[0] == "nasm"]
    link_commands = [tokens for tokens in commands if tokens[0] in {"lld-link", "ld.lld"}]
    if not nasm_commands:
        errors.append("build.sh has no NASM assembly commands")
    errors.extend(audit_include_graph(root, nasm_commands))
    if not any(tokens[0] == "lld-link" for tokens in link_commands):
        errors.append("build.sh has no lld-link command for the UEFI application")
    if not any(tokens[0] == "ld.lld" for tokens in link_commands):
        errors.append("build.sh has no ld.lld command for the kernel")

    produced_objects: list[str] = []
    for tokens in nasm_commands:
        sources = [token for token in tokens if token.endswith(".asm")]
        if len(sources) != 1:
            errors.append(f"NASM command must name exactly one .asm source: {' '.join(tokens)}")
            continue
        if "-o" not in tokens or tokens.index("-o") + 1 >= len(tokens):
            errors.append(f"NASM command has no output path: {' '.join(tokens)}")
            continue
        source = sources[0]
        try:
            source_path = _resolve_root_path(source, root)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not source_path.is_file():
            errors.append(f"NASM source file does not exist: {source_path.relative_to(root)}")
        output = tokens[tokens.index("-o") + 1]
        if not output.startswith("$BUILD/obj/"):
            errors.append(f"NASM output must be under $BUILD/obj/: {output}")
            continue
        produced_objects.append(output[len("$BUILD/obj/"):])

    if len(produced_objects) != len(set(produced_objects)):
        errors.append("two or more NASM commands produce the same object file")

    linked_objects: list[str] = []
    for tokens in link_commands:
        linked_objects.extend(
            token[len("$BUILD/obj/"):]
            for token in tokens
            if token.startswith("$BUILD/obj/") and token.endswith((".o", ".obj"))
        )
    if len(linked_objects) != len(set(linked_objects)):
        errors.append("an object file is linked more than once")
    missing_from_link = sorted(set(produced_objects) - set(linked_objects))
    missing_from_assembly = sorted(set(linked_objects) - set(produced_objects))
    if missing_from_link:
        errors.append("assembled objects are not linked: " + ", ".join(missing_from_link))
    if missing_from_assembly:
        errors.append("linker references objects not produced by NASM: " + ", ".join(missing_from_assembly))

    if not (root / "kernel/linker.ld").is_file():
        errors.append("kernel/linker.ld is missing")
    if 'python3 "$ROOT/tools/verify_artifacts.py"' not in build_text:
        errors.append("build.sh does not run the generated-artifact verifier")
    if "BOOTX64.EFI" not in build_text or "KERNEL.BIN" not in build_text:
        errors.append("build.sh does not emit both expected UEFI boot artifacts")
    return errors


def main() -> int:
    build_path = ROOT / "build.sh"
    errors = audit_build_manifest(ROOT, build_path.read_text())
    if errors:
        for error in errors:
            print(f"[FAIL] {error}")
        return 1
    commands = shell_commands(build_path.read_text())
    source_count = sum(1 for tokens in commands if tokens[0] == "nasm")
    object_count = sum(1 for tokens in commands if tokens[0] in {"lld-link", "ld.lld"})
    print(f"Build manifest: {source_count} NASM source/object pairs checked; every produced object is linked exactly once.")
    print(f"Build manifest: {object_count} linker invocations, UEFI/kernel artifact paths, and post-link verification are present.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
