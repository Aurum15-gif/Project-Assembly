#!/usr/bin/env python3
"""Audit the UEFI ExitBootServices retry and kernel handoff contract.

This is a source-level safety gate. It does not assemble the loader or prove
firmware behavior; native PE/COFF linking and QEMU/OVMF boot remain required.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOTLOADER = ROOT / "boot" / "uefi" / "bootloader.asm"


def _code_lines(source: str) -> list[str]:
    """Strip comments and blank lines while preserving instruction order."""
    return [
        line.split(";", 1)[0].strip().lower()
        for line in source.splitlines()
        if line.split(";", 1)[0].strip()
    ]


def _label_index(lines: list[str], label: str) -> int | None:
    target = label.lower() + ":"
    for index, line in enumerate(lines):
        if line == target:
            return index
    return None


def _section(lines: list[str], start_label: str, end_label: str) -> list[str] | None:
    start = _label_index(lines, start_label)
    end = _label_index(lines, end_label)
    if start is None or end is None or start >= end:
        return None
    return lines[start + 1:end]


def audit_handoff(source: str) -> list[str]:
    lines = _code_lines(source)
    errors: list[str] = []

    retry = _section(lines, ".get_map_and_exit", ".boot_services_exited")
    if retry is None:
        return ["cannot locate ordered memory-map retry and successful-exit labels"]
    handoff = _section(lines, ".boot_services_exited", ".fail_loaded_image")
    if handoff is None:
        return ["cannot locate kernel handoff section"]
    halt = _section(lines, ".halt_after_exit_failure", "fatal")
    if halt is None:
        errors.append("cannot locate post-ExitBootServices failure halt path")

    before_retry = lines[:_label_index(lines, ".get_map_and_exit") or 0]
    if "mov r15d, 3" not in before_retry[-4:]:
        errors.append("ExitBootServices retry count is not initialized to three")

    calls = [line for line in retry if re.match(r"^call\s+", line)]
    if len(calls) != 2 or any(line != "call rax" for line in calls):
        errors.append("retry window must contain only the two indirect firmware calls")

    required_retry_sequence = [
        "mov qword [rel g_memory_map_size], memory_map_capacity",
        "lea rcx, [rel g_memory_map_size]",
        "mov rdx, [rel g_memory_map]",
        "lea r8, [rel g_memory_map_key]",
        "lea r9, [rel g_descriptor_size]",
        "lea rax, [rel g_descriptor_version]",
        "mov [rsp + 32], rax",
        "mov rax, [r13 + 56]",
        "call rax",
        "test rax, rax",
        "js .fail_memory_map",
        "mov rcx, [rel g_image_handle]",
        "mov rdx, [rel g_memory_map_key]",
        "mov rax, [r13 + 232]",
        "call rax",
        "test rax, rax",
        "jz .boot_services_exited",
        "dec r15d",
        "jnz .get_map_and_exit",
        "jmp .halt_after_exit_failure",
    ]
    cursor = 0
    for instruction in required_retry_sequence:
        try:
            cursor = retry.index(instruction, cursor) + 1
        except ValueError:
            errors.append(f"ExitBootServices retry sequence is missing or reorders: {instruction}")
            break

    # The map-key retry window must not allocate, free, print, close protocols,
    # or invoke arbitrary helper routines between GetMemoryMap and ExitBootServices.
    forbidden = re.compile(
        r"^(?:call\\s+(?!rax$)|(?:mov|lea)\\s+rax,\\s*\\[r13\\s*\\+\\s*(?:40|64|152|256|320)\\])",
        re.IGNORECASE,
    )
    for instruction in retry:
        if forbidden.search(instruction):
            errors.append(f"unexpected firmware/helper operation in retry window: {instruction}")
            break

    required_handoff_prefix = [
        "cli",
        "cld",
        "mov rdi, [rel g_boot_info]",
        "mov rax, [rel g_kernel_base]",
        "add rax, [rel g_kernel_entry_offset]",
        "xor rbp, rbp",
        "jmp rax",
    ]
    if handoff[:len(required_handoff_prefix)] != required_handoff_prefix:
        errors.append("successful ExitBootServices path does not disable interrupts and hand off the validated entry in RDI/RAX")
    if any(re.match(r"^call\s+", line) for line in handoff):
        errors.append("firmware/helper call exists after successful ExitBootServices")

    if halt is not None:
        if halt[:2] != ["cli", ".halt_loop:"]:
            errors.append("failed ExitBootServices path must immediately enter a CLI halt loop")
        if any(re.match(r"^call\s+", line) for line in halt):
            errors.append("firmware/helper call exists after failed ExitBootServices")
        if "hlt" not in halt or "jmp .halt_loop" not in halt:
            errors.append("failed ExitBootServices path is not a bounded halt loop")

    return errors


def main() -> int:
    try:
        source = BOOTLOADER.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"UEFI handoff audit: cannot read bootloader: {exc}", file=sys.stderr)
        return 2
    errors = audit_handoff(source)
    if errors:
        for error in errors:
            print(f"UEFI HANDOFF ERROR: {error}", file=sys.stderr)
        print(f"UEFI handoff audit failed: {len(errors)} error(s)", file=sys.stderr)
        return 1
    print("UEFI handoff audit passed: bounded GetMemoryMap/ExitBootServices retry and firmware-free kernel handoff verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
