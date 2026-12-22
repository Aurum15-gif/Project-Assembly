#!/usr/bin/env python3
"""Collect reproducible native-build/UEFI-boot outcomes and artifact hashes."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Mapping

from ovmf_firmware import resolve_ovmf_pair
from qemu_boot_test import _read_log, classify_serial_output
from qemu_fault_delivery_test import MCE, NMI, validate_delivery
from qemu_double_fault_delivery_test import validate_double_fault_serial_output
from qemu_user_write_return_test import validate_user_write_return_failure_output
from qemu_user_exit_status_test import validate_user_exit_status_failure_output

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIR = ROOT / "build"

STEP_ENV = {
    "toolchain_bootstrap": "NATIVE_STEP_BOOTSTRAP",
    "environment_doctor": "NATIVE_STEP_DOCTOR",
    "rust_toolchain": "NATIVE_STEP_RUST_TOOLCHAIN",
    "audit": "NATIVE_STEP_AUDIT",
    "boot_tests": "NATIVE_STEP_BOOT_TESTS",
    "build_transaction": "NATIVE_STEP_BUILD_TRANSACTION",
    "memory_tests": "NATIVE_STEP_MEMORY",
    "native_build": "NATIVE_STEP_NATIVE_BUILD",
    "qemu_boot": "NATIVE_STEP_QEMU_BOOT",
    "qemu_user_write_return_test": "NATIVE_STEP_QEMU_USER_WRITE_RETURN_TEST",
    "qemu_user_exit_status_test": "NATIVE_STEP_QEMU_USER_EXIT_STATUS_TEST",
    "qemu_nmi_test": "NATIVE_STEP_QEMU_NMI_TEST",
    "qemu_mce_test": "NATIVE_STEP_QEMU_MCE_TEST",
    "qemu_double_fault_test": "NATIVE_STEP_QEMU_DOUBLE_FAULT_TEST",
    "qemu_busybox_test": "NATIVE_STEP_QEMU_BUSYBOX_TEST",
    "debian_login_shell_test": "NATIVE_STEP_DEBIAN_TEST",
}

TOOL_COMMANDS = {
    "nasm": ("nasm", ("-v",)),
    "cargo": ("cargo", ("--version",)),
    "make": ("make", ("--version",)),
    "python3": ("python3", ("--version",)),
    "ld.lld": ("ld.lld", ("--version",)),
    "lld-link": ("lld-link", ("--version",)),
    "qemu-system-x86_64": ("qemu-system-x86_64", ("--version",)),
}

ARTIFACT_PATHS = (
    "esp/EFI/BOOT/BOOTX64.EFI",
    "esp/EFI/PROJECT/KERNEL.BIN",
    "esp/EFI/PROJECT/APTRAMP.BIN",
    "kernel.map",
    "kernel-reloc.elf",
    "kernel-reloc.map",
    "boot-test.serial.log",
    "boot-test.qemu.stderr.log",
    "nmi-test.serial.log",
    "nmi-test.qemu.stderr.log",
    "mce-test.serial.log",
    "mce-test.qemu.stderr.log",
    "double-fault-test.serial.log",
    "double-fault-test.qemu.stderr.log",
    "user-write-return-test.serial.log",
    "user-write-return-test.qemu.stderr.log",
    "user-exit-status-test.serial.log",
    "user-exit-status-test.qemu.stderr.log",
    "busybox-test.serial.log",
    "busybox-test.qemu.stderr.log",
    "debian-test.serial.log",
    "debian-test.qemu.stderr.log",
)


def _git_value(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args], cwd=root, check=True, capture_output=True,
            text=True, timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = result.stdout.strip()
    return value or None


def _probe_tool(name: str) -> dict[str, object]:
    command, version_args = TOOL_COMMANDS[name]
    executable = shutil.which(command)
    if executable is None:
        return {"available": False, "path": None, "version": None}
    try:
        result = subprocess.run(
            [executable, *version_args], check=False, capture_output=True,
            text=True, timeout=3,
        )
        version_output = (result.stdout or result.stderr).strip().splitlines()
        version = version_output[0][:300] if version_output else None
        return {
            "available": result.returncode == 0,
            "path": executable,
            "version": version,
            "version_exit_code": result.returncode,
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "path": executable,
            "version": None,
            "version_error": str(exc)[:300],
        }


def _artifact_record(build_dir: Path, relative_path: str) -> dict[str, object]:
    candidate = build_dir / relative_path
    record: dict[str, object] = {"path": relative_path, "exists": False}
    try:
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(build_dir.resolve()):
            return {**record, "status": "unsafe_path"}
        if not resolved.is_file():
            return {**record, "status": "not_a_file"}
        digest = hashlib.sha256()
        size = 0
        with resolved.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(chunk)
                digest.update(chunk)
        return {
            "path": relative_path,
            "exists": True,
            "status": "present",
            "size_bytes": size,
            "sha256": digest.hexdigest(),
        }
    except FileNotFoundError:
        return {**record, "status": "missing"}
    except OSError as exc:
        return {**record, "status": "unreadable", "error": str(exc)[:300]}


def collect_report(
    *, build_dir: Path = DEFAULT_BUILD_DIR,
    root: Path = ROOT,
    environ: Mapping[str, str] | None = None,
) -> dict[str, object]:
    env = os.environ if environ is None else environ
    steps = {
        name: (env.get(variable, "").strip().lower() or "not_reported")
        for name, variable in STEP_ENV.items()
    }
    tools = {name: _probe_tool(name) for name in TOOL_COMMANDS}
    code, variables, firmware_detail = resolve_ovmf_pair(env=env)

    serial_path = build_dir / "boot-test.serial.log"
    try:
        serial_output = serial_path.read_bytes().decode("utf-8", errors="replace")
        serial_classification = classify_serial_output(serial_output)
    except OSError:
        serial_classification = "NO_LOG"

    artifacts = [_artifact_record(build_dir, path) for path in ARTIFACT_PATHS]
    native_build_outcome = steps["native_build"]
    qemu_outcome = steps["qemu_boot"]
    native_build_verified = native_build_outcome == "success" and all(
        item["exists"] for item in artifacts[:6]
    )
    virtual_boot_verified = qemu_outcome == "success" and serial_classification == "READY"

    nmi_serial_path = build_dir / "nmi-test.serial.log"
    try:
        nmi_serial_output = nmi_serial_path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        nmi_serial_output = ""
    nmi_output_valid, nmi_detail = validate_delivery(NMI, nmi_serial_output)
    nmi_delivery_verified = steps["qemu_nmi_test"] == "success" and nmi_output_valid

    mce_serial_path = build_dir / "mce-test.serial.log"
    try:
        mce_serial_output = mce_serial_path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        mce_serial_output = ""
    mce_output_valid, mce_detail = validate_delivery(MCE, mce_serial_output)
    mce_delivery_verified = steps["qemu_mce_test"] == "success" and mce_output_valid

    double_fault_serial_path = build_dir / "double-fault-test.serial.log"
    try:
        double_fault_serial_output = double_fault_serial_path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        double_fault_serial_output = ""
    double_fault_output_valid, double_fault_detail = validate_double_fault_serial_output(double_fault_serial_output)
    double_fault_delivery_verified = steps["qemu_double_fault_test"] == "success" and double_fault_output_valid

    user_write_return_serial = _read_log(build_dir / "user-write-return-test.serial.log")
    user_write_return_output_valid, user_write_return_detail = (
        validate_user_write_return_failure_output(user_write_return_serial)
    )
    user_write_return_failure_verified = (
        steps["qemu_user_write_return_test"] == "success"
        and user_write_return_output_valid
    )

    user_exit_status_serial = _read_log(build_dir / "user-exit-status-test.serial.log")
    user_exit_status_output_valid, user_exit_status_detail = (
        validate_user_exit_status_failure_output(user_exit_status_serial)
    )
    user_exit_status_failure_verified = (
        steps["qemu_user_exit_status_test"] == "success"
        and user_exit_status_output_valid
    )

    return {
        "schema_version": 1,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": {
            "commit": _git_value(root, "rev-parse", "HEAD"),
            "branch": _git_value(root, "branch", "--show-current"),
        },
        "workflow": {
            "name": env.get("GITHUB_WORKFLOW"),
            "run_id": env.get("GITHUB_RUN_ID"),
            "run_attempt": env.get("GITHUB_RUN_ATTEMPT"),
            "job": env.get("GITHUB_JOB"),
        },
        "step_outcomes": steps,
        "tools": tools,
        "firmware": {
            "code_available": code is not None,
            "vars_available": variables is not None,
            "code_path": str(code) if code is not None else None,
            "vars_path": str(variables) if variables is not None else None,
            "detail": firmware_detail,
        },
        "native_build_verified": native_build_verified,
        "virtual_boot_verified": virtual_boot_verified,
        "nmi_delivery_verified": nmi_delivery_verified,
        "nmi_delivery_detail": nmi_detail,
        "mce_delivery_verified": mce_delivery_verified,
        "mce_delivery_detail": mce_detail,
        "double_fault_delivery_verified": double_fault_delivery_verified,
        "double_fault_delivery_detail": double_fault_detail,
        "user_write_return_failure_verified": user_write_return_failure_verified,
        "user_write_return_failure_detail": user_write_return_detail,
        "user_exit_status_failure_verified": user_exit_status_failure_verified,
        "user_exit_status_failure_detail": user_exit_status_detail,
        "serial_classification": serial_classification,
        "artifacts": artifacts,
    }


def render_markdown(report: Mapping[str, object]) -> str:
    repository = report.get("repository", {})
    steps = report.get("step_outcomes", {})
    tools = report.get("tools", {})
    firmware = report.get("firmware", {})
    artifacts = report.get("artifacts", [])
    lines = [
        "# Project Assembly native validation report",
        "",
        f"- Commit: `{repository.get('commit') or 'unknown'}`",
        f"- Branch: `{repository.get('branch') or 'unknown'}`",
        f"- Collected: `{report.get('collected_at_utc')}`",
        f"- Native build verified: **{'yes' if report.get('native_build_verified') else 'no'}**",
        f"- Virtual boot verified: **{'yes' if report.get('virtual_boot_verified') else 'no'}**",
        f"- QEMU NMI delivery verified: **{'yes' if report.get('nmi_delivery_verified') else 'no'}**",
        f"- NMI delivery detail: `{report.get('nmi_delivery_detail')}`",
        f"- QEMU machine-check delivery verified: **{'yes' if report.get('mce_delivery_verified') else 'no'}**",
        f"- Machine-check delivery detail: `{report.get('mce_delivery_detail')}`",
        f"- QEMU double-fault delivery verified: **{'yes' if report.get('double_fault_delivery_verified') else 'no'}**",
        f"- Double-fault delivery detail: `{report.get('double_fault_delivery_detail')}`",
        f"- CPL3 bad write-return trap verified: **{'yes' if report.get('user_write_return_failure_verified') else 'no'}**",
        f"- CPL3 bad write-return detail: `{report.get('user_write_return_failure_detail')}`",
        f"- CPL3 invalid exit-status rejection verified: **{'yes' if report.get('user_exit_status_failure_verified') else 'no'}**",
        f"- CPL3 invalid exit-status detail: `{report.get('user_exit_status_failure_detail')}`",
        f"- Serial classification: `{report.get('serial_classification')}`",
        "",
        "## Workflow step outcomes",
        "",
        "| Step | Outcome |",
        "|---|---|",
    ]
    for name, outcome in steps.items():
        lines.append(f"| {name.replace('_', ' ')} | `{outcome}` |")
    lines.extend(["", "## Tool availability", "", "| Tool | Available | Version |", "|---|---:|---|"])
    for name, details in tools.items():
        version = details.get("version") or "—"
        lines.append(f"| {name} | {'yes' if details.get('available') else 'no'} | {version} |")
    lines.extend([
        "", "## Firmware", "",
        f"- OVMF_CODE: `{'available' if firmware.get('code_available') else 'missing'}`",
        f"- OVMF_VARS: `{'available' if firmware.get('vars_available') else 'missing'}`",
        f"- Detail: {firmware.get('detail')}",
        "", "## Build and boot artifacts", "",
        "| Artifact | Status | Size | SHA-256 |",
        "|---|---|---:|---|",
    ])
    for item in artifacts:
        size = item.get("size_bytes", "—")
        digest = item.get("sha256", "—")
        lines.append(f"| `{item['path']}` | `{item['status']}` | {size} | `{digest}` |")
    lines.extend([
        "",
        "> This report records workflow outcomes and observed files. A successful host test does not establish native assembly, linking, or firmware boot. Native build is marked verified only when the native-build step succeeds and all six primary build artifacts are present; virtual boot is marked verified only when the QEMU step succeeds and the kernel-ready serial marker is present.",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--output", type=Path, default=None, help="JSON output path (default: BUILD_DIR/native-validation-report.json)")
    args = parser.parse_args(argv)

    build_dir = args.build_dir.expanduser().resolve()
    output = (args.output or build_dir / "native-validation-report.json").expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    report = collect_report(build_dir=build_dir)
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(serialized, encoding="utf-8")
    temporary.replace(output)

    markdown_path = output.with_suffix(".md")
    markdown = render_markdown(report)
    markdown_path.write_text(markdown, encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as summary_stream:
            summary_stream.write(markdown)
            summary_stream.write("\n")

    print(f"Native validation report: {output}")
    print(f"Native validation summary: {markdown_path}")
    print(f"Native build verified: {report['native_build_verified']}")
    print(f"Virtual boot verified: {report['virtual_boot_verified']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
