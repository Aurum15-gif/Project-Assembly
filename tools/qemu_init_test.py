#!/usr/bin/env python3
"""Boot QEMU with a probe executable at /init and require that the kernel
starts it from the ext4 snapshot as a Linux process (M470).

The probe (tools/fixtures/init_probe.asm) checks its own entry stack and the
brk, mmap, arch_prctl and prlimit64 behavior of its address-space layout from
CPL3, prints PA_INIT_PROBE_OK and exits with status 6 + argc. The boots:

- probe: /init is the probe; it exits with status 7.
- not-executable: /init is the probe without execute permission, which the
  kernel must refuse with EACCES before mapping anything.
- script (M472): /init is "#!/init-link -x  y", and /init-link is a symlink
  to the probe, which runs with argv {"/init-link", "-x  y", "/init"} and
  exits with status 9.
- missing-interpreter (M472): /init names an interpreter that does not
  exist, which the kernel must refuse with ENOENT.
- dynamic-interpreter-path (M600): /init is PIE with PT_INTERP; the kernel
  must copy the validated path before refusing execution pending mapping.
"""
from __future__ import annotations

import argparse
import gzip
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ovmf_firmware import resolve_ovmf_pair
from test_elf64 import make_dynamic_pie
from qemu_boot_test import (
    INIT_EXITED_MARKER,
    INIT_FAILED_MARKER,
    NVME_EXT4_FIXTURE,
    _read_log,
    run_boot_test,
)

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
PROBE_SOURCE = ROOT / "tools" / "fixtures" / "init_probe.asm"
PROBE_OK = "PA_INIT_PROBE_OK"
PROBE_FAIL = "PA_INIT_PROBE_FAIL"
PROBE_EXIT_STATUS = 7
SCRIPT_EXIT_STATUS = 9
# Stage 2 of kernel_run_init (execute permission) with EACCES (13).
NOT_EXECUTABLE_STATUS = 0x200 | 13
# Stage 0xB (the #! interpreter) with ENOENT (2).
MISSING_INTERPRETER_STATUS = 0xB00 | 2
DYNAMIC_INTERPRETER_STATUS = 0x411 | 3
SCRIPT = b"#!/init-link -x  y \nthe probe ignores this line\n"
MISSING_INTERPRETER_SCRIPT = b"#!/missing/sh\n"


@dataclass(frozen=True)
class InitCase:
    name: str
    mode: int
    exit_status: int | None
    failure_status: int | None
    script: bytes | None = None
    dynamic_image: bool = False


CASES = (
    InitCase("probe", 0o100755, PROBE_EXIT_STATUS, None),
    InitCase("not-executable", 0o100644, None, NOT_EXECUTABLE_STATUS),
    InitCase("script", 0o100755, SCRIPT_EXIT_STATUS, None, SCRIPT),
    InitCase("missing-interpreter", 0o100755, None, MISSING_INTERPRETER_STATUS, MISSING_INTERPRETER_SCRIPT),
    InitCase("dynamic-interpreter-path", 0o100755, None, DYNAMIC_INTERPRETER_STATUS, dynamic_image=True),
)


def build_probe(directory: Path) -> Path:
    probe = directory / "init"
    subprocess.run(
        ["nasm", "-f", "bin", "-o", str(probe), str(PROBE_SOURCE)],
        check=True, capture_output=True, text=True,
    )
    return probe


def make_image(directory: Path, probe: Path, case: InitCase) -> Path:
    """Copy the boot fixture and store the case's /init, owned by root. A
    script case stores the probe as /init-probe, behind the /init-link
    symlink, and the script as /init."""
    image = directory / "nvme-ext4-init.img"
    image.write_bytes(gzip.decompress(NVME_EXT4_FIXTURE.read_bytes()))
    mode = case.mode
    if case.dynamic_image:
        dynamic = directory / "init.dynamic"
        dynamic.write_bytes(make_dynamic_pie())
        commands = [f"write {dynamic} init"]
    elif case.script is None:
        commands = [f"write {probe} init"]
    else:
        script = directory / "init.sh"
        script.write_bytes(case.script)
        commands = [
            f"write {probe} init-probe",
            "set_inode_field /init-probe mode 0100755",
            "set_inode_field /init-probe uid 0",
            "set_inode_field /init-probe gid 0",
            "symlink init-link init-probe",
            f"write {script} init",
        ]
    commands += [
        f"set_inode_field /init mode 0{mode:o}",
        "set_inode_field /init uid 0",
        "set_inode_field /init gid 0",
    ]
    subprocess.run(
        ["debugfs", "-w", str(image)], input="\n".join(commands) + "\n",
        check=True, capture_output=True, text=True,
    )
    stat = subprocess.run(
        ["debugfs", "-R", "stat /init", str(image)],
        check=True, capture_output=True, text=True,
    ).stdout
    if f"Mode:  0{mode & 0o7777:o}" not in stat:
        raise ValueError(f"debugfs did not store /init with mode {mode:o}")
    return image


def reported_value(output: str, marker: str) -> int | None:
    match = re.search(re.escape(marker) + r" ([0-9A-F]{16})\r?\n", output)
    return int(match.group(1), 16) if match else None


def check_case(case: InitCase, output: str, status: str) -> str | None:
    """Return a failure description, or None when the boot matched the case."""
    if case.exit_status is not None:
        if status != "READY":
            return f"boot ended with {status}"
        if PROBE_FAIL in output:
            return "the probe reported a failed check (its exit status names it)"
        if PROBE_OK not in output:
            return "the probe did not report success"
        exited = reported_value(output, INIT_EXITED_MARKER)
        if exited != case.exit_status:
            return f"/init exit status {exited!r}, expected {case.exit_status}"
        if output.index(PROBE_OK) > output.index(INIT_EXITED_MARKER):
            return "the exit report preceded the probe's output"
        return None
    if status != "FATAL":
        return f"boot ended with {status}, expected the init failure marker"
    failed = reported_value(output, INIT_FAILED_MARKER)
    if failed != case.failure_status:
        return f"/init failure status {failed!r}, expected {case.failure_status}"
    if PROBE_OK in output or PROBE_FAIL in output:
        return "the refused /init ran anyway"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--esp", type=Path, default=BUILD / "esp")
    args = parser.parse_args()
    code, variables, detail = resolve_ovmf_pair()
    if code is None or variables is None:
        print(f"Init test: MISSING_FIRMWARE — {detail}")
        return 1
    failures = 0
    with tempfile.TemporaryDirectory(prefix="project-assembly-init-") as work:
        probe = build_probe(Path(work))
        for case in CASES:
            case_dir = Path(work) / case.name
            case_dir.mkdir()
            image = make_image(case_dir, probe, case)
            serial_log = BUILD / f"init-test-{case.name}.serial.log"
            result = run_boot_test(
                qemu=args.qemu,
                ovmf_code=code,
                ovmf_vars=variables,
                esp=args.esp,
                serial_log=serial_log,
                stderr_log=BUILD / f"init-test-{case.name}.qemu.stderr.log",
                timeout_seconds=args.timeout,
                nvme_image=image,
            )
            problem = check_case(case, _read_log(result.serial_log), result.status)
            if problem is None:
                print(f"Init test {case.name}: PASS")
            else:
                failures += 1
                print(f"Init test {case.name}: FAIL — {problem}; serial log {serial_log}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
