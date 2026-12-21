#!/usr/bin/env python3
"""Boot QEMU with probe executables and dynamic images at /init.

The probe checks its entry stack and process memory syscalls from CPL3, prints
PA_INIT_PROBE_OK and exits with status 6 + argc. The cases cover a normal
executable, execute-permission rejection, a shebang script with a symlinked
interpreter, a missing script interpreter, missing/static/non-executable
PT_INTERP targets, a valid dynamic interpreter that checks AT_BASE, AT_ENTRY
and both images' relocated words, and rejection of unsupported PLT relocation
metadata.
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
- dynamic-interpreter-missing (M601): a PIE PT_INTERP target is absent and
  ext4 lookup must return ENOENT.
- dynamic-interpreter-static (M601): the target exists but is ET_EXEC, so
  the kernel must reject it as an invalid dynamic linker.
- dynamic-interpreter-valid (M607/M608/M610): the kernel resolves and validates a
  non-nested ET_DYN interpreter, materializes both images, applies bounded
  symbol-free R_X86_64_RELATIVE relocations, publishes AT_BASE, maps the
  combined root and enters a synthetic interpreter. The interpreter checks
  AT_BASE, AT_ENTRY, both relocated words and initial process-identity syscalls before exiting.
- dynamic-main-jmprel (M612): add only DT_JMPREL to the main dynamic
  table and require refusal before the valid interpreter exits.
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
from test_elf64 import make_dynamic_pie, make_elf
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
PT_INTERP_MISSING_STATUS = 0x420 | 2
PT_INTERP_STATIC_STATUS = 0x450 | 3
PT_INTERP_PERMISSION_STATUS = 0x430 | 13
PT_INTERP_PATH = b"/lib64/ld-linux-x86-64.so.2\x00"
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
    interpreter_present: bool = True
    static_interpreter: bool = False
    interpreter_executable: bool = True
    success_marker: str | None = PROBE_OK
    main_jmprel: bool = False


CASES = (
    InitCase("probe", 0o100755, PROBE_EXIT_STATUS, None),
    InitCase("not-executable", 0o100644, None, NOT_EXECUTABLE_STATUS),
    InitCase("script", 0o100755, SCRIPT_EXIT_STATUS, None, SCRIPT),
    InitCase("missing-interpreter", 0o100755, None, MISSING_INTERPRETER_STATUS, MISSING_INTERPRETER_SCRIPT),
    InitCase("dynamic-interpreter-missing", 0o100755, None, PT_INTERP_MISSING_STATUS, dynamic_image=True, interpreter_present=False),
    InitCase("dynamic-interpreter-static", 0o100755, None, PT_INTERP_STATIC_STATUS, dynamic_image=True, static_interpreter=True),
    InitCase("dynamic-interpreter-not-executable", 0o100755, None, PT_INTERP_PERMISSION_STATUS, dynamic_image=True, interpreter_executable=False),
    InitCase("dynamic-interpreter-valid", 0o100755, 0, None, dynamic_image=True, success_marker=None),
    InitCase("dynamic-main-jmprel", 0o100755, None, 0x58F, dynamic_image=True, main_jmprel=True),
)


def build_probe(directory: Path) -> Path:
    probe = directory / "init"
    subprocess.run(
        ["nasm", "-f", "bin", "-o", str(probe), str(PROBE_SOURCE)],
        check=True, capture_output=True, text=True,
    )
    return probe


def build_dynamic_interpreter(directory: Path) -> bytes:
    """Assemble a tiny ET_DYN interpreter that checks AT_BASE and AT_ENTRY."""
    output = directory / "dynamic-interpreter-entry.bin"
    subprocess.run(
        ["nasm", "-f", "bin", "-o", str(output),
         str(ROOT / "tools" / "fixtures" / "dynamic_interpreter_entry.asm")],
        check=True, capture_output=True, text=True,
    )
    return output.read_bytes()


def make_image(directory: Path, probe: Path, case: InitCase) -> Path:
    """Copy the boot fixture and store the case's /init, owned by root. A
    script case stores the probe as /init-probe, behind the /init-link
    symlink, and the script as /init."""
    image = directory / "nvme-ext4-init.img"
    image.write_bytes(gzip.decompress(NVME_EXT4_FIXTURE.read_bytes()))
    mode = case.mode
    if case.dynamic_image:
        dynamic = directory / "init.dynamic"
        dynamic.write_bytes(make_dynamic_pie(interpreter=PT_INTERP_PATH, relative_relocation=True, main_jmprel=case.main_jmprel))
        commands = [f"write {dynamic} init"]
        if case.interpreter_present:
            commands.append("mkdir /lib64")
            interpreter = directory / "interpreter"
            if case.static_interpreter:
                interpreter.write_bytes(make_elf())
            else:
                interpreter_image = bytearray(make_dynamic_pie(interpreter=None, relative_relocation=True, addend=0x234))
                entry_code = build_dynamic_interpreter(directory)
                if len(entry_code) > 0x1000 - 0x200:
                    raise ValueError("synthetic interpreter entry fixture exceeds its first load page")
                interpreter_image[0x200:0x200 + len(entry_code)] = entry_code
                interpreter.write_bytes(interpreter_image)
            commands += [
                f"write {interpreter} /lib64/ld-linux-x86-64.so.2",
                "set_inode_field /lib64/ld-linux-x86-64.so.2 mode " + ("0100755" if case.interpreter_executable else "0100644"),
                "set_inode_field /lib64/ld-linux-x86-64.so.2 uid 0",
                "set_inode_field /lib64/ld-linux-x86-64.so.2 gid 0",
            ]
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
        if case.success_marker is not None and case.success_marker not in output:
            return "the init image did not report success"
        exited = reported_value(output, INIT_EXITED_MARKER)
        if exited != case.exit_status:
            return f"/init exit status {exited!r}, expected {case.exit_status}"
        if case.success_marker is not None and output.index(case.success_marker) > output.index(INIT_EXITED_MARKER):
            return "the exit report preceded the init success marker"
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
