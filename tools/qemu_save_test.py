#!/usr/bin/env python3
"""A slow disk must not hold up programs while the kernel saves files.

QEMU's disk takes 5 writes a second here. While one process waits for its file
to be saved, another one measures the longest time that it does not run.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import qemu_power_test
from qemu_boot_test import nvme_image_path

WRITES_PER_SECOND = 5
# A single write takes 200 ms. The rest is for a busy host.
LONGEST_PAUSE = 150
CONTENTS = b"slowly" * 20000


def output_fault(output: str) -> str | None:
    found = re.search(r"PA_SAVE_PAUSE (\d+) of (\d+) ms", output)
    if found is None:
        return "the save did not end"
    pause, total = map(int, found.groups())
    if total < 2000:
        return f"the disk was not slow: everything took {total} ms"
    return f"programs stood still for {pause} ms" if pause > LONGEST_PAUSE else None


def run(args: argparse.Namespace, directory: Path) -> str | None:
    """What went wrong, or None."""
    fault, output = qemu_power_test.start(args, directory, "save_probe.rs",
                                          f",throttling.iops-write={WRITES_PER_SECOND}")
    print(*re.findall(r"PA_SAVE.*", output))
    fault = output_fault(output) or fault
    if not fault and qemu_power_test.debugfs(nvme_image_path(directory), "-R", "cat /slow") != CONTENTS:
        fault = "the file on the disk is wrong"
    return fault or None


if __name__ == "__main__":
    raise SystemExit(qemu_power_test.main("Save", run, __doc__))
