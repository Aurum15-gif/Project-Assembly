#!/usr/bin/env python3
"""A slow disk must not hold up programs that do not need it.

QEMU's disk does few transfers a second here. While one process reads a file,
uses the pages of another one and waits for a third one to be saved, another
process measures the longest time that it does not run.
"""
from __future__ import annotations

import argparse
import re
import struct
from pathlib import Path

import qemu_power_test
from qemu_boot_test import nvme_image_path

READS_PER_SECOND = 50
WRITES_PER_SECOND = 5
JOBS = ("READ", "MAP", "SAVE")
# A single write takes 200 ms. The rest is for a busy host.
LONGEST_PAUSE = 150
CONTENTS = b"slowly" * 20000
NUMBERS = struct.pack("<131072Q", *range(131072))


def output_fault(output: str) -> str | None:
    for job in JOBS:
        found = re.search(rf"PA_{job}_PAUSE (\d+) of (\d+) ms", output)
        if found is None:
            return f"{job}: did not end well"
        pause, total = map(int, found.groups())
        if total < 2000:
            return f"{job}: the disk was not slow, as everything took {total} ms"
        if pause > LONGEST_PAUSE:
            return f"{job}: programs stood still for {pause} ms"
    return None


def run(args: argparse.Namespace, directory: Path) -> str | None:
    """What went wrong, or None."""
    limits = f",throttling.iops-read={READS_PER_SECOND},throttling.iops-write={WRITES_PER_SECOND}"
    fault, output = qemu_power_test.start(args, directory, "save_probe.rs", limits,
                                          {"cold": NUMBERS, "mapped": NUMBERS})
    print(*re.findall(r"PA_[A-Z]+_(?:PAUSE|FAILED).*", output), sep="\n")
    fault = output_fault(output) or fault
    if not fault and qemu_power_test.debugfs(nvme_image_path(directory), "-R", "cat /slow") != CONTENTS:
        fault = "the file on the disk is wrong"
    return fault or None


if __name__ == "__main__":
    raise SystemExit(qemu_power_test.main("Save", run, __doc__))
