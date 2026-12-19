#!/usr/bin/env python3
"""Build and load the host Rust harness for native reference-model tests.

kernel/rust/host-harness compiles selected kernel modules (the exact source
the kernel links) into a host shared library, so Python tests can drive the
same `extern "sysv64"` entry points the NASM callers use.
"""
from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "kernel" / "rust" / "host-harness"


@lru_cache(maxsize=1)
def build() -> Path | None:
    """The harness release directory, or None without an x86-64 Linux Rust toolchain."""
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not shutil.which("cargo"):
        return None
    target = Path(os.environ.get("PA_HOST_HARNESS_TARGET", HARNESS / "target"))
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--quiet"],
        cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
    )
    return target / "release"


def load() -> ctypes.CDLL | None:
    """The harness shared library, or None when it cannot be built here."""
    release = build()
    return None if release is None else ctypes.CDLL(str(release / "libproject_assembly_host_harness.so"))


def static_archive() -> Path | None:
    """The harness static archive, for linking with NASM test objects."""
    release = build()
    return None if release is None else release / "libproject_assembly_host_harness.a"
