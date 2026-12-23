#!/usr/bin/env python3
"""Build and load the host Rust harness.

kernel/rust/host-harness compiles selected kernel modules (the exact source
the kernel links) into a host shared library, so Python tests can call the
kernel's `extern "sysv64"` functions.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "kernel" / "rust" / "host-harness"


class SyscallFrame(ctypes.Structure):
    """Normalized IRQ_FRAME shared by the scheduler and the syscall handler."""
    _fields_ = [(reg, ctypes.c_uint64) for reg in (
        "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
        "rdi", "rsi", "rbp", "rdx", "rcx", "rbx", "rax", "vector",
        "error", "rip", "cs", "rflags", "rsp", "ss",
    )]


@lru_cache(maxsize=1)
def build() -> Path:
    """The harness release directory."""
    target = Path(os.environ.get("PA_HOST_HARNESS_TARGET", HARNESS / "target"))
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--quiet"],
        cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
    )
    return target / "release"


def load() -> ctypes.CDLL:
    return ctypes.CDLL(str(build() / "libproject_assembly_host_harness.so"))
