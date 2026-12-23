#!/usr/bin/env python3
"""Build the kernel as a library for this computer and load it, so that Python
tests can call its `extern "sysv64"` functions. `kernel/rust/src/host` takes the
place of the hardware.
"""
from __future__ import annotations

import ctypes
import subprocess
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / "kernel" / "rust"


class SyscallFrame(ctypes.Structure):
    """Normalized IRQ_FRAME shared by the scheduler and the syscall handler."""
    _fields_ = [(reg, ctypes.c_uint64) for reg in (
        "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
        "rdi", "rsi", "rbp", "rdx", "rcx", "rbx", "rax", "vector",
        "error", "rip", "cs", "rflags", "rsp", "ss",
    )]


@lru_cache(maxsize=1)
def build() -> Path:
    """The directory with the library."""
    subprocess.run(
        ["cargo", "rustc", "--lib", "--release", "--locked", "--quiet", "--crate-type", "cdylib"],
        cwd=KERNEL, check=True,
    )
    return KERNEL / "target" / "release"


def load() -> ctypes.CDLL:
    return ctypes.CDLL(str(build() / "libproject_rust_kernel.so"))
