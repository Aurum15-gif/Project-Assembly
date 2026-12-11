#!/usr/bin/env python3
"""Resolve OVMF CODE/VARS as a compatible firmware pair."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

# Keep variants together. A valid CODE file and a valid VARS file are not
# sufficient when they belong to different firmware builds (for example,
# a 2 MiB CODE image paired with the 4 MiB VARS template).
OVMF_FIRMWARE_PAIRS = (
    (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
    (Path("/usr/share/edk2/ovmf/OVMF_CODE.fd"), Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")),
    (Path("/usr/share/edk2/x64/OVMF_CODE.4m.fd"), Path("/usr/share/edk2/x64/OVMF_VARS.4m.fd")),
    (Path("/usr/share/qemu/OVMF_CODE.fd"), Path("/usr/share/qemu/OVMF_VARS.fd")),
)


def _readable_nonempty(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.R_OK) and path.stat().st_size > 0
    except OSError:
        return False


def are_distinct_files(first: str | Path, second: str | Path) -> bool:
    """Return true only when two paths are verified as different files.

    Resolved-path comparison catches symlink aliases, while samefile() also
    catches hard links and other paths naming the same filesystem object.
    Failure to verify identity is deliberately treated as not distinct.
    """
    try:
        return not os.path.samefile(first, second)
    except OSError:
        return False


def resolve_ovmf_pair(
    *,
    env: Mapping[str, str] | None = None,
    code_override: str | Path | None = None,
    vars_override: str | Path | None = None,
) -> tuple[Path | None, Path | None, str]:
    """Return one readable, nonempty CODE/VARS pair and a diagnostic.

    Automatic discovery only returns pairs declared together in
    ``OVMF_FIRMWARE_PAIRS``. Explicit overrides are an assertion by the caller
    that the two supplied files belong together; they must be supplied as a
    pair and must be distinct, readable, nonempty files.
    """
    source = os.environ if env is None else env
    code_setting = (
        str(code_override).strip() if code_override is not None
        else source.get("OVMF_CODE", "").strip()
    )
    vars_setting = (
        str(vars_override).strip() if vars_override is not None
        else source.get("OVMF_VARS", "").strip()
    )

    if bool(code_setting) != bool(vars_setting):
        detail = "OVMF_CODE and OVMF_VARS must be configured together; refusing to combine an explicit path with automatic discovery"
        return None, None, detail

    if code_setting and vars_setting:
        code = Path(code_setting).expanduser()
        variables = Path(vars_setting).expanduser()
        if code.resolve(strict=False) == variables.resolve(strict=False):
            return None, None, "OVMF_CODE and OVMF_VARS must be different files"
        if not _readable_nonempty(code):
            return None, None, f"configured OVMF_CODE is not a readable, nonempty file: {code}"
        if not _readable_nonempty(variables):
            return None, None, f"configured OVMF_VARS is not a readable, nonempty file: {variables}"
        if not are_distinct_files(code, variables):
            return None, None, "OVMF_CODE and OVMF_VARS must be different files (distinct file identity could not be verified)"
        return code, variables, "explicit OVMF firmware pair"

    for code, variables in OVMF_FIRMWARE_PAIRS:
        if code.resolve(strict=False) == variables.resolve(strict=False):
            continue
        if _readable_nonempty(code) and _readable_nonempty(variables) and are_distinct_files(code, variables):
            return code, variables, "matched OVMF firmware pair discovered"

    return (
        None,
        None,
        "no complete, readable, nonempty OVMF_CODE/OVMF_VARS pair found in matching standard locations (Debian package: ovmf)",
    )
