#!/usr/bin/env python3
"""Make hosted CI fail after all independent native-validation gates have run."""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping

# Every gate listed here must succeed for the workflow to be green.  The
# native build is intentionally independent of earlier host-test outcomes;
# this final aggregation preserves a red workflow without suppressing native
# evidence from the same runner.
REQUIRED_STEPS = (
    "bootstrap",
    "doctor",
    "audit",
    "boot-tests",
    "build-transaction",
    "firmware",
    "memory",
    "native-build",
)
VALID_OUTCOMES = {"success", "failure", "cancelled", "skipped"}


HOST_STEPS = ("audit", "boot-tests", "build-transaction", "firmware", "memory")


def evaluate_outcomes(
    outcomes: Mapping[str, str], *, host_in_scope: bool = True, boot_in_scope: bool = True,
    binding_only: bool = False,
) -> tuple[bool, list[str]]:
    """Return whether all gates passed and actionable failure descriptions.

    tools/ci_scope.py may leave the host groups or the QEMU boot out of scope
    for a commit that cannot affect them; those steps must then be skipped.
    """
    problems: list[str] = []
    normalized: dict[str, str] = {}

    post_boot_test_steps = (
        "qemu-user-write-return-test",
        "qemu-user-exit-status-test",
        "qemu-nmi-test",
        "qemu-mce-test",
        "qemu-double-fault-test",
    )
    for step in (*REQUIRED_STEPS, "qemu-boot", *post_boot_test_steps):
        outcome = outcomes.get(step)
        if not isinstance(outcome, str) or not outcome.strip():
            problems.append(f"{step}: outcome was not reported")
            continue
        outcome = outcome.strip().lower()
        if outcome not in VALID_OUTCOMES:
            problems.append(f"{step}: invalid outcome {outcome!r}")
            continue
        normalized[step] = outcome

    for step in REQUIRED_STEPS:
        outcome = normalized.get(step)
        skip_group = step in HOST_STEPS and (binding_only or not host_in_scope)
        if skip_group or not (host_in_scope or boot_in_scope):
            if outcome not in (None, "skipped"):
                problems.append(f"{step}: expected skipped outside selected host groups, got {outcome}")
            continue
        if outcome is not None and outcome != "success":
            problems.append(f"{step}: expected success, got {outcome}")

    build_outcome = normalized.get("native-build")
    qemu_outcome = normalized.get("qemu-boot")
    if not boot_in_scope:
        for step in ("qemu-boot", *post_boot_test_steps):
            outcome = normalized.get(step)
            if outcome not in (None, "skipped"):
                problems.append(f"{step}: expected skipped because no boot-affecting path changed, got {outcome}")
    elif build_outcome == "success":
        if qemu_outcome is not None and qemu_outcome != "success":
            problems.append(f"qemu-boot: expected success after a successful native build, got {qemu_outcome}")
        for step in post_boot_test_steps:
            outcome = normalized.get(step)
            if qemu_outcome == "success":
                if outcome is not None and outcome != "success":
                    problems.append(f"{step}: expected success after a successful QEMU boot, got {outcome}")
            elif outcome not in (None, "skipped"):
                problems.append(
                    f"{step}: expected skipped because the normal QEMU boot did not succeed, "
                    f"got {outcome}"
                )
    else:
        if qemu_outcome not in (None, "skipped"):
            problems.append(
                "qemu-boot: expected skipped because the native build did not succeed, "
                f"got {qemu_outcome}"
            )
        for step in post_boot_test_steps:
            outcome = normalized.get(step)
            if outcome not in (None, "skipped"):
                problems.append(
                    f"{step}: expected skipped because the native build did not succeed, "
                    f"got {outcome}"
                )

    return not problems, problems


def main() -> int:
    """Read GitHub Actions step outcomes and enforce the final gate."""
    post_boot_test_steps = (
        "qemu-user-write-return-test",
        "qemu-user-exit-status-test",
        "qemu-nmi-test",
        "qemu-mce-test",
        "qemu-double-fault-test",
    )
    names = (*REQUIRED_STEPS, "qemu-boot", *post_boot_test_steps)
    outcomes = {
        name: os.environ.get(f"NATIVE_STEP_{name.upper().replace('-', '_')}", "")
        for name in names
    }
    binding = os.environ.get("NATIVE_BINDING_ONLY") == "true"
    if binding and (os.environ.get("NATIVE_HOST_RESULT") != "success"
                    or os.environ.get("NATIVE_SCOPE_HOST") != "true"
                    or os.environ.get("NATIVE_SCOPE_BOOT") != "false"):
        print("Missing, failed or inconsistent certificate verification", file=sys.stderr)
        return 1
    passed, problems = evaluate_outcomes(
        outcomes,
        binding_only=binding,
        host_in_scope=os.environ.get("NATIVE_SCOPE_HOST", "true") != "false",
        boot_in_scope=os.environ.get("NATIVE_SCOPE_BOOT", "true") != "false",
    )
    if passed:
        print("All required native-validation workflow gates succeeded.")
        return 0

    print("Native-validation workflow has failed gates:", file=sys.stderr)
    for problem in problems:
        print(f"- {problem}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
