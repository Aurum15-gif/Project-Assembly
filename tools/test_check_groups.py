#!/usr/bin/env python3
"""Keep the aggregate check target and its bounded groups in sync."""
from collections import Counter
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAKEFILE = ROOT / "Makefile"
GROUPS = ("check-audit", "check-boot", "check-build-transaction", "check-firmware", "check-memory")


def target_prerequisites(lines: list[str], target: str) -> list[str]:
    for line in lines:
        if line.startswith(target + ":"):
            return line.partition(":")[2].split()
    raise AssertionError(f"missing Makefile target: {target}")


def target_recipe(lines: list[str], target: str) -> list[str]:
    found = False
    recipe: list[str] = []
    for line in lines:
        if not found:
            if line.startswith(target + ":"):
                found = True
            continue
        if line and not line[0].isspace():
            break
        if line.startswith("\t"):
            recipe.append(line.strip())
    if not found:
        raise AssertionError(f"missing Makefile target: {target}")
    return recipe


class CheckGroupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lines = MAKEFILE.read_text().splitlines()

    def test_aggregate_check_runs_formal_proof_and_all_bounded_groups(self) -> None:
        self.assertEqual(
            target_prerequisites(self.lines, "check"),
            ["formal-check", *GROUPS],
        )

    def test_every_test_script_is_run_exactly_once(self) -> None:
        commands = [
            command
            for group in GROUPS[1:]
            for command in target_recipe(self.lines, group)
        ]
        invoked = Counter(
            match
            for command in commands
            for match in re.findall(r"tools/(test_[A-Za-z0-9_]+\.py)", command)
        )
        expected = {
            path.name
            for path in (ROOT / "tools").glob("test_*.py")
            if path.name != "test_check_groups.py"
        }
        self.assertEqual(set(invoked), expected)
        self.assertTrue(all(count == 1 for count in invoked.values()), invoked)

    def test_remote_publish_preflight_is_an_explicit_read_only_opt_in(self) -> None:
        commands = target_recipe(self.lines, "publish-preflight-remote")
        self.assertEqual(commands, ["python3 tools/check_publish_readiness.py --check-remote"])

    def test_publish_plan_is_an_explicit_non_executing_target(self) -> None:
        commands = target_recipe(self.lines, "publish-plan")
        self.assertEqual(commands, ["python3 tools/create_publish_plan.py"])

    def test_audit_group_keeps_compile_and_shell_syntax_checks(self) -> None:
        commands = target_recipe(self.lines, "check-audit")
        self.assertTrue(any(command.startswith("python3 -m py_compile ") for command in commands))
        self.assertTrue(any(command.startswith("bash -n ") for command in commands))


if __name__ == "__main__":
    unittest.main(verbosity=2)
