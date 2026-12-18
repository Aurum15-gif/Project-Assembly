#!/usr/bin/env python3
"""Test final aggregation of independent hosted native-validation gates."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from check_ci_outcomes import REQUIRED_STEPS, evaluate_outcomes

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "check_ci_outcomes.py"


def all_success() -> dict[str, str]:
    return {step: "success" for step in (*REQUIRED_STEPS, "qemu-boot", "qemu-user-write-return-test", "qemu-user-exit-status-test", "qemu-nmi-test", "qemu-mce-test", "qemu-double-fault-test")}


class CiOutcomeTests(unittest.TestCase):
    def test_all_gates_success_is_green(self) -> None:
        passed, problems = evaluate_outcomes(all_success())
        self.assertTrue(passed)
        self.assertEqual(problems, [])

    def test_host_test_failure_does_not_suppress_native_build_or_boot(self) -> None:
        outcomes = all_success()
        outcomes["boot-tests"] = "failure"
        passed, problems = evaluate_outcomes(outcomes)
        self.assertFalse(passed)
        self.assertTrue(any("boot-tests: expected success" in item for item in problems))
        self.assertFalse(any("native-build:" in item for item in problems))
        self.assertFalse(any("qemu-boot:" in item for item in problems))

    def test_failed_native_build_allows_qemu_to_be_skipped_but_fails_job(self) -> None:
        outcomes = all_success()
        outcomes["native-build"] = "failure"
        outcomes["qemu-boot"] = "skipped"
        outcomes["qemu-user-write-return-test"] = "skipped"
        outcomes["qemu-user-exit-status-test"] = "skipped"
        outcomes["qemu-nmi-test"] = "skipped"
        outcomes["qemu-mce-test"] = "skipped"
        outcomes["qemu-double-fault-test"] = "skipped"
        passed, problems = evaluate_outcomes(outcomes)
        self.assertFalse(passed)
        self.assertTrue(any("native-build: expected success" in item for item in problems))
        self.assertFalse(any("qemu-boot:" in item for item in problems))

    def test_qemu_must_run_and_succeed_after_successful_build(self) -> None:
        for outcome in ("skipped", "failure", "cancelled"):
            with self.subTest(outcome=outcome):
                outcomes = all_success()
                outcomes["qemu-boot"] = outcome
                outcomes["qemu-user-write-return-test"] = "skipped"
                outcomes["qemu-user-exit-status-test"] = "skipped"
                outcomes["qemu-nmi-test"] = "skipped"
                outcomes["qemu-mce-test"] = "skipped"
                outcomes["qemu-double-fault-test"] = "skipped"
                passed, problems = evaluate_outcomes(outcomes)
                self.assertFalse(passed)
                self.assertTrue(any("qemu-boot: expected success" in item for item in problems))

    def test_user_write_return_failure_boot_must_pass_after_normal_qemu_boot(self) -> None:
        for outcome in ("skipped", "failure", "cancelled"):
            with self.subTest(outcome=outcome):
                outcomes = all_success()
                outcomes["qemu-user-write-return-test"] = outcome
                passed, problems = evaluate_outcomes(outcomes)
                self.assertFalse(passed)
                self.assertTrue(any(
                    "qemu-user-write-return-test: expected success" in item
                    for item in problems
                ))

    def test_user_exit_status_negative_boot_must_pass_after_normal_qemu_boot(self) -> None:
        for outcome in ("skipped", "failure", "cancelled"):
            with self.subTest(outcome=outcome):
                outcomes = all_success()
                outcomes["qemu-user-exit-status-test"] = outcome
                passed, problems = evaluate_outcomes(outcomes)
                self.assertFalse(passed)
                self.assertTrue(any(
                    "qemu-user-exit-status-test: expected success" in item
                    for item in problems
                ))

    def test_exception_delivery_tests_must_pass_after_successful_qemu_boot(self) -> None:
        for step in ("qemu-nmi-test", "qemu-mce-test", "qemu-double-fault-test"):
            for outcome in ("skipped", "failure", "cancelled"):
                with self.subTest(step=step, outcome=outcome):
                    outcomes = all_success()
                    outcomes[step] = outcome
                    passed, problems = evaluate_outcomes(outcomes)
                    self.assertFalse(passed)
                    self.assertTrue(any(f"{step}: expected success" in item for item in problems))

    def test_exception_delivery_tests_may_be_skipped_when_normal_boot_did_not_pass(self) -> None:
        outcomes = all_success()
        outcomes["qemu-boot"] = "failure"
        outcomes["qemu-user-write-return-test"] = "skipped"
        outcomes["qemu-user-exit-status-test"] = "skipped"
        outcomes["qemu-nmi-test"] = "skipped"
        outcomes["qemu-mce-test"] = "skipped"
        outcomes["qemu-double-fault-test"] = "skipped"
        passed, problems = evaluate_outcomes(outcomes)
        self.assertFalse(passed)
        self.assertFalse(any("qemu-nmi-test:" in item for item in problems))
        self.assertFalse(any("qemu-mce-test:" in item for item in problems))
        self.assertFalse(any("qemu-double-fault-test:" in item for item in problems))

    def test_missing_and_invalid_outcomes_fail_closed(self) -> None:
        outcomes = all_success()
        del outcomes["firmware"]
        outcomes["memory"] = "success-ish"
        passed, problems = evaluate_outcomes(outcomes)
        self.assertFalse(passed)
        self.assertTrue(any("firmware: outcome was not reported" in item for item in problems))
        self.assertTrue(any("memory: invalid outcome" in item for item in problems))

    def test_skipped_required_gate_fails(self) -> None:
        outcomes = all_success()
        outcomes["bootstrap"] = "skipped"
        passed, problems = evaluate_outcomes(outcomes)
        self.assertFalse(passed)
        self.assertTrue(any("bootstrap: expected success, got skipped" in item for item in problems))

    def test_cli_reads_github_step_outcomes(self) -> None:
        env = {
            f"NATIVE_STEP_{step.upper().replace('-', '_')}": "success"
            for step in (*REQUIRED_STEPS, "qemu-boot", "qemu-user-write-return-test", "qemu-user-exit-status-test", "qemu-nmi-test", "qemu-mce-test", "qemu-double-fault-test")
        }
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("All required", result.stdout)

    def test_cli_returns_failure_when_any_required_gate_failed(self) -> None:
        env = {
            f"NATIVE_STEP_{step.upper().replace('-', '_')}": "success"
            for step in (*REQUIRED_STEPS, "qemu-boot")
        }
        env["NATIVE_STEP_NATIVE_BUILD"] = "failure"
        env["NATIVE_STEP_QEMU_BOOT"] = "skipped"
        env["NATIVE_STEP_QEMU_USER_WRITE_RETURN_TEST"] = "skipped"
        env["NATIVE_STEP_QEMU_USER_EXIT_STATUS_TEST"] = "skipped"
        env["NATIVE_STEP_QEMU_NMI_TEST"] = "skipped"
        env["NATIVE_STEP_QEMU_MCE_TEST"] = "skipped"
        env["NATIVE_STEP_QEMU_DOUBLE_FAULT_TEST"] = "skipped"
        with mock.patch.dict(os.environ, env, clear=True):
            result = subprocess.run(
                [sys.executable, str(SCRIPT)], cwd=ROOT, capture_output=True, text=True, check=False
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("native-build: expected success", result.stderr)


class ScopedOutcomeTests(unittest.TestCase):
    def _outcomes(self, host, boot):
        result = {step: ("skipped" if boot == "skipped" and host != "success" else "success") for step in ("bootstrap", "doctor", "native-build")}
        for step in ("audit", "boot-tests", "build-transaction", "firmware", "memory"):
            result[step] = host
        for step in ("qemu-boot", "qemu-user-write-return-test", "qemu-user-exit-status-test",
                     "qemu-nmi-test", "qemu-mce-test", "qemu-double-fault-test"):
            result[step] = boot
        return result

    def test_out_of_scope_steps_may_be_skipped(self):
        from check_ci_outcomes import evaluate_outcomes
        passed, problems = evaluate_outcomes(self._outcomes("skipped", "skipped"),
                                             host_in_scope=False, boot_in_scope=False)
        self.assertTrue(passed, problems)

    def test_proof_only_rejects_any_native_execution(self):
        for name in all_success():
            outcomes = dict.fromkeys(all_success(), "skipped")
            outcomes[name] = "success"
            self.assertFalse(evaluate_outcomes(outcomes, host_in_scope=False, boot_in_scope=False)[0])

    def test_certificate_verifier_is_required_even_when_other_groups_skip(self):
        outcomes = self._outcomes("skipped", "skipped")
        for name in ("bootstrap", "doctor", "native-build"):
            outcomes[name] = "success"
        env = {"NATIVE_STEP_" + k.upper().replace("-", "_"): v for k, v in outcomes.items()}
        env.update(NATIVE_SCOPE_HOST="true", NATIVE_SCOPE_BOOT="false", NATIVE_BINDING_ONLY="true")
        for result in ("success", "failure", "skipped", ""):
            env["NATIVE_HOST_RESULT"] = result
            proc = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True)
            self.assertEqual(proc.returncode == 0, result == "success", proc.stderr)
        env.update(NATIVE_HOST_RESULT="success", NATIVE_STEP_NATIVE_BUILD="failure")
        self.assertNotEqual(subprocess.run([sys.executable, str(SCRIPT)], env=env,
                                           capture_output=True).returncode, 0)

    def test_host_only_requires_build(self):
        outcomes = self._outcomes("success", "skipped")
        self.assertTrue(evaluate_outcomes(outcomes, boot_in_scope=False)[0])
        outcomes["native-build"] = "skipped"
        self.assertFalse(evaluate_outcomes(outcomes, boot_in_scope=False)[0])

    def test_in_scope_steps_may_not_be_skipped(self):
        from check_ci_outcomes import evaluate_outcomes
        passed, _ = evaluate_outcomes(self._outcomes("skipped", "skipped"))
        self.assertFalse(passed)

    def test_out_of_scope_failure_is_still_reported(self):
        from check_ci_outcomes import evaluate_outcomes
        passed, _ = evaluate_outcomes(self._outcomes("failure", "skipped"),
                                      host_in_scope=False, boot_in_scope=False)
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
