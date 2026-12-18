#!/usr/bin/env python3
"""Regression tests for the UEFI ExitBootServices/handoff source audit."""
from __future__ import annotations

import unittest

from check_uefi_handoff import BOOTLOADER, audit_handoff


class UefiHandoffAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = BOOTLOADER.read_text(encoding="utf-8")

    def test_repository_handoff_contract_passes(self) -> None:
        self.assertEqual(audit_handoff(self.source), [])

    def test_wrong_memory_map_key_argument_is_rejected(self) -> None:
        broken = self.source.replace(
            "mov rdx, [rel g_memory_map_key]",
            "mov rdx, [rel g_memory_map_size]",
            1,
        )
        self.assertTrue(any("g_memory_map_key" in error for error in audit_handoff(broken)))

    def test_extra_firmware_call_inside_retry_window_is_rejected(self) -> None:
        broken = self.source.replace(
            "    js .fail_memory_map\n",
            "    js .fail_memory_map\n    call rax\n",
            1,
        )
        self.assertTrue(any("two indirect firmware calls" in error for error in audit_handoff(broken)))

    def test_missing_retry_initialization_is_rejected(self) -> None:
        broken = self.source.replace("    mov r15d, 3\n", "    xor r15d, r15d\n", 1)
        self.assertTrue(any("retry count" in error for error in audit_handoff(broken)))

    def test_firmware_call_after_successful_exit_is_rejected(self) -> None:
        broken = self.source.replace(
            ".boot_services_exited:\n    ; Custom kernel-entry convention: RDI = boot information pointer.\n",
            ".boot_services_exited:\n    call rax\n    ; Custom kernel-entry convention: RDI = boot information pointer.\n",
            1,
        )
        errors = audit_handoff(broken)
        self.assertTrue(any("after successful ExitBootServices" in error for error in errors))

    def test_interrupts_must_be_disabled_before_kernel_jump(self) -> None:
        broken = self.source.replace(".boot_services_exited:\n", ".boot_services_exited:\n", 1)
        broken = broken.replace("    cli\n    cld\n", "    cld\n", 1)
        self.assertTrue(any("successful ExitBootServices path" in error for error in audit_handoff(broken)))

    def test_fifth_get_memory_map_argument_must_be_on_stack(self) -> None:
        broken = self.source.replace(
            "    mov [rsp + 32], rax\n",
            "    mov [rsp + 24], rax\n",
            1,
        )
        self.assertTrue(any("[rsp + 32]" in error for error in audit_handoff(broken)))

    def test_failed_exit_must_halt_without_firmware_calls(self) -> None:
        broken = self.source.replace(
            ".halt_after_exit_failure:\n    ; Firmware boot services are no longer safe to use after this point.\n",
            ".halt_after_exit_failure:\n    call rax\n    ; Firmware boot services are no longer safe to use after this point.\n",
            1,
        )
        self.assertTrue(any("after failed ExitBootServices" in error for error in audit_handoff(broken)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
