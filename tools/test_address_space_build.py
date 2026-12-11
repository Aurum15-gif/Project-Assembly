#!/usr/bin/env python3
"""Structural tests for ordered inactive address-space orchestration."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/address_space_build.asm").read_text()
ABI = (ROOT / "include/address_space_build.inc").read_text()
BUILD = (ROOT / "build.sh").read_text()
assert "GLOBAL address_space_build_inactive" in ASM
assert ASM.index("call direct_map_install") < ASM.index("call boot_map_install")
assert "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_PARTIAL" in ASM
assert "PAGING_INFO.root_physical" in ASM
assert "mov cr3" not in ASM.lower() and "invlpg" not in ASM.lower()
assert "kernel/mm/address_space_build.asm" in BUILD
assert "kernel-address-space-build.o" in BUILD
for name, size in (("ADDRESS_SPACE_BUILD_INFO", 32), ("ADDRESS_SPACE_BUILD_CONTEXT", 48)):
    match = re.search(rf"struc {name}\n(.*?)endstruc", ABI, re.S)
    assert match, name
    assert f"%if {name}_size != {size}" in ABI
assert "ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK" in ABI
assert "ADDRESS_SPACE_BUILD_FLAG_BOOT_OK" in ABI
print("address-space build orchestration: 12 structural checks passed")

# Milestone 35 seal validates final installer accounting and never activates CR3.
assert "GLOBAL address_space_build_seal" in ASM
seal = ASM[ASM.index("address_space_build_seal:"): ]
for token in ("DIRECT_MAP_INSTALL_INFO.expected_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_4k_leaves",
              "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves",
              "DIRECT_MAP_INSTALL_INFO.committed_2m_leaves",
              "BOOT_MAP_INSTALL_INFO.expected_pages",
              "BOOT_MAP_INSTALL_INFO.committed_pages",
              "ADDRESS_SPACE_BUILD_FLAG_SEALED",
              "ADDRESS_SPACE_BUILD_INFO.sealed_generation",
              "ADDRESS_SPACE_BUILD_ERROR_GENERATION"):
    assert token in seal, token
assert "mov cr3" not in seal.lower() and "invlpg" not in seal.lower()
print("address-space seal: 10 structural checks passed")

# Milestone 36: both installed range sets are registered through the existing
# verified paging-space ledger, and sealing requires ledger completion.
assert "EXTERN paging_space_register_verified" in ASM
assert "call paging_space_register_verified" in ASM
assert "BOOT_MAP_CONTEXT.ranges_pointer" in ASM
assert "BOOT_MAP_CONTEXT.ranges_capacity" in ASM
assert "BOOT_MAP_PLAN_INFO.ranges_pointer" in ASM
assert "4-KiB leaves" in ASM
assert "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves" in ASM
assert "PAGING_SPACE_MAP_REQUEST" in ASM
assert "ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK" in ASM
assert "PAGING_SPACE_INFO.mapping_count" in ASM
assert "cmp dword [r14 + PAGING_SPACE_INFO.mapping_count], 0" in ASM
assert ASM.index("PAGING_SPACE_INFO.mapping_count") < ASM.index("call direct_map_install")
assert "push rax" in ASM and "lea rdx, [rsp + 16]" in ASM
assert "ADDRESS_SPACE_BUILD_ERROR_LEDGER" in ABI
assert "ADDRESS_SPACE_BUILD_CONTEXT_size != 48" in ABI
assert "mov cr3" not in ASM.lower() and "invlpg" not in ASM.lower()
print("address-space mapping ledger integration: 10 structural checks passed")
