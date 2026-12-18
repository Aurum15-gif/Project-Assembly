.PHONY: check formal-check check-audit check-boot check-build-transaction check-firmware check-memory doctor preflight bootstrap-toolchain publish-preflight publish-preflight-remote publish-plan build native-build test boot-test qemu-user-write-return-test qemu-user-exit-status-test qemu-init-test qemu-ext4-test busybox-fixture busybox-test debian-fixture debian-test clean

# Keep the complete host-side gate, but expose bounded groups so failures can
# be reproduced without rerunning every source/reference suite.
check: formal-check check-audit check-boot check-build-transaction check-firmware check-memory

# Machine-checked Lean specification and theorem build.
formal-check:
	lake build --wfail ProjectAssembly
	python3 tools/formal_audit_fixture.py

check-audit:
	python3 tools/check_source.py
	python3 tools/check_nasm_local_labels.py
	python3 tools/check_build_manifest.py
	python3 tools/check_abi.py
	python3 tools/check_linker_layout.py
	python3 tools/check_position_independence.py
	python3 tools/check_uefi_handoff.py
	python3 -m py_compile tools/check_nasm_local_labels.py tools/check_source.py tools/check_build_manifest.py tools/check_abi.py tools/check_linker_layout.py tools/check_position_independence.py tools/check_uefi_handoff.py tools/check_relocations.py tools/ovmf_firmware.py tools/test_uefi_handoff.py tools/test_mcfg.py tools/test_ecam_address.py tools/test_ecam_physical_width.py tools/test_ecam_uc_aperture.py tools/test_ecam_resource_ownership.py tools/test_lapic_resource_ownership.py tools/test_ecam_enumeration.py tools/test_mmio_registry.py tools/test_ecam_authorization.py tools/test_ecam_read.py tools/test_paging_alias_guard.py tools/test_post_handoff_resolver.py tools/test_paging_root_set.py tools/test_paging_root_destroy.py tools/test_paging_teardown.py tools/test_relocations.py tools/test_abi.py tools/test_linker_layout.py tools/test_position_independence.py tools/test_artifact_verifier.py tools/check_environment.py tools/test_build_manifest.py tools/test_environment.py tools/test_bootstrap_toolchain.py tools/test_native_preflight.py tools/test_ci_workflow.py tools/ci_scope.py tools/test_ci_scope.py tools/test_auto_merge.py .github/scripts/auto_merge.py tools/check_ci_outcomes.py tools/test_ci_outcomes.py tools/check_publish_readiness.py tools/test_publish_readiness.py tools/create_publish_plan.py tools/test_publish_plan.py tools/test_build_transaction.py tools/qemu_boot_test.py tools/qemu_user_write_return_test.py tools/test_qemu_user_write_return.py tools/qemu_user_exit_status_test.py tools/test_qemu_user_exit_status.py tools/qemu_init_test.py tools/test_qemu_init.py tools/native_validation_report.py tools/test_native_validation_report.py tools/test_qemu_boot.py tools/qemu_busybox_test.py tools/test_qemu_busybox.py tools/test_qemu_fault_delivery.py tools/qemu_fault_delivery_test.py tools/test_qemu_mce_delivery.py tools/qemu_mce_delivery_test.py tools/test_qemu_double_fault_delivery.py tools/qemu_double_fault_delivery_test.py tools/test_run_qemu.py tools/test_bootloader_file_read.py tools/test_kernel_startup.py tools/verify_artifacts.py tools/test_madt.py tools/test_fadt.py tools/test_acpi.py tools/test_aml_pkglen.py tools/test_aml_walker.py tools/test_aml_namespace.py tools/test_aml_system.py tools/test_memory_map.py tools/test_memory_inventory.py tools/test_memory_planner.py tools/test_page_allocator.py tools/test_page_access.py tools/test_direct_map.py tools/test_direct_map_install.py tools/test_cache_policy.py tools/test_paging.py tools/test_paging_resolver.py tools/test_paging_edit.py tools/test_paging_commit.py tools/test_paging_full_commit.py tools/test_paging_space.py tools/test_paging_unmap.py tools/test_boot_map.py tools/test_address_space_build.py tools/test_address_space_activation.py tools/test_address_space_direct_map.py tools/test_address_space_transition.py tools/test_check_groups.py tools/formal_audit_fixture.py tools/test_mmio_mapping_policy.py tools/test_paging_smp.py tools/test_apic_discovery.py tools/test_irq_dispatch.py tools/test_ap_trampoline.py tools/test_ap_trampoline_validation.py tools/test_ap_trampoline_resources.py tools/test_ap_trampoline_resource_map.py tools/test_ap_trampoline_resource_initialize.py tools/ap_resource_lifecycle.py tools/test_ap_resource_lifecycle.py tools/test_ap_resource_lifecycle_dispatch.py tools/test_paging_guard.py tools/test_bootloader_ap_trampoline.py tools/test_nasm_local_labels.py tools/elf64_model.py tools/dynamic_elf_inspector.py tools/test_dynamic_elf_inspector.py tools/test_elf64.py tools/test_ext4_extents.py tools/test_ext4_directory.py tools/ext4_model.py tools/test_ext4_namespace.py tools/test_ext4_lookup.py tools/qemu_ext4_test.py
	python3 tools/test_auto_merge.py
	python3 tools/test_ci_workflow.py
	python3 tools/test_ci_scope.py
	python3 tools/test_check_groups.py
	bash -n build.sh tools/run_qemu.sh tools/bootstrap_toolchain.sh tools/build_busybox_fixture.sh tools/make_busybox_ext4_fixture.sh

check-boot:
	python3 tools/test_uefi_handoff.py
	python3 tools/test_abi.py
	python3 tools/test_linker_layout.py
	python3 tools/test_position_independence.py
	python3 tools/test_relocations.py
	python3 tools/test_artifact_verifier.py
	python3 tools/test_build_manifest.py
	python3 tools/test_environment.py
	python3 tools/test_bootstrap_toolchain.py
	python3 tools/test_native_preflight.py
	python3 tools/test_ci_workflow.py
	python3 tools/test_ci_scope.py
	python3 tools/test_auto_merge.py
	python3 tools/test_ci_outcomes.py
	python3 tools/test_publish_readiness.py
	python3 tools/test_publish_plan.py
	python3 tools/test_native_validation_report.py
	python3 tools/test_qemu_boot.py
	python3 tools/test_qemu_busybox.py
	python3 tools/test_qemu_debian.py
	bash -n tools/make_debian_ext4_fixture.sh
	python3 tools/test_qemu_fault_delivery.py
	python3 tools/test_qemu_mce_delivery.py
	python3 tools/test_qemu_double_fault_delivery.py
	python3 tools/test_qemu_user_write_return.py
	python3 tools/test_qemu_user_exit_status.py
	python3 tools/test_qemu_init.py
	python3 tools/test_run_qemu.py
	python3 tools/test_bootloader_file_read.py
	python3 tools/test_bootloader_ap_trampoline.py
	python3 tools/test_kernel_startup.py
	python3 tools/test_dynamic_elf_inspector.py
	python3 tools/test_elf64.py
	python3 tools/test_ext4_extents.py
	python3 tools/test_ext4_directory.py
	python3 tools/test_ext4_namespace.py
	python3 tools/test_ext4_lookup.py
	python3 tools/test_irq_dispatch.py

check-build-transaction:
	python3 tools/test_build_transaction.py

check-firmware:
	python3 tools/test_ecam_enumeration.py
	python3 tools/test_madt.py
	python3 tools/test_fadt.py
	python3 tools/test_acpi.py
	python3 tools/test_mcfg.py
	python3 tools/test_ecam_address.py
	python3 tools/test_ecam_physical_width.py
	python3 tools/test_ecam_uc_aperture.py
	python3 tools/test_ecam_resource_ownership.py
	python3 tools/test_mmio_registry.py
	python3 tools/test_ecam_authorization.py
	python3 tools/test_ecam_read.py
	python3 tools/test_paging_alias_guard.py
	python3 tools/test_post_handoff_resolver.py
	python3 tools/test_aml_pkglen.py
	python3 tools/test_aml_walker.py
	python3 tools/test_aml_namespace.py
	python3 tools/test_aml_system.py
	python3 tools/test_memory_map.py
	python3 tools/test_memory_inventory.py
	python3 tools/test_memory_planner.py

check-memory:
	python3 tools/test_page_allocator.py
	python3 tools/test_page_access.py
	python3 tools/test_direct_map.py
	python3 tools/test_direct_map_install.py
	python3 tools/test_bucket_delta_native.py
	python3 tools/test_address_space_direct_map.py
	python3 tools/test_cache_policy.py
	python3 tools/test_paging.py
	python3 tools/test_paging_resolver.py
	python3 tools/test_paging_edit.py
	python3 tools/test_paging_commit.py
	python3 tools/test_paging_full_commit.py
	python3 tools/test_mmio_mapping_policy.py
	python3 tools/test_paging_root_set.py
	python3 tools/test_paging_root_destroy.py
	python3 tools/test_paging_teardown.py
	python3 tools/test_paging_smp.py
	python3 tools/test_apic_discovery.py
	python3 tools/test_lapic_resource_ownership.py
	python3 tools/test_ap_trampoline.py
	python3 tools/test_ap_trampoline_validation.py
	python3 tools/test_ap_trampoline_resources.py
	python3 tools/test_ap_trampoline_resource_map.py
	python3 tools/test_ap_trampoline_resource_initialize.py
	python3 tools/test_ap_resource_lifecycle.py
	python3 tools/test_ap_resource_lifecycle_dispatch.py
	python3 tools/test_paging_guard.py
	python3 tools/test_paging_space.py
	python3 tools/test_paging_unmap.py
	python3 tools/test_boot_map.py
	python3 tools/test_address_space_build.py
	python3 tools/test_address_space_activation.py
	python3 tools/test_address_space_transition.py
	python3 tools/test_nasm_local_labels.py

doctor:
	python3 tools/check_environment.py

bootstrap-toolchain:
	tools/bootstrap_toolchain.sh

publish-preflight:
	python3 tools/check_publish_readiness.py

# Explicit opt-in: read-only GitHub ref access check with a bounded timeout.
publish-preflight-remote:
	python3 tools/check_publish_readiness.py --check-remote

# Explicit opt-in: read exact target refs and print a non-executing atomic create-only plan.
publish-plan:
	python3 tools/create_publish_plan.py

build: check
	$(MAKE) native-build

# Use after the bounded host checks have already passed (for example, in CI).
native-build:
	./build.sh

qemu-user-write-return-test: native-build
	python3 tools/qemu_user_write_return_test.py --timeout 90

qemu-user-exit-status-test: native-build
	python3 tools/qemu_user_exit_status_test.py --timeout 90

# Boot with a probe executable stored as /init in the ext4 image, then with a
# non-executable /init. Requires nasm and e2fsprogs.
qemu-init-test: native-build
	python3 tools/qemu_init_test.py --timeout 90

# Exercise on-disk extent trees in temporary images. Requires e2fsprogs.
qemu-ext4-test: native-build
	python3 tools/qemu_ext4_test.py

# Build the pinned BusyBox binary and a separate ext4 image for Stage 6.
busybox-fixture:
	tools/build_busybox_fixture.sh

# Stage 6 done-when test: the image's /init (#!/bin/sh) runs the script under
# BusyBox sh, which must print its ordered markers (M472).
busybox-test: native-build
	$(MAKE) busybox-fixture
	python3 tools/qemu_busybox_test.py --timeout 120

test: build
	./tools/run_qemu.sh

boot-test: build
	python3 tools/qemu_boot_test.py

preflight:
	python3 tools/check_environment.py --require-build

# Stage 7 acceptance gate; the fixture is built separately with root privileges.
debian-fixture:
	bash tools/make_debian_ext4_fixture.sh

debian-test: native-build
	python3 tools/qemu_debian_test.py --timeout 180

clean:
	@if ! mkdir .build.lock 2>/dev/null; then printf 'Cannot clean while a native build or another cleanup is active.\n' >&2; exit 1; fi; \
	trap 'rmdir .build.lock' EXIT; \
	rm -rf build
