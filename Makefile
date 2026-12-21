.PHONY: check check-audit check-boot check-build-transaction check-memory doctor preflight bootstrap-toolchain publish-preflight publish-preflight-remote build native-build test boot-test qemu-user-write-return-test qemu-user-exit-status-test qemu-init-test qemu-ext4-test busybox-fixture busybox-test debian-fixture debian-test clean

# Keep the complete host-side gate, but expose bounded groups so failures can
# be reproduced without rerunning every source/reference suite.
check: check-audit check-boot check-build-transaction check-memory

check-audit:
	python3 tools/check_source.py
	python3 tools/check_nasm_local_labels.py
	python3 tools/check_build_manifest.py
	python3 tools/check_abi.py
	python3 tools/check_linker_layout.py
	python3 tools/check_position_independence.py
	python3 tools/check_uefi_handoff.py
	python3 -m py_compile tools/prune_redundant_branches.py tools/test_prune_redundant_branches.py tools/check_nasm_local_labels.py tools/check_source.py tools/check_build_manifest.py tools/check_abi.py tools/check_linker_layout.py tools/check_position_independence.py tools/check_uefi_handoff.py tools/check_relocations.py tools/ovmf_firmware.py tools/test_uefi_handoff.py tools/test_relocations.py tools/test_abi.py tools/test_linker_layout.py tools/test_position_independence.py tools/test_artifact_verifier.py tools/check_environment.py tools/test_build_manifest.py tools/test_environment.py tools/test_bootstrap_toolchain.py tools/test_native_preflight.py tools/test_ci_workflow.py tools/ci_scope.py tools/test_ci_scope.py tools/check_ci_outcomes.py tools/test_ci_outcomes.py tools/check_publish_readiness.py tools/test_publish_readiness.py tools/test_build_transaction.py tools/qemu_boot_test.py tools/qemu_user_write_return_test.py tools/test_qemu_user_write_return.py tools/qemu_user_exit_status_test.py tools/test_qemu_user_exit_status.py tools/qemu_init_test.py tools/test_qemu_init.py tools/native_validation_report.py tools/test_native_validation_report.py tools/test_qemu_boot.py tools/qemu_busybox_test.py tools/test_qemu_busybox.py tools/test_qemu_fault_delivery.py tools/qemu_fault_delivery_test.py tools/test_qemu_double_fault_delivery.py tools/qemu_double_fault_delivery_test.py tools/test_run_qemu.py tools/verify_artifacts.py tools/test_page_allocator.py tools/test_check_groups.py tools/test_paging_smp.py tools/test_paging_guard.py tools/test_nasm_local_labels.py tools/elf64_model.py tools/dynamic_elf_inspector.py tools/test_dynamic_elf_inspector.py tools/test_elf64.py tools/test_ext4_extents.py tools/test_ext4_directory.py tools/ext4_model.py tools/rust_harness.py tools/test_ext4_namespace.py tools/test_ext4_lookup.py tools/test_ext4_writeback.py tools/test_ext4_boot.py tools/test_pipe_create.py tools/test_io_permissions.py tools/test_futex_extended.py tools/test_lseek.py tools/test_read_syscall.py tools/test_write_syscall.py tools/test_writev_syscall.py tools/test_positional_vector_syscall.py tools/test_capabilities_syscall.py tools/test_brk_syscall.py tools/qemu_ext4_test.py
	python3 tools/test_check_groups.py
	bash -n build.sh tools/run_qemu.sh tools/bootstrap_toolchain.sh tools/install_rust_toolchain.sh tools/build_busybox_fixture.sh tools/make_busybox_ext4_fixture.sh

check-boot:
	cd kernel/rust && cargo test --locked --quiet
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
	python3 tools/test_prune_redundant_branches.py
	python3 tools/test_ci_scope.py
	python3 tools/test_ci_outcomes.py
	python3 tools/test_publish_readiness.py
	python3 tools/test_native_validation_report.py
	python3 tools/test_qemu_boot.py
	python3 tools/test_qemu_busybox.py
	python3 tools/test_qemu_debian.py
	bash -n tools/make_debian_ext4_fixture.sh
	python3 tools/test_qemu_fault_delivery.py
	python3 tools/test_qemu_double_fault_delivery.py
	python3 tools/test_qemu_user_write_return.py
	python3 tools/test_qemu_user_exit_status.py
	python3 tools/test_qemu_init.py
	python3 tools/test_run_qemu.py
	python3 tools/test_dynamic_elf_inspector.py
	python3 tools/test_elf64.py
	python3 tools/test_ext4_extents.py
	python3 tools/test_ext4_directory.py
	python3 tools/test_ext4_namespace.py
	python3 tools/test_ext4_lookup.py
	python3 tools/test_ext4_writeback.py
	python3 tools/test_ext4_boot.py
	python3 tools/test_pipe_create.py
	python3 tools/test_io_permissions.py
	python3 tools/test_futex_extended.py
	python3 tools/test_lseek.py
	python3 tools/test_read_syscall.py
	python3 tools/test_write_syscall.py
	python3 tools/test_writev_syscall.py
	python3 tools/test_positional_vector_syscall.py
	python3 tools/test_capabilities_syscall.py
	python3 tools/test_brk_syscall.py

check-build-transaction:
	python3 tools/test_build_transaction.py

check-memory:
	python3 tools/test_page_allocator.py
	python3 tools/test_bucket_delta_native.py
	python3 tools/test_paging_smp.py
	python3 tools/test_paging_guard.py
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
