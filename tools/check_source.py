#!/usr/bin/env python3
"""Lightweight source-structure checks; this does not replace unit or boot tests."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
STARTUP = (ROOT / "kernel/rust/src/startup/kernel.rs").read_text()
STARTUP_PATH = STARTUP.split("unsafe fn start_processor()", 1)[1]
SERIAL_RUST = (ROOT / "kernel/rust/src/serial.rs").read_text()
SCHEDULER_RUST = (ROOT / "kernel/rust/src/scheduler.rs").read_text()
MEMORY_MAP = (ROOT / "kernel/rust/src/firmware/inventory.rs").read_text()
PAGING_SPACE_RUST = "\n".join(
    (ROOT / path).read_text()
    for path in (
        "kernel/rust/src/mm/space_checks.rs",
        "kernel/rust/src/mm/space_ledger.rs",
        "kernel/rust/src/mm/space_ops.rs",
        "kernel/rust/src/mm/root_set_lifecycle.rs",
        "kernel/rust/src/mm/root_set_finalize.rs",
        "kernel/rust/src/mm/guard_registry.rs",
        "kernel/rust/src/mm/aperture_registry.rs",
    )
)
LINKER = (ROOT / "kernel/linker.ld").read_text()
AML_RUST = (ROOT / "kernel/rust/src/firmware/aml.rs").read_text()
MAKEFILE = (ROOT / "Makefile").read_text()


if "RDI = boot information pointer" not in (ROOT / "README.md").read_text():
    raise AssertionError("README is missing the kernel entry convention")
if "__kernel_memory_size = __kernel_memory_end - __image_start" not in LINKER:
    raise AssertionError("Linker script does not calculate the complete kernel footprint")
for token in (".kernel_header ALIGN(4096)", ".text ALIGN(4096)", ".rodata ALIGN(4096)",
              ".data ALIGN(4096)", ".bss ALIGN(4096) (NOLOAD)",
              "__kernel_header_start", "__kernel_text_start", "__kernel_rodata_start",
              "__kernel_data_start", "__kernel_memory_end"):
    if token not in LINKER:
        raise AssertionError(f"Page-separated kernel layout is missing {token}")


# Validate that the early kernel owns its descriptor tables and has a handler
# for each architectural exception vector. This is structural validation only.
# The entry point clears memory, then Rust (kernel/rust/src/startup/kernel.rs)
# runs every step in this order.
if STARTUP.index('"rep stosb"') > STARTUP.index('"call {rust}"'):
    raise AssertionError("Kernel memory must be cleared before Rust runs")
_steps = [STARTUP_PATH.find(step) for step in (
    "arch_init_descriptors();", "arch_serial_init();", "arch_verify_user_descriptors()", "arch_init_syscall()",
    "time_calibrate_tsc();", "time_read_rtc();", "cpu_detect(", "paging_capture_context(", "paging_walk_virtual(",
    "kernel_memory_and_devices_plan(", "kernel_page_allocator_start()", "kernel_new_root_create()",
    "kernel_new_root_build();", "info.is_valid()", "check_firmware_tables(boot);", "prepare_memory(boot);",
    "kernel_firmware_tables_report(", "kernel_draw_boot_screen(", "kernel_root_start();", "kernel_storage_start();",
    "kernel_first_programs_run();", "kernel_interrupts_check(", "kernel_processors_launch(",
    "kernel_processors_online();", "kernel_scheduler_init()", '"sti", "hlt"',
)]
if -1 in _steps or _steps != sorted(_steps):
    raise AssertionError("Kernel start-up steps are missing or out of order")
# Rust UART fixtures cover the initialization sequence and per-byte timeout.
# The headless boot test uses explicit COM1 markers. Readiness is emitted only
# after the kernel reaches its idle loop; startup/fatal halt paths are failures.
if "Project Assembly: two kernel threads alternated output A-B-A-B" not in SCHEDULER_RUST:
    raise AssertionError("Rust scheduler-ready diagnostic text is missing")
if "Project Assembly: kernel reached idle loop" not in SCHEDULER_RUST:
    raise AssertionError("Rust idle diagnostic text is missing")
if "Project Assembly: kernel halted during startup" not in SERIAL_RUST:
    raise AssertionError("Rust startup halt diagnostic text is missing")
if 'pub unsafe extern "sysv64" fn kernel_halt() -> !' not in SERIAL_RUST:
    raise AssertionError("Rust kernel halt entry is missing")
halt_body = SERIAL_RUST.split("unsafe extern \"sysv64\" fn kernel_halt_body()", 1)[1]
if 'arch_serial_write(b"Project Assembly: kernel halted during startup\\r\\n\\0".as_ptr());' not in SERIAL_RUST:
    raise AssertionError("Rust halt diagnostic must retain CRLF and NUL termination")
if "naked_asm!" not in SERIAL_RUST or '"and rsp, -16"' not in SERIAL_RUST:
    raise AssertionError("Rust halt entry must align the non-returning transfer stack")
if "asm!(\"hlt\"" not in halt_body:
    raise AssertionError("Rust halt entry does not stop in a terminal HLT loop")
if "tools/qemu_boot_test.py" not in MAKEFILE or "tools/test_qemu_boot.py" not in MAKEFILE:
    raise AssertionError("Automated QEMU boot harness and its host tests are not integrated")

# The physical page allocator and all allocator-owned mapping callbacks are Rust.
allocator_rust = {
    "init": (ROOT / "kernel/rust/src/mm/allocator_init.rs").read_text(encoding="utf-8"),
    "claim": (ROOT / "kernel/rust/src/mm/allocator_claim.rs").read_text(encoding="utf-8"),
    "owners": (ROOT / "kernel/rust/src/mm/allocator_owner_validation.rs").read_text(encoding="utf-8"),
    "mapping": (ROOT / "kernel/rust/src/mm/allocator_mapping.rs").read_text(encoding="utf-8"),
    "tables": (ROOT / "kernel/rust/src/mm/allocator_tables.rs").read_text(encoding="utf-8"),
}
allocator_symbols = {
    "page_allocator_init": "init",
    "page_allocator_claim": "claim",
    "page_allocator_allocate": "claim",
    "page_allocator_release": "claim",
    "page_allocator_runtime_smoke": "claim",
    "page_allocator_validate_table_owner": "owners",
    "page_allocator_validate_table_owner_claim": "owners",
    "page_allocator_validate_mapping_owner": "owners",
    "page_allocator_validate_mapping_owner_claim": "owners",
    "page_allocator_mapping_resolve_writable_alias": "mapping",
    "page_allocator_mapping_resolve_direct_alias": "mapping",
    "page_allocator_mapping_resolve_direct_alias_one": "mapping",
    "page_allocator_mapping_refresh_access": "mapping",
    "page_allocator_inactive_root_smoke": "mapping",
    "page_allocator_inactive_mapping_smoke": "mapping",
    "page_allocator_mapping_table_allocate": "tables",
    "page_allocator_mapping_table_release": "tables",
    "page_allocator_process_root_release": "tables",
}
for symbol, module_name in allocator_symbols.items():
    if f'pub unsafe extern "sysv64" fn {symbol}(' not in allocator_rust[module_name]:
        raise AssertionError(f"Rust allocator ABI export is missing {symbol}")
if "page_allocator_inactive_mapping_data_base" not in allocator_rust["mapping"]:
    raise AssertionError("Rust allocator mapping diagnostic state word is missing")
for token in (
    "paging_global_lock_is_owned",
    "paging_smp_reclamation_allowed",
    "free_sum != info.free_pages",
    "owner_sum != info.owned_pages",
    "page_allocator_claim(info_address, base, pages, owner_id)",
    "page_allocator_release(info_address, output, 2, OWNER_GENERIC)",
):
    if token not in allocator_rust["claim"]:
        raise AssertionError(f"Rust allocator transaction invariant is missing: {token}")
for token in (
    "page_access_init(",
    "page_access_register_verified(",
    "paging_walk_virtual(",
    "cache_policy_range_is_wb(",
    "paging_space_register_verified(",
    "paging_space_unmap_page(",
):
    if token not in allocator_rust["mapping"]:
        raise AssertionError(f"Rust allocator mapping service is missing: {token}")
if "tools/test_page_allocator.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("Page allocator behavior tests are not in make check")
if "tools/test_page_allocator.py" not in (ROOT / "Makefile").read_text().split("py_compile", 1)[1]:
    raise AssertionError("Page allocator behavior tests are not bytecode-compiled")

print("Physical page allocator: bounded metadata, owner-checked claims/releases, coalescing, and mutation generations.")

print("Physical page access: owner-checked verified mapping registry, allocator-epoch invalidation, and guarded page zeroing.")

# The 4-KiB inactive-root commit is Rust (kernel/rust/src/mm/commit.rs); its
# guard order and single leaf store are covered by the Rust unit tests.
if "paging_commit_map_4k(" in STARTUP:
    raise AssertionError("Startup must not use the unguarded 4-KiB page-table commit entry")
print("Paging commit: serialized single-leaf install into exclusive inactive roots; no allocation, CR3 switch, or TLB operation.")

print("Paging: read-only 4/5-level walker, UEFI identity resolver, and 4-KiB/2-MiB map preflight planner.")

print("Serial diagnostics: optional COM1, bounded polling.")
print("CPU discovery: guarded CPUID leaves, read-only capability capture.")
print("ACPI discovery: bounded RSDP/RSDT/XSDT validation, key table pointers, and SSDT inventory.")
print("FADT discovery: checksum-validated metadata and a bounded DSDT AML byte-range descriptor; read-only.")
print("PCI discovery: read-only mechanism #1 inventory, 65,536-function cap.")
print("MADT discovery: bounded CPU / I/O APIC / interrupt-override / NMI inventory.")

# AML parsing is deliberately non-executing. It validates PkgLength fields,
# supported NameString forms, and a narrow package-opcode subset. Unknown
# top-level opcodes stop the pass rather than being skipped by guessed lengths.
# Rust ABI tests exercise package widths, headers, name forms and stop positions.
for forbidden in ("wrmsr", "out dx", "in al", "in eax", "eval_method", "aml_execute", "method_dispatch"):
    if forbidden in AML_RUST.lower():
        raise AssertionError(f"AML parser contains forbidden execution/hardware operation: {forbidden}")

print("AML foundation: bounded package parsing, namespace and whole-system inventory; no AML execution.")

# Firmware table pointers are checked against the UEFI memory map before their
# headers or payloads are consumed. ACPI tables are boot-time data in ACPI
# Reclaim or ACPI NVS memory, not arbitrary physical addresses.
# Rust ABI fixtures cover descriptor strides, containment and malformed maps.
# Physical-memory inventory preserves typed UEFI ranges and records explicit
# boot-owned overlays. It is observational only: no page allocation or mapping.
# Rust inventory fixtures exercise raw field preservation and cache eligibility.
# Rust ABI fixtures check all five overlays, including the full map allocation.
if "alloc_page" in MEMORY_MAP or "mov cr3" in MEMORY_MAP or "invlpg" in MEMORY_MAP:
    raise AssertionError("Read-only memory inventory unexpectedly allocates pages or changes mappings")

# The usable-range planner is fail-closed and produces only a page-aligned
# candidate list. It subtracts all reserved descriptors and page-rounded
# explicit overlays, rejects overlapping conventional descriptors, and does
# not allocate or map pages.
# The Rust planner has ABI tests for rejection, splitting and normalization.
USABLE_PLAN = (ROOT / "kernel/rust/src/firmware/usable.rs").read_text()
if any(token in USABLE_PLAN.lower() for token in ("mov cr3", "invlpg", "alloc_page", "free_page")):
    raise AssertionError("Read-only usable-range planning must not allocate or change mappings")

print("Physical memory: bounded typed inventory, boot reservations, and fail-closed usable-range planning.")

print("UEFI memory map: bounded ACPI Reclaim/NVS range validation before SDT access.")
print("Note: these checks do not assemble, link, emulate, or validate firmware behavior.")


# Full page-table commit is opt-in and constructs missing 4-KiB or 2-MiB leaf
# hierarchies beneath an exclusive inactive root. It allocates/zeros first, then
# publishes all links with no callback or failure path after the first store.
# The AP page planner and verifier are exercised by the Rust startup tests.
if "paging_commit_map_full(" in STARTUP:
    raise AssertionError("Startup must use the guarded Rust page mapper")
print("Paging full commit: 4-KiB PTE and 2-MiB PDE leaves; allocate/zero/verify first; transactional publication into exclusive inactive roots; rollback before publication; no CR3/TLB operation.")


# Address-space lifecycle metadata is separate from page-table mutation. It
# verifies existing translations, tracks owner/generation state, permits
# bookkeeping removal only after the walker proves PTE absence, and seals an
# inactive PCID-0 root with an explicit future flush requirement.
access_refresh = allocator_rust["mapping"].split(
    'pub unsafe extern "sysv64" fn page_allocator_mapping_refresh_access', 1
)[1].split("/// Resolve a physical page through the active root's inherited identity map", 1)[0]
for token in (
    "page_access_init(",
    "root.target_paging_info",
    "cookie.table_count",
    "cookie.table_pages_pointer",
    "page_access_register_verified(",
    "result.mapping_count != expected",
    "result.allocator_generation != allocator.generation",
):
    if token not in access_refresh:
        raise AssertionError(f"Complete page-access registry refresh is missing: {token}")
space_code = PAGING_SPACE_RUST
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, space_code, re.IGNORECASE):
        raise AssertionError(f"Address-space lifecycle bookkeeping must not modify active paging/TLB state: {forbidden}")
# Startup asks once to edit the live page tables, which must be refused
# (kernel/rust/src/mm/new_root_check.rs), without touching the
# caller's mapping ledger. The only permitted lifecycle mutation is the single
# paging_space_register_verified call inside the exact-guarded LAPIC mapping
# transaction below; unregister, unmap, sealing, and AP-resource mutations
# remain disconnected from startup.
for name in (
    "paging_space_unregister_unmapped",
    "paging_space_unmap_page",
):
    if f"{name}(" in STARTUP:
        raise AssertionError(f"Unrelated address-space lifecycle mutation must remain disconnected from startup: {name}")
# Rust maps, seals and enters every process root. The /init loader shares one
# map/stack/seal helper between static and dynamic images.
if "paging_space_seal_for_activation(" in STARTUP:
    raise AssertionError("Process roots are sealed in Rust only")

INIT_RUST = (ROOT / "kernel/rust/src/elf64/init/kernel.rs").read_text(encoding="utf-8")
_init_entry_start = INIT_RUST.index('pub extern "sysv64" fn kernel_elf64_run_init_packed')
_init_entry = INIT_RUST[_init_entry_start:]
_prepare_start = INIT_RUST.index("fn prepare_and_enter(")
_prepare_end = INIT_RUST.index("#[no_mangle]", _prepare_start)
_prepare_body = INIT_RUST[_prepare_start:_prepare_end]
for _token in (
    "kernel_elf64_prepare_linux_stack",
    "kernel_elf64_map_backing_smoke",
    "seal_root()",
    "set_process_globals(layout)",
    "kernel_enter_user_smoke",
):
    if _token not in _prepare_body:
        raise AssertionError(f"Rust /init map/stack/seal helper is missing {_token}")
if not (
    _prepare_body.index("kernel_elf64_prepare_linux_stack")
    < _prepare_body.index("kernel_elf64_map_backing_smoke")
    < _prepare_body.index("seal_root()")
    < _prepare_body.index("set_process_globals(layout)")
    < _prepare_body.index("kernel_enter_user_smoke")
):
    raise AssertionError("Rust /init must prepare its stack, map, seal and publish layout before entry")
if _init_entry.count("prepare_and_enter(") != 2:
    raise AssertionError("Static and dynamic /init images must both use the shared Rust map/stack/seal helper")
_dynamic_start = _init_entry.index("if main_plan.image_type==ET_DYN&&main_plan.interpreter_size!=0")
_dynamic_end = _init_entry.index("if main_plan.image_type!=ET_EXEC", _dynamic_start)
_dynamic_body = _init_entry[_dynamic_start:_dynamic_end]
_reloc_calls = []
_cursor = 0
while True:
    _position = _dynamic_body.find("kernel_elf64_apply_relative_relocations(", _cursor)
    if _position < 0:
        break
    _reloc_calls.append(_position)
    _cursor = _position + 1
if len(_reloc_calls) != 2 or not (
    _reloc_calls[0] < _reloc_calls[1] < _dynamic_body.index("prepare_and_enter(")
):
    raise AssertionError("Dynamic /init must relocate both images before stack construction and mapping")
for _token in ("DYN_ALIGNMENT", "kernel_elf64_combined_page_plan", "kernel_elf64_combined_backing_plan",
               "0x486", "0x487", "0x488"):
    if _token not in _dynamic_body:
        raise AssertionError(f"Dynamic /init path is missing {_token}")
_interp_page = _dynamic_body.index("kernel_elf64_build_page_plan(interp_plan_addr")
_reserves = _dynamic_body.index("kernel_elf64_append_process_reserves")
_main_page = _dynamic_body.index("kernel_elf64_build_page_plan(main_plan_addr")
_combine = _dynamic_body.index("kernel_elf64_combine_page_plans")
if not (_interp_page < _reserves < _main_page < _combine):
    raise AssertionError("Dynamic /init must plan the interpreter first, then append main process reserves, plan the main image and combine both")
_static_start = _init_entry.index("if main_plan.image_type!=ET_EXEC")
_static_body = _init_entry[_static_start:]
if not (
    _static_body.index("kernel_elf64_append_process_reserves")
    < _static_body.index("kernel_elf64_build_page_plan")
    < _static_body.index("kernel_elf64_materialize_backing")
):
    raise AssertionError("Static /init must append reserves before page planning and materialize only after planning")
AP_ENTRY = (ROOT / "kernel/rust/src/cpu/ap_entry.rs").read_text(encoding="utf-8")
AP_ENTRY_KERNEL = (ROOT / "kernel/rust/src/cpu/ap_entry/kernel.rs").read_text(encoding="utf-8")
for _token in ("arch_init_ap_descriptors", "ap_trampoline_validate_local_cache",
               "kernel_scheduler_ap_init", "AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED",
               "CACHE_STATE_READY", "CACHE_STATE_FAILED"):
    if _token not in AP_ENTRY + AP_ENTRY_KERNEL:
        raise AssertionError(f"Rust AP entry sequence is missing {_token}")
_cache_ready_store = "ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY)"
_arrived_store = "ptr::write_volatile(ptr::addr_of_mut!((*record).state),AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED)"
_cache_failed_store = "ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED)"
_cache_stage_read = "ptr::read_volatile(address_of!(ap_startup_local_cache_stage)"
if not (AP_ENTRY_KERNEL.index("arch_init_ap_descriptors(cpu_local,stack_top)")
        < AP_ENTRY_KERNEL.index("ap_trampoline_validate_local_cache(context)")
        < AP_ENTRY_KERNEL.index(_cache_ready_store)
        < AP_ENTRY_KERNEL.index("kernel_scheduler_ap_init(cpu_local)")
        < AP_ENTRY_KERNEL.index(_arrived_store)
        < AP_ENTRY_KERNEL.index('"iretq')):
    raise AssertionError("Rust AP descriptor/cache/scheduler/ARRIVED/IRETQ ordering is invalid")
if not (AP_ENTRY_KERNEL.index(_cache_stage_read)
        < AP_ENTRY_KERNEL.index(_cache_failed_store)):
    raise AssertionError("Rust AP cache failure must publish the validator diagnostic before marking the cache gate failed")
if "Project Assembly: two kernel threads alternated output A-B-A-B" not in SCHEDULER_RUST:
    raise AssertionError("Stage 2 Rust scheduler completion marker is missing")
print("BSP APIC: Stage 1 timer gate remains active as the Stage 2 preemptive scheduler clock; two kernel threads run on private stacks.")

print("AP-local preemptive scheduler: vector 33 saves and restores per-CPU thread frames; both AP worker threads must run before READY.")


# The user exit path, including its IRET frame, is Rust.
_PROCESS_RESET_RUST = (ROOT / "kernel/rust/src/syscall/process_reset.rs").read_text()
for _token in (
    "frame.cs = KERNEL_CS_SELECTOR",
    "frame.ss = KERNEL_DS_SELECTOR",
    "frame.rflags = 2",
    "core::mem::size_of::<IrqFrame>()",
):
    if _token not in _PROCESS_RESET_RUST:
        raise AssertionError(f"Rust user-exit frame preparation is missing {_token}")
