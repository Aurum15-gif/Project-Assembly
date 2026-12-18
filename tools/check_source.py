#!/usr/bin/env python3
"""Lightweight source-structure checks; this does not replace NASM or boot tests."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BOOTINFO = (ROOT / "boot/uefi/bootinfo.inc").read_text()
BOOT = (ROOT / "boot/uefi/bootloader.asm").read_text()
KERNEL = (ROOT / "kernel/entry.asm").read_text()
ELF64 = (ROOT / "kernel/elf64.asm").read_text()
ARCH = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text()
SCHEDULER = (ROOT / "kernel/scheduler.asm").read_text()
DESCRIPTOR_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text()
SERIAL = (ROOT / "kernel/arch/x86_64/serial.asm").read_text()
CPUID = (ROOT / "kernel/cpu/cpuid.asm").read_text()
CPU_INFO = (ROOT / "include/cpu_info.inc").read_text()
ACPI_INFO = (ROOT / "include/acpi_info.inc").read_text()
FADT_INFO = (ROOT / "include/fadt_info.inc").read_text()
PCI_INFO = (ROOT / "include/pci_info.inc").read_text()
MADT_INFO = (ROOT / "include/madt_info.inc").read_text()
APIC_INFO = (ROOT / "include/apic_info.inc").read_text()
APIC = (ROOT / "kernel/cpu/apic.asm").read_text()
ACPI = (ROOT / "kernel/firmware/acpi.asm").read_text()
FADT = (ROOT / "kernel/firmware/fadt.asm").read_text()
MEMORY_MAP = (ROOT / "kernel/firmware/memory_map.asm").read_text()
MEMORY_INFO = (ROOT / "include/memory_info.inc").read_text()
PAGE_ALLOCATOR_INFO = (ROOT / "include/page_allocator.inc").read_text()
PAGE_ALLOCATOR = (ROOT / "kernel/mm/page_allocator.asm").read_text()
PAGE_ACCESS_INFO = (ROOT / "include/page_access.inc").read_text()
PAGE_ACCESS = (ROOT / "kernel/mm/page_access.asm").read_text()
DIRECT_MAP_INFO = (ROOT / "include/direct_map.inc").read_text()
DIRECT_MAP = (ROOT / "kernel/mm/direct_map.asm").read_text()
DIRECT_MAP_INSTALL_INFO = (ROOT / "include/direct_map_install.inc").read_text()
DIRECT_MAP_INSTALL = (ROOT / "kernel/mm/direct_map_install.asm").read_text()
ADDRESS_SPACE_BUILD = (ROOT / "kernel/mm/address_space_build.asm").read_text()
ADDRESS_SPACE_BUILD_ABI = (ROOT / "include/address_space_build.inc").read_text()
CACHE_POLICY_INFO = (ROOT / "include/cache_policy.inc").read_text()
CACHE_POLICY = (ROOT / "kernel/mm/cache_policy.asm").read_text()
PAGING_INFO = (ROOT / "include/paging.inc").read_text()
PAGING = (ROOT / "kernel/mm/paging.asm").read_text()
PAGING_COMMIT = (ROOT / "kernel/mm/paging_commit.asm").read_text()
PAGING_FULL_COMMIT = (ROOT / "kernel/mm/paging_commit_full.asm").read_text()
PAGING_SPACE = (ROOT / "kernel/mm/paging_space.asm").read_text()
PAGING_UNMAP = (ROOT / "kernel/mm/paging_unmap.asm").read_text()
PAGING_ROOT_SET = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
PAGING_ROOT_SET_ABI = (ROOT / "include/paging_root_set.inc").read_text()
PAGING_TEARDOWN = (ROOT / "kernel/mm/paging_teardown.asm").read_text()
PAGING_TEARDOWN_ABI = (ROOT / "include/paging_teardown.inc").read_text()
BOOT_MAP_INFO = (ROOT / "include/boot_map.inc").read_text()
BOOT_MAP = (ROOT / "kernel/mm/boot_map.asm").read_text()
LINKER = (ROOT / "kernel/linker.ld").read_text()
PCI = (ROOT / "kernel/bus/pci.asm").read_text()
MADT = (ROOT / "kernel/firmware/madt.asm").read_text()
AML = (ROOT / "kernel/firmware/aml.asm").read_text()
AML_INFO = (ROOT / "include/aml_info.inc").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKEFILE = (ROOT / "Makefile").read_text()


def macro(name: str) -> int:
    match = re.search(rf"^%define\s+{re.escape(name)}\s+(0x[0-9A-Fa-f]+|[0-9]+)", BOOTINFO, re.M)
    if not match:
        raise AssertionError(f"Missing boot protocol constant: {name}")
    return int(match.group(1), 0)


# Confirm the protocol header's declared size covers every defined field.
size = macro("BOOTINFO_SIZE")
fields = re.findall(r"^%define\s+(BI_[A-Z0-9_]+)\s+([0-9]+)\s*;", BOOTINFO, re.M)
for field, offset_text in fields:
    offset = int(offset_text)
    if offset >= size:
        raise AssertionError(f"{field} offset {offset} is outside boot-info size {size}")
if size != 176:
    raise AssertionError(f"Unexpected boot-info size: {size}")
if macro("BOOTINFO_VERSION") != 2:
    raise AssertionError("Unexpected boot-info protocol version")

# Check that the loader's key transition steps are present and correctly ordered.
required_boot_tokens = [
    "EFI_BOOT_SERVICES.HandleProtocol",
    "EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.OpenVolume",
    "EFI_FILE_PROTOCOL.Read",
    "EFI_BOOT_SERVICES.LocateProtocol",
    "EFI_BOOT_SERVICES.GetMemoryMap",
    "EFI_BOOT_SERVICES.ExitBootServices",
    "jmp rax",
]
positions = []
for token in required_boot_tokens:
    position = BOOT.find(token)
    if position < 0:
        raise AssertionError(f"Bootloader is missing required operation: {token}")
    positions.append(position)
if positions != sorted(positions):
    raise AssertionError("Bootloader operations are not in the expected order")

# Check that kernel and loader share the same boot contract and entry convention.
for token in ("BOOTINFO_MAGIC", "BOOTINFO_VERSION", "BI_MEMORY_MAP", "BI_FRAMEBUFFER_BASE", "BI_CPU_VENDOR", "BI_CONVENTIONAL_MEMORY_BYTES"):
    if token not in BOOTINFO or token not in KERNEL:
        raise AssertionError(f"Boot protocol field is not shared with kernel: {token}")
if "RDI = boot information pointer" not in (ROOT / "README.md").read_text():
    raise AssertionError("README is missing the kernel entry convention")
if "cpuid" not in KERNEL.lower() or "ExitBootServices" not in BOOT:
    raise AssertionError("CPU identification or UEFI handoff code is missing")
if "KERNEL_IMAGE_MAGIC" not in BOOTINFO or "KERNEL_IMAGE_MAGIC" not in BOOT:
    raise AssertionError("Kernel image header validation is missing")
for token in (
    "EFI_ALLOCATE_MAX_ADDRESS", "AP_TRAMPOLINE_PAGE_MIN", "AP_TRAMPOLINE_PAGE_MAX",
    "read_ap_trampoline_chunk", "ap_trampoline_read_complete", "g_ap_trampoline_probe",
    "AP_TRAMPOLINE_IMAGE_HEADER.magic", "AP_TRAMPOLINE_IMAGE_HEADER.entry_offset",
    "BOOTINFO_FLAG_AP_TRAMPOLINE", "ap_trampoline_path",
):
    if token not in BOOT:
        raise AssertionError(f"UEFI low-memory AP trampoline loading is missing {token}")
if "mov rdx, [rax + 24]" not in BOOT or "mov [rdi + BI_KERNEL_SIZE], rdx" not in BOOT:
    raise AssertionError("Boot information does not retain the full kernel memory footprint including BSS")
if "section .kernel_header" not in KERNEL:
    raise AssertionError("Kernel image header is not emitted")
if "dq __kernel_memory_size" not in KERNEL:
    raise AssertionError("Kernel image header does not declare its in-memory footprint")
if "__kernel_memory_size = __kernel_memory_end - __image_start" not in LINKER:
    raise AssertionError("Linker script does not calculate the complete kernel footprint")
for token in (".kernel_header ALIGN(4096)", ".text ALIGN(4096)", ".rodata ALIGN(4096)",
              ".data ALIGN(4096)", ".bss ALIGN(4096) (NOLOAD)",
              "__kernel_header_start", "__kernel_text_start", "__kernel_rodata_start",
              "__kernel_data_start", "__kernel_memory_end"):
    if token not in LINKER:
        raise AssertionError(f"Page-separated kernel layout is missing {token}")
if "rep stosb" not in KERNEL or "__bss_start" not in KERNEL or "__bss_end" not in KERNEL:
    raise AssertionError("Kernel BSS is not explicitly initialized")
if "js .fail_gop" not in BOOT or ".no_gop:" in BOOT:
    raise AssertionError("Framebuffer-required boot path does not reject missing GOP")
for bad_address in ("[r14d +", "[r15d +"):
    if bad_address in KERNEL:
        raise AssertionError(f"Invalid extended-register address form remains: {bad_address}")
if "EFI_FILE_PROTOCOL.Close" not in BOOT:
    raise AssertionError("Filesystem handles are not closed before ExitBootServices")
if "SizeOfInfo >= sizeof mode info" not in BOOT:
    raise AssertionError("GOP mode information size is not validated")
if "mov rcx, 0x3FFFFFFFFFFFFFFF" not in KERNEL:
    raise AssertionError("Kernel framebuffer byte-size multiplication is not overflow-checked")
if "section .kernel_header progbits alloc" not in KERNEL or "section .bss nobits alloc" not in KERNEL:
    raise AssertionError("Kernel custom ELF sections do not declare allocation/NOLOAD attributes")


# Validate that the early kernel owns its descriptor tables and has a handler
# for each architectural exception vector. This is structural validation only.
if "extern arch_init_descriptors" not in KERNEL or "call arch_init_descriptors" not in KERNEL:
    raise AssertionError("Kernel does not install its private descriptor tables")
if "lgdt [rel gdtr]" not in ARCH or "lidt [rel idtr]" not in ARCH:
    raise AssertionError("GDT or IDT is not loaded")
if "mov [rel gdtr + 2], rax" not in ARCH or "mov [rel idtr + 2], rax" not in ARCH:
    raise AssertionError("Descriptor-table bases are not set to runtime addresses")
if ("dq BSP_GDT_CODE_DESCRIPTOR" not in ARCH or "dq BSP_GDT_DATA_DESCRIPTOR" not in ARCH
        or "dq BSP_GDT_USER_DATA_DESCRIPTOR" not in ARCH or "dq BSP_GDT_USER_CODE_DESCRIPTOR" not in ARCH
        or not re.search(r"%define\s+BSP_GDT_CODE_DESCRIPTOR\s+0x00AF9B000000FFFF", DESCRIPTOR_ABI)
        or not re.search(r"%define\s+BSP_GDT_DATA_DESCRIPTOR\s+0x00CF93000000FFFF", DESCRIPTOR_ABI)
        or not re.search(r"%define\s+BSP_GDT_USER_CODE_DESCRIPTOR\s+0x00AFFB000000FFFF", DESCRIPTOR_ABI)
        or not re.search(r"%define\s+BSP_GDT_USER_DATA_DESCRIPTOR\s+0x00CFF3000000FFFF", DESCRIPTOR_ABI)):
    raise AssertionError("Expected accessed ring-0/ring-3 flat GDT descriptors are missing")
if ("BSP_GDT_BYTE_SIZE != 56" not in DESCRIPTOR_ABI
        or "BSP_USER_DS_SELECTOR != 0x1B" not in DESCRIPTOR_ABI
        or "BSP_USER_CS_SELECTOR != 0x23" not in DESCRIPTOR_ABI
        or "BSP_TSS_SELECTOR != 0x28" not in DESCRIPTOR_ABI):
    raise AssertionError("Seven-slot BSP/AP GDT selector ABI is inconsistent")
if "resb BSP_IDT_BYTE_SIZE" not in ARCH or "dw BSP_IDT_BYTE_SIZE - 1" not in ARCH:
    raise AssertionError("IDT does not contain 256 16-byte entries")
idt_installations = {
    int(vector): (int(stub), int(ist))
    for vector, stub, ist in re.findall(
        r"^\s*INSTALL_ISR\s+(\d+),\s*(\d+),\s*(\d+)(?:\s*;.*)?\s*$", ARCH, re.M
    )
}
if set(idt_installations) != set(range(32)):
    missing = sorted(set(range(32)) - set(idt_installations))
    raise AssertionError(f"IDT installation is missing exception vectors: {missing}")
for vector, (stub, _ist) in idt_installations.items():
    if stub != vector:
        raise AssertionError(f"IDT vector {vector} points to exception stub {stub}")
timer_gate = re.search(
    r"lea rdi, \[rel idt_table \+ \(32 \* BSP_IDT_GATE_BYTES\)\]\s+"
    r"lea rsi, \[rel isr_timer_irq32\]\s+xor edx, edx\s+call idt_set_gate",
    ARCH,
)
if not timer_gate:
    raise AssertionError("IDT vector 32 is not bound to the timer IRQ entry stub")
if "global arch_register_timer_irq_handler" not in ARCH or "call kernel_timer_irq_dispatch" not in ARCH:
    raise AssertionError("Timer IRQ registration/dispatch path is incomplete")
if 'include "include/irq_dispatch.inc"' not in ARCH or "IRQ_FRAME_VECTOR_OFFSET" not in ARCH:
    raise AssertionError("Timer dispatch must consume the shared normalized interrupt-frame ABI")
expected_ist = {2: 2, 8: 1, 18: 3}
for vector in range(32):
    _stub, ist = idt_installations[vector]
    if ist != expected_ist.get(vector, 0):
        raise AssertionError(f"Exception vector {vector} has unexpected IST index {ist}")

stub_types = {}
for kind, number in re.findall(r"^\s*(ISR_ERROR_CODE|ISR_NO_ERROR_CODE)\s+(\d+)\s*$", ARCH, re.M):
    stub_types[int(number)] = kind
if set(stub_types) != set(range(32)):
    raise AssertionError("Exception stub definitions do not cover vectors 0 through 31")
error_code_vectors = {8, 10, 11, 12, 13, 14, 17, 21, 29, 30}
for vector in range(32):
    expected = "ISR_ERROR_CODE" if vector in error_code_vectors else "ISR_NO_ERROR_CODE"
    if stub_types[vector] != expected:
        raise AssertionError(f"Exception {vector} has an unexpected error-code stub type")
if "mov [rel last_exception_vector], rax" not in ARCH or "mov [rel last_exception_error], rax" not in ARCH:
    raise AssertionError("Fatal exception path does not preserve exception diagnostics")
if "mov [rel last_exception_cs], rax" not in ARCH or "mov rdi, [rel last_exception_cs]" not in ARCH:
    raise AssertionError("Fatal exception path does not print the saved code selector")
if "Project Assembly: exception CS (hex): " not in ARCH:
    raise AssertionError("Fatal exception path is missing the saved-CS diagnostic label")
if "iretq" not in ARCH or "and rsp, -16" not in ARCH:
    raise AssertionError("Exception common entry lacks aligned dispatch and iretq")

# TSS and IST stacks are required before relying on an emergency fault stack.
for token in ("%define TSS_SIZE                    BSP_TSS_SIZE", "ltr ax", "mov byte [rel gdt_tss_descriptor + 5], BSP_GDT_TSS_ACCESS_AVAILABLE",
              "mov [rel tss64 + TSS_IST1], rax", "mov [rel tss64 + TSS_IST2], rax",
              "mov [rel tss64 + TSS_IST3], rax", "mov word [rel tss64 + TSS_IO_MAP_BASE], TSS_SIZE"):
    if token not in ARCH:
        raise AssertionError(f"TSS initialization is missing: {token}")
if (not re.search(r"%define\s+BSP_TSS_SIZE\s+104", DESCRIPTOR_ABI)
        or not re.search(r"%define\s+BSP_GDT_TSS_ACCESS_BUSY\s+0x8B", DESCRIPTOR_ABI)):
    raise AssertionError("Shared TSS descriptor ABI constants are missing")
for stack in ("privilege_stack_top", "double_fault_stack_top", "nmi_stack_top", "machine_check_stack_top"):
    if stack not in ARCH:
        raise AssertionError(f"Missing dedicated TSS stack: {stack}")
for token in ("last_exception_cs", "last_exception_rflags", "last_exception_cr2"):
    if token not in ARCH:
        raise AssertionError(f"Exception diagnostics missing field: {token}")

# Optional polling UART diagnostics must be bounded and included in the build.
for token in ("arch_serial_init", "arch_serial_write", "UART_POLL_LIMIT", "loop .wait",
              "cmp al, 0xFF", "UART_LSR_THRE"):
    if token not in SERIAL:
        raise AssertionError(f"Serial diagnostics are missing required behavior: {token}")
if "kernel/arch/x86_64/serial.asm" not in BUILD or "kernel-serial.o" not in BUILD:
    raise AssertionError("Serial diagnostics object is not part of the kernel build")
if "kernel/scheduler.asm" not in BUILD or BUILD.count("kernel-scheduler.o") != 3:
    raise AssertionError("The scheduler must be assembled and linked into both kernel outputs")
if "call arch_serial_init" not in KERNEL or "call arch_serial_write" not in KERNEL:
    raise AssertionError("Kernel startup does not initialize and use optional serial diagnostics")
if "extern arch_serial_write" not in ARCH or "call arch_serial_write" not in ARCH:
    raise AssertionError("Fatal exception path does not emit optional serial diagnostics")
if "Project Assembly: fatal CPU exception; system halted" not in ARCH:
    raise AssertionError("Fatal exception path is missing the QEMU harness failure marker")
# The headless boot test uses explicit COM1 markers. Readiness is emitted only
# after the kernel reaches its idle loop; startup/fatal halt paths are failures.
for token in (
    "serial_kernel_idle:", "serial_kernel_halt:",
    "Project Assembly: kernel reached idle loop",
    "Project Assembly: kernel halted during startup",
):
    if token not in KERNEL:
        raise AssertionError(f"Kernel QEMU boot-test marker is missing: {token}")
if KERNEL.index("lea rdi, [rel serial_kernel_idle]") < KERNEL.index("kernel_idle:"):
    raise AssertionError("Kernel-ready marker is not located inside the idle loop")
if KERNEL.index("lea rdi, [rel serial_kernel_halt]") < KERNEL.index("kernel_halt:"):
    raise AssertionError("Kernel-halt marker is not located in the startup halt path")
if "tools/qemu_boot_test.py" not in MAKEFILE or "tools/test_qemu_boot.py" not in MAKEFILE:
    raise AssertionError("Automated QEMU boot harness and its host tests are not integrated")

# CPU discovery is integrated into startup but must remain read-only. Every
# optional CPUID leaf is guarded by its reported maximum leaf.
if "%include \"include/cpu_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the CPU information record layout")
if "extern cpu_detect" not in KERNEL or "call cpu_detect" not in KERNEL:
    raise AssertionError("Kernel startup does not call CPU capability discovery")
if "cpu_info_record:" not in KERNEL or "resb CPU_INFO_size" not in KERNEL:
    raise AssertionError("Kernel does not reserve a CPU_INFO record")
if "kernel/cpu/cpuid.asm" not in BUILD or "kernel-cpuid.o" not in BUILD:
    raise AssertionError("CPU discovery module is not included in the kernel build")
if "%if CPU_INFO_size != 64" not in CPU_INFO:
    raise AssertionError("CPU_INFO binary layout is not compile-time constrained")
for token in ("CPU_INFO.vendor", "CPU_INFO.max_basic_leaf", "CPU_INFO.max_extended_leaf",
              "CPU_INFO.leaf1_ecx", "CPU_INFO.leaf1_edx", "CPU_INFO.leaf7_ebx",
              "CPU_INFO.ext1_edx", "CPU_INFO.ext7_edx", "CPU_INFO.features"):
    if token not in CPUID:
        raise AssertionError(f"CPU discovery does not populate {token}")
for token in ("cmp  dword [r8 + CPU_INFO.max_basic_leaf], 1",
              "cmp  dword [r8 + CPU_INFO.max_basic_leaf], 7",
              "cmp  eax, 0x80000001",
              "cmp  dword [r8 + CPU_INFO.max_extended_leaf], 0x80000007",
              "cmp  dword [r8 + CPU_INFO.max_extended_leaf], 0x80000008"):
    if token not in CPUID:
        raise AssertionError(f"CPUID leaf is not guarded by a maximum-leaf check: {token}")
cpuid_code = "\n".join(line.split(";", 1)[0] for line in CPUID.splitlines())
for forbidden in (r"\bxgetbv\b", r"\bwrmsr\b", r"\bmov\s+cr[0-4]\b"):
    if re.search(forbidden, cpuid_code, re.IGNORECASE):
        raise AssertionError(f"CPU discovery performs forbidden CPU-state modification: {forbidden}")
if "push rbx" not in CPUID or "pop  rbx" not in CPUID or "rep  stosq" not in CPUID:
    raise AssertionError("CPU discovery does not preserve RBX or initialize its output record")


# ACPI discovery must validate both RSDP checksums and bounded SDT checksums,
# and it must be compiled into the kernel rather than left as a loose module.
if "%include \"include/acpi_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the ACPI_INFO record layout")
if "extern acpi_discover" not in KERNEL or "call acpi_discover" not in KERNEL:
    raise AssertionError("ACPI discovery is not integrated into kernel startup")
if "mov rdi, [r12 + BI_ACPI_RSDP]" not in KERNEL:
    raise AssertionError("Kernel does not pass the bootloader's ACPI RSDP pointer")
for token in ("acpi_checksum", "acpi_validate_sdt", "cmp ecx, 36", "cmp ecx, 0x00100000",
              "0x20445352", "0x20525450", "0x54445358", "0x54445352",
              "ACPI_FLAG_MADT_FOUND", "ACPI_FLAG_MCFG_FOUND", "ACPI_FLAG_HPET_FOUND",
              "ACPI_FLAG_FADT_FOUND", "ACPI_MAX_ROOT_ENTRIES",
              "ACPI_FLAG_SSDT_FOUND", "ACPI_FLAG_SSDT_TRUNCATED", "ACPI_MAX_SSDT",
              "ACPI_INFO.ssdt_addresses", "ACPI_INFO.ssdt_truncated"):
    if token not in ACPI and token not in ACPI_INFO:
        raise AssertionError(f"ACPI validation/discovery is missing: {token}")
if "cmp eax, ACPI_MAX_ROOT_ENTRIES" not in ACPI:
    raise AssertionError("ACPI root-table traversal is not bounded by the configured limit")
if "cmp eax, 0x54445353" not in ACPI or "jne .check_ssdt" not in ACPI:
    raise AssertionError("ACPI root traversal does not route SSDT signatures to inventory")
if "cmp ecx, ACPI_MAX_SSDT" not in ACPI or "cmp [rdx + rax * 8], r10" not in ACPI:
    raise AssertionError("SSDT inventory is not bounded and duplicate-free")
if "ACPI_FLAG_SSDT_TRUNCATED" not in ACPI or "mov dword [r13 + ACPI_INFO.ssdt_truncated], 1" not in ACPI:
    raise AssertionError("SSDT inventory does not report capacity exhaustion")
if "call uefi_acpi_range_valid" not in ACPI or "add r9, r8" not in MEMORY_MAP or "jc .invalid" not in MEMORY_MAP:
    raise AssertionError("Generic ACPI SDT validation lacks mapped-range/end-pointer checks")
for token in ("EFI_ACPI_RECLAIM_MEMORY", "EFI_ACPI_MEMORY_NVS",
              "MEMORY_MAP_DESCRIPTOR_MIN", "MEMORY_MAP_DESCRIPTOR_MAX",
              "MEMORY_MAP_MAX_BYTES", "test rdx, 7", "mov rax, [rdi + 8]",
              "mov rdx, [rdi + 24]", "test rax, 0xFFF",
              "MEMORY_MAP_PAGE_SHIFT", "add rdx, rax", "div r10"):
    if token not in MEMORY_MAP and token not in MEMORY_INFO:
        raise AssertionError(f"UEFI memory-map validator is missing: {token}")
if "kernel/firmware/memory_map.asm" not in BUILD or "kernel-memory-map.o" not in BUILD:
    raise AssertionError("UEFI memory-map validator is not included in the build")
if "uefi_acpi_range_valid" not in ACPI or "uefi_acpi_range_valid" not in FADT:
    raise AssertionError("ACPI/FADT consumers do not use the range validator")
if "mov rdx, [r12 + BI_MEMORY_MAP]" not in KERNEL or "mov rcx, [r12 + BI_MEMORY_MAP_SIZE]" not in KERNEL or "mov r8, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]" not in KERNEL:
    raise AssertionError("Kernel does not pass the UEFI memory map to ACPI discovery")
if "add rax, 20" not in ACPI or "jc .return" not in ACPI:
    raise AssertionError("Legacy RSDP checksum range lacks an end-pointer overflow check")
if "mov r8d, eax" not in ACPI or "call uefi_acpi_range_valid" not in ACPI:
    raise AssertionError("Extended RSDP validation lacks full-range containment validation")
if "%if ACPI_INFO_size != 336" not in ACPI_INFO:
    raise AssertionError("ACPI_INFO layout is not compile-time constrained")
acpi_widths = {"b": 1, "w": 2, "d": 4, "q": 8}
acpi_layout = {}
acpi_offset = 0
for field, width, count in re.findall(
    r"^\s+\.(\w+):\s+res([bwdq])\s+(1|ACPI_MAX_SSDT)$", ACPI_INFO, re.M
):
    acpi_layout[field] = acpi_offset
    acpi_offset += acpi_widths[width] * (1 if count == "1" else 32)
expected_acpi_layout = {
    "flags": 0, "rsdp_address": 8, "root_address": 16,
    "madt_address": 40, "fadt_address": 64, "ssdt_count": 72,
    "ssdt_truncated": 76, "ssdt_addresses": 80,
}
if acpi_offset != 336 or any(acpi_layout.get(k) != v for k, v in expected_acpi_layout.items()):
    raise AssertionError(f"Unexpected ACPI_INFO binary layout: size={acpi_offset}, fields={acpi_layout}")
if "kernel/firmware/acpi.asm" not in BUILD or "kernel-acpi.o" not in BUILD:
    raise AssertionError("ACPI discovery module is not included in the build")

# PCI enumeration is read-only and bounded. No BAR programming, bus mastering,
# or interrupt routing is allowed in this first inventory-only stage.
if "%include \"include/pci_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the PCI_INFO record layout")
if "extern pci_enumerate" not in KERNEL or "call pci_enumerate" not in KERNEL:
    raise AssertionError("PCI enumeration is not integrated into kernel startup")
for token in ("PCI_MAX_FUNCTIONS         65536", "PCI_DEVICE_RECORD_SIZE    16",
              "mov dx, 0x0CF8", "mov dx, 0x0CFC", "cmp ax, 0xFFFF",
              "test r15b, 0x80", "cmp r12d, 256", "cmp r13d, 32",
              "mov dword [rbx + PCI_INFO.truncated], 1"):
    if token not in PCI and token not in PCI_INFO:
        raise AssertionError(f"PCI inventory is missing bounded scan behavior: {token}")
for forbidden in ("out dx, eax ; BAR", "mov dword [r8 + 0x04]", "bus_master_enable"):
    if forbidden in PCI:
        raise AssertionError(f"PCI inventory unexpectedly modifies configuration: {forbidden}")
if "kernel/bus/pci.asm" not in BUILD or "kernel-pci.o" not in BUILD:
    raise AssertionError("PCI inventory module is not included in the build")
if "acpi_info_record:" not in KERNEL or "resb ACPI_INFO_size" not in KERNEL:
    raise AssertionError("ACPI discovery record is not reserved in kernel BSS")

# FADT extraction is a bounded, read-only parser. It must validate the full
# table checksum and DSDT SDT before marking those records valid.
if "%include \"include/fadt_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the FADT_INFO record layout")
if "extern fadt_parse" not in KERNEL or "call fadt_parse" not in KERNEL:
    raise AssertionError("FADT parsing is not integrated into kernel startup")
if KERNEL.count("mov rdx, [r12 + BI_MEMORY_MAP]") < 2:
    raise AssertionError("Kernel does not pass the memory map to both ACPI and FADT")
if "FADT_INFO_size != 88" not in FADT_INFO:
    raise AssertionError("FADT_INFO layout is not compile-time constrained")
field_sizes = {"b": 1, "w": 2, "d": 4, "q": 8}
fadt_layout = {}
fadt_offset = 0
for field, width in re.findall(r"^\s+\.(\w+):\s+res([bwdq]) 1$", FADT_INFO, re.M):
    fadt_layout[field] = fadt_offset
    fadt_offset += field_sizes[width]
expected_fadt_layout = {
    "flags": 0, "fadt_flags": 4, "revision": 8, "sci_interrupt": 14,
    "pm1a_event_block": 16, "pm_timer_block": 32,
    "dsdt_address": 40, "facs_address": 48,
    "pm_timer_gas_space_id": 56, "pm_timer_gas_address": 64,
    "dsdt_length": 72, "dsdt_aml_length": 76, "dsdt_aml_address": 80,
}
if fadt_offset != 88 or any(fadt_layout.get(k) != v for k, v in expected_fadt_layout.items()):
    raise AssertionError(f"Unexpected FADT_INFO binary layout: size={fadt_offset}, fields={fadt_layout}")
for token in ("0x50434146", "cmp r14d, 116", "cmp r14d, 0x00100000",
              "fadt_checksum", "fadt_validate_dsdt", "0x54445344",
              "mov [r13 + FADT_INFO.dsdt_length], ecx",
              "lea rax, [r15 + 36]", "sub ecx, 36",
              "FADT_FLAG_HW_REDUCED", "FADT_FLAG_DSDT_VALID",
              "FADT_FLAG_PM_TIMER_GAS", "[r12 + 112]", "[r12 + 208]",
              "[r12 + 212]", "[r12 + 140]", "[r12 + 132]",
              "FADT_INFO.dsdt_length", "FADT_INFO.dsdt_aml_length",
              "FADT_INFO.dsdt_aml_address", "mov ecx, [rsp + 40]", "call uefi_acpi_range_valid"):
    if token not in FADT:
        raise AssertionError(f"FADT parser is missing validation or metadata extraction: {token}")
for forbidden in ("out dx", "out dx,", "wrmsr", "in al,", "in eax,"):
    if forbidden in FADT.lower():
        raise AssertionError(f"FADT metadata parser unexpectedly accesses hardware: {forbidden}")
if "kernel/firmware/fadt.asm" not in BUILD or "kernel-fadt.o" not in BUILD:
    raise AssertionError("FADT parser is not included in the build")
if "fadt_info_record:" not in KERNEL or "resb FADT_INFO_size" not in KERNEL:
    raise AssertionError("FADT summary record is not reserved in kernel BSS")
if "pci_info_record:" not in KERNEL or "resb PCI_INFO_size" not in KERNEL:
    raise AssertionError("PCI inventory record is not reserved in kernel BSS")

# MADT parsing creates a bounded topology inventory without touching APIC MMIO
# or programming interrupt routing. Every variable-length entry is range-checked.
if "%include \"include/madt_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the MADT_INFO record layout")
if "extern madt_parse" not in KERNEL or "call madt_parse" not in KERNEL:
    raise AssertionError("MADT parser is not integrated into kernel startup")
if "MADT_INFO_size != 2856" not in MADT_INFO:
    raise AssertionError("MADT_INFO fixed record size changed")
for token in ("MADT_MAX_ENTRIES            4096", "MADT_MAX_PROCESSORS         64",
              "MADT_MAX_IOAPICS            16", "MADT_MAX_ISO                32",
              "MADT_MAX_NMI                64",
              "MADT_INFO_PROCESSORS_OFFSET 40",
              "MADT_INFO_IOAPICS_OFFSET    (MADT_INFO_PROCESSORS_OFFSET + MADT_MAX_PROCESSORS * 16)",
              "MADT_INFO_ISO_OFFSET        (MADT_INFO_IOAPICS_OFFSET + MADT_MAX_IOAPICS * 16)",
              "MADT_INFO_NMI_OFFSET        (MADT_INFO_ISO_OFFSET + MADT_MAX_ISO * 16)"):

    if token not in MADT_INFO:
        raise AssertionError(f"MADT inventory layout or bounds are missing: {token}")
for token in ("0x43495041", "cmp eax, 44", "cmp eax, 0x00100000",
              "add r13, r15", "add r10, rax", "jc .invalid",
              "MADT_INFO.local_apic_address", "MADT_INFO.processor_count",
              "MADT_INFO.ioapic_count", "MADT_INFO.iso_count", "MADT_INFO.nmi_count",
              "MADT_FLAG_LAPIC_OVERRIDE", "MADT_FLAG_TRUNCATED",
              "MADT_MAX_ENTRIES", "MADT_MAX_PROCESSORS", "MADT_MAX_IOAPICS", "MADT_MAX_ISO", "MADT_MAX_NMI"):

    if token not in MADT:
        raise AssertionError(f"MADT parser is missing bounds or topology field: {token}")
for entry_type in (".local_apic:", ".io_apic:", ".interrupt_override:",
                   ".local_apic_override:", ".local_x2apic:", ".nmi_source:",
                   ".local_apic_nmi:", ".local_x2apic_nmi:"):

    if entry_type not in MADT:
        raise AssertionError(f"MADT parser does not handle {entry_type}")
for entry_length in ("cmp byte [rbx + 1], 8", "cmp byte [rbx + 1], 12",
                     "cmp byte [rbx + 1], 10", "cmp byte [rbx + 1], 6",
                     "cmp byte [rbx + 1], 16"):
    if entry_length not in MADT:
        raise AssertionError(f"MADT parser is missing a record-length check: {entry_length}")
for token in ("MADT_INFO_NMI_OFFSET", "mov dword [r8 + 0], 3",
              "mov dword [r8 + 0], 4", "mov dword [r8 + 0], 10",
              "mov dword [r8 + 8], 0xFFFFFFFF",
              "mov edx, 0xFFFFFFFF           ; normalize broadcast target sentinel",
              "MADT_MAX_NMI"):
    if token not in MADT:
        raise AssertionError(f"MADT NMI normalization or capacity handling is missing: {token}")
for forbidden in ("out dx", "wrmsr", "mov [rax],", "mov [r8 + 0x10]"):
    if forbidden in MADT:
        raise AssertionError(f"MADT discovery unexpectedly configures hardware: {forbidden}")
if "kernel/firmware/madt.asm" not in BUILD or "kernel-madt.o" not in BUILD:
    raise AssertionError("MADT parser is not included in the kernel build")
if "madt_info_record:" not in KERNEL or "resb MADT_INFO_size" not in KERNEL:
    raise AssertionError("MADT summary record is not reserved in kernel BSS")


# The bounded page allocator initializes only kernel-owned metadata from the
# validated usable-range plan. Its claim path removes pages from free extents
# and appends an owner extent, without touching physical page contents.
for token in (
    "GLOBAL page_allocator_init", "GLOBAL page_allocator_claim", "GLOBAL page_allocator_release",
    "PAGE_ALLOCATOR_FLAG_VALID", "PAGE_ALLOCATOR_INFO.free_ranges_pointer",
    "PAGE_ALLOCATOR_INFO.owners_pointer", "PAGE_ALLOCATOR_INFO.total_pages",
    "PAGE_ALLOCATOR_INFO.free_pages", "PAGE_ALLOCATOR_INFO.owned_pages",
    "PAGE_FREE_RANGE.base", "PAGE_FREE_RANGE.page_count",
    "PAGE_OWNER_RANGE.base", "PAGE_OWNER_RANGE.page_count",
    "PAGE_OWNER_RANGE.owner_id", "PAGE_OWNER_FLAG_VALID",
    ".claim_trim_left", ".claim_check_right_edge", ".claim_split",
    ".claim_append_owner", "PAGE_ALLOCATOR_ERROR_NOT_FREE",
    "PAGE_ALLOCATOR_ERROR_CAPACITY", "PAGE_ALLOCATOR_ERROR_LEDGER",
    ".release_validate_owners", ".release_fail_owner_mismatch",
    ".release_free_merge_both", ".release_free_merge_next",
    ".release_owner_split", "PAGE_ALLOCATOR_ERROR_NOT_OWNED",
    "PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH", "rep movsq",
):
    if token not in PAGE_ALLOCATOR:
        raise AssertionError(f"Physical page allocator is missing: {token}")
for token in (
    "%if PAGE_FREE_RANGE_size != 16", "%if PAGE_OWNER_RANGE_size != 24",
    "%if PAGE_ALLOCATOR_INFO_size != 72",
    "%define PAGE_ALLOCATOR_MAX_FREE_RANGES 1024",
    "%define PAGE_ALLOCATOR_MAX_OWNERS      256",
    "PAGE_ALLOCATOR_ERROR_INPUT", "PAGE_ALLOCATOR_ERROR_OVERFLOW",
):
    if token not in PAGE_ALLOCATOR_INFO:
        raise AssertionError(f"Page allocator ABI/limit is missing: {token}")
if "kernel/mm/page_allocator.asm" not in BUILD or "kernel-page-allocator.o" not in BUILD:
    raise AssertionError("Physical page allocator module is not part of the kernel build")
if "extern page_allocator_init" not in KERNEL or "call page_allocator_init" not in KERNEL:
    raise AssertionError("Kernel startup does not initialize page allocator metadata")
if KERNEL.index("call memory_map_plan_usable") > KERNEL.index("call page_allocator_init"):
    raise AssertionError("Page allocator metadata must initialize after the usable-range plan")
for token in (
    "%include \"include/page_allocator.inc\"",
    "page_allocator_info_record:", "resb PAGE_ALLOCATOR_INFO_size",
    "page_allocator_free_ranges:",
    "PAGE_ALLOCATOR_MAX_FREE_RANGES * PAGE_FREE_RANGE_size",
    "page_allocator_owners:",
    "PAGE_ALLOCATOR_MAX_OWNERS * PAGE_OWNER_RANGE_size",
    "serial_page_allocator_ready", "serial_page_allocator_unavailable",
):
    if token not in KERNEL:
        raise AssertionError(f"Page allocator startup/BSS integration is missing: {token}")
if "kernel/mm/page_allocator.asm" not in BUILD:
    raise AssertionError("Page allocator source is not assembled")
allocator_code = "\n".join(line.split(";", 1)[0] for line in PAGE_ALLOCATOR.splitlines())
if "GLOBAL page_allocator_allocate" not in PAGE_ALLOCATOR:
    raise AssertionError("Aligned contiguous page-allocation API is missing")
claim_body = allocator_code.split("page_allocator_claim:", 1)[1].split("page_allocator_allocate:", 1)[0]
allocate_body = allocator_code.split("page_allocator_allocate:", 1)[1].split("page_allocator_release:", 1)[0]
release_body = allocator_code.split("page_allocator_release:", 1)[1].split("GLOBAL page_allocator_runtime_smoke", 1)[0]
for name, body in (("claim", claim_body), ("allocate", allocate_body), ("release", release_body)):
    if re.search(r"\[[^]]*\br12\b", body):
        raise AssertionError(f"Page {name}s must treat requested physical metadata as a number, not dereference it")
for token in (
    "paging_global_lock_is_owned",
    "paging_smp_reclamation_allowed",
    "call page_allocator_claim",
    "PAGE_ALLOCATOR_INFO.free_ranges_pointer",
    "PAGE_ALLOCATOR_INFO.free_pages",
    "PAGE_ALLOCATOR_INFO.owned_pages",
    "PAGE_ALLOCATOR_PAGE_SHIFT",
    "PAGE_ALLOCATOR_ERROR_NOT_FREE",
):
    if token not in allocate_body:
        raise AssertionError(f"Aligned page allocation contract is missing {token}")
if not (allocate_body.index("call paging_global_lock_is_owned")
        < allocate_body.index("call paging_smp_reclamation_allowed")
        < allocate_body.index(".alloc_scan_free:")
        < allocate_body.index("call page_allocator_claim")
        < allocate_body.index("mov [r15], rax")):
    raise AssertionError("Allocation must hold the lock, scan, claim, and only then publish the physical base")
if "rep stos" in allocate_body or "rep mov" in allocate_body:
    raise AssertionError("Physical page allocation must not touch the allocated page contents")
if not re.search(r"std\s+rep movsq\s+cld", claim_body):
    raise AssertionError("Interior free-range shifts must copy backward and restore the direction flag")
if not re.search(r"std\s+rep movsq\s+cld", release_body):
    raise AssertionError("Release split shifts must copy backward and restore the direction flag")
for token in ("PAGE_ALLOCATOR_ERROR_NOT_OWNED", "PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH"):
    if token not in PAGE_ALLOCATOR_INFO:
        raise AssertionError(f"Release ownership failure code is missing: {token}")
for forbidden in (r"\bmov\s+cr[0-4]", r"\binvlpg\b", r"\bwrmsr\b"):
    if re.search(forbidden, allocator_code, re.IGNORECASE):
        raise AssertionError(f"Metadata allocator modifies machine state: {forbidden}")
if "tools/test_page_allocator.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("Page allocator reference tests are not in make check")
if "tools/test_page_allocator.py" not in (ROOT / "Makefile").read_text().split("py_compile", 1)[1]:
    raise AssertionError("Page allocator reference tests are not bytecode-compiled")

page_structs = {
    "PAGE_FREE_RANGE": (16, {"base": 0, "page_count": 8}),
    "PAGE_OWNER_RANGE": (24, {"base": 0, "page_count": 8, "owner_id": 16, "flags": 20}),
    "PAGE_ALLOCATOR_INFO": (72, {
        "flags": 0, "last_error": 4, "free_range_count": 8,
        "free_range_capacity": 12, "owner_count": 16, "owner_capacity": 20,
        "total_pages": 24, "free_pages": 32, "owned_pages": 40,
        "free_ranges_pointer": 48, "owners_pointer": 56, "generation": 64,
    }),
}
for struct_name, (expected_size, expected_fields) in page_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", PAGE_ALLOCATOR_INFO, re.S)
    if not match:
        raise AssertionError(f"{struct_name} structure is missing")
    field_matches = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M)
    offset = 0
    actual = {}
    for field, width, count in field_matches:
        actual[field] = offset
        offset += {"d": 4, "q": 8}[width] * int(count)
    if actual != expected_fields or offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")

print("Physical page allocator: bounded metadata, owner-checked claims/releases, coalescing, and mutation generations.")

# Verified page-access windows are populated only by a future paging backend
# after checking active PTEs. Allocator generations make old windows unusable
# after any claim/release mutation; page zeroing uses only a contained window.
for token in (
    "GLOBAL page_access_init", "GLOBAL page_access_register_verified",
    "GLOBAL page_access_zero_owned", "page_access_owner_contains",
    "PAGE_ACCESS_RANGE_REQUIRED", "PAGE_ACCESS_INFO.allocator_generation",
    "PAGE_ALLOCATOR_INFO.generation", "rep stosq", ".zero_fail_not_mapped",
    ".reg_validate_loop", "page_access_is_canonical",
):
    if token not in PAGE_ACCESS:
        raise AssertionError(f"Verified page-access layer is missing: {token}")
for token in (
    "%if PAGE_ACCESS_RANGE_size != 32", "%if PAGE_ACCESS_INFO_size != 40",
    "%define PAGE_ACCESS_MAX_MAPPINGS       256",
    "PAGE_ACCESS_RANGE_PRESENT", "PAGE_ACCESS_RANGE_WRITABLE",
    "PAGE_ACCESS_RANGE_NORMAL_RAM", "PAGE_ACCESS_RANGE_WRITE_BACK",
    "PAGE_ACCESS_ERROR_OWNER_MISMATCH", "PAGE_ACCESS_ERROR_NOT_MAPPED",
):
    if token not in PAGE_ACCESS_INFO:
        raise AssertionError(f"Page-access ABI/flags are missing: {token}")
if "kernel/mm/page_access.asm" not in BUILD or "kernel-page-access.o" not in BUILD:
    raise AssertionError("Verified page-access module is not in the kernel build")
if "extern page_access_init" not in KERNEL or "call page_access_init" not in KERNEL:
    raise AssertionError("Kernel startup does not initialize the page-access registry")
if KERNEL.index("call page_allocator_init") > KERNEL.index("call page_access_init"):
    raise AssertionError("Access registry must initialize after the physical allocator")
for token in (
    "%include \"include/page_access.inc\"",
    "page_access_info_record:", "resb PAGE_ACCESS_INFO_size",
    "page_access_ranges:", "PAGE_ACCESS_MAX_MAPPINGS * PAGE_ACCESS_RANGE_size",
    "serial_page_access_ready", "serial_page_access_unavailable",
):
    if token not in KERNEL:
        raise AssertionError(f"Page-access startup/BSS integration is missing: {token}")
access_code = "\n".join(line.split(";", 1)[0] for line in PAGE_ACCESS.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]", r"\binvlpg\b", r"\bwrmsr\b"):
    if re.search(forbidden, access_code, re.IGNORECASE):
        raise AssertionError(f"Page-access registry unexpectedly changes paging state: {forbidden}")
access_structs = {
    "PAGE_ACCESS_RANGE": (32, {"virtual_base": 0, "physical_base": 8, "page_count": 16, "owner_id": 24, "flags": 28}),
    "PAGE_ACCESS_INFO": (40, {"flags": 0, "last_error": 4, "mapping_count": 8, "mapping_capacity": 12, "mappings_pointer": 16, "allocator_generation": 24, "virtual_address_bits": 32, "reserved": 36}),
}
for struct_name, (expected_size, expected_fields) in access_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", PAGE_ACCESS_INFO, re.S)
    if not match:
        raise AssertionError(f"{struct_name} structure is missing")
    field_matches = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M)
    offset = 0
    actual = {}
    for field, width, count in field_matches:
        actual[field] = offset
        offset += {"d": 4, "q": 8}[width] * int(count)
    if actual != expected_fields or offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")
if "tools/test_page_access.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("Page-access reference tests are not in make check")
if "tools/test_page_access.py" not in (ROOT / "Makefile").read_text().split("py_compile", 1)[1]:
    raise AssertionError("Page-access reference tests are not bytecode-compiled")

print("Physical page access: owner-checked verified mapping registry, allocator-epoch invalidation, and guarded page zeroing.")

# Read-only paging context capture, page-table walking, and the UEFI identity
# resolver. The callback is limited to complete WB-capable descriptor pages and
# remains read-only; UEFI identity mapping is valid until SetVirtualAddressMap.
for token in (
    "GLOBAL paging_capture_context", "GLOBAL paging_walk_virtual",
    "GLOBAL paging_resolve_uefi_identity", "mov rax, cr0", "mov rax, cr3",
    "mov rax, cr4", "rdmsr", "PAGING_FLAG_LA57", "PAGING_FLAG_NXE",
    "PAGING_FLAG_PAGE_1G", "PAGING_INFO.root_physical", "PAGING_INFO.level_count", "call r14",
    "PAGING_ERROR_NOT_PRESENT", "PAGING_ERROR_RESERVED", ".walk_huge_leaf",
    ".walk_finish_leaf", ".walk_noncanonical", ".resolve_descriptor_loop",
    "GLOBAL paging_plan_map", "GLOBAL paging_plan_map_4k",
    "PAGING_EDIT_CONTEXT.target_validator", "PAGING_EDIT_CONTEXT.table_resolver",
    "PAGING_MAP_FLAG_WRITE", "PAGING_MAP_FLAG_USER", "PAGING_MAP_FLAG_NX",
    "PAGING_MAP_FLAG_LARGE_2M", "mov dword [rsp + 88], 2",
    "sub rsp, 104", "or rax, 0x80", ".plan_precompute_indices",
    ".plan_check_parent_permissions", "PAGING_PLAN_FLAG_MISSING",
    "PAGING_ERROR_MAP_CONFLICT", "PAGING_ERROR_MAP_PERMISSION",
    "PAGING_INFO.cr3_raw", "PAGING_INFO.reserved", "PAGING_EDIT_PLAN.cr3_raw",
    "EFI_MEMORY_WB", "EFI_MEMORY_RP", "EFI_MEMORY_NV", "EFI_MEMORY_SP",
    "EFI_MEMORY_CPU_CRYPTO", "EFI_MEMORY_HOT_PLUGGABLE",
    "EFI_MEMORY_ISA_VALID", "EFI_ACPI_RECLAIM_MEMORY",
    "EFI_ACPI_MEMORY_NVS", "BI_MEMORY_MAP", "BI_MEMORY_DESCRIPTOR_SIZE",
    ".resolve_identity",
):
    if token not in (PAGING + MEMORY_INFO):
        raise AssertionError(f"Paging/resolver source is missing: {token}")
if "PAGING_FLAG_UEFI_IDENTITY_VALIDATED" not in PAGING_INFO:
    raise AssertionError("Paging ABI is missing its UEFI resolver validation flag")
paging_code = "\n".join(line.split(";", 1)[0] for line in PAGING.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b"):
    if re.search(forbidden, paging_code, re.IGNORECASE):
        raise AssertionError(f"Read-only paging module unexpectedly changes machine state: {forbidden}")
if "[rsp + 68]" in PAGING:
    raise AssertionError("Paging leaf-level local overlaps the 64-bit entry scratch slot")
if "kernel/mm/paging.asm" not in BUILD or "kernel-paging.o" not in BUILD:
    raise AssertionError("Paging inspection/resolver module is not in the kernel build")
if 'extern paging_capture_context' not in KERNEL or 'call paging_capture_context' not in KERNEL:
    raise AssertionError("Kernel does not capture its active paging context")
if 'extern paging_walk_virtual' not in KERNEL or 'call paging_walk_virtual' not in KERNEL:
    raise AssertionError("Kernel does not exercise the trusted paging resolver")
if 'extern paging_resolve_uefi_identity' not in KERNEL or 'paging_resolve_uefi_identity]' not in KERNEL:
    raise AssertionError("Kernel does not supply the UEFI identity resolver callback")
if "call paging_plan_map_4k" not in KERNEL:
    raise AssertionError("The BSP xAPIC LAPIC mapping preflight must run during startup")
if KERNEL.index("call cpu_detect") > KERNEL.index("call paging_capture_context"):
    raise AssertionError("Paging context capture must follow CPU capability discovery")
if KERNEL.index("cmp dword [r12 + BI_SIZE], BOOTINFO_SIZE") > KERNEL.index("call paging_walk_virtual"):
    raise AssertionError("Paging resolver must only run after boot-info validation")
if KERNEL.index("call paging_walk_virtual") > KERNEL.index("call memory_map_inventory"):
    raise AssertionError("Bootstrap paging verification must precede memory inventory consumers")
if "SetVirtualAddressMap" in BOOT:
    raise AssertionError("Bootloader must not call SetVirtualAddressMap while using UEFI identity mappings")
for token in (
    '%include "include/paging.inc"', "paging_info_record:",
    "resb PAGING_INFO_size", "paging_uefi_resolver_context:",
    "resb PAGING_UEFI_RESOLVER_CONTEXT_size", "paging_bootstrap_result_record:",
    "serial_paging_context_ready", "serial_paging_context_unavailable",
    "serial_paging_resolver_ready", "serial_paging_resolver_unavailable",
    "PAGING_RESULT_PRESENT", "PAGING_RESULT_USER",
    "PAGING_FLAG_UEFI_IDENTITY_VALIDATED",
):
    if token not in KERNEL:
        raise AssertionError(f"Paging context/resolver startup integration is missing: {token}")
for token in ("%define EFI_MEMORY_WB", "%define EFI_MEMORY_RP",
              "%define EFI_MEMORY_NV", "%define EFI_MEMORY_SP",
              "%define EFI_MEMORY_CPU_CRYPTO", "%define EFI_MEMORY_HOT_PLUGGABLE",
              "%define EFI_MEMORY_ISA_VALID"):
    if token not in MEMORY_INFO:
        raise AssertionError(f"UEFI identity resolver is missing attribute definition: {token}")
makefile = (ROOT / "Makefile").read_text()
for test_path in ("tools/test_paging.py", "tools/test_paging_resolver.py", "tools/test_paging_edit.py"):
    if test_path not in makefile or test_path not in makefile.split("py_compile", 1)[1]:
        raise AssertionError(f"Paging reference test is missing from make check/py_compile: {test_path}")

paging_structs = {
    "PAGING_INFO": (64, {"flags": 0, "last_error": 4, "cr0": 8, "cr3_raw": 16,
                         "root_physical": 24, "cr4": 32, "efer": 40,
                         "physical_address_bits": 48, "virtual_address_bits": 52,
                         "level_count": 56, "reserved": 60}),
    "PAGING_RESULT": (32, {"physical_address": 0, "page_size": 8,
                           "leaf_entry": 16, "effective_flags": 24}),
    "PAGING_UEFI_RESOLVER_CONTEXT": (16, {"boot_info": 0, "paging_info": 8}),
    "PAGING_EDIT_CONTEXT": (56, {"paging_info": 0, "table_resolver": 8,
                                  "resolver_cookie": 16, "target_validator": 24,
                                  "target_cookie": 32, "target_owner_id": 40,
                                  "flags": 44, "reserved": 48}),
    "PAGING_EDIT_PLAN": (112, {"virtual_address": 0, "physical_address": 8,
                               "leaf_entry": 16, "parent_table_physical": 24,
                               "indices": 32, "level_count": 72,
                               "missing_level": 76, "map_flags": 80,
                               "owner_id": 84, "plan_flags": 88,
                               "reserved": 92, "root_physical": 96,
                               "cr3_raw": 104}),
    "PAGING_TABLE_ALLOC_CONTEXT": (40, {"allocate_page": 0, "allocate_cookie": 8,
                                         "release_page": 16, "release_cookie": 24,
                                         "flags": 32, "reserved": 36}),
}
for struct_name, (expected_size, expected_fields) in paging_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", PAGING_INFO, re.S)
    if not match:
        raise AssertionError(f"{struct_name} structure is missing")
    field_matches = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M)
    offset = 0
    actual = {}
    for field, width, count in field_matches:
        actual[field] = offset
        offset += {"d": 4, "q": 8}[width] * int(count)
    if actual != expected_fields or offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")

# Controlled paging commit support is intentionally restricted to a private,
# inactive root with an existing empty PT slot. It performs one leaf store only.
for token in (
    "GLOBAL paging_commit_map_4k", "PAGING_COMMIT_CONTEXT_VALID",
    "PAGING_COMMIT_CONTEXT.table_owner_validator",
    "PAGING_COMMIT_CONTEXT.writable_alias_resolver",
    "PAGING_COMMIT_CONTEXT.serialization_lock",
    "PAGING_PLAN_FLAG_COMMITTED", "PAGING_ERROR_COMMIT_ACTIVE_ROOT",
    "PAGING_ERROR_COMMIT_IF_ENABLED", "PAGING_ERROR_COMMIT_LOCKED",
    "PAGING_ERROR_COMMIT_STALE", "PAGING_ERROR_COMMIT_OWNER",
    "PAGING_ERROR_COMMIT_ALIAS", "PAGING_ERROR_COMMIT_UNSUPPORTED",
    "PAGING_PLAN_FLAG_MISSING", "call paging_plan_map_4k",
    "repe cmpsq", "mov rax, cr3", "mov rax, cr0", "mov rax, cr4", "rdmsr", "pushfq", "call paging_global_lock_try_acquire",
    "call paging_walk_virtual", "PAGING_RESULT_WRITABLE",
    "PAGING_RESULT_USER", "cmp qword [rdx], 0", "mov [rdx], rax", "mfence",
):
    if token not in PAGING_COMMIT:
        raise AssertionError(f"Paging commit backend is missing a required guard/action: {token}")
commit_code = "\n".join(line.split(";", 1)[0] for line in PAGING_COMMIT.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b"):
    if re.search(forbidden, commit_code, re.IGNORECASE):
        raise AssertionError(f"Inactive-root page commit unexpectedly changes machine/TLB state: {forbidden}")
if len(re.findall(r"\bmov\s+\[rdx\],\s*rax\b", commit_code, re.IGNORECASE)) != 1:
    raise AssertionError("Inactive-root commit must have exactly one page-table qword store")
if PAGING_COMMIT.index("call paging_global_lock_try_acquire") > PAGING_COMMIT.index("call paging_plan_map_4k"):
    raise AssertionError("Mapping plan must be revalidated while the owner-aware page-table lock is held")
if PAGING_COMMIT.index("cmp qword [rdx], 0") > PAGING_COMMIT.index("mov [rdx], rax"):
    raise AssertionError("The selected PTE must be rechecked empty before the commit store")
if "kernel/mm/paging_commit.asm" not in BUILD or "kernel-paging-commit.o" not in BUILD:
    raise AssertionError("Paging commit module is not included in the kernel build")
if "kernel-paging-commit.o" not in (ROOT / "build.sh").read_text():
    raise AssertionError("Paging commit object is not linked into the kernel")
if "call paging_commit_map_4k_guarded" not in KERNEL:
    raise AssertionError("The BSP xAPIC LAPIC mapping must use the exact-guarded commit path")
if re.search(r"call\s+paging_commit_map_4k(?:\s|$)", KERNEL):
    raise AssertionError("Startup must not use the unguarded 4-KiB page-table commit entry")
if "tools/test_paging_commit.py" not in makefile or "tools/test_paging_commit.py" not in makefile.split("py_compile", 1)[1]:
    raise AssertionError("Paging commit reference tests are missing from make check/py_compile")
commit_struct = re.search(r"struc PAGING_COMMIT_CONTEXT\n(.*?)endstruc", PAGING_INFO, re.S)
if not commit_struct:
    raise AssertionError("PAGING_COMMIT_CONTEXT ABI is missing")
commit_fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+(\d+)(?:\s*;.*)?$", commit_struct.group(1), re.M)
commit_offsets = {}
commit_size = 0
for field, width, count in commit_fields:
    commit_offsets[field] = commit_size
    commit_size += {"d": 4, "q": 8}[width] * int(count)
expected_commit_fields = {"edit_context": 0, "active_paging_info": 8,
                          "table_owner_validator": 16, "table_owner_cookie": 24,
                          "writable_alias_resolver": 32, "writable_cookie": 40,
                          "serialization_lock": 48, "flags": 56,
                          "table_owner_id": 60, "reserved": 64,
                          "mmio_registry": 72, "mmio_handle": 80,
                          "cache_policy": 88, "reserved2": 96}
if commit_size != 104 or commit_offsets != expected_commit_fields:
    raise AssertionError(f"Unexpected PAGING_COMMIT_CONTEXT layout: size={commit_size}, fields={commit_offsets}")
print("Paging commit: serialized single-leaf install into exclusive inactive roots; no allocation, CR3 switch, or TLB operation.")

print("Paging: read-only 4/5-level walker, UEFI identity resolver, and 4-KiB/2-MiB map preflight planner.")

print(f"Boot information protocol: version {macro('BOOTINFO_VERSION')}, {size} bytes")
print("Serial diagnostics: optional COM1, bounded polling.")
print("CPU discovery: guarded CPUID leaves, read-only capability capture.")
print("ACPI discovery: bounded RSDP/RSDT/XSDT validation, key table pointers, and SSDT inventory.")
print("FADT discovery: checksum-validated metadata and a bounded DSDT AML byte-range descriptor; read-only.")
print("PCI discovery: read-only mechanism #1 inventory, 65,536-function cap.")
print("MADT discovery: bounded CPU / I/O APIC / interrupt-override / NMI inventory.")

# AML parsing is deliberately non-executing. It validates PkgLength fields,
# supported NameString forms, and a narrow package-opcode subset. Unknown
# top-level opcodes stop the pass rather than being skipped by guessed lengths.
for token in ("GLOBAL aml_decode_pkg_length", "GLOBAL aml_parse_namestring",
              "GLOBAL aml_walk_package_terms", "cmp rdi, rsi", "shr edx, 6",
              "cmp r10, rdx", "test ecx, 0x30", "and eax, 0x3F",
              "and eax, 0x0F", "shl r10, cl", "cmp eax, edx",
              "add r8, rdx", "add r9, rax", "cmp r9, rsi",
              "cmp al, 0x10", "cmp al, 0x14", "cmp al, 0x5B",
              "cmp al, 0x82", "cmp al, 0x83", "cmp al, 0x84",
              "cmp al, 0x85", "aml_parse_namestring", ".unsupported:",
              "AML_WALK_MAX_TERMS", "AML_WALK_STATUS_MALFORMED"):
    if token not in AML:
        raise AssertionError(f"AML parser is missing a required bound/structure check: {token}")
if "%define AML_WALK_MAX_TERMS             256" not in AML_INFO or "AML_WALK_INFO_size != 32" not in AML_INFO:
    raise AssertionError("AML walker ABI or term-count bound changed without review")
for forbidden in ("wrmsr", "out dx", "in al", "in eax", "eval_method", "aml_execute", "method_dispatch"):
    if forbidden in AML.lower():
        raise AssertionError(f"AML parser contains forbidden execution/hardware operation: {forbidden}")
if "kernel/firmware/aml.asm" not in BUILD or "kernel-aml.o" not in BUILD:
    raise AssertionError("AML parser is not assembled into the kernel")
if '"$BUILD/obj/kernel-aml.o"' not in BUILD:
    raise AssertionError("AML parser object is not linked into the kernel")
if "tools/test_aml_walker.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("AML walker reference tests are not part of make check")

# The namespace inventory descends only into explicitly recognized namespace
# containers, skips method bodies, and supports a narrow scalar Name initializer.
for token in ("GLOBAL aml_walk_namespace_terms", "aml_walk_list_internal",
              "aml_skip_scalar_data_object", "AML_NAMESPACE_MAX_DEPTH",
              "AML_NAMESPACE_INFO.term_count", "AML_NAMESPACE_INFO.alias_count",
              "AML_NAMESPACE_INFO.name_count", "AML_NAMESPACE_INFO.external_count",
              "cmp al, 0x06", "cmp al, 0x08", "cmp al, 0x15",
              "call aml_walk_list_internal", "call aml_skip_scalar_data_object",
              ".package_skip:", ".list_unsupported:"):
    if token not in AML:
        raise AssertionError(f"AML namespace inventory is missing required logic: {token}")
if "AML_NAMESPACE_INFO_size != 64" not in AML_INFO or "%define AML_NAMESPACE_MAX_DEPTH       16" not in AML_INFO:
    raise AssertionError("AML namespace inventory ABI or recursion limit changed without review")
namespace_match = re.search(r"struc AML_NAMESPACE_INFO\n(.*?)endstruc", AML_INFO, re.S)
if not namespace_match:
    raise AssertionError("AML_NAMESPACE_INFO structure is missing")
namespace_fields = re.findall(r"^\s+\.(\w+):\s+resd 1$", namespace_match.group(1), re.M)
namespace_layout = {name: index * 4 for index, name in enumerate(namespace_fields)}
expected_namespace = {
    "status": 0, "term_count": 4, "scope_count": 8, "method_count": 12,
    "device_count": 16, "processor_count": 20, "power_resource_count": 24,
    "thermal_zone_count": 28, "alias_count": 32, "name_count": 36,
    "external_count": 40, "nested_container_count": 44, "max_depth": 48,
}
if len(namespace_fields) != 16 or namespace_layout != {**expected_namespace,
        "reserved0": 52, "reserved1": 56, "reserved2": 60}:
    raise AssertionError(f"Unexpected AML_NAMESPACE_INFO layout: {namespace_layout}")
if "tools/test_aml_namespace.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("AML namespace reference tests are not part of make check")

# Whole-system inventory scans validated DSDT/SSDT payloads at startup. It
# aggregates bounded per-table namespace results without evaluating AML.
for token in (
    "GLOBAL aml_inventory_system_tables", "AML_SYSTEM_MAX_BYTES",
    "AML_SYSTEM_MAX_TABLE_LENGTH", "ACPI_MAX_SSDT",
    "call aml_walk_namespace_terms", ".system_scan_table:",
    "AML_SYSTEM_INFO.total_bytes", "AML_SYSTEM_FLAG_BYTE_BUDGET",
    "AML_SYSTEM_FLAG_TABLES_TRUNCATED", "AML_SYSTEM_FLAG_PARTIAL",
    "AML_WALK_STATUS_UNSUPPORTED", "AML_WALK_STATUS_MALFORMED",
    "AML_WALK_STATUS_LIMIT", "add rax, rcx", "jc .system_table_malformed",
):
    if token not in AML:
        raise AssertionError(f"AML system inventory is missing a required bound/status check: {token}")
if "%define AML_SYSTEM_MAX_BYTES           0x00400000" not in AML_INFO:
    raise AssertionError("AML aggregate byte budget changed without review")
if "%define AML_SYSTEM_MAX_TABLE_LENGTH    0x00100000" not in AML_INFO:
    raise AssertionError("AML per-table byte cap changed without review")
if "AML_SYSTEM_INFO_size != 76" not in AML_INFO:
    raise AssertionError("AML system summary ABI size changed without review")
system_match = re.search(r"struc AML_SYSTEM_INFO\n(.*?)endstruc", AML_INFO, re.S)
if not system_match:
    raise AssertionError("AML_SYSTEM_INFO structure is missing")
system_fields = re.findall(r"^\s+\.(\w+):\s+resd 1$", system_match.group(1), re.M)
system_layout = {name: index * 4 for index, name in enumerate(system_fields)}
expected_system_fields = (
    "flags", "table_count", "complete_count", "unsupported_count",
    "malformed_count", "limit_count", "total_bytes", "term_count",
    "scope_count", "method_count", "device_count", "processor_count",
    "power_resource_count", "thermal_zone_count", "alias_count",
    "name_count", "external_count", "nested_container_count", "max_depth",
)
expected_system_layout = {name: index * 4 for index, name in enumerate(expected_system_fields)}
if tuple(system_fields) != expected_system_fields or system_layout != expected_system_layout:
    raise AssertionError(f"Unexpected AML_SYSTEM_INFO layout: {system_layout}")
for token in (
    '%include "include/aml_info.inc"',
    "extern aml_inventory_system_tables",
    "call aml_inventory_system_tables",
    "aml_system_info_record:",
    "resb AML_SYSTEM_INFO_size",
):
    if token not in KERNEL:
        raise AssertionError(f"AML system inventory is not wired into kernel startup: {token}")
if "tools/test_aml_system.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("AML system inventory reference tests are not part of make check")

print("AML foundation: bounded package parsing, namespace and whole-system inventory; no AML execution.")

# Firmware table pointers are checked against the UEFI memory map before their
# headers or payloads are consumed. ACPI tables are boot-time data in ACPI
# Reclaim or ACPI NVS memory, not arbitrary physical addresses.
for token in (
    "GLOBAL uefi_acpi_range_valid", "EFI_ACPI_RECLAIM_MEMORY",
    "EFI_ACPI_MEMORY_NVS", "MEMORY_MAP_DESCRIPTOR_MIN",
    "MEMORY_MAP_DESCRIPTOR_MAX", "MEMORY_MAP_MAX_BYTES",
    "[rdi + 8]", "[rdi + 24]", "div r10", "shr rax, 52",
    "add r9, r8", "MEMORY_MAP_PAGE_SHIFT", ".descriptor_loop:",
):
    if token not in MEMORY_MAP and token not in MEMORY_INFO:
        raise AssertionError(f"UEFI memory-map validator is missing a required guard: {token}")
for source, label in ((ACPI, "ACPI"), (FADT, "FADT")):
    if "EXTERN uefi_acpi_range_valid" not in source or "call uefi_acpi_range_valid" not in source:
        raise AssertionError(f"{label} parser does not validate firmware table ranges")
for token in (
    "mov rdx, [r12 + BI_MEMORY_MAP]",
    "mov rcx, [r12 + BI_MEMORY_MAP_SIZE]",
    "mov r8, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]",
):
    if KERNEL.count(token) < 2:
        raise AssertionError(f"Kernel does not pass UEFI memory-map metadata to both ACPI parsers: {token}")
if "kernel/firmware/memory_map.asm" not in BUILD or "kernel-memory-map.o" not in BUILD:
    raise AssertionError("UEFI memory-map validator is missing from the build")
if '"$BUILD/obj/kernel-memory-map.o"' not in BUILD:
    raise AssertionError("UEFI memory-map validator object is not linked into the kernel")
if "tools/test_memory_map.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("UEFI memory-map reference tests are not part of make check")


# Physical-memory inventory preserves typed UEFI ranges and records explicit
# boot-owned overlays. It is observational only: no page allocation or mapping.
for token in (
    "GLOBAL memory_map_inventory", "EFI_CONVENTIONAL_MEMORY",
    "MEMORY_MAP_INFO.ranges_pointer", "MEMORY_MAP_INFO.reservations_pointer",
    "MEMORY_MAP_INFO.conventional_bytes", "MEMORY_MAP_INFO.reserved_bytes",
    "BI_MEMORY_DESCRIPTOR_VERSION", "cmp dword [r12 + BI_MEMORY_DESCRIPTOR_VERSION], MEMORY_MAP_DESCRIPTOR_VERSION",
    "MEMORY_MAP_FLAG_PARTIAL", "MEMORY_MAP_FLAG_TRUNCATED",
    "MEMORY_MAP_FLAG_ENTRY_REJECTED", "MEMORY_MAP_FLAG_COUNTER_OVERFLOW",
    "MEMORY_RANGE_FLAG_RUNTIME", "MEMORY_RANGE_FLAG_UNUSABLE",
    "MEMORY_RANGE_FLAG_MMIO", "MEMORY_RANGE_FLAG_ACPI",
    "MEMORY_RANGE_FLAG_MAP_INELIGIBLE", "EFI_MEMORY_WB",
    "EFI_MEMORY_RP", "EFI_MEMORY_WP", "EFI_MEMORY_RO",
    "ADD_MEMORY_RESERVATION MEMORY_RESERVATION_KERNEL",
    "ADD_MEMORY_RESERVATION MEMORY_RESERVATION_BOOTINFO",
    "ADD_MEMORY_RESERVATION MEMORY_RESERVATION_MEMORY_MAP",
    "ADD_MEMORY_RESERVATION MEMORY_RESERVATION_FRAMEBUFFER",
):
    if token not in MEMORY_MAP:
        raise AssertionError(f"Physical-memory inventory is missing: {token}")
# PhysicalStart is preserved before the range is stored. WB capability is
# tested directly in RSI so cache-attribute filtering does not clobber RAX.
# The Python model alone cannot catch register loss or operand changes.
_inventory_filter = MEMORY_MAP.split(".inventory_not_runtime:", 1)[1].split(
    "; Store the accepted descriptor", 1
)[0]
if (_inventory_filter.find("mov r9, rax") < 0
        or _inventory_filter.find("mov r9, rax") > _inventory_filter.find("test rsi, EFI_MEMORY_WB")):
    raise AssertionError("PhysicalStart is not preserved before WB-capability filtering")
if "mov [rdx + MEMORY_RANGE.base], r9" not in MEMORY_MAP:
    raise AssertionError("Physical-memory inventory does not store the preserved PhysicalStart")
if "mov [rdx + MEMORY_RANGE.attributes], rsi" not in MEMORY_MAP:
    raise AssertionError("Physical-memory inventory does not preserve raw UEFI attributes")
if "%if MEMORY_MAP_INFO_size != 104" not in MEMORY_INFO:
    raise AssertionError("MEMORY_MAP_INFO ABI is not compile-time constrained")
if "%if MEMORY_RANGE_size != 32" not in MEMORY_INFO or "%if MEMORY_RESERVATION_size != 24" not in MEMORY_INFO:
    raise AssertionError("Physical-memory range/reservation record sizes changed")
if "%define MEMORY_MAP_MAX_RANGES          512" not in MEMORY_INFO:
    raise AssertionError("Physical-memory descriptor storage limit changed without review")
if "%define MEMORY_MAP_MAX_RESERVATIONS    5" not in MEMORY_INFO:
    raise AssertionError("Explicit reservation capacity changed without review")
if "%define MEMORY_MAP_BUFFER_CAPACITY     0x00100000" not in MEMORY_INFO:
    raise AssertionError("Explicit memory-map reservation no longer covers its full allocation")
if not re.search(r"^%define MEMORY_MAP_CAPACITY\s+\(1024 \* 1024\)$", BOOT, re.M):
    raise AssertionError("Bootloader map-buffer allocation changed without updating its reservation")
if "MEMORY_MAP_BUFFER_CAPACITY" not in MEMORY_MAP:
    raise AssertionError("Memory-map allocation is not explicitly reserved")
if "MEMORY_RESERVATION_AP_TRAMPOLINE" not in MEMORY_MAP:
    raise AssertionError("Low AP trampoline page is not explicitly reserved from the usable-memory plan")
if "cmp dword [r12 + BI_SIZE], BOOTINFO_SIZE\n    jne kernel_halt" not in KERNEL:
    raise AssertionError("Version-2 boot information size must match its fixed ABI exactly")
if "BI_AP_TRAMPOLINE_BASE" not in BOOTINFO or "BI_AP_TRAMPOLINE_BASE" not in BOOT:
    raise AssertionError("UEFI boot protocol does not carry the validated AP trampoline page")
if "%include \"include/memory_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the physical-memory inventory ABI")
for token in (
    "extern memory_map_inventory", "call memory_map_inventory",
    "memory_map_info_record:", "resb MEMORY_MAP_INFO_size",
    "memory_map_ranges:", "MEMORY_MAP_MAX_RANGES * MEMORY_RANGE_size",
    "memory_reservations:", "MEMORY_MAP_MAX_RESERVATIONS * MEMORY_RESERVATION_size",
):
    if token not in KERNEL:
        raise AssertionError(f"Kernel physical-memory inventory wiring is missing: {token}")
if KERNEL.index("call memory_map_inventory") > KERNEL.index("call acpi_discover"):
    raise AssertionError("Physical-memory inventory must run before ACPI discovery")
for token in ("serial_memory_map_complete", "serial_memory_map_partial", "serial_memory_map_unavailable"):
    if token not in KERNEL:
        raise AssertionError(f"Physical-memory inventory lacks status reporting: {token}")
if "alloc_page" in MEMORY_MAP or "mov cr3" in MEMORY_MAP or "invlpg" in MEMORY_MAP:
    raise AssertionError("Read-only memory inventory unexpectedly allocates pages or changes mappings")
if "tools/test_memory_inventory.py" not in (ROOT / "Makefile").read_text():
    raise AssertionError("Physical-memory inventory reference tests are not part of make check")

memory_info_match = re.search(r"struc MEMORY_MAP_INFO\n(.*?)endstruc", MEMORY_INFO, re.S)
if not memory_info_match:
    raise AssertionError("MEMORY_MAP_INFO structure is missing")
widths = {"d": 4, "q": 8}
fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+1(?:\s*;.*)?$", memory_info_match.group(1), re.M)
layout = {}
offset = 0
for name, width in fields:
    layout[name] = offset
    offset += widths[width]
expected_layout = {
    "flags": 0, "descriptor_count": 4, "valid_count": 8, "rejected_count": 12,
    "stored_count": 16, "truncated_count": 20, "conventional_count": 24,
    "reserved_count": 28, "conventional_bytes": 32, "reserved_bytes": 40,
    "unusable_bytes": 48, "mmio_bytes": 56, "highest_physical_end": 64,
    "ranges_pointer": 72, "reservations_pointer": 80, "ranges_capacity": 88,
    "reservation_count": 92, "reservations_capacity": 96, "reserved0": 100,
}
if layout != expected_layout or offset != 104:
    raise AssertionError(f"Unexpected MEMORY_MAP_INFO layout: size={offset}, fields={layout}")

for struct_name, expected_size, expected in (
    ("MEMORY_RANGE", 32, {"type": 0, "flags": 4, "base": 8, "length": 16, "attributes": 24}),
    ("MEMORY_RESERVATION", 24, {"kind": 0, "flags": 4, "base": 8, "length": 16}),
):
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", MEMORY_INFO, re.S)
    if not match:
        raise AssertionError(f"{struct_name} structure is missing")
    fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+1(?:\s*;.*)?$", match.group(1), re.M)
    actual = {}
    current_offset = 0
    for field, width in fields:
        actual[field] = current_offset
        current_offset += widths[width]
    if actual != expected or current_offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={current_offset}, fields={actual}")

# The usable-range planner is fail-closed and produces only a page-aligned
# candidate list. It subtracts all reserved descriptors and page-rounded
# explicit overlays, rejects overlapping conventional descriptors, and does
# not allocate or map pages.
for token in (
    "GLOBAL memory_map_plan_usable", "APPLY_USABLE_BLOCK",
    "MEMORY_USABLE_INFO.output_count", "MEMORY_USABLE_INFO.usable_bytes",
    "MEMORY_USABLE_FLAG_CAPACITY", "MEMORY_USABLE_FLAG_OVERLAP",
    "MEMORY_USABLE_FLAG_INPUT_INVALID", "MEMORY_USABLE_FLAG_OVERFLOW",
    "MEMORY_MAP_FLAG_PARTIAL", "MEMORY_RANGE_FLAG_CONVENTIONAL",
    "MEMORY_RANGE_FLAG_RESERVED", "MEMORY_RANGE_FLAG_RUNTIME",
    "MEMORY_RANGE_FLAG_MAP_INELIGIBLE",
    "test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME",
    "test dword [rdi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_MAP_INELIGIBLE",
    "test dword [rsi + MEMORY_RANGE.flags], MEMORY_RANGE_FLAG_RUNTIME",
    "add r9, 0xFFF",
    "and r8, -4096", "and r9, -4096", ".plan_check_conventional_overlaps_start",
    ".plan_sort_start", ".plan_merge_start",
):
    if token not in MEMORY_MAP:
        raise AssertionError(f"Usable physical-range planner is missing: {token}")
if "%if MEMORY_USABLE_RANGE_size != 16" not in MEMORY_INFO or "%if MEMORY_USABLE_INFO_size != 48" not in MEMORY_INFO:
    raise AssertionError("Usable-range planner ABI sizes changed without review")
if "%define MEMORY_USABLE_MAX_RANGES          1024" not in MEMORY_INFO:
    raise AssertionError("Usable-range planner output bound changed without review")
for token in (
    "extern memory_map_plan_usable", "call memory_map_plan_usable",
    "memory_usable_info_record:", "resb MEMORY_USABLE_INFO_size",
    "memory_usable_ranges:", "MEMORY_USABLE_MAX_RANGES * MEMORY_USABLE_RANGE_size",
    "serial_memory_usable_complete", "serial_memory_usable_unavailable",
):
    if token not in KERNEL:
        raise AssertionError(f"Usable-range planner startup integration is missing: {token}")
if KERNEL.index("call memory_map_inventory") > KERNEL.index("call memory_map_plan_usable"):
    raise AssertionError("Usable-range planning must follow physical inventory construction")
if KERNEL.index("call memory_map_plan_usable") > KERNEL.index("call acpi_discover"):
    raise AssertionError("Usable-range planning must complete before ACPI startup consumers")
if "test eax, eax\n    jz .memory_usable_unavailable" not in KERNEL:
    raise AssertionError("Kernel does not reject an invalid usable-range plan")
if any(token in MEMORY_MAP.lower() for token in ("mov cr3", "invlpg", "alloc_page", "free_page")):
    raise AssertionError("Read-only usable-range planning must not allocate or change mappings")
makefile = (ROOT / "Makefile").read_text()
if "tools/test_memory_planner.py" not in makefile:
    raise AssertionError("Usable-range planner reference tests are not part of make check")
if "tools/test_memory_planner.py" not in makefile.split("py_compile", 1)[1]:
    raise AssertionError("Usable-range planner test is not syntax-compiled by make check")

usable_info_match = re.search(r"struc MEMORY_USABLE_INFO\n(.*?)endstruc", MEMORY_INFO, re.S)
if not usable_info_match:
    raise AssertionError("MEMORY_USABLE_INFO structure is missing")
fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+1(?:\s*;.*)?$", usable_info_match.group(1), re.M)
layout = {}
offset = 0
for name, width in fields:
    layout[name] = offset
    offset += widths[width]
expected_usable_layout = {
    "flags": 0, "candidate_count": 4, "blocked_count": 8, "output_count": 12,
    "usable_bytes": 16, "page_count": 24, "ranges_pointer": 32,
    "ranges_capacity": 40, "reserved0": 44,
}
if layout != expected_usable_layout or offset != 48:
    raise AssertionError(f"Unexpected MEMORY_USABLE_INFO layout: size={offset}, fields={layout}")

print("Physical memory: bounded typed inventory, boot reservations, and fail-closed usable-range planning.")

print("UEFI memory map: bounded ACPI Reclaim/NVS range validation before SDT access.")
print("Note: these checks do not assemble, link, emulate, or validate firmware behavior.")


# Full page-table commit is opt-in and constructs missing 4-KiB or 2-MiB leaf
# hierarchies beneath an exclusive inactive root. It allocates/zeros first, then
# publishes all links with no callback or failure path after the first store.
for token in (
    "GLOBAL paging_commit_map_full", "GLOBAL paging_commit_map_4k_full",
    "PAGING_TABLE_ALLOC_CONTEXT_VALID",
    "PAGING_TABLE_ALLOC_CONTEXT.allocate_page", "PAGING_TABLE_ALLOC_CONTEXT.release_page",
    "PAGING_ERROR_COMMIT_ALLOC", "PAGING_ERROR_COMMIT_ROLLBACK",
    "PAGING_ERROR_COMMIT_TABLE", "paging_full_verify_writable_alias",
    "paging_full_check_active_snapshot", "call paging_plan_map_4k",
    "call paging_walk_virtual", "rep stosq",
    "FULL_LOCAL_TABLE_COUNT", "FULL_LOCAL_PHYS_ARRAY", "FULL_LOCAL_ALIAS_ARRAY",
    "FULL_LOCAL_ROLLBACK_FAIL", "call rax", "call paging_global_lock_try_acquire", "mfence",
    "FULL_LOCAL_START_INDEX", "FULL_LOCAL_LEAF_LEVEL",
    "mov r11d, (1 | 2 | 4)",
    "Non-leaf entries must remain permissive",
    "PAGING_MAP_FLAG_LARGE_2M", ".full_leaf_slot_parent_alias",
    ".full_publish_leaf_parent_alias", "mov [r8 + rdx * 8], rax",
    "PAGING_PLAN_FLAG_COMMITTED", "PAGING_ERROR_COMMIT_ACTIVE_ROOT",
):
    if token not in PAGING_FULL_COMMIT:
        raise AssertionError(f"Full paging commit backend is missing: {token}")
full_commit_code = "\n".join(line.split(";", 1)[0] for line in PAGING_FULL_COMMIT.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b"):
    if re.search(forbidden, full_commit_code, re.IGNORECASE):
        raise AssertionError(f"Full inactive-root commit changes machine/TLB state: {forbidden}")
publish_start = PAGING_FULL_COMMIT.index(".full_publish_links:")
publish_end = PAGING_FULL_COMMIT.index(".full_active_root:")
publish_code = PAGING_FULL_COMMIT[publish_start:publish_end]
if re.search(r"\bcall\b", "\n".join(line.split(";", 1)[0] for line in publish_code), re.IGNORECASE):
    raise AssertionError("Full commit must not call callbacks after the first table-link store")
if "kernel/mm/paging_commit_full.asm" not in BUILD or "kernel-paging-commit-full.o" not in BUILD:
    raise AssertionError("Full paging commit module is not included in the kernel build")
if "kernel-paging-commit-full.o" not in (ROOT / "build.sh").read_text():
    raise AssertionError("Full paging commit object is not linked into the kernel")
# Startup may use the full commit backend only through the bounded AP
# one-page mapping adapter. It must not expose the backend to other startup
# paths or bypass the resource mapper's page-by-page verifier/ledger.
commit_call = "call paging_commit_map_full"
if KERNEL.count(commit_call) != 1:
    raise AssertionError("Exactly one guarded AP startup mapping commit is required")
map_adapter = KERNEL.split("ap_startup_map_page:", 1)[1].split(
    ".map_callback_plan_error:", 1
)[0]
if commit_call not in map_adapter:
    raise AssertionError("Full page-table commit must remain inside the AP page mapper")
for token in (
    "call paging_plan_map_4k", "PAGING_PLAN_FLAG_MISSING",
    "AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.commit_context",
    "PAGING_MAP_FLAG_WRITE", "PAGING_MAP_FLAG_NX",
):
    if token not in map_adapter:
        raise AssertionError(f"AP mapping adapter lost required guard: {token}")
if "PAGING_SPACE_MAP_MASK           0x7" not in PAGING_INFO:
    raise AssertionError("The 4-KiB address-space ledger must not accept 2-MiB map flags")
if "tools/test_paging_full_commit.py" not in makefile or "tools/test_paging_full_commit.py" not in makefile.split("py_compile", 1)[1]:
    raise AssertionError("Full paging commit reference tests are missing from make check/py_compile")
print("Paging full commit: 4-KiB PTE and 2-MiB PDE leaves; allocate/zero/verify first; transactional publication into exclusive inactive roots; rollback before publication; no CR3/TLB operation.")


# Address-space lifecycle metadata is separate from page-table mutation. It
# verifies existing translations, tracks owner/generation state, permits
# bookkeeping removal only after the walker proves PTE absence, and seals an
# inactive PCID-0 root with an explicit future flush requirement.
for token in (
    "GLOBAL paging_space_init", "GLOBAL paging_space_register_verified",
    "GLOBAL paging_space_unregister_unmapped", "GLOBAL paging_space_seal_for_activation",
    "PAGING_SPACE_INFO_size", "PAGING_SPACE_MAPPING_size", "PAGING_SPACE_CONTEXT_size",
    "PAGING_SPACE_MAP_REQUEST_size", "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED",
    "PAGING_SPACE_FLAG_SEALED", "PAGING_SPACE_ERROR_NOT_ABSENT",
    "PAGING_SPACE_ERROR_OWNER", "PAGING_SPACE_ERROR_LEDGER",
    "paging_space_validate_pair", "paging_space_validate_ledger",
    "paging_space_checked_table_resolver", "paging_space_canonical_range",
    "paging_space_ranges_disjoint", "call paging_walk_virtual",
    "PAGING_ERROR_NOT_PRESENT", "PAGING_RESULT_GLOBAL",
    "PAGING_RESULT_WRITABLE", "PAGING_RESULT_USER", "PAGING_RESULT_NO_EXECUTE",
    "call paging_global_lock_try_acquire", "rep movsq", "PAGING_SPACE_INFO.physical_address_bits",
    "PAGING_SPACE_MAP_REQUEST_size",
):
    if token == "PAGING_RESULT_GLOBAL":
        # Global is tested directly in the raw leaf entry at bit 8 because the
        # current paging walker result exports the raw leaf qword separately.
        if "PAGING_RESULT.leaf_entry], (1 << 8)" not in PAGING_SPACE:
            raise AssertionError("Global leaf mappings must be rejected by the PCID-0 ledger")
    elif token not in PAGING_SPACE and token not in PAGING_INFO:
        raise AssertionError(f"Address-space lifecycle backend is missing: {token}")

space_register = PAGING_SPACE.split("paging_space_register_verified:", 1)[1].split(
    "paging_space_unregister_unmapped:", 1
)[0]
for token in (
    "EXTERN paging_global_lock_is_owned",
    "EXTERN paging_alias_guard_held_for_range",
    ".register_lock_acquired:",
    ".register_have_lock:",
    "mov qword [rsp + SPACE_LOCAL_LOCK], 0",
):
    if token not in PAGING_SPACE:
        raise AssertionError(f"Guarded ledger registration is missing: {token}")
if not (
    space_register.index("call paging_global_lock_try_acquire")
    < space_register.index("call paging_global_lock_is_owned")
    < space_register.index("call paging_alias_guard_held_for_range")
    < space_register.index(".register_have_lock:")
):
    raise AssertionError("Ledger lock borrowing must prove current ownership and exact alias-guard coverage")
borrowed_lock = space_register.split("call paging_alias_guard_held_for_range", 1)[1].split(
    ".register_lock_acquired:", 1
)[0]
if "mov qword [rsp + SPACE_LOCAL_LOCK], 0" not in borrowed_lock:
    raise AssertionError("Borrowed ledger lock must remain caller-owned")
unlock_block = space_register.split(".unlock:", 1)[1].split(".return:", 1)[0]
if not (
    "test rbx, rbx" in unlock_block
    and "call paging_global_lock_release" in unlock_block
):
    raise AssertionError("Ledger registration must release only a lock it acquired itself")
if not (
    space_register.index("test rax, 0x200")
    < space_register.index("call paging_global_lock_try_acquire")
    < space_register.index("call paging_global_lock_is_owned")
    < space_register.index("call paging_alias_guard_held_for_range")
    < space_register.index(".register_have_lock:")
):
    raise AssertionError("Guarded ledger borrowing must occur only after IF-clear validation")

page_access_register = PAGE_ACCESS.split("page_access_register_verified:", 1)[1].split(
    "page_access_zero_owned:", 1
)[0]
generation_change = page_access_register.split(
    "cmp rax, [rbx + PAGE_ACCESS_INFO.allocator_generation]", 1
)[1].split(".reg_generation_current:", 1)[0]
if not (
    "mov dword [rbx + PAGE_ACCESS_INFO.mapping_count], 0" in generation_change
    and "mov [rbx + PAGE_ACCESS_INFO.allocator_generation], rax" in generation_change
):
    raise AssertionError("Allocator generation changes must invalidate stale page-access rows")

access_refresh = PAGE_ALLOCATOR.split("page_allocator_mapping_refresh_access:", 1)[1].split(
    "; M173 startup smoke", 1
)[0]
for token in (
    "call page_access_init",
    "PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info",
    "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count",
    "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer",
    "call page_access_register_verified",
    "cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx",
    "PAGE_ACCESS_INFO.allocator_generation",
):
    if token not in access_refresh:
        raise AssertionError(f"Complete page-access registry refresh is missing: {token}")
space_structs = {
    "PAGING_SPACE_INFO": (64, {"flags": 0, "last_error": 4, "root_physical": 8,
                                "generation": 16, "mapping_count": 24, "mapping_capacity": 28,
                                "mappings_pointer": 32, "pcid": 40, "level_count": 44,
                                "activation_generation": 48, "table_page_release_failures": 56,
                                "physical_address_bits": 60}),
    "PAGING_SPACE_MAPPING": (40, {"virtual_base": 0, "physical_base": 8, "page_count": 16,
                                  "owner_id": 24, "map_flags": 28, "flags": 32, "reserved": 36}),
    "PAGING_SPACE_CONTEXT": (80, {"target_paging_info": 0, "active_paging_info": 8,
                                  "table_resolver": 16, "resolver_cookie": 24,
                                  "table_owner_validator": 32, "table_owner_cookie": 40,
                                  "target_validator": 48, "target_cookie": 56,
                                  "serialization_lock": 64, "flags": 72, "reserved": 76}),
    "PAGING_SPACE_MAP_REQUEST": (32, {"virtual_base": 0, "physical_base": 8,
                                      "page_count": 16, "owner_id": 24, "map_flags": 28}),
}
for struct_name, (expected_size, expected_offsets) in space_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", PAGING_INFO, re.S)
    if not match:
        raise AssertionError(f"{struct_name} ABI is missing")
    fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+1(?:\s*;.*)?$", match.group(1), re.M)
    offsets = {}
    cursor = 0
    for name, width in fields:
        offsets[name] = cursor
        cursor += {"d": 4, "q": 8}[width]
    if cursor != expected_size or offsets != expected_offsets:
        raise AssertionError(f"Unexpected {struct_name} layout: size={cursor}, fields={offsets}")

space_code = "\n".join(line.split(";", 1)[0] for line in PAGING_SPACE.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, space_code, re.IGNORECASE):
        raise AssertionError(f"Address-space lifecycle bookkeeping must not modify active paging/TLB state: {forbidden}")
if "kernel/mm/paging_space.asm" not in BUILD or "kernel-paging-space.o" not in BUILD:
    raise AssertionError("Address-space lifecycle module is not assembled and linked")
# Startup has one deliberately negative paging_space_init probe: two
# distinct metadata records describe the same live CR3 root, so the API must
# return PAGING_SPACE_ERROR_ACTIVE_ROOT before taking the lock or clearing the
# caller's mapping ledger. The only permitted lifecycle mutation is the single
# paging_space_register_verified call inside the exact-guarded LAPIC mapping
# transaction below; unregister, unmap, sealing, and AP-resource mutations
# remain disconnected from startup.
if KERNEL.count("call paging_space_init") != 1:
    raise AssertionError("Startup must contain exactly one active-root rejection probe")
active_root_probe_start = KERNEL.find(
    "Exercise the real inactive-space initializer's active-root rejection."
)
active_root_probe_end = KERNEL.find(
    ".paging_space_active_root_smoke_done:", active_root_probe_start
)
if active_root_probe_start < 0 or active_root_probe_end < 0:
    raise AssertionError("The bounded active-root rejection probe is missing")
active_root_probe = KERNEL[active_root_probe_start:active_root_probe_end]
for token in (
    "paging_space_active_root_smoke_target_info",
    "PAGING_SPACE_CONTEXT.target_paging_info",
    "PAGING_SPACE_CONTEXT.active_paging_info",
    "mov ecx, PAGING_INFO_size / 8",
    "rep movsq",
    "call paging_space_init",
    "PAGING_SPACE_ERROR_ACTIVE_ROOT",
    "PAGING_SPACE_INFO.last_error",
    "PAGING_SPACE_MAPPING.virtual_base",
    "PAGING_SPACE_MAPPING.physical_base",
    "PAGING_SPACE_MAPPING.page_count",
    "PAGING_SPACE_MAPPING.owner_id",
    "PAGING_SPACE_MAPPING.map_flags",
    "PAGING_SPACE_MAPPING.flags",
    "PAGING_SPACE_MAPPING.reserved",
):
    if token not in active_root_probe:
        raise AssertionError(f"Active-root rejection probe is missing: {token}")
for name in (
    "paging_space_unregister_unmapped",
    "paging_space_unmap_page",
):
    if f"call {name}" in KERNEL:
        raise AssertionError(f"Unrelated address-space lifecycle mutation must remain disconnected from startup: {name}")
# Stage 4 (M211) retains the smoke root; M470 seals the static /init root;
# M605 additionally seals the combined main/interpreter root after its initial
# stack is prepared and both images plus process reserves are mapped.
if KERNEL.count("call paging_space_seal_for_activation") != 3:
    raise AssertionError("Startup must seal the M211 smoke, M470 /init and M605 combined dynamic-image roots")
_seal = KERNEL.index("call paging_space_seal_for_activation")
if "; M211: seal the retained process ledger" not in KERNEL[max(0, _seal - 800):_seal]:
    raise AssertionError("The first startup seal must be the M211 ELF process-root seal")
if KERNEL.index("serial_kernel_elf64_process_map_ready") > _seal:
    raise AssertionError("The ELF process root must be mapped and rewalked before it is sealed")
_init_body_start = KERNEL.index("kernel_run_init:")
_init_body_end = KERNEL.index(".init_absent:", _init_body_start)
_init_body = KERNEL[_init_body_start:_init_body_end]
_init_seals = []
_cursor = 0
while True:
    _position = _init_body.find("call paging_space_seal_for_activation", _cursor)
    if _position < 0:
        break
    _init_seals.append(_position)
    _cursor = _position + 1
_init_maps = []
_cursor = 0
while True:
    _position = _init_body.find("call kernel_elf64_map_backing_smoke", _cursor)
    if _position < 0:
        break
    _init_maps.append(_position)
    _cursor = _position + 1
if len(_init_seals) != 2 or len(_init_maps) != 2 or not (
    _init_maps[0] < _init_seals[0] < _init_maps[1] < _init_seals[1]
):
    raise AssertionError("Static and dynamic /init roots must each be mapped before their own seal")
_m605_start = _init_body.index("; M605: construct the main executable's Linux entry stack")
_m605_end = _init_body.index(".init_stack_invalid:", _m605_start)
_m605_body = _init_body[_m605_start:_m605_end]
for _token in (
    ".dynamic_interp_base_zero_instruction:",
    "call kernel_elf64_prepare_linux_stack",
    "call kernel_elf64_map_backing_smoke",
    "call paging_space_seal_for_activation",
):
    if _token not in _m605_body:
        raise AssertionError(f"M605 dynamic process-root sequence is incomplete: {_token}")
if not (
    _m605_body.index(".dynamic_interp_base_zero_instruction:")
    < _m605_body.index("call kernel_elf64_prepare_linux_stack")
    < _m605_body.index("call kernel_elf64_map_backing_smoke")
    < _m605_body.index("call paging_space_seal_for_activation")
):
    raise AssertionError("M605 must keep AT_BASE zero, prepare the main stack, map the combined root and then seal it")

_reloc_start = ELF64.index("kernel_elf64_apply_relative_relocations:")
_reloc_end = ELF64.index("kernel_elf64_map_backing_smoke:", _reloc_start)
_reloc_body = ELF64[_reloc_start:_reloc_end]
for _token in (
    "ELF64_DT_RELA",
    "ELF64_R_X86_64_RELATIVE",
    "ELF64_MAX_RELATIVE_RELOCATIONS",
    "page_access_owner_contains",
    "PAGE_ACCESS_RANGE_REQUIRED",
    "call paging_global_lock_try_acquire",
    "call paging_global_lock_release",
    ".relative_relocation_store_instruction:",
):
    if _token not in _reloc_body:
        raise AssertionError(f"M606 relative-relocation guard is incomplete: {_token}")
_reloc_calls = []
_cursor = 0
while True:
    _position = _init_body.find("call kernel_elf64_apply_relative_relocations", _cursor)
    if _position < 0:
        break
    _reloc_calls.append(_position)
    _cursor = _position + 1
if len(_reloc_calls) != 2 or not (
    _reloc_calls[0] < _reloc_calls[1] < _m605_start
):
    raise AssertionError("M606 must relocate main and interpreter backing before stack construction")

ap_startup_resource_mapping = KERNEL.split("; M204 maps and zero-initializes every retained AP", 1)[1].split(".ap_startup_map_gate:", 1)[0]
for token in (
    "ap_startup_resource_slot_count",
    "ap_startup_slot_index",
    "AP_TRAMPOLINE_RESOURCE_RECORD_size",
    "AP_TRAMPOLINE_REQUEST_size",
    "call ap_trampoline_resources_map",
    "call ap_trampoline_resources_initialize",
    "call page_allocator_mapping_refresh_access",
    "AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_VALID",
):
    if token not in ap_startup_resource_mapping:
        raise AssertionError(f"M192 AP startup mapping/initialization gate is incomplete: {token}")
ap_startup_map_callback = KERNEL.split("ap_startup_map_page:", 1)[1].split("ap_startup_verify_page:", 1)[0]
if "call paging_commit_map_full" not in ap_startup_map_callback:
    raise AssertionError("AP map adapter must use the controlled full paging commit backend")
for token in ("PAGE_OWNER_AP_STACK", "PAGE_OWNER_AP_CPU_LOCAL", "AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED"):
    if token not in ap_startup_map_callback:
        raise AssertionError(f"AP map adapter does not bind its exact allocator owner: {token}")
if "call paging_walk_virtual" not in KERNEL.split("ap_startup_verify_page:", 1)[1].split("kernel_halt:", 1)[0]:
    raise AssertionError("AP map adapter must independently walk every committed target translation")
if KERNEL.index("call ap_trampoline_resources_map") < KERNEL.index("call address_space_build_inactive"):
    raise AssertionError("AP resource mapping must target the fully constructed inactive kernel root")
if KERNEL.index("call ap_trampoline_resources_map") > KERNEL.index("call address_space_build_seal"):
    raise AssertionError("AP resource mappings must be ledgered before the kernel root is sealed")
if KERNEL.index("call ap_trampoline_resources_initialize") > KERNEL.index("call address_space_build_seal"):
    raise AssertionError("AP resource initialization must complete before the kernel root is sealed")
lapic_lifecycle_startup = KERNEL.split("; A claimed xAPIC page is mapped only after", 1)[1].split(".lapic_mapping_done:", 1)[0]
nvme_lifecycle_startup = KERNEL.split("; M220: map the claimed NVMe BAR0 register page", 1)[1].split("._nvme_map_done:", 1)[0]
if (KERNEL.count("call paging_space_register_verified") != 2 or "call paging_space_register_verified" not in lapic_lifecycle_startup
        or "call paging_space_register_verified" not in nvme_lifecycle_startup):
    raise AssertionError("Startup may publish only the exact guarded BSP LAPIC and NVMe BAR0 mappings in the lifecycle ledger")
if "tools/test_paging_space.py" not in makefile or "tools/test_paging_space.py" not in makefile.split("py_compile", 1)[1]:
    raise AssertionError("Address-space lifecycle reference tests are missing from make check/py_compile")
pair_block = PAGING_SPACE.split("paging_space_validate_pair:", 1)[1].split("; RDI=table PA", 1)[0]
if not re.search(
    r"mov eax, \[r12 \+ PAGING_INFO\.level_count\]\s+"
    r"cmp eax, \[rbx \+ PAGING_SPACE_INFO\.level_count\]\s+jne \.bad\s+"
    r"cmp eax, \[r13 \+ PAGING_INFO\.level_count\]\s+jne \.bad",
    pair_block,
):
    raise AssertionError("Address-space pair must compare target and active paging level counts")
if not re.search(
    r"mov eax, \[r12 \+ PAGING_INFO\.physical_address_bits\]\s+"
    r"cmp eax, \[rbx \+ PAGING_SPACE_INFO\.physical_address_bits\]\s+jne \.bad\s+"
    r"cmp eax, \[r13 \+ PAGING_INFO\.physical_address_bits\]\s+jne \.bad",
    pair_block,
):
    raise AssertionError("Address-space pair must compare physical widths, not mix them with paging depth")
if "cmp eax, PAGING_ERROR_NOT_PRESENT" not in PAGING_SPACE:
    raise AssertionError("Unregistration must independently confirm every PTE is absent")
if "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED" not in PAGING_SPACE[PAGING_SPACE.index("paging_space_seal_for_activation:"):]:
    raise AssertionError("Address-space sealing must preserve the future TLB-flush requirement")

# Lock contention and IF-enabled rejections happen before the caller owns the
# shared metadata lock. They must not overwrite flags or diagnostic fields that
# another in-flight operation may be using.
space_init_block = PAGING_SPACE.split("paging_space_init:", 1)[1].split("paging_space_validate_ledger:", 1)[0]
if not re.search(r"\.locked:\s+mov eax, PAGING_SPACE_ERROR_LOCKED\s+jmp \.done", space_init_block):
    raise AssertionError("Address-space initialization must not invalidate metadata when the lock is busy")
for routine, next_routine in (
    ("paging_space_register_verified:", "paging_space_unregister_unmapped:"),
    ("paging_space_unregister_unmapped:", "paging_space_seal_for_activation:"),
):
    block = PAGING_SPACE.split(routine, 1)[1].split(next_routine, 1)[0]
    if not re.search(r"\.locked:\s+mov eax, PAGING_SPACE_ERROR_LOCKED\s+jmp \.unlock", block):
        raise AssertionError(f"{routine[:-1]} must not write diagnostics without owning the lock")
    if not re.search(
        r"\.fail_code:\s+mov \[rsp \+ SPACE_LOCAL_ERROR\], eax\s+"
        r"cmp qword \[rsp \+ SPACE_LOCAL_LOCK\], 0\s+je \.unlock\s+"
        r"mov \[r12 \+ PAGING_SPACE_INFO\.last_error\], eax",
        block,
    ):
        raise AssertionError(f"{routine[:-1]} must guard diagnostic writes with lock ownership")
seal_block = PAGING_SPACE.split("paging_space_seal_for_activation:", 1)[1]
if not re.search(r"\.locked:\s+mov eax, PAGING_SPACE_ERROR_LOCKED\s+jmp \.done", seal_block):
    raise AssertionError("Address-space sealing must not write diagnostics when lock acquisition fails")
print("Address spaces: verified mapping ledger, post-unmap cleanup, generation-bound sealing, PCID-0 flush requirement; no active root/TLB changes.")

print("Source structure checks passed.")


# Actual one-page unmapping is restricted to a never-activated inactive root.
# It clears one verified 4-KiB leaf, prunes only provably empty tables, and
# splits the verified mapping ledger while retaining the data page's ownership.
for token in (
    "GLOBAL paging_space_unmap_page", "PAGING_SPACE_UNMAP_CONTEXT_size",
    "PAGING_SPACE_UNMAP_CONTEXT_VALID", "paging_space_validate_pair",
    "paging_space_validate_ledger", "paging_space_check_active_snapshot",
    "paging_space_checked_table_resolver", "paging_unmap_verify_writable_alias",
    "PAGING_SPACE_FLAG_EVER_ACTIVATED", "PAGING_SPACE_FLAG_SEALED",
    "PAGING_SPACE_ERROR_UNMAP_ALIAS", "PAGING_SPACE_ERROR_UNMAP_TABLE",
    "PAGING_SPACE_ERROR_UNMAP_POLICY", "PAGE_OWNER_PAGE_TABLE",
    "PATH_PRUNE", "mfence", "PAGING_SPACE_MAPPING.page_count",
    "PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count",
    "PAGING_SPACE_UNMAP_CONTEXT.leaked_count", "release_table_page",
):
    if token not in PAGING_UNMAP:
        raise AssertionError(f"Address-space unmap backend is missing: {token}")

unmap_struct = re.search(r"struc PAGING_SPACE_UNMAP_CONTEXT\n(.*?)endstruc", PAGING_INFO, re.S)
if not unmap_struct:
    raise AssertionError("PAGING_SPACE_UNMAP_CONTEXT ABI is missing")
unmap_fields = re.findall(r"^\s+\.(\w+):\s+res([dq])\s+1(?:\s*;.*)?$", unmap_struct.group(1), re.M)
unmap_offsets = {}
unmap_size = 0
for field, width in unmap_fields:
    unmap_offsets[field] = unmap_size
    unmap_size += {"d": 4, "q": 8}[width]
expected_unmap_offsets = {"space_context": 0, "writable_alias_resolver": 8,
                          "writable_cookie": 16, "release_table_page": 24,
                          "release_cookie": 32, "reclaimed_count": 40,
                          "leaked_count": 44, "flags": 48, "reserved": 52}
if unmap_size != 56 or unmap_offsets != expected_unmap_offsets:
    raise AssertionError(f"Unexpected PAGING_SPACE_UNMAP_CONTEXT layout: {unmap_size}, {unmap_offsets}")

unmap_code = "\n".join(line.split(";", 1)[0] for line in PAGING_UNMAP.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b",
                  r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, unmap_code, re.IGNORECASE):
        raise AssertionError(f"Inactive never-activated unmap must not change live CPU/TLB state: {forbidden}")
if "kernel/mm/paging_unmap.asm" not in BUILD or "kernel-paging-unmap.o" not in BUILD:
    raise AssertionError("Address-space unmap module is not assembled and linked")
if "kernel-paging-unmap.o" not in BUILD.split("ld.lld", 1)[1]:
    raise AssertionError("Address-space unmap object is not linked into the kernel")
if "call paging_space_unmap_page" in KERNEL:
    raise AssertionError("Actual address-space unmapping must remain opt-in, not run during startup")
if "tools/test_paging_unmap.py" not in makefile or "tools/test_paging_unmap.py" not in makefile.split("py_compile", 1)[1]:
    raise AssertionError("Address-space unmap reference tests are missing from make check/py_compile")
# No allocator release callback may receive the data page: only detached page-table
# pages are released, and data ownership must remain with the caller.
if "mov rdi, [rsp + UNMAP_LOCAL_PA]" in PAGING_UNMAP[PAGING_UNMAP.index(".release_detached_tables:"):]:
    raise AssertionError("Unmap backend must not release the mapped data page")
recheck_block = PAGING_UNMAP.split(".recheck_tables:", 1)[1].split(".recheck_walk:", 1)[0]
recheck_code = "\n".join(line.split(";", 1)[0] for line in recheck_block.splitlines())
if not re.search(r"call paging_space_checked_table_resolver\s+test rax, rax\s+jz \.table_error\s+mov ecx, \[rsp \+ UNMAP_LOCAL_DEPTH\]", recheck_code):
    raise AssertionError("Unmap must reload path depth after the caller-clobbering table resolver callback")
if "PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver" not in recheck_block or "PAGING_SPACE_UNMAP_CONTEXT.writable_cookie" not in recheck_block:
    raise AssertionError("Unmap must re-resolve writable aliases immediately before page-table mutation")
if not re.search(r"lea rsi, \[rdi \+ rax \+ PAGING_SPACE_MAPPING_size - 8\]\s+lea rdi, \[rsi \+ PAGING_SPACE_MAPPING_size\]\s+imul ecx, PAGING_SPACE_MAPPING_size / 8\s+std\s+rep movsq\s+cld", unmap_code):
    raise AssertionError("Interior mapping-ledger split must shift records backward from the final qword")
first_pte_clear = PAGING_UNMAP.index("mov qword [rdx + rcx * 8], 0       ; Clear the one verified leaf PTE.")
release_start = PAGING_UNMAP.index(".release_detached_tables:", first_pte_clear)
mutation_code = PAGING_UNMAP[first_pte_clear:release_start]
if re.search(r"\bcall\b", "\n".join(line.split(";", 1)[0] for line in mutation_code), re.IGNORECASE):
    raise AssertionError("Unmap must perform no callbacks between the first PTE clear and ledger completion")
if "paging_space_unmap_page" in KERNEL:
    raise AssertionError("The inactive unmap backend must not be enabled on the boot path")
print("Paging unmap: verified single-page PTE clear, empty-table pruning, ledger split, table-page reclamation, no active-root/TLB operation.")

# The direct-map subsystem produces a fail-closed layout for allocator-managed
# WB-eligible RAM only. Its addresses remain prospective until a later backend
# installs and independently verifies all page-table entries.
for token in (
    "GLOBAL direct_map_plan_build", "GLOBAL direct_map_plan_address",
    "DIRECT_MAP_FLAG_VALID", "DIRECT_MAP_FLAG_PLAN_ONLY", "DIRECT_MAP_FLAG_LA57",
    "MEMORY_USABLE_INFO.output_count", "MEMORY_USABLE_INFO.usable_bytes",
    "MEMORY_USABLE_INFO.reserved0", "PAGING_INFO.physical_address_bits",
    "PAGING_INFO.virtual_address_bits",
    "DIRECT_MAP_RANGE_FLAG_VALID", "DIRECT_MAP_ERROR_NOT_COVERED",
    "DM_BUILD_DISJOINT", "DM_ADDRESS_DISJOINT",
    ".build_validate_range:", ".address_range_loop:",
):
    if token not in DIRECT_MAP:
        raise AssertionError(f"Direct-map layout planner is missing: {token}")
if "%if DIRECT_MAP_RANGE_size != 32" not in DIRECT_MAP_INFO or "%if DIRECT_MAP_INFO_size != 72" not in DIRECT_MAP_INFO:
    raise AssertionError("Direct-map record ABI sizes changed without review")
for struct_name, expected_size, expected in (
    ("DIRECT_MAP_RANGE", 32, {"physical_base": 0, "virtual_base": 8, "page_count": 16, "flags": 24, "reserved": 28}),
    ("DIRECT_MAP_INFO", 72, {"flags": 0, "last_error": 4, "range_count": 8, "range_capacity": 12, "ranges_pointer": 16, "virtual_base": 24, "total_pages": 32, "total_bytes": 40, "highest_physical_end": 48, "physical_address_bits": 56, "virtual_address_bits": 60, "level_count": 64, "reserved": 68}),
):
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", DIRECT_MAP_INFO, re.S)
    if not match:
        raise AssertionError(f"Missing direct-map structure {struct_name}")
    widths = {"b": 1, "w": 2, "d": 4, "q": 8}
    actual = {}
    offset = 0
    for field, width in re.findall(r"^\s+\.(\w+):\s+res([bwdq])\s+1(?:\s*;.*)?$", match.group(1), re.M):
        actual[field] = offset
        offset += widths[width]
    if offset != expected_size or actual != expected:
        raise AssertionError(f"Unexpected {struct_name} layout: {offset}, {actual}")
if "kernel/mm/direct_map.asm" not in BUILD or "kernel-direct-map.o" not in BUILD:
    raise AssertionError("Direct-map module is not assembled")
if '"$BUILD/obj/kernel-direct-map.o"' not in BUILD.split("ld.lld", 1)[1]:
    raise AssertionError("Direct-map module is not linked into the kernel")
if "tools/test_direct_map.py" not in MAKEFILE or "tools/test_direct_map.py" not in MAKEFILE.split("py_compile", 1)[1]:
    raise AssertionError("Direct-map reference tests are not in make check/py_compile")
if '%include "include/direct_map.inc"' not in KERNEL or "direct_map_info_record:" not in KERNEL or "direct_map_ranges:" not in KERNEL:
    raise AssertionError("Kernel does not reserve the direct-map planning ABI")
if "extern direct_map_plan_build" not in KERNEL or "call direct_map_plan_build" not in KERNEL:
    raise AssertionError("Direct-map layout planning is not integrated")
if not (KERNEL.index("call memory_map_plan_usable") < KERNEL.index("call direct_map_plan_build") < KERNEL.index("call page_allocator_init")):
    raise AssertionError("Direct-map planning must follow usable-range planning and precede allocator init")
if "call direct_map_plan_address" in KERNEL:
    raise AssertionError("Prospective direct-map addresses must not be dereferenced during startup")
if "call page_access_register_verified" in KERNEL:
    raise AssertionError("A direct-map plan must not register unverified physical-access windows")
if "serial_direct_map_planned" not in KERNEL or "not installed" not in KERNEL:
    raise AssertionError("Startup must describe the direct-map result as planned, not active")
direct_map_code = "\n".join(line.split(";", 1)[0] for line in DIRECT_MAP.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, direct_map_code, re.IGNORECASE):
        raise AssertionError(f"Direct-map planner must not change live CPU/TLB state: {forbidden}")
print("Direct map: validated WB-eligible allocator-RAM layout and prospective address queries only; no PTEs, active mapping, or TLB state changes.")


# Direct-map installer builds an inactive kernel-owned address space only. It
# checks cache policy and ownership, estimates the entire intermediate-table
# budget, commits 2-MiB interiors plus 4-KiB boundaries, and verifies each leaf.
for token in (
    "GLOBAL direct_map_install_target_validate",
    "GLOBAL direct_map_install_estimate",
    "GLOBAL direct_map_install_preflight",
    "GLOBAL direct_map_install",
    "direct_map_validate_cache",
    "direct_map_plan_address",
    "paging_plan_map_4k",
    "paging_commit_map_full",
    "paging_walk_virtual",
    "direct_map_install_bucket_delta",
    "PAGING_MAP_FLAG_LARGE_2M",
    "DIRECT_MAP_INSTALL_FLAG_PARTIAL",
    "DIRECT_MAP_INSTALL_INFO.expected_4k_leaves",
    "DIRECT_MAP_INSTALL_INFO.expected_2m_leaves",
    "DIRECT_MAP_INSTALL_INFO.estimated_table_pages",
    ".install_prefix_loop:",
    ".install_large_loop:",
    ".install_suffix_loop:",
    ".install_verify_failed:",
    "PAGING_FLAG_GLOBAL_PAGES",
    "PAGING_FLAG_PAGE_1G",
    "DIRECT_MAP_INFO.total_bytes",
    "DIRECT_MAP_RANGE_FLAG_VALID",
    ".estimate_canonical_width_ok:",
):
    if token not in DIRECT_MAP_INSTALL:
        raise AssertionError(f"Direct-map installer is missing: {token}")
if "%if DIRECT_MAP_INSTALL_CONTEXT_size != 88" not in DIRECT_MAP_INSTALL_INFO or "%if DIRECT_MAP_INSTALL_INFO_size != 88" not in DIRECT_MAP_INSTALL_INFO:
    raise AssertionError("Direct-map installer ABI sizes changed without review")
for struct_name, expected_size, expected in (
    ("DIRECT_MAP_INSTALL_CONTEXT", 88, {
        "direct_map_info": 0, "cache_policy_info": 8, "target_paging_info": 16,
        "edit_context": 24, "commit_context": 32, "table_alloc_context": 40,
        "page_allocator_info": 48, "plan_scratch": 56, "install_info": 64,
        "install_lock": 72, "flags": 80, "reserved": 84,
    }),
    ("DIRECT_MAP_INSTALL_INFO", 88, {
        "flags": 0, "last_error": 4, "root_physical": 8,
        "expected_4k_leaves": 16, "expected_2m_leaves": 24,
        "estimated_table_pages": 32, "committed_4k_leaves": 40,
        "committed_2m_leaves": 48, "committed_bytes": 56,
        "failed_physical": 64, "current_range": 72, "reserved": 76,
        "allocator_generation": 80,
    }),
):
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", DIRECT_MAP_INSTALL_INFO, re.S)
    if not match:
        raise AssertionError(f"Missing direct-map installer structure {struct_name}")
    widths = {"b": 1, "w": 2, "d": 4, "q": 8}
    actual = {}
    offset = 0
    for field, width, count in re.findall(r"^\s+\.(\w+):\s+res([bwdq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M):
        actual[field] = offset
        offset += widths[width] * int(count)
    if offset != expected_size or actual != expected:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")
if "kernel/mm/direct_map_install.asm" not in BUILD or "kernel-direct-map-install.o" not in BUILD:
    raise AssertionError("Direct-map installer is not assembled")
if '"$BUILD/obj/kernel-direct-map-install.o"' not in BUILD.split("ld.lld", 1)[1]:
    raise AssertionError("Direct-map installer is not linked")
if "tools/test_direct_map_install.py" not in MAKEFILE or "tools/test_direct_map_install.py" not in MAKEFILE.split("py_compile", 1)[1]:
    raise AssertionError("Direct-map installer reference tests are not in make check/py_compile")
if "call address_space_build_inactive" not in KERNEL or "call address_space_build_seal" not in KERNEL:
    raise AssertionError("M175 inactive direct-map + boot-continuity build/seal is not wired into startup")
# Dedicated LAPIC ledger owner is bound to the exact preflighted physical page.
lapic_owner = ADDRESS_SPACE_BUILD.split(
    "address_space_build_validate_mapping_owner:", 1
)[1].split("address_space_build_inactive:", 1)[0]
for token in (
    "cmp r13d, 0x4C415049",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base",
    "PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX",
    ".mapping_owner_classify:",
):
    if token not in lapic_owner:
        raise AssertionError(f"Exact LAPIC ledger-owner validation is missing: {token}")
if "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 40" not in ADDRESS_SPACE_BUILD_ABI or ".nvme_physical_base:" not in ADDRESS_SPACE_BUILD_ABI:
    raise AssertionError("LAPIC owner-context ABI size changed without audit")
if "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base" not in KERNEL:
    raise AssertionError("Startup does not bind LAPIC owner context to the probed MADT base")
if "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE" not in DIRECT_MAP_INSTALL:
    raise AssertionError("Installer success state does not distinguish a completed inactive build")
build_call = KERNEL.index("call address_space_build_inactive")
seal_call = KERNEL.index("call address_space_build_seal")
mapping_smoke_call = KERNEL.index("call page_allocator_inactive_mapping_smoke")
mapping_success_guard = KERNEL.rfind("cmp dword [rel page_allocator_mapping_smoke_status], 0", 0, build_call)
refresh_call = KERNEL.index("call page_allocator_mapping_refresh_access", build_call)
if build_call <= mapping_smoke_call or mapping_success_guard <= mapping_smoke_call:
    raise AssertionError("Inactive address-space build must follow a successful M173 mapping/unmapping smoke")
seal_generation = ADDRESS_SPACE_BUILD.split("address_space_build_seal:", 1)[1].split(
    "GLOBAL address_space_build_prepare_activation", 1
)[0]
for token in (
    "mov r14, [rax + PAGE_ALLOCATOR_INFO.generation]",
    "mov rcx, [r13 + BOOT_MAP_CONTEXT.page_allocator_info]",
    "cmp rax, rcx",
    "cmp r14, rdx",
    "jb .seal_generation",
    "mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], r14",
):
    if token not in seal_generation:
        raise AssertionError(f"Final allocator-generation seal is missing: {token}")

activation_generation = ADDRESS_SPACE_BUILD.split(
    "address_space_build_prepare_activation:", 1
)[1].split("GLOBAL address_space_build_verify_transition_preconditions", 1)[0]
for token in (
    "cmp rdx, [rsp + 144]",
    "ja .activation_allocator",
    "cmp rcx, [rsp + 144]",
    "mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rax",
):
    if token not in activation_generation:
        raise AssertionError(f"Activation final-generation policy is missing: {token}")

transition_generation = ADDRESS_SPACE_BUILD.split(
    "address_space_build_verify_transition_preconditions:", 1
)[1].split("GLOBAL address_space_build_verify_fault_path", 1)[0]
if transition_generation.count("ja .precond_bad_allocator") < 1 or "ja .precond_generation_locked" not in transition_generation:
    raise AssertionError("Transition precondition must treat boot-map generation as a lower bound")

startup_refresh = KERNEL.split("call page_allocator_mapping_refresh_access", 1)[1].split(
    "call address_space_build_seal", 1
)[0]
if "cmp rax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.allocator_generation]" not in startup_refresh or "jb .address_space_access_refresh_failed" not in startup_refresh:
    raise AssertionError("Startup must permit only allocator generations at or above the boot-map baseline")
if not (build_call < refresh_call < seal_call):
    raise AssertionError("Page-access registry reconciliation must occur after both installers and before sealing")
for token in (
    "DIRECT_MAP_INSTALL_CONTEXT.target_paging_info",
    "inactive_root_smoke_target_info",
    "page_allocator_validate_table_owner_claim",
    "page_allocator_mapping_resolve_writable_alias",
    "page_allocator_mapping_table_allocate",
    "page_allocator_mapping_table_release",
    "page_allocator_mapping_refresh_access",
    "page_allocator_inactive_mapping_data_base",
    "PAGE_ACCESS_INFO.mapping_count",
    "PAGE_ACCESS_INFO.allocator_generation",
    "BOOT_MAP_INSTALL_INFO.allocator_generation",
    "serial_address_space_build_ready",
):
    if token not in KERNEL:
        raise AssertionError(f"Inactive address-space startup integration is missing: {token}")
for token in (
    "DIRECT_MAP_INSTALL_INFO.allocator_generation",
    "call direct_map_install",
    "BOOT_MAP_PLAN_INFO.level_count",
    "PAGING_INFO.level_count",
    "call boot_map_install",
    "PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)",
    "address_space_build_validate_mapping_owner",
    "lea rdx, [rel address_space_build_validate_mapping_owner]",
    "PAGING_SPACE_CONTEXT.table_owner_cookie",
    "PAGING_SPACE_CONTEXT.table_owner_validator",
    "call paging_space_register_verified",
):
    if token not in ADDRESS_SPACE_BUILD:
        raise AssertionError(f"M175 inactive build orchestration is missing: {token}")
if re.search(r"mov\s+\[r15\s*\+\s*PAGING_SPACE_CONTEXT\.table_owner_validator\]", ADDRESS_SPACE_BUILD):
    raise AssertionError("M175 must preserve the root-inventory table-owner callback during ledger registration")
if ADDRESS_SPACE_BUILD.index("call direct_map_install") > ADDRESS_SPACE_BUILD.index("call boot_map_install"):
    raise AssertionError("Boot-continuity mappings must be installed after the allocator-RAM direct map")
direct_map_install_code = "\n".join(line.split(";", 1)[0] for line in DIRECT_MAP_INSTALL.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, direct_map_install_code, re.IGNORECASE):
        raise AssertionError(f"Inactive direct-map installer must not change live CPU/TLB state: {forbidden}")
if re.search(r"mov\s+\[[^]]+DIRECT_MAP_INFO\.flags\]\s*,", direct_map_install_code):
    raise AssertionError("Direct-map installer must not modify the prospective DIRECT_MAP_INFO flags")
if ".leaf_count_done:" not in DIRECT_MAP_INSTALL or DIRECT_MAP_INSTALL.index(".leaf_count_done:") > DIRECT_MAP_INSTALL.index("call paging_walk_virtual"):
    raise AssertionError("Installer must record a published leaf before independent post-commit verification")
if "(1 << 8)" not in DIRECT_MAP_INSTALL:
    raise AssertionError("Direct-map leaf verification must reject global entries")
print("Direct-map installer: preflights exact 4-KiB/2-MiB leaf mix and table budget; builds and independently verifies only an inactive kernel-owned root; startup installs only into the inactive root; active CPU/TLB state remains untouched.")


# Read-only PAT/MTRR capture and effective-WB proof gate the prospective
# direct-map plan. The cache snapshot is never used to write cache state.
for token in (
    "GLOBAL cache_policy_capture", "GLOBAL cache_policy_verify_live_snapshot", "GLOBAL cache_policy_range_is_wb",
    "rdmsr", "0x277", "0xFE", "0x2FF", "CACHE_POLICY_INFO.cr0_snapshot",
    "CACHE_TYPE_UC_MINUS", "CACHE_POLICY_FLAG_PAT0_WB",
    ".capture_variable_loop", ".type_variable_loop", ".wb_segment_loop",
):
    if token not in CACHE_POLICY:
        raise AssertionError(f"Cache-policy verifier is missing: {token}")
cache_policy_code = "\n".join(line.split(";", 1)[0] for line in CACHE_POLICY.splitlines())
for forbidden in (r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, cache_policy_code, re.IGNORECASE):
        raise AssertionError(f"Cache-policy verifier must be read-only: {forbidden}")
cache_policy_live_code = CACHE_POLICY.split("cache_policy_verify_live_snapshot:", 1)[1].split("cache_policy_range_is_wb:", 1)[0]
for token in (
    "mov ecx, 0x277", "mov ecx, 0xFE", "mov ecx, 0x2FF",
    "mov ecx, 0x250", "add ecx, 0x268", "add ecx, 0x200",
    "CACHE_POLICY_INFO.fixed_mtrrs", "CACHE_MTRR_RANGE.base",
    "CACHE_MTRR_RANGE.end", "CACHE_MTRR_RANGE.memory_type",
    "CACHE_MTRR_RANGE.flags", "CACHE_POLICY_ERROR_MSR",
):
    if token not in cache_policy_live_code:
        raise AssertionError(f"Live PAT/MTRR freshness verifier is missing: {token}")
for forbidden in (r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, cache_policy_live_code, re.IGNORECASE):
        raise AssertionError(f"Live PAT/MTRR freshness verifier must be read-only: {forbidden}")
if "call cache_policy_range_is_wb" not in (ROOT / "kernel/mm/address_space_build.asm").read_text():
    raise AssertionError("Transition range walk does not require effective WB cache proof")
if "test rax, ((1 << 29) | (1 << 30))" not in CACHE_POLICY or "test eax, (1 << 31)" not in CACHE_POLICY:
    raise AssertionError("Cache policy must require CR0.PG and clear CR0.CD/NW")
if ".wb_pat_wc:\n    ; PAT has its own WC encoding; MTRR_CAP.WC is unrelated to PAT entries.\n    jmp .wb_pat_type_ok" not in CACHE_POLICY:
    raise AssertionError("PAT WC validation must not depend on MTRR WC capability")
for label, end_label in (
    (".capture_default_ok:", ".capture_fixed_done:"),
    (".capture_fixed_type_loop:", ".capture_fixed_done:"),
    (".capture_variable_type_ok:", ".capture_variable_next:"),
):
    body = CACHE_POLICY.split(label, 1)[1].split(end_label, 1)[0]
    if "CACHE_TYPE_UC_MINUS" in body:
        raise AssertionError(f"UC- is reserved in MTRRs and must not be accepted in {label}")
cache_structs = {
    "CACHE_MTRR_RANGE": (24, {"base": 0, "end": 8, "memory_type": 16, "flags": 20}),
    "CACHE_POLICY_INFO": (152, {
        "flags": 0, "last_error": 4, "physical_address_bits": 8,
        "variable_count": 12, "variable_capacity": 16, "reserved0": 20,
        "ranges_pointer": 24, "pat_msr": 32, "mtrr_cap": 40,
        "mtrr_def_type": 48, "fixed_mtrrs": 56, "cr0_snapshot": 144,
    }),
}
for struct_name, (expected_size, expected_fields) in cache_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", CACHE_POLICY_INFO, re.S)
    if not match:
        raise AssertionError(f"Missing cache-policy structure {struct_name}")
    actual = {}
    offset = 0
    for field, width, count in re.findall(r"^\s+\.(\w+):\s+res([bwdq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M):
        actual[field] = offset
        offset += {"b": 1, "w": 2, "d": 4, "q": 8}[width] * int(count)
    if actual != expected_fields or offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")
if "CPU_FEAT_MTRR             18" not in CPU_INFO or "CPU_FEAT_PAT              19" not in CPU_INFO:
    raise AssertionError("CPU capability ABI lacks MTRR/PAT feature bits")
if "test edx, (1 << 12)" not in CPUID or "test edx, (1 << 16)" not in CPUID:
    raise AssertionError("CPUID leaf 1 does not detect MTRR/PAT support")
if "kernel/mm/cache_policy.asm" not in BUILD or "kernel-cache-policy.o" not in BUILD:
    raise AssertionError("Cache-policy module is not assembled and linked")
if "tools/test_cache_policy.py" not in MAKEFILE or "tools/test_cache_policy.py" not in MAKEFILE.split("py_compile", 1)[1]:
    raise AssertionError("Cache-policy reference tests are not in make check/py_compile")
if "DIRECT_MAP_FLAG_CACHE_WB_VERIFIED" not in DIRECT_MAP_INFO:
    raise AssertionError("Direct-map ABI is missing its effective-WB proof marker")
if "GLOBAL direct_map_validate_cache" not in DIRECT_MAP or "cache_policy_range_is_wb" not in DIRECT_MAP:
    raise AssertionError("Direct-map cache-policy validation is missing")
for token in ("DM_CACHE_DISJOINT 0, 8, 112, 120", "DM_CACHE_DISJOINT 16, 24, 128, 136",
              "CACHE_POLICY_INFO.physical_address_bits", "DIRECT_MAP_FLAG_CACHE_WB_VERIFIED"):
    if token not in DIRECT_MAP:
        raise AssertionError(f"Direct-map/cache-policy metadata validation missing: {token}")
for token in ("extern cache_policy_capture", "call cache_policy_capture",
              "extern direct_map_validate_cache", "call direct_map_validate_cache",
              "cache_policy_info_record:", "cache_mtrr_ranges:",
              "serial_direct_map_cache_verified", "serial_direct_map_cache_unavailable"):
    if token not in KERNEL:
        raise AssertionError(f"Cache-policy startup integration missing: {token}")
if not (KERNEL.index("call direct_map_plan_build") < KERNEL.index("call cache_policy_capture") < KERNEL.index("call direct_map_validate_cache") < KERNEL.index("call page_allocator_init")):
    raise AssertionError("Cache policy must verify the direct-map plan after planning and before allocator startup")
if not (KERNEL.index("call direct_map_validate_cache") < KERNEL.index("call page_allocator_init")
        < KERNEL.index("call page_allocator_inactive_root_smoke")
        < KERNEL.index("call page_allocator_inactive_mapping_smoke")
        < KERNEL.index("call address_space_build_inactive")):
    raise AssertionError("The complete inactive address-space build must follow cache proof and inactive-root allocator smoke tests")
if "call direct_map_install" in KERNEL or "call boot_map_install" in KERNEL:
    raise AssertionError("Individual map installers must be called only by the address-space orchestrator")
if not (ADDRESS_SPACE_BUILD.index("call direct_map_install") < ADDRESS_SPACE_BUILD.index("call boot_map_install")):
    raise AssertionError("Allocator-RAM direct map must be installed before boot-continuity ranges")
print("Cache policy: read-only PAT/MTRR snapshot, CR0 normal-cache gate, MTRR/PAT type validation, effective-WB interval checks, and direct-map proof marker; startup installation remains confined to a private inactive root.")

# Boot-continuity ranges are planned before allocator startup, then installed
# into the private inactive root by the combined address-space builder.
boot_map_structs = {
    "BOOT_MAP_RANGE": (24, {
        "base": 0, "length": 8, "map_flags": 16, "owner_id": 20,
    }),
    "BOOT_MAP_PLAN_INFO": (88, {
        "flags": 0, "last_error": 4, "range_count": 8, "range_capacity": 12,
        "level_count": 16, "reserved": 20, "ranges_pointer": 24,
        "total_pages": 32, "total_bytes": 40, "table_pages": 48,
        "kernel_pages": 56, "loader_pages": 64, "acpi_pages": 72,
        "framebuffer_pages": 80,
    }),
    "BOOT_MAP_INSTALL_INFO": (72, {
        "flags": 0, "last_error": 4, "root_physical": 8,
        "expected_pages": 16, "committed_pages": 24, "committed_bytes": 32,
        "estimated_table_pages": 40, "failed_physical": 48,
        "current_range": 56, "plan_error": 60, "allocator_generation": 64,
    }),
    "BOOT_MAP_CONTEXT": (120, {
        "boot_info": 0, "memory_map_info": 8, "cache_policy_info": 16,
        "target_paging_info": 24, "direct_map_install_info": 32,
        "edit_context": 40, "commit_context": 48, "table_alloc_context": 56,
        "page_allocator_info": 64, "plan_info": 72, "install_info": 80,
        "install_lock": 88, "ranges_pointer": 96, "ranges_capacity": 104,
        "flags": 108, "reserved": 112,
    }),
}
for struct_name, (expected_size, expected_fields) in boot_map_structs.items():
    match = re.search(rf"struc {struct_name}\n(.*?)endstruc", BOOT_MAP_INFO, re.S)
    if not match:
        raise AssertionError(f"Missing boot-map structure {struct_name}")
    actual = {}
    offset = 0
    for field, width, count in re.findall(r"^\s+\.(\w+):\s+res([bwdq])\s+(\d+)(?:\s*;.*)?$", match.group(1), re.M):
        actual[field] = offset
        offset += {"b": 1, "w": 2, "d": 4, "q": 8}[width] * int(count)
    if actual != expected_fields or offset != expected_size:
        raise AssertionError(f"Unexpected {struct_name} layout: size={offset}, fields={actual}")
if "%if BOOT_MAP_PLAN_INFO_size != 88" not in BOOT_MAP_INFO:
    raise AssertionError("Boot-map plan info must include all eight qword counters")
for token in (
    "GLOBAL boot_map_descriptor_find", "GLOBAL boot_map_target_validate",
    "GLOBAL boot_map_plan_build", "GLOBAL boot_map_install",
    "BOOT_MAP_FLAG_PLAN_ONLY", "PAGING_MAP_FLAG_NX",
    "EFI_ACPI_RECLAIM_MEMORY", "EFI_ACPI_MEMORY_NVS",
    "EFI_MEMORY_MAPPED_IO", "CACHE_TYPE_UC", "MEMORY_MAP_DESCRIPTOR_MIN",
    "MEMORY_MAP_DESCRIPTOR_MAX", "BI_MEMORY_DESCRIPTOR_SIZE",
    "BI_MEMORY_DESCRIPTOR_VERSION", "__kernel_header_start",
    "__kernel_text_start", "__kernel_rodata_start", "__kernel_data_start",
    "__kernel_memory_end", "boot_map_normalize_ranges", "boot_map_estimate_tables",
    "paging_plan_map_4k", "paging_commit_map_full", "paging_walk_virtual",
):
    if token not in BOOT_MAP:
        raise AssertionError(f"Boot-continuity mapping source is missing {token}")
for token in (".kernel_header ALIGN(4096)", ".text ALIGN(4096)",
              ".rodata ALIGN(4096)", ".data ALIGN(4096)",
              ".bss ALIGN(4096) (NOLOAD)",
              "__kernel_memory_size = __kernel_memory_end - __image_start;"):
    if token not in LINKER:
        raise AssertionError(f"Kernel section protection layout is missing {token}")
if "kernel/mm/boot_map.asm" not in BUILD or "kernel-boot-map.o" not in BUILD:
    raise AssertionError("Boot-continuity module is not assembled and linked")
if '"$BUILD/obj/kernel-boot-map.o"' not in BUILD.split("ld.lld", 1)[1]:
    raise AssertionError("Boot-continuity module is not linked into the kernel")
if "tools/test_boot_map.py" not in MAKEFILE or "tools/test_boot_map.py" not in MAKEFILE.split("py_compile", 1)[1]:
    raise AssertionError("Boot-continuity reference tests are not in make check/py_compile")
for token in (
    '%include "include/boot_map.inc"', "extern boot_map_plan_build",
    "call boot_map_plan_build", "boot_map_plan_info_record:",
    "boot_map_context_record:", "boot_map_ranges:",
    "serial_boot_map_planned", "not installed",
):
    if token not in KERNEL:
        raise AssertionError(f"Boot-continuity startup planning is missing {token}")
if "call boot_map_install" in KERNEL:
    raise AssertionError("Boot-map install must remain encapsulated by the address-space builder")
if "call boot_map_install" not in ADDRESS_SPACE_BUILD:
    raise AssertionError("The address-space builder must install the planned boot-continuity ranges")
if not (KERNEL.index("call direct_map_validate_cache") < KERNEL.index("call boot_map_plan_build")
        < KERNEL.index("call page_allocator_init") < KERNEL.index("call address_space_build_inactive")):
    raise AssertionError("Boot-continuity plan must precede allocator startup and later inactive-root installation")
boot_map_code = "\n".join(line.split(";", 1)[0] for line in BOOT_MAP.splitlines())
for forbidden in (r"\bmov\s+cr[0-4]\s*,", r"\bwrmsr\b", r"\binvlpg\b", r"\binvpcid\b"):
    if re.search(forbidden, boot_map_code, re.IGNORECASE):
        raise AssertionError(f"Boot-continuity subsystem must not alter active CPU/TLB state: {forbidden}")
for token in (
    "cmp eax, [r13 + MEMORY_MAP_INFO.descriptor_count]",
    "cmp rax, MEMORY_MAP_DESCRIPTOR_MIN", "cmp rax, MEMORY_MAP_DESCRIPTOR_MAX",
    "cmp rcx, MEMORY_MAP_BUFFER_CAPACITY", "mov ecx, PAGING_MAP_FLAG_NX",
    "BOOT_MAP_OWNER_KERNEL_TEXT", "BOOT_MAP_OWNER_KERNEL_RODATA",
    "BOOT_MAP_OWNER_KERNEL_DATA", "BOOT_MAP_OWNER_FRAMEBUFFER",
    "mov rbp, [rsp + 32]", "mov dword [rbp + BOOT_MAP_PLAN_INFO.flags], (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)",
):
    if token not in BOOT_MAP:
        raise AssertionError(f"Boot-map validation/permission invariant is missing: {token}")
print("Boot continuity: page-separated W^X kernel sections, read-only boot metadata/ACPI, UC framebuffer, bounded descriptor ABI checks; installed only in a private inactive root with no active-root or CR3/TLB change.")


# ACPI MCFG parsing inventories PCIe ECAM windows without accessing device MMIO.
MCFG = (ROOT / "kernel/firmware/mcfg.asm").read_text()
MCFG_INFO = (ROOT / "include/mcfg_info.inc").read_text()
if "%include \"include/mcfg_info.inc\"" not in KERNEL:
    raise AssertionError("Kernel does not include the MCFG_INFO layout")
if "extern mcfg_parse" not in KERNEL or "call mcfg_parse" not in KERNEL:
    raise AssertionError("MCFG parser is not integrated into kernel startup")
if "MCFG_INFO_size != (MCFG_INFO_ALLOCATIONS_OFFSET + MCFG_MAX_ALLOCATIONS * MCFG_ALLOCATION_SIZE)" not in MCFG_INFO:
    raise AssertionError("MCFG_INFO layout is not compile-time constrained")
for token in (
    'cmp dword [r12], 0x4746434D', "cmp r15d, 44", "cmp r15d, 0x00100000",
    "cmp qword [r12 + 36], 0", "test r8, 0xFFFFF", "cmp r11d, ebp",
    "cmp dword [r14 + MCFG_ALLOCATION.reserved], 0", "add r9, rax",
    "MCFG_MAX_ALLOCATIONS", "MCFG_FLAG_PARTIAL", "MCFG_FLAG_TRUNCATED",
):
    if token not in MCFG:
        raise AssertionError(f"MCFG parser is missing bounded ECAM validation: {token}")
if "kernel/firmware/mcfg.asm" not in BUILD or "kernel-mcfg.o" not in BUILD:
    raise AssertionError("MCFG parser is not assembled and linked")
if "mcfg_info_record:" not in KERNEL or "resb MCFG_INFO_size" not in KERNEL:
    raise AssertionError("MCFG summary record is not reserved in kernel BSS")
for forbidden in ("out dx", "wrmsr", "mov cr3", "invlpg"):
    if forbidden in MCFG.lower():
        raise AssertionError(f"MCFG metadata parser unexpectedly accesses hardware: {forbidden}")
print("PCIe MCFG: checksum/range-validated 1 MiB-aligned ECAM window inventory; MMIO remains unmapped and untouched.")


# PCIe ECAM address derivation is bounded arithmetic only; it must not perform MMIO.
PCIE_ECAM_ADDRESS = (ROOT / "kernel/bus/pcie_ecam_address.asm").read_text()
if "kernel/bus/pcie_ecam_address.asm" not in BUILD or "kernel-pcie-ecam-address.o" not in BUILD:
    raise AssertionError("PCIe ECAM address calculator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-address.o"') != 3:
    raise AssertionError("PCIe ECAM address calculator must be linked into both kernel outputs")
for token in (
    "GLOBAL pcie_ecam_calculate_address", "MCFG_FLAG_TABLE_VALID",
    "MCFG_FLAG_HAS_ALLOCATIONS", "MCFG_MAX_ALLOCATIONS",
    "cmp r14d, 31", "cmp r15d, 7", "cmp ebp, 4092",
    "test ebp, 3", "MCFG_ALLOCATION.segment_group",
    "MCFG_ALLOCATION.start_bus", "MCFG_ALLOCATION.end_bus",
    "MCFG_ALLOCATION.base_address",
):
    if token not in PCIE_ECAM_ADDRESS:
        raise AssertionError(f"PCIe ECAM address calculation is missing bound: {token}")
pcie_ecam_code = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_ADDRESS.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bwrmsr\b"):
    if re.search(forbidden, pcie_ecam_code, re.IGNORECASE):
        raise AssertionError(f"PCIe ECAM address calculator must not access MMIO/ports/CPU state: {forbidden}")
print("PCIe ECAM: bounded physical-address derivation only; ECAM mapping and MMIO access remain disabled.")


# ECAM address validation must reject addresses outside CPUID MAXPHYADDR.
PCIE_ECAM_WIDTH = (ROOT / "kernel/bus/pcie_ecam_width.asm").read_text()
if "kernel/bus/pcie_ecam_width.asm" not in BUILD or "kernel-pcie-ecam-width.o" not in BUILD:
    raise AssertionError("PCIe ECAM physical-width validator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-width.o"') != 3:
    raise AssertionError("PCIe ECAM physical-width validator must be linked into both kernel outputs")
for token in (
    'GLOBAL pcie_ecam_validate_physical_address',
    'pcie_ecam_validate_physical_address:',
    'CPU_INFO.max_extended_leaf', '0x80000008',
    'CPU_INFO.physical_address_bits', 'cmp ecx, 36', 'cmp ecx, 52',
    'shl rax, cl', 'cmp rsi, rax', 'jae .invalid',
):
    if token not in PCIE_ECAM_WIDTH:
        raise AssertionError(f"PCIe ECAM physical-width validation is missing bound: {token}")
pcie_ecam_width_code = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_WIDTH.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bwrmsr\b"):
    if re.search(forbidden, pcie_ecam_width_code, re.IGNORECASE):
        raise AssertionError(f"PCIe ECAM physical-width validator must not access hardware state: {forbidden}")
print("PCIe ECAM: candidate address checked against CPUID MAXPHYADDR; MMIO remains unmapped and untouched.")


# PCIe ECAM UC aperture preflight binds a retained MCFG range to the live
# MAXPHYADDR and PAT[3]=UC proof. It still does not install page tables.
PCIE_ECAM_UC = (ROOT / "kernel/bus/pcie_ecam_uc.asm").read_text()
if "kernel/bus/pcie_ecam_uc.asm" not in BUILD or "kernel-pcie-ecam-uc.o" not in BUILD:
    raise AssertionError("PCIe ECAM UC aperture preflight is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-uc.o"') != 3:
    raise AssertionError("PCIe ECAM UC aperture preflight must be linked into both kernel outputs")
for token in (
    "GLOBAL pcie_ecam_validate_uc_aperture", "MCFG_FLAG_TABLE_VALID",
    "MCFG_FLAG_HAS_ALLOCATIONS", "MCFG_FLAG_MALFORMED",
    "MCFG_MAX_ALLOCATIONS", "MCFG_ALLOCATION.base_address",
    "MCFG_ALLOCATION.start_bus", "MCFG_ALLOCATION.end_bus",
    "CPU_INFO.physical_address_bits", "pcie_ecam_validate_physical_address",
    "cache_policy_range_is_uc",
):
    if token not in PCIE_ECAM_UC:
        raise AssertionError(f"PCIe ECAM UC aperture preflight is missing {token}")
PCIE_ECAM_UC_CODE = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_UC.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bwrmsr\b", r"\bmovnti\b"):
    if re.search(forbidden, PCIE_ECAM_UC_CODE, re.IGNORECASE):
        raise AssertionError(f"PCIe ECAM UC preflight must not access hardware or memory: {forbidden}")
CACHE_POLICY = (ROOT / "kernel/mm/cache_policy.asm").read_text()
if "GLOBAL cache_policy_range_is_uc" not in CACHE_POLICY or "CACHE_POLICY_ERROR_NOT_UC" not in CACHE_POLICY:
    raise AssertionError("Cache policy does not expose a fail-closed PAT[3]=UC range proof")
if "CACHE_POLICY_ERROR_NOT_UC" not in (ROOT / "include/cache_policy.inc").read_text():
    raise AssertionError("Cache-policy UC error code is not declared in the ABI")
if "tools/test_ecam_uc_aperture.py" not in MAKEFILE:
    raise AssertionError("PCIe ECAM UC aperture reference tests are not in make check")
print("PCIe ECAM: full MCFG aperture checked against MAXPHYADDR and current PAT[3]=UC; mapping, ownership assignment, and MMIO access remain disabled.")
# PCIe ECAM resource-ownership gate: requires one complete EFI MMIO descriptor
# and rejects conflicting descriptor aliases and boot-owned reservations.
PCIE_ECAM_OWNERSHIP = (ROOT / "kernel/bus/pcie_ecam_ownership.asm").read_text()
if "kernel/bus/pcie_ecam_ownership.asm" not in BUILD or "kernel-pcie-ecam-ownership.o" not in BUILD:
    raise AssertionError("PCIe ECAM resource-ownership validator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-ownership.o"') != 3:
    raise AssertionError("PCIe ECAM resource-ownership validator must be linked into both kernel outputs")
for token in (
    "GLOBAL pcie_ecam_validate_resource_ownership", "MCFG_FLAG_TABLE_VALID",
    "MEMORY_MAP_FLAG_VALID", "MEMORY_MAP_INFO.stored_count",
    "EFI_MEMORY_MAPPED_IO", "MEMORY_RANGE_FLAG_MMIO", "EFI_MEMORY_UC",
    "EFI_MEMORY_WB", "MEMORY_MAP_MAX_RESERVATIONS",
):
    if token not in PCIE_ECAM_OWNERSHIP:
        raise AssertionError(f"PCIe ECAM resource-ownership validator is missing {token}")
PCIE_ECAM_OWNERSHIP_CODE = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_OWNERSHIP.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\brdmsr\b", r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bmovnti\b"):
    if re.search(forbidden, PCIE_ECAM_OWNERSHIP_CODE, re.IGNORECASE):
        raise AssertionError(f"PCIe ECAM ownership preflight must not access hardware: {forbidden}")
if "tools/test_ecam_resource_ownership.py" not in MAKEFILE:
    raise AssertionError("PCIe ECAM resource-ownership reference tests are not in make check")
print("PCIe ECAM: exactly one UC-capable EFI MMIO owner required; overlapping memory descriptors and boot reservations rejected; mapping and hardware access remain disabled.")

# BSP Local APIC ownership preflight: validate the MADT page against the complete
# UEFI memory inventory before the alias-guarded registry claim.
LAPIC_OWNERSHIP = (ROOT / "kernel/bus/lapic_ownership.asm").read_text()
if "kernel/bus/lapic_ownership.asm" not in BUILD or "kernel-lapic-ownership.o" not in BUILD:
    raise AssertionError("BSP Local APIC ownership validator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-lapic-ownership.o"') != 3:
    raise AssertionError("BSP Local APIC ownership validator must be linked into both kernel outputs")
for token in (
    "GLOBAL lapic_validate_resource_ownership", "GLOBAL lapic_mapping_target_validate", "MADT_FLAG_VALID",
    "MADT_FLAG_TRUNCATED", "MADT_INFO.local_apic_address",
    "MEMORY_MAP_FLAG_VALID", "MEMORY_MAP_INFO.stored_count",
    "EFI_MEMORY_MAPPED_IO", "MEMORY_RANGE_FLAG_MMIO",
    "MEMORY_RANGE_FLAG_MAP_INELIGIBLE", "EFI_MEMORY_UC",
    "MEMORY_MAP_MAX_RESERVATIONS", "fixed_records_disjoint",
    "inventory_storage_disjoint",
    "cmp esi, 0x4C415049",
    "PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD",
    "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base",
):
    if token not in LAPIC_OWNERSHIP:
        raise AssertionError(f"BSP Local APIC ownership validator is missing {token}")
LAPIC_OWNERSHIP_CODE = "\n".join(line.split(";", 1)[0] for line in LAPIC_OWNERSHIP.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\brdmsr\b", r"\bwrmsr\b",
                  r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b"):
    if re.search(forbidden, LAPIC_OWNERSHIP_CODE, re.IGNORECASE):
        raise AssertionError(f"BSP Local APIC ownership preflight must remain metadata-only: {forbidden}")
if "tools/test_lapic_resource_ownership.py" not in MAKEFILE:
    raise AssertionError("BSP Local APIC ownership reference tests are not in make check")
print("BSP Local APIC: exact UC MMIO ownership and xAPIC mapping target are validated; startup conditionally maps only the xAPIC page in the inactive root and never dereferences it.")



# PCIe ECAM authorization composes every earlier preflight with the exclusive
# resource registry under a caller-provided global alias/map-mutation guard.
PCIE_ECAM_AUTH = (ROOT / "kernel/bus/pcie_ecam_auth.asm").read_text()
PCIE_ECAM_AUTH_ABI = (ROOT / "include/pcie_ecam_auth.inc").read_text()
if "kernel/bus/pcie_ecam_auth.asm" not in BUILD or "kernel-pcie-ecam-auth.o" not in BUILD:
    raise AssertionError("PCIe ECAM authorization transaction is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-auth.o"') != 3:
    raise AssertionError("PCIe ECAM authorization transaction must be linked into both kernel outputs")
for token in (
    "GLOBAL pcie_ecam_authorize_resource",
    "call pcie_ecam_validate_uc_aperture",
    "call pcie_ecam_validate_resource_ownership",
    "PCIE_ECAM_ALIAS_GUARD_BEGIN",
    "call mmio_registry_claim",
    "PCIE_ECAM_ALIAS_GUARD_END",
):
    if token not in PCIE_ECAM_AUTH:
        raise AssertionError(f"PCIe ECAM authorization is missing transaction step: {token}")
_auth_uc = PCIE_ECAM_AUTH.index("call pcie_ecam_validate_uc_aperture")
_auth_ownership = PCIE_ECAM_AUTH.index("call pcie_ecam_validate_resource_ownership")
_auth_begin = PCIE_ECAM_AUTH.index("mov rdi, PCIE_ECAM_ALIAS_GUARD_BEGIN")
_auth_claim = PCIE_ECAM_AUTH.index("call mmio_registry_claim")
_auth_end = PCIE_ECAM_AUTH.index("mov rdi, PCIE_ECAM_ALIAS_GUARD_END")
if not (_auth_uc < _auth_ownership < _auth_begin < _auth_claim < _auth_end):
    raise AssertionError("PCIe ECAM authorization checks/claim/guard are not ordered")
if "PCIE_ECAM_AUTH_CONTEXT_size != 80" not in PCIE_ECAM_AUTH_ABI:
    raise AssertionError("PCIe ECAM authorization context ABI size changed")
if "pcie_ecam_authorize_resource" in KERNEL:
    raise AssertionError("PCIe ECAM authorization must remain disconnected from startup")
PCIE_ECAM_AUTH_CODE = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_AUTH.splitlines())
for forbidden in (r"\bin\s+", r"\bout\s+", r"\brdmsr\b", r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bpaging_commit_map", r"\bpci_(?:read|write)"):
    if re.search(forbidden, PCIE_ECAM_AUTH_CODE, re.IGNORECASE):
        raise AssertionError(f"PCIe ECAM authorization must not map or access hardware: {forbidden}")
if "tools/test_ecam_authorization.py" not in MAKEFILE:
    raise AssertionError("PCIe ECAM authorization reference tests are not in make check")
print("PCIe ECAM authorization: CPU/UC and UEFI ownership gates precede alias-guarded registry claims; mapping and device access remain disabled.")

# M70: a callable ECAM read must prove the live claim, current translation,
# and PAT[3]=UC before its sole volatile dword load. It remains opt-in.
PCIE_ECAM_READ = (ROOT / "kernel/bus/pcie_ecam_read.asm").read_text()
PCIE_ECAM_READ_ABI = (ROOT / "include/pcie_ecam_auth.inc").read_text()
if "kernel/bus/pcie_ecam_read.asm" not in BUILD or "kernel-pcie-ecam-read.o" not in BUILD:
    raise AssertionError("Verified read-only PCIe ECAM access is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-pcie-ecam-read.o"') != 3:
    raise AssertionError("PCIe ECAM read backend must be linked into both kernel outputs")
for token in (
    "GLOBAL pcie_ecam_read32",
    "call paging_global_lock_is_owned",
    "call paging_capture_context",
    "call pcie_ecam_validate_uc_aperture",
    "call pcie_ecam_calculate_address",
    "call mmio_registry_authorize_mapping",
    "MMIO_RESOURCE_KIND_ECAM",
    "call paging_walk_virtual",
    "PAGING_RESULT.physical_address",
    "PAGING_RESULT.effective_flags",
    "PAGING_RESULT.leaf_entry",
    "cache_policy_range_is_uc",
    "PAGING_RESULT.page_size",
):
    if token not in PCIE_ECAM_READ:
        raise AssertionError(f"ECAM read backend is missing validation: {token}")
if "PCIE_ECAM_READ_CONTEXT_size != 80" not in PCIE_ECAM_READ_ABI:
    raise AssertionError("ECAM read-context ABI size changed")
READ_CODE = "\n".join(line.split(";", 1)[0] for line in PCIE_ECAM_READ.splitlines())
for forbidden in (
    r"\bin\s+", r"\bout\s+", r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,",
    r"\binvlpg\b", r"\bpaging_commit_map", r"\bpci_config_write",
):
    if re.search(forbidden, READ_CODE, re.IGNORECASE):
        raise AssertionError(f"ECAM read backend must not configure hardware or mutate paging: {forbidden}")
if re.search(r"mov\s+(?:byte\s+|dword\s+|qword\s+)?\[(?!rsp\b)[^]]*\]\s*,", READ_CODE, re.IGNORECASE):
    raise AssertionError("ECAM read backend must not store through a non-stack memory address")
if "call pcie_ecam_read32" in KERNEL or "call pcie_ecam_authorize_resource" in KERNEL:
    raise AssertionError("PCIe ECAM authorization/access must remain disconnected from startup")
if "tools/test_ecam_read.py" not in MAKEFILE:
    raise AssertionError("PCIe ECAM read reference/source tests are not in make check")
print("PCIe ECAM read: exact ECAM claim, live translation, supervisor/RW/NX, PAT[3]=UC, and complete leaf coverage are required before one read-only dword load.")

# Global page-table alias guard: its inventory is caller-supplied and closed
# world; the primitive itself must remain detached from startup/hardware access.
PAGING_ALIAS_GUARD = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text()
PAGING_ALIAS_GUARD_ABI = (ROOT / "include/paging_alias_guard.inc").read_text()
PAGING_SMP = (ROOT / "kernel/mm/paging_smp.asm").read_text()
if "kernel/mm/paging_alias_guard.asm" not in BUILD or "kernel-paging-alias-guard.o" not in BUILD:
    raise AssertionError("Global page-table alias guard is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-paging-alias-guard.o"') != 3:
    raise AssertionError("Page-table alias guard must be linked into both kernel outputs")
for token in (
    "GLOBAL paging_alias_guard_callback",
    "GLOBAL paging_alias_guard_refresh_locked",
    "GLOBAL paging_global_mutation_lock",
    "cmp rdi, 5",
    ".manifest_refresh_success:",
    "call paging_alias_guard_held_for_range",
    "refresh scans rebuild, not verify, the manifest",
    "call paging_global_lock_try_acquire",
    "PAGING_ROOT_SET_FLAGS_REQUIRED",
    "PAGING_ROOT_FLAG_FIRMWARE_COVERED",
    "call paging_alias_scan_table",
    "PAGING_ALIAS_GUARD_MAX_TABLES",
    "PAGING_INFO.level_count",
    "PAGING_INFO.physical_address_bits",
):
    if token not in PAGING_ALIAS_GUARD and token not in PAGING_ALIAS_GUARD_ABI and token not in PAGING_SMP:
        raise AssertionError(f"Page-table alias guard is missing {token}")
FULL_PAGING_COMMIT = (ROOT / "kernel/mm/paging_commit_full.asm").read_text()
if "GLOBAL paging_commit_map_4k_guarded" not in FULL_PAGING_COMMIT:
    raise AssertionError("Full paging commit lacks the guarded 4-KiB publication entry")
if "call paging_alias_guard_held_for_range" not in FULL_PAGING_COMMIT:
    raise AssertionError("Guarded full commit must borrow only an exact active range guard")
guarded_entry = FULL_PAGING_COMMIT.split("paging_commit_map_4k_guarded:", 1)[1].split("paging_commit_map_full:", 1)[0]
for token in ("call paging_alias_guard_held_for_range", "PAGING_EDIT_PLAN.physical_address", "mov esi, 4096", "PAGING_ERROR_COMMIT_LOCKED"):
    if token not in guarded_entry:
        raise AssertionError(f"Guarded commit entry does not enforce its exact BEGIN tuple: {token}")
if ".full_success_lock_borrowed:" not in FULL_PAGING_COMMIT:
    raise AssertionError("Guarded full commit must retain the borrowed lock after PTE publication")
if "call paging_global_lock_release" in FULL_PAGING_COMMIT.split(".full_success_lock_borrowed:", 1)[1].split(".full_active_root:", 1)[0]:
    raise AssertionError("Guarded full commit must leave the lock held for manifest refresh")
for writer_name, writer_text in (
    ("4-KiB commit", (ROOT / "kernel/mm/paging_commit.asm").read_text()),
    ("full commit", (ROOT / "kernel/mm/paging_commit_full.asm").read_text()),
    ("unmap", (ROOT / "kernel/mm/paging_unmap.asm").read_text()),
):
    if "EXTERN paging_global_mutation_lock" not in writer_text or "cmp r" not in writer_text or "paging_global_mutation_lock]" not in writer_text:
        raise AssertionError(f"{writer_name} does not enforce the shared page-table mutation lock")
if "call paging_alias_guard_callback" not in KERNEL or "mov edi, 3" not in KERNEL:
    raise AssertionError("Startup must use only the validate-and-seal root-inventory alias-guard operation")
if KERNEL.index("call paging_alias_guard_callback") > KERNEL.index("call mmio_registry_init"):
    raise AssertionError("The MMIO registry must be initialized only after the complete root scan")
# M219 adds exactly one NVMe BAR0 claim BEGIN/END pair after the LAPIC claim.
# M220 adds one NVMe mapping BEGIN with success/abort END sites.
if KERNEL.count("mov edi, 1") != 4 or KERNEL.count("mov edi, 2") != 6:
    raise AssertionError("Startup must have one LAPIC and one NVMe claim BEGIN/END, plus one LAPIC and one NVMe mapping BEGIN with success/abort END sites")
if KERNEL.count("call mmio_registry_claim") != 2:
    raise AssertionError("Startup must make exactly one LAPIC and one NVMe registry claim")
_nvme_claim = KERNEL.split("; M219: claim the first two NVMe BAR0 pages", 1)[1].split(".nvme_claim_done:", 1)[0]
for _token in ("MMIO_REGISTRY_FLAG_READY", "mov edi, 1", "call mmio_registry_claim", "MMIO_RESOURCE_KIND_OTHER",
               "call mmio_registry_authorize_mapping", "PAGING_MAP_FLAG_PCD", "mov edi, 2", "jne .lapic_claim_transaction_fatal"):
    if _token not in _nvme_claim:
        raise AssertionError(f"NVMe BAR0 claim transaction is missing {_token}")
if "mov rdi, [rel nvme_mmio" in _nvme_claim or "call paging_commit" in _nvme_claim:
    raise AssertionError("M219 NVMe claim must not map or access controller registers")
lapic_begin = KERNEL.index("mov edi, 1", KERNEL.index("call mmio_registry_init"))
lapic_claim = KERNEL.index("call mmio_registry_claim")
lapic_end = KERNEL.index("mov edi, 2", lapic_claim)
if not (KERNEL.index("call mmio_registry_init") < lapic_begin < lapic_claim < lapic_end):
    raise AssertionError("BSP LAPIC claim must be nested inside its exact alias-guard transaction")
if "MMIO_RESOURCE_KIND_LAPIC" not in KERNEL or "lapic_mmio_handle" not in KERNEL:
    raise AssertionError("BSP LAPIC claim must retain a typed resource handle")
if KERNEL.count("call mmio_registry_authorize_mapping") != 2 or KERNEL.count("call cache_policy_range_is_uc") != 2:
    raise AssertionError("BSP LAPIC and NVMe BAR0 must each pre-authorize one exact UC mapping policy")
if "call cache_policy_range_is_uc" not in _nvme_claim:
    raise AssertionError("NVMe BAR0 claim must prove the effective UC policy")
if not (lapic_claim < KERNEL.index("call mmio_registry_authorize_mapping") < KERNEL.index("call cache_policy_range_is_uc") < lapic_end):
    raise AssertionError("BSP LAPIC mapping authorization and PAT/MTRR proof must run inside the alias-guard transaction")
for token in ("PAGING_MAP_FLAG_WRITE", "PAGING_MAP_FLAG_NX", "PAGING_MAP_FLAG_PWT", "PAGING_MAP_FLAG_PCD"):
    if token not in KERNEL:
        raise AssertionError(f"BSP LAPIC future mapping must request supervisor RW/NX PAT index 3: {token}")
if "lapic_claim_transaction_fatal" not in KERNEL:
    raise AssertionError("A failed alias-guard END must halt rather than continue with the global lock held")

lapic_map_start = KERNEL.index("; A claimed xAPIC page is mapped only after")
lapic_map_end = KERNEL.index(".lapic_mapping_done:", lapic_map_start)
lapic_map = KERNEL[lapic_map_start:lapic_map_end]
for token in (
    "call paging_alias_guard_callback",
    "call paging_plan_map_4k",
    "call paging_commit_map_4k_guarded",
    "call page_allocator_mapping_refresh_access",
    "mov edi, 5",
    "call paging_space_register_verified",
    "mov edi, 2",
    "call paging_alias_guard_callback",
):
    if token not in lapic_map:
        raise AssertionError(f"xAPIC mapping transaction is missing {token}")
lapic_success = lapic_map.split(".lapic_mapping_abort_guard:", 1)[0]
lapic_order = (
    "call paging_alias_guard_callback",
    "call paging_plan_map_4k",
    "call paging_commit_map_4k_guarded",
    "call page_allocator_mapping_refresh_access",
    "mov edi, 5",
    "call paging_alias_guard_callback",
    "call paging_space_register_verified",
    "mov edi, 2",
    "call paging_alias_guard_callback",
)
lapic_positions = []
lapic_cursor = 0
for token in lapic_order:
    position = lapic_success.index(token, lapic_cursor)
    lapic_positions.append(position)
    lapic_cursor = position + len(token)
if lapic_positions != sorted(lapic_positions):
    raise AssertionError("xAPIC mapping must refresh access/alias registries and publish the ledger before guard END")
if "direct_map_table_alloc_context" not in lapic_map or "direct_map_table_cookie" not in KERNEL:
    raise AssertionError("xAPIC missing-path commit must reuse the persistent startup table journal")
for token in ("PAGING_SPACE_INFO.mapping_capacity", "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity", "PAGE_ACCESS_INFO.mapping_capacity", "PAGING_SPACE_INFO.generation], -1"):
    if token not in lapic_map:
        raise AssertionError(f"xAPIC mapping must preflight post-publication metadata capacity: {token}")
    if lapic_map.index(token) > lapic_map.index("call paging_commit_map_4k_guarded"):
        raise AssertionError(f"xAPIC metadata capacity preflight must precede PTE commit: {token}")
if "lapic_mapping_target_validate" not in lapic_map or "lapic_mmio_handle" not in lapic_map:
    raise AssertionError("xAPIC plan/commit must bind the exact LAPIC target and live MMIO handle")
if ".lapic_mapping_fatal_locked:" not in lapic_map:
    raise AssertionError("xAPIC post-publication failures must halt with the guard lock retained")
if "call pcie_ecam_authorize_resource" in KERNEL:
    raise AssertionError("Startup must not authorize ECAM resources")
if "call paging_root_set_init_active" not in KERNEL:
    raise AssertionError("Startup must initialize the inherited active-root inventory")
if "GLOBAL paging_root_set_finalize_retired" not in PAGING_ROOT_SET:
    raise AssertionError("Retired-root finalization API is missing")
for token in (
    "PAGING_ROOT_SET_FINALIZE_CONTEXT_size != 56",
    "release_root_page",
    "PAGING_ROOT_SET_STATUS_NOT_EMPTY",
    "PAGING_ROOT_SET_STATUS_LEAKED",
):
    if token not in PAGING_ROOT_SET_ABI:
        raise AssertionError(f"Retired-root finalization ABI is missing {token}")
for token in (
    "PAGING_SPACE_INFO.table_page_release_failures",
    "PAGING_SPACE_FLAG_DESTROYED",
    "call paging_space_validate_ledger",
    "call paging_space_checked_table_resolver",
    "mov rcx, 512",
    "PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE | PAGING_ROOT_FLAG_RETIRING",
):
    if token not in PAGING_ROOT_SET:
        raise AssertionError(f"Retired-root finalization is missing safety check {token}")
if "call paging_root_set_finalize_retired" in KERNEL:
    raise AssertionError("Retired-root finalization must remain opt-in, not startup-activated")
if "table_page_release_failures" not in PAGING_UNMAP:
    raise AssertionError("Unmap must persist detached-table release failures in the space ledger")
if "tools/test_paging_alias_guard.py" not in MAKEFILE or "tools/test_paging_root_set.py" not in MAKEFILE:
    raise AssertionError("Page-table alias/root inventory tests are not part of host validation")
print("Paging root inventory: inherited root is validated and sealed before empty MMIO registry initialization; device claims and ECAM mapping remain disabled.")

# Bounded address-space teardown is an opt-in coordinator around the existing
# one-page unmap and retired-root finalizer. It must never replace either
# subsystem's ownership/validation contract or be activated during startup.
if "kernel/mm/paging_teardown.asm" not in BUILD or "kernel-paging-teardown.o" not in BUILD:
    raise AssertionError("Address-space teardown coordinator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-paging-teardown.o"') != 3:
    raise AssertionError("Address-space teardown coordinator must be linked into both kernel outputs")
for token in (
    "GLOBAL paging_space_teardown_step",
    "call paging_space_unmap_page",
    "call paging_root_set_finalize_retired",
    "PAGING_SPACE_FLAG_RETIRING",
    "PAGING_SPACE_TEARDOWN_MAX_PAGES_PER_STEP",
    "PAGING_TEARDOWN_STATUS_RESIDUAL",
    "PAGING_TEARDOWN_STATUS_UNSUPPORTED",
    "PAGING_SPACE_INFO.table_page_release_failures",
    "TD_DISJOINT [rsp + TD_LOCAL_ROOTS], [rsp + TD_LOCAL_ROOT_BYTES], r15, PAGING_SPACE_UNMAP_CONTEXT_size",
):
    if token not in PAGING_TEARDOWN and token not in PAGING_TEARDOWN_ABI:
        raise AssertionError(f"Address-space teardown is missing safety contract {token}")
if "call paging_space_teardown_step" in KERNEL:
    raise AssertionError("Address-space teardown must remain opt-in and disconnected from startup")
if "tools/test_paging_teardown.py" not in MAKEFILE:
    raise AssertionError("Address-space teardown reference tests are not integrated into host validation")
print("Address-space teardown: bounded ledger-backed 4-KiB unmaps delegate to existing checked unmap/finalizer paths; residual direct-map/huge leaves remain registered and unreclaimed.")

# SMP coordination owns the global lock and TLB acknowledgement barrier.
PAGING_SMP_ABI = (ROOT / "include/paging_smp.inc").read_text()
if "kernel/mm/paging_smp.asm" not in BUILD or "kernel-paging-smp.o" not in BUILD:
    raise AssertionError("SMP paging coordinator is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-paging-smp.o"') != 3:
    raise AssertionError("SMP paging coordinator must be linked into both kernel outputs")
for token in (
    "GLOBAL paging_global_lock_try_acquire",
    "GLOBAL paging_global_lock_is_owned",
    "GLOBAL paging_global_lock_release",
    "paging_global_mutation_lock_owner",
    "call paging_global_lock_is_owned",
    "paging_smp_tlb_shootdown_poll",
    "PAGING_SMP_FLAG_SHOOTDOWN_PENDING",
    "PAGING_SMP_CPU.acknowledge_generation",
    "invpcid rcx, [rsp]",
):
    if token not in PAGING_SMP:
        raise AssertionError(f"SMP paging coordinator is missing {token}")
if "call paging_smp_init" not in KERNEL:
    raise AssertionError("Startup must initialize the BSP-only SMP paging coordinator")
if "call paging_smp_handle_tlb_ipi" in KERNEL:
    raise AssertionError("The TLB IPI handler must remain disconnected until APIC/IDT setup")
if "call paging_smp_tlb_shootdown" not in KERNEL:
    raise AssertionError("M200 must execute the bounded remote global TLB invalidation")
remote_shootdown = KERNEL.split(".ap_remote_tlb_shootdown:", 1)[1].split(".remote_tlb_root_failed:", 1)[0]
for token in ("call paging_global_lock_try_acquire", "call paging_smp_tlb_shootdown",
              "PAGING_SMP_SCOPE_GLOBAL", "call paging_smp_find_cpu",
              "PAGING_SMP_CPU.acknowledge_generation", "PAGING_SMP_CPU.request_generation",
              "call paging_global_lock_release", "serial_remote_tlb_ready"):
    if token not in remote_shootdown:
        raise AssertionError(f"M200 remote TLB invalidation proof is missing {token}")
if not (KERNEL.index("lea rdi, [rel serial_ap_online]") <
        KERNEL.index(".ap_remote_tlb_shootdown:") <
        KERNEL.index("call kernel_scheduler_init")):
    raise AssertionError("M200 remote TLB invalidation must follow AP admission and precede scheduler startup")
print("SMP paging: owner-aware lock, AP online admission, and real remote global TLB invalidation with AP acknowledgement are connected.")


# APIC discovery and INIT/SIPI planning stay read-only; M188 adds a narrowly
# scoped, lock-owned fixed TLB-vector transport after the kernel-root handoff.
if "kernel/cpu/apic.asm" not in BUILD or "kernel-apic.o" not in BUILD:
    raise AssertionError("BSP APIC discovery/transport module is not assembled and linked")
if BUILD.count('"$BUILD/obj/kernel-apic.o"') != 3:
    raise AssertionError("BSP APIC module must be linked into both kernel outputs")
for token in (
    "GLOBAL apic_probe_bsp",
    "GLOBAL apic_prepare_startup_sequence",
    "GLOBAL apic_send_fixed_ipi",
    "GLOBAL apic_send_init_sequence",
    "GLOBAL apic_send_tlb_ipi",
    "mov ecx, APIC_MSR_BASE",
    "rdmsr",
    "APIC_BASE_ALLOWED_MASK",
    "APIC_INFO_FLAG_TOPOLOGY_COMPLETE",
    "APIC_STATUS_DUPLICATE",
    "APIC_STATUS_BASE_MISMATCH",
    "APIC_ICR_INIT_ASSERT",
    "APIC_ICR_INIT_DEASSERT",
    "APIC_ICR_STARTUP_BASE",
    "APIC_MSR_X2APIC_ICR",
    "APIC_ICR_POLL_BUDGET",
    "apic_info_record",
    "lapic_mapping_status",
):
    if token not in APIC:
        raise AssertionError(f"BSP APIC discovery/transport is missing {token}")
apic_read_only = APIC.split("apic_probe_bsp:", 1)[1].split("apic_send_fixed_ipi:", 1)[0]
if re.search(r"(?im)^\s*wrmsr\b|^\s*invlpg\b|^\s*mov\s+cr[034]\b|^\s*out\b", apic_read_only):
    raise AssertionError("BSP APIC discovery and startup planning must remain read-only")
fixed_sender = APIC.split("apic_send_fixed_ipi:", 1)[1].split("apic_send_init_sequence:", 1)[0]
for token in ("paging_global_lock_is_owned", "PAGING_SMP_VECTOR_TLB",
              "APIC_ICR_DELIVERY_STATUS", "pause", "wrmsr"):
    if token not in fixed_sender:
        raise AssertionError(f"Fixed TLB IPI sender is missing {token}")
if any(token in fixed_sender for token in ("APIC_ICR_INIT_ASSERT", "APIC_ICR_INIT_DEASSERT", "APIC_ICR_STARTUP_BASE")):
    raise AssertionError("Fixed TLB IPI sender must not emit INIT/SIPI commands")
if "APIC_INFO_size != 48" not in APIC_INFO or "APIC_IPI_SEQUENCE_size != 24" not in APIC_INFO:
    raise AssertionError("BSP APIC discovery ABI sizes changed without review")
if "tools/test_apic_discovery.py" not in MAKEFILE:
    raise AssertionError("BSP APIC reference/source-contract tests are not scheduled")
for earlier, later in (
    ("call memory_map_plan_usable", "call acpi_discover"),
    ("call acpi_discover", "call madt_parse"),
    ("call madt_parse", "call paging_smp_init"),
    ("call paging_smp_init", "call apic_probe_bsp"),
    ("call apic_probe_bsp", "call lapic_validate_resource_ownership"),
    ("call lapic_validate_resource_ownership", "call mmio_registry_init"),
    ("call mmio_registry_init", "call mmio_registry_claim"),
):
    if earlier not in KERNEL or later not in KERNEL or KERNEL.index(earlier) >= KERNEL.index(later):
        raise AssertionError(f"BSP APIC startup ordering is invalid: {earlier} must precede {later}")
if KERNEL.count("call acpi_discover") != 1 or KERNEL.count("call madt_parse") != 1:
    raise AssertionError("ACPI root and MADT discovery must each execute exactly once")
if ("call ap_trampoline_resources_bind" not in KERNEL or
        "call ap_trampoline_prepare" not in KERNEL or
        "serial_ap_trampoline_ready" not in KERNEL or
        "serial_ap_trampoline_skipped" not in KERNEL):
    raise AssertionError("M193 AP resource binding and READY mailbox preparation are not connected to startup")
if ("call apic_send_startup_sequence" not in KERNEL or
        "serial_ap_trampoline_arrived" not in KERNEL or
        "serial_ap_trampoline_arrived_skipped" not in KERNEL or
        "AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED" not in KERNEL):
    raise AssertionError("M194 SIPI launch and AP-side ARRIVED validation are not connected to startup")
if "call apic_send_sipi_sequence" in KERNEL or KERNEL.count("call apic_send_startup_sequence") != 1:
    raise AssertionError("M194 must use exactly one validated bounded SIPI sender call")
if "call ap_trampoline_validate_local_cache" not in KERNEL:
    raise AssertionError("M196 AP-local cache qualification is not connected to the AP entry")
ap_entry = KERNEL.split("ap_entry:", 1)[1].split("ap_entry_end:", 1)[0]
if (ap_entry.count("call ap_trampoline_validate_local_cache") != 1 or
        "AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY" not in ap_entry or
        "AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED" not in ap_entry):
    raise AssertionError("M196 AP entry must fail closed unless local cache qualification succeeds")
if not (ap_entry.index("call arch_init_ap_descriptors") <
        ap_entry.index("call ap_trampoline_validate_local_cache") <
        ap_entry.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED")):
    raise AssertionError("M196 AP descriptors and local cache qualification must precede ARRIVED")
if "AP passed local cache qualification and published ARRIVED" not in KERNEL:
    raise AssertionError("M196 AP cache qualification serial gate is missing")
for earlier, later in (
    ("call apic_send_init_sequence", "call ap_trampoline_resources_bind"),
    ("call ap_trampoline_resources_bind", "call ap_trampoline_prepare"),
    ("call ap_trampoline_prepare", "serial_ap_trampoline_ready"),
    ("serial_ap_trampoline_ready", "call apic_send_startup_sequence"),
    ("call apic_send_startup_sequence", "serial_ap_trampoline_arrived"),
):
    if earlier not in KERNEL or later not in KERNEL or KERNEL.index(earlier) >= KERNEL.index(later):
        raise AssertionError(f"M194 AP launch ordering is invalid: {earlier} must precede {later}")
if ("call ap_trampoline_resources_allocate" not in KERNEL or
        "serial_ap_startup_resources_ready" not in KERNEL or
        "PAGE_OWNER_AP_STACK" not in KERNEL or
        "PAGE_OWNER_AP_CPU_LOCAL" not in KERNEL or
        "AP_TRAMPOLINE_RESOURCE_STATE_READY" not in KERNEL):
    raise AssertionError("M191 AP startup resource reservation is not connected to the live allocator")
if KERNEL.index("call ap_trampoline_resources_allocate") > KERNEL.index("call page_access_init"):
    raise AssertionError("AP resource reservation must precede the allocator-generation access-registry snapshot")
if ("call apic_prepare_startup_sequence" not in KERNEL or
        "call apic_send_init_sequence" not in KERNEL or
        "serial_ap_init_ready" not in KERNEL or
        "serial_ap_init_skipped" not in KERNEL or
        "serial_ap_init_complete" not in KERNEL or
        "PAGING_SMP_INFO.online_count], 1" not in KERNEL):
    raise AssertionError("bounded AP INIT transport and offline-state gate are not connected")
if ("call paging_smp_set_ipi_sender" not in KERNEL or
        "call apic_send_fixed_ipi" not in KERNEL or
        "serial_tlb_ipi_ready" not in KERNEL):
    raise AssertionError("BSP fixed TLB IPI transport and self-delivery smoke are not connected")
ap_idle = SCHEDULER.split("kernel_scheduler_ap_idle:", 1)[1].split(
    ".ap_scheduler_idle_fault:", 1
)[0]
for token in (
    "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST",
    "call paging_smp_cpu_online",
    "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE",
    "sti",
    "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED",
):
    if token not in ap_idle:
        raise AssertionError(f"M199 AP online admission is missing: {token}")
if not (ap_idle.index("call apic_enable_local") <
        ap_idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING") <
        ap_idle.index("call paging_smp_cpu_online") <
        ap_idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE") <
        ap_idle.index("\n    sti\n") <
        ap_idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED")):
    raise AssertionError("M199 AP must publish online state before enabling interrupt delivery")
if not (KERNEL.index("call paging_smp_set_ipi_sender") <
        KERNEL.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST") <
        KERNEL.index("serial_ap_online")):
    raise AssertionError("M199 BSP must install TLB-IPI transport before requesting AP admission")
if ("add eax, 2" not in KERNEL or
        "cmp [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], eax" not in KERNEL or
        "cmp eax, [rel ap_startup_resource_slot_count]" not in KERNEL or
        "serial_ap_online_skipped" not in KERNEL or
        "serial_ap_online_failed" not in KERNEL):
    raise AssertionError("M204 must verify each AP's ordered online-count admission and fail-closed reporting")
remote_tlb = KERNEL.split(".ap_remote_tlb_shootdown:", 1)[1].split(
    ".ap_online_admission_complete:", 1
)[0]
for token in (
    "call paging_smp_tlb_shootdown",
    "PAGING_SMP_SCOPE_GLOBAL",
    "PAGING_SMP_INFO.next_shootdown_generation",
    "PAGING_SMP_CPU.acknowledge_generation",
    "PAGING_SMP_FLAG_SHOOTDOWN_PENDING",
):
    if token not in remote_tlb:
        raise AssertionError(f"M200 remote TLB acknowledgement check is missing: {token}")
if not (KERNEL.index("serial_ap_online") <
        KERNEL.index("call paging_smp_tlb_shootdown") <
        KERNEL.index("serial_remote_tlb_ready") <
        KERNEL.index("call kernel_scheduler_init")):
    raise AssertionError("M200 remote TLB flush must complete before BSP scheduler startup")
if "serial_remote_tlb_skipped" not in KERNEL or "serial_remote_tlb_failed" not in KERNEL:
    raise AssertionError("M200 no-AP and failure paths must be explicit")
apic_timer_startup = KERNEL.split("kernel_idle:", 1)[1].split(".idle_loop:", 1)[0]
for token in (
    "call arch_register_timer_irq_handler",
    "mov dword [rbx + 0x080], 0",
    "mov dword [rbx + 0x0F0], 0x1FF",
    "mov dword [rbx + 0x320], 0x20020",
    "mov ecx, 0x808",
    "mov ecx, 0x80F",
    "mov ecx, 0x832",
    "mov ecx, 0x83E",
    "mov ecx, 0x838",
    "mov ecx, 100",
    "mov ax, 11932",
    "sti",
    "cli",
    "serial_apic_timer_ready",
):
    if token not in apic_timer_startup:
        raise AssertionError(f"Stage 1 APIC timer startup is missing: {token}")
if apic_timer_startup.index("sti") > apic_timer_startup.index("mov ecx, 100"):
    raise AssertionError("APIC timer must be enabled before the one-second reference interval")
if KERNEL.index("call paging_root_set_activate_kernel_root") > KERNEL.index("mov dword [rbx + 0x080], 0"):
    raise AssertionError("xAPIC register access must follow the kernel-root handoff")
if "kernel_apic_timer_ticks" not in KERNEL or "mov ecx, 0x80B" not in KERNEL or "mov dword [rax + 0x0B0], 0" not in KERNEL:
    raise AssertionError("Vector-32 hardware dispatch must count APIC ticks and issue mode-specific EOI")
if "Project Assembly: APIC timer ticks counted on serial for 1 s:" not in KERNEL:
    raise AssertionError("Stage 1 timer completion must be reported on serial")
if "call kernel_scheduler_init" not in KERNEL or "call kernel_scheduler_tick" not in KERNEL:
    raise AssertionError("Stage 2 scheduler is not connected to startup and vector-32 dispatch")
if "mov rsp, rax" not in ARCH or "kernel_scheduler_switch_frame" not in ARCH:
    raise AssertionError("The timer ISR does not restore the selected thread frame")
for token in ("kernel_scheduler_init:", "kernel_scheduler_tick:", "kernel_scheduler_thread_a:", "kernel_scheduler_thread_b:"):
    if token not in SCHEDULER:
        raise AssertionError(f"Stage 2 scheduler implementation is missing {token}")
if "Project Assembly: two kernel threads alternated output A-B-A-B" not in KERNEL:
    raise AssertionError("Stage 2 scheduler completion marker is missing")
print("BSP APIC: Stage 1 timer gate remains active as the Stage 2 preemptive scheduler clock; two kernel threads run on private stacks.")

# M201 gives the admitted AP an independent periodic timer vector. Its ISR
# must not consume the BSP's global scheduler switch-frame publication.
if "apic_start_local_timer:" not in APIC:
    raise AssertionError("M201 AP-local periodic timer setup is missing")
for token in ("mov eax, 0x20021", "mov eax, 100", "mov ecx, 0x838",
              "mov dword [rbx + 0x320], 0x20021"):
    if token not in APIC:
        raise AssertionError(f"M201 AP-local timer programming is missing {token}")
if ("lea rdi, [rel idt_table + (33 * BSP_IDT_GATE_BYTES)]" not in ARCH or
        "lea rsi, [rel isr_ap_timer_irq33]" not in ARCH or
        "isr_ap_timer_irq33:" not in ARCH):
    raise AssertionError("M201 vector-33 AP timer IDT gate and ISR are not installed")
ap_timer_isr = ARCH.split("isr_ap_timer_irq33:", 1)[1].split("; Common stack at entry", 1)[0]
if "kernel_scheduler_switch_frame" in ap_timer_isr:
    raise AssertionError("M201 AP timer ISR must not touch the BSP scheduler switch frame")
if "kernel_scheduler_ap_timer_tick:" not in SCHEDULER:
    raise AssertionError("M201 AP-local timer tick callback is missing")
ap_timer_callback = KERNEL.split("kernel_irq_smoke_handler:", 1)[1].split(
    ".apic_timer_interrupt:", 1
)[0]
if ("IRQ_FRAME_VECTOR_OFFSET], 33" not in ap_timer_callback or
        "IRQ_FRAME_RFLAGS_OFFSET], 0x200" not in ap_timer_callback):
    raise AssertionError("M201 registered timer callback must accept vector 33 with IF set")
for token in ("paging_smp_current_apic_id", "IRQ_FRAME_R12_OFFSET",
              "AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count", "apic_tlb_ipi_eoi"):
    if token not in SCHEDULER:
        raise AssertionError(f"M201 AP timer callback is missing {token}")
ap_idle_timer = SCHEDULER.split(".ap_scheduler_admission_requested:", 1)[1].split(".ap_scheduler_idle_loop:", 1)[0]
if not (ap_idle_timer.index("call paging_smp_cpu_online") <
        ap_idle_timer.index("call apic_start_local_timer")):
    raise AssertionError("M201 AP timer must start only after online admission")
ap_timer_wait = KERNEL.split(".ap_timer_wait_for_tick:", 1)[1].split(
    ".ap_timer_delivery_complete:", 1
)[0]
if ("AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count]" not in ap_timer_wait or
        KERNEL.index(".ap_timer_delivery_complete:") > KERNEL.index("call kernel_scheduler_init")):
    raise AssertionError("M201 BSP must observe a real AP timer tick before scheduler startup")
print("AP-local APIC timer: vector 33 is isolated from BSP scheduling; the admitted AP's real periodic tick is required before READY.")

# M202 adds AP-local preemptive dispatch using two private worker stacks.
AP_TRAMPOLINE_ABI = (ROOT / "include/ap_trampoline.inc").read_text()
if ("AP_TRAMPOLINE_CPU_LOCAL_size != 336" not in AP_TRAMPOLINE_ABI
        or "AP_TRAMPOLINE_CPU_LOCAL_GDT_BYTES               56" not in AP_TRAMPOLINE_ABI
        or "AP_TRAMPOLINE_SCHEDULER_STACK_BYTES                0x6000" not in AP_TRAMPOLINE_ABI):
    raise AssertionError("M202 AP-local scheduler ABI and six-page stack extent are missing")
if ("AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes], AP_TRAMPOLINE_SCHEDULER_STACK_BYTES" not in KERNEL or
        "AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes], 336" not in KERNEL):
    raise AssertionError("M202 AP startup must reserve the expanded per-CPU scheduler state and stacks")
if ("AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 6" not in KERNEL or
        "PAGE_OWNER_RANGE.page_count], 6" not in KERNEL or
        "add rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]" not in KERNEL):
    raise AssertionError("M202 AP stack reservation and mapped stack-top calculation must agree")
for token in ("scheduler_thread_a_frame", "scheduler_thread_b_frame",
              "scheduler_thread_a_runs", "scheduler_thread_b_runs",
              "scheduler_switch_count", "scheduler_dispatch_started"):
    if token not in SCHEDULER:
        raise AssertionError(f"M202 AP-local scheduler state is missing {token}")
ap_timer_isr = ARCH.split("isr_ap_timer_irq33:", 1)[1].split("; Common stack at entry", 1)[0]
for token in ("IRQ_FRAME_R12_OFFSET",
              "AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread", "mov rsp, rbx"):
    if token not in ap_timer_isr:
        raise AssertionError(f"M202 AP timer ISR does not restore from its CPU-local frame: {token}")
if "kernel_scheduler_switch_frame" in ap_timer_isr:
    raise AssertionError("M202 AP timer dispatch must never touch the BSP switch-frame slot")
ap_dispatch = SCHEDULER.split("kernel_scheduler_ap_timer_tick:", 1)[1].split(
    "; These two AP-only threads", 1
)[0]
for token in ("scheduler_thread_a_frame", "scheduler_thread_b_frame",
              "scheduler_current_index", "scheduler_switch_count",
              "scheduler_dispatch_enabled", "paging_smp_current_apic_id",
              "apic_tlb_ipi_eoi"):
    if token not in ap_dispatch:
        raise AssertionError(f"M202 AP timer callback is missing per-CPU dispatch operation {token}")
for token in ("kernel_scheduler_ap_thread_a:", "kernel_scheduler_ap_thread_b:",
              "scheduler_thread_a_runs", "scheduler_thread_b_runs"):
    if token not in SCHEDULER:
        raise AssertionError(f"M202 AP worker thread behavior is missing {token}")
ap_scheduler_wait = KERNEL.split(".ap_timer_tick_poll:", 1)[1].split(
    ".ap_timer_delivery_complete:", 1
)[0]
for token in ("scheduler_thread_a_runs", "scheduler_thread_b_runs", "scheduler_switch_count"):
    if token not in ap_scheduler_wait:
        raise AssertionError(f"M202 BSP readiness gate does not require {token}")
if not (KERNEL.rindex("call paging_smp_tlb_shootdown") <
        KERNEL.index("scheduler_dispatch_enabled], 1") <
        KERNEL.index(".ap_timer_tick_poll:")):
    raise AssertionError("M202 AP thread dispatch must remain gated until remote TLB acknowledgement")
print("AP-local preemptive scheduler: vector 33 saves and restores per-CPU thread frames; both AP worker threads must run before READY.")


def _exported_code_outside_text() -> list[str]:
    """Exported labels whose first statement is an instruction must be in .text."""
    data_kw = re.compile(r"^(db|dw|dd|dq|resb|resw|resd|resq|times|align|alignb|istruc|at|iend|incbin)\b", re.I)
    label_only = re.compile(r"^[A-Za-z_.][\w.]*:\s*$")
    problems = []
    for path in sorted((ROOT / "kernel").glob("**/*.asm")):
        lines = path.read_text(encoding="utf-8").splitlines()
        exported = {m.group(1) for line in lines
                    for m in [re.match(r"\s*(?:GLOBAL|global)\s+([A-Za-z_]\w*)", line)] if m}
        section = ".text"
        for index, line in enumerate(lines):
            code = line.split(";", 1)[0].strip()
            match = re.match(r"(?:SECTION|section)\s+(\S+)", code)
            if match:
                section = match.group(1)
                continue
            match = re.match(r"([A-Za-z_]\w*):\s*(.*)$", code)
            if not match or match.group(1) not in exported:
                continue
            rest, cursor = match.group(2), index + 1
            while (not rest or label_only.match(rest)) and cursor < len(lines):
                rest = lines[cursor].split(";", 1)[0].strip()
                cursor += 1
            if label_only.match(rest or "x:"):
                continue
            if re.match(r"(?:SECTION|section)\b", rest):
                continue  # an end-of-section marker label, not code
            if rest and not data_kw.match(rest) and not rest.startswith("%") and not section.startswith(".text"):
                problems.append(f"{path.relative_to(ROOT)}:{index + 1}: {match.group(1)} in {section}")
    return problems


_misplaced_code = _exported_code_outside_text()
if _misplaced_code:
    raise AssertionError("Exported code must be assembled into .text (it would be mapped NX): " + "; ".join(_misplaced_code))


_direct_map_source = (ROOT / "kernel/mm/direct_map.asm").read_text(encoding="utf-8")
_resolver = _direct_map_source.split("direct_map_resolve_table:", 1)[1].split(".dmr_bad:", 1)[0]
_resolver_code = "\n".join(line.split(";", 1)[0] for line in _resolver.splitlines())
if re.search(r"^\s*(mov|add|sub|inc|dec|and|or|xor)\s+(byte |word |dword |qword )?\[", _resolver_code, re.M):
    raise AssertionError("direct_map_resolve_table must not write memory")
if re.search(r"\bmov\s+cr\d\s*,", _resolver_code):
    raise AssertionError("direct_map_resolve_table must not write control registers")
if not (_resolver_code.index("mov rax, cr3") < _resolver_code.index(".dmr_scan:")
        and "DIRECT_MAP_INSTALL_INFO.root_physical" in _resolver_code
        and "DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE" in _resolver_code
        and "(DIRECT_MAP_INSTALL_FLAG_FAILED | DIRECT_MAP_INSTALL_FLAG_PARTIAL)" in _resolver_code
        and "DIRECT_MAP_FLAG_CACHE_WB_VERIFIED" in _resolver_code):
    raise AssertionError("direct_map_resolve_table must prove the installed direct map is live before translating")
_entry_idle = KERNEL.split("kernel_idle:", 1)[1].split("kernel_halt:", 1)[0]
if not (_entry_idle.index("call paging_root_set_activate_kernel_root")
        < _entry_idle.index("lea rdx, [rel direct_map_resolve_table]")
        < _entry_idle.index(".idle_loop:")):
    raise AssertionError("The kernel-root self-walk must run after the CR3 handoff and before idling")
_isolation = _entry_idle.split("serial_kernel_root_walk_ready]", 1)[1].split("serial_kernel_root_isolation_ready]", 1)[0]
if not (_isolation.count("cmp eax, PAGING_ERROR_NOT_PRESENT") == 2
        and "[rel paging_info_record + PAGING_INFO.root_physical]" in _isolation
        and "xor esi, esi" in _isolation):
    raise AssertionError("M181 must prove the firmware root page and null page are absent from the kernel root")


# M217: a CPL0 IRETQ target must not reuse the user SS (RPL3): #GP(0x18).
_exit = KERNEL.split("kernel_user_exit_handler:", 1)[1].split(".user_exit_invalid:", 1)[0]
for _token in (
    "mov qword [rbx + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR",
    "mov qword [rbx + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR",
    "mov [rbx + IRQ_FRAME_RSP_OFFSET], rax",
):
    if _token not in _exit:
        raise AssertionError(f"User exit must return to a CPL0 code and stack frame: {_token}")

# M218: NVMe discovery is read-only and requires a 64-bit memory BAR0.
_pci = (ROOT / "kernel" / "bus" / "pci.asm").read_text(encoding="utf-8") if "ROOT" in globals() else open("kernel/bus/pci.asm", encoding="utf-8").read()
_nvme = _pci.split("pci_find_nvme:", 1)[1]
for _token in ("cmp eax, PCI_CLASS_NVME", "cmp eax, 0x4", "mov ecx, 0x10", "mov ecx, 0x14"):
    if _token not in _nvme:
        raise AssertionError(f"NVMe discovery contract is missing: {_token}")
for _forbidden in ("out dx, eax\n    mov dx, 0x0CFC\n    out", "mov dword [rax", "mov qword [rax"):
    if _forbidden in _nvme:
        raise AssertionError(f"NVMe discovery must not write configuration space or MMIO: {_forbidden}")
if KERNEL.index("lea rdi, [rel serial_pci_discovery]") > KERNEL.index("call pci_find_nvme"):
    raise AssertionError("NVMe discovery must follow the PCI inventory")

# M221: NVMe admin bring-up is bounded and DMA enable must not clear RW1C status bits.
_nvme_dma = _pci.split("pci_nvme_enable_dma:", 1)[1]
if "and eax, 0x0000FFFF" not in _nvme_dma or "or eax, 0x00000006" not in _nvme_dma:
    raise AssertionError("NVMe DMA enable must set only MSE/BME and write a zero status half")
_nvme_admin = KERNEL.split("; M221: reset the controller", 1)[1].split(".nvme_registers_done:", 1)[0]
for _token in ("call pci_nvme_enable_dma", "NVME_CSTS_CFS", "NVME_ADMIN_IDENTIFY", "mov dword [rbx + 0x1000], 1", "mov dword [rbx + 0x1004], 1"):
    if _token not in _nvme_admin:
        raise AssertionError(f"NVMe admin bring-up is missing {_token}")
if _nvme_admin.count("mov ecx, NVME_POLL_LIMIT") != 3:
    raise AssertionError("Every NVMe admin wait must be bounded by NVME_POLL_LIMIT")

# M227: the user fixture enters the kernel with SYSCALL, and the entry stub
# switches to TSS.RSP0 before building the normalized syscall frame.
_descriptors = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text()
_syscall_entry = _descriptors.split("isr_syscall_entry:", 1)[1].split("arch_init_syscall:", 1)[0]
for _token in ("mov rsp, [rel tss64 + TSS_RSP0]", "push r11", "push rcx", "push qword BSP_USER_SYSCALL_VECTOR", "jmp isr_common"):
    if _token not in _syscall_entry:
        raise AssertionError(f"SYSCALL entry stub is missing {_token}")
_syscall_init = _descriptors.split("arch_init_syscall:", 1)[1]
for _token in ("MSR_EFER", "EFER_SCE", "MSR_STAR", "MSR_LSTAR", "MSR_SFMASK", "lea rax, [rel isr_syscall_entry]"):
    if _token not in _syscall_init:
        raise AssertionError(f"SYSCALL MSR setup is missing {_token}")
_fixture = (ROOT / "kernel/elf64.asm").read_text()
# M385-M387 add the ext4 open/read/lseek/fstat/close calls; M388 adds root-directory calls: 35 SYSCALLs.
if _fixture.count("db 0x0F, 0x05") != 35 or "db 0xCD, 0x80" in _fixture:
    raise AssertionError("The user fixture must issue its 35 syscalls (including the M385-M388 ext4 file and directory calls) with SYSCALL, never int 0x80")


def validate_milestone_index(index: str) -> None:
    """Preserve the M0–M613 history and require ordered, unique additions."""
    numbers = [int(value) for value in re.findall(r"^\|\s*M(\d+)\s*\|", index, re.MULTILINE)]
    if len(numbers) < 614 or numbers != list(range(len(numbers))):
        raise AssertionError("Milestone index must retain M0–M613 and continue in order without gaps")


validate_milestone_index((ROOT / "docs/MILESTONES.md").read_text(encoding="utf-8"))
