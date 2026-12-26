//! The page on which the other processors start (one 4 KiB flat image).
//!
//! The loader copies this image to a reserved page below 1 MiB. The kernel
//! fills its mailbox and sends a start-up interrupt; the processor then begins
//! here in 16-bit mode, checks the mailbox, switches to 64-bit mode on the
//! kernel's page tables and jumps to the entry point the mailbox names.
//!
//! This is one `global_asm!` block, because ordinary code cannot run before 64-bit mode and a stack.
//! The image is linked at address zero, so every label is an offset into it.
#![no_std]

use core::arch::global_asm;
use page::*;

#[allow(dead_code)]
#[path = "../kernel/rust/src/cpu/ap_trampoline_page.rs"]
mod page;

const ENTRY_OFFSET: u64 = MAILBOX_OFFSET + MAILBOX_SIZE as u64;
const APIC_MODE_XAPIC: u32 = 1;
const APIC_MODE_X2APIC: u32 = 2;
const APIC_BASE_MSR: u32 = 0x1B;

// Selectors in the temporary descriptor table below.
const SEL_CODE32: u16 = 0x08;
const SEL_DATA32: u16 = 0x10;
const SEL_CODE64: u16 = 0x18;
const SEL_DATA64: u16 = 0x20;

global_asm!(
    ".pushsection .text, \"ax\", @progbits",
    ".code16",
    ".Lstart:",
        "jmp .Lentry",

        // Image header, then the empty mailbox.
        ".org .Lstart + {header_offset}",
        ".long {magic}",
        ".word {version}, {header_size}",
        ".long {image_size}, {mailbox_offset}, {mailbox_size}, {entry_offset}, {header_flags}, 0",
        ".org .Lstart + {mailbox_flags_at}",
        ".long {flag_nxe}",

        ".org .Lstart + {entry_offset}",
    ".Lentry:",
        "cli",
        "cld",
        "mov ax, cs",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "mov sp, 0x0FF0",
        "movzx ebp, ax",
        "shl ebp, 4", // physical page base from SIPI CS

        // Validate the immutable image descriptor before consuming launch data.
        "cmp dword ptr [{header_magic_at}], {magic}",
        "jne .Lfail_header",
        "cmp word ptr [{header_version_at}], {version}",
        "jne .Lfail_header",
        "cmp word ptr [{header_size_at}], {header_size}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_image_size_at}], {image_size}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_mailbox_offset_at}], {mailbox_offset}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_mailbox_size_at}], {mailbox_size}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_entry_offset_at}], {entry_offset}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_flags_at}], {header_flags}",
        "jne .Lfail_header",
        "cmp dword ptr [{header_reserved_at}], 0",
        "jne .Lfail_header",

        "cmp dword ptr [{mailbox_state_at}], {state_ready}",
        "jne .Lfail_mailbox",
        "cmp dword ptr [{mailbox_reserved_at}], 0",
        "jne .Lfail_mailbox",
        "mov eax, [{mailbox_local_apic_base_at}]",
        "or eax, [{mailbox_local_apic_base_at} + 4]",
        "jz .Lfail_mailbox",
        "mov eax, [{mailbox_launch_generation_at}]",
        "or eax, [{mailbox_launch_generation_at} + 4]",
        "jz .Lfail_mailbox",
        "mov eax, [{mailbox_root_generation_at}]",
        "or eax, [{mailbox_root_generation_at} + 4]",
        "jz .Lfail_mailbox",
        "test dword ptr [{mailbox_flags_at}], {flags_unknown}",
        "jnz .Lfail_mailbox",
        "test dword ptr [{mailbox_flags_at}], {flag_nxe}",
        "jz .Lfail_mailbox",

        // AP startup requires the local APIC, MSR instructions, and (when selected
        // by the BSP) the architectural x2APIC feature on this processor.
        "mov eax, 1",
        "cpuid",
        "bt edx, 9", // APIC
        "jnc .Lfail_cpu_preclaim",
        "bt edx, 5", // MSR
        "jnc .Lfail_cpu_preclaim",
        "cmp dword ptr [{mailbox_mode_at}], {apic_mode_x2apic}",
        "jne .Lapic_feature_mode_checked",
        "bt ecx, 21", // x2APIC
        "jnc .Lfail_cpu_preclaim",
    ".Lapic_feature_mode_checked:",

        // Resolve this processor's complete APIC ID. x2APIC requires topology leaf
        // 0x0B so IDs above the legacy 8-bit leaf-1 field are not truncated.
        "cmp dword ptr [{mailbox_mode_at}], {apic_mode_x2apic}",
        "je .Lread_x2apic_id",
        "cmp dword ptr [{mailbox_mode_at}], {apic_mode_xapic}",
        "jne .Lfail_mailbox",
        "mov eax, 1",
        "cpuid",
        "mov edi, ebx",
        "shr edi, 24",
        "jmp .Lcheck_apic_id",
    ".Lread_x2apic_id:",
        "mov eax, 0",
        "cpuid",
        "cmp eax, 0x0B",
        "jb .Lfail_cpu_preclaim",
        "mov eax, 0x0B",
        "xor ecx, ecx",
        "cpuid",
        "test ebx, ebx",
        "jz .Lfail_cpu_preclaim",
        "mov edi, edx",
    ".Lcheck_apic_id:",
        "cmp edi, [{mailbox_apic_id_at}]",
        "jne .Lfail_apic_id",

        // Claim this single-flight mailbox atomically. The BSP may not reuse the
        // page until the AP has completed the later per-CPU admission protocol.
        "mov eax, {state_ready}",
        "mov edx, {state_claimed}",
        "lock cmpxchg dword ptr [{mailbox_state_at}], edx",
        "jne .Lhalt16_nostate",

        // The first implementation intentionally accepts only a low CR3 root:
        // MOV CR3 in the 32-bit transition cannot load a root above 4 GiB.
        "mov eax, [{mailbox_cr3_low_at}]",
        "test eax, eax",
        "jz .Lfail_cr3",
        "test eax, 0xFFF",
        "jnz .Lfail_cr3",
        "cmp dword ptr [{mailbox_virtual_address_bits_at}], 48",
        "je .Lvirtual_bits_ok",
        "cmp dword ptr [{mailbox_virtual_address_bits_at}], 57",
        "jne .Lfail_invalid_mode",
    ".Lvirtual_bits_ok:",

        // Require MSR, long-mode, and NX capabilities before changing control state.
        "mov eax, 1",
        "cpuid",
        "bt edx, 5", // MSR
        "jnc .Lfail_cpu",
        "mov eax, 0x80000000",
        "cpuid",
        "cmp eax, 0x80000001",
        "jb .Lfail_cpu",
        "mov eax, 0x80000001",
        "cpuid",
        "bt edx, 29", // long mode
        "jnc .Lfail_cpu",
        "bt edx, 20", // NX
        "jnc .Lfail_cpu",

        // Build a temporary GDT whose 32-bit code/data descriptors are based at
        // this physical trampoline page. Long-mode descriptors are flat.
        "mov eax, ebp",
        "mov [.Lgdt_code32 + 2], ax",
        "mov [.Lgdt_data32 + 2], ax",
        "shr eax, 16",
        "mov [.Lgdt_code32 + 4], al",
        "mov [.Lgdt_data32 + 4], al",
        "mov [.Lgdt_code32 + 7], ah",
        "mov [.Lgdt_data32 + 7], ah",
        "mov eax, ebp",
        "add eax, offset .Lgdt_table",
        "mov [.Lgdtr + 2], eax",
        "lgdt [.Lgdtr]",

        // Enter 32-bit protected mode. The 32-bit segment base keeps all trampoline
        // offsets position-independent at their SIPI physical page.
        "mov eax, cr0",
        "or eax, 1",
        "mov cr0, eax",
        ".byte 0x66, 0xEA", // jmp dword code32:pm32
        ".long .Lpm32",
        ".word {sel_code32}",

    ".Lfail_header:",
        "mov eax, {error_header}",
        "jmp .Lhalt16_nostate",
    ".Lfail_mailbox:",
        "jmp .Lhalt16_nostate",
    ".Lfail_apic_id:",
        "jmp .Lhalt16_nostate",
    ".Lfail_cpu_preclaim:",
        "jmp .Lhalt16_nostate",
    ".Lfail_cpu:",
        "mov eax, {error_cpu_feature}",
        "jmp .Lfail16",
    ".Lfail_cr3:",
        "mov eax, {error_cr3}",
        "jmp .Lfail16",
    ".Lfail_invalid_mode:",
        "mov eax, {error_mailbox}",
    ".Lfail16:",
        "mov [{mailbox_error_at}], eax",
        "mov dword ptr [{mailbox_state_at}], {state_failed}",
    ".Lhalt16_nostate:",
    ".Lhalt16:",
        "cli",
        "hlt",
        "jmp .Lhalt16",

        ".balign 8, 0x90",
        // Temporary GDT. Code/data base fields are patched from CS at runtime.
    ".Lgdt_table:",
        ".quad 0",
    ".Lgdt_code32:",
        ".word 0xFFFF, 0",
        ".byte 0, 0x9A, 0xCF, 0",
    ".Lgdt_data32:",
        ".word 0xFFFF, 0",
        ".byte 0, 0x92, 0xCF, 0",
    ".Lgdt_code64:",
        ".quad 0x00AF9B000000FFFF",
    ".Lgdt_data64:",
        ".quad 0x00CF93000000FFFF",
    ".Lgdt_end:",
    ".Lgdtr:",
        ".word .Lgdt_end - .Lgdt_table - 1",
        ".long 0",

        // 32-bit protected-mode transition. DS/SS base is the trampoline physical page.
    ".code32",
    ".Lpm32:",
        "mov ax, {sel_data32}",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "mov esp, 0x0FF0",

        // The AP must already be in the same firmware-selected APIC mode as the
        // BSP, with its own Local APIC enabled and the same validated physical base.
        "mov ecx, {apic_base_msr}",
        "rdmsr",
        "mov ebx, eax",
        "and ebx, 0x000002FF",
        "test ebx, ebx",
        "jnz .Lfail_apic_state32",
        "mov ebx, edx",
        "and ebx, 0xFFFFFFF0",
        "test ebx, ebx",
        "jnz .Lfail_apic_state32",
        "bt eax, 11",
        "jnc .Lfail_apic_state32",
        "bt eax, 8", // AP must not identify itself as the BSP
        "jc .Lfail_apic_state32",
        "bt eax, 10",
        "jc .Lap_x2_enabled",
        "cmp dword ptr [{mailbox_mode_at}], {apic_mode_xapic}",
        "jne .Lfail_apic_state32",
        "jmp .Lapic_mode_ok",
    ".Lap_x2_enabled:",
        "cmp dword ptr [{mailbox_mode_at}], {apic_mode_x2apic}",
        "jne .Lfail_apic_state32",
    ".Lapic_mode_ok:",
        "mov ebx, eax",
        "and ebx, 0xFFFFF000",
        "cmp ebx, [{mailbox_local_apic_base_at}]",
        "jne .Lfail_apic_state32",
        "mov ebx, edx",
        "and ebx, 0x0000000F",
        "cmp ebx, [{mailbox_local_apic_base_at} + 4]",
        "jne .Lfail_apic_state32",

        // LA57 must be selected before loading CR3 and enabling paging.
        "cmp dword ptr [{mailbox_virtual_address_bits_at}], 57",
        "jne .Lset_cr4_four_level",
        "xor eax, eax",
        "cpuid",
        "cmp eax, 7",
        "jb .Lfail_la57_32",
        "mov eax, 7",
        "xor ecx, ecx",
        "cpuid",
        "bt ecx, 16", // CPUID.07H:ECX.LA57
        "jnc .Lfail_la57_32",
        "mov eax, cr4",
        "or eax, 0x1020", // PAE | LA57
        "mov cr4, eax",
        "jmp .Lcr4_ready",
    ".Lset_cr4_four_level:",
        "mov eax, cr4",
        "or eax, 0x20", // PAE
        "and eax, 0xFFFFEFFF", // LA57 clear
        "mov cr4, eax",
    ".Lcr4_ready:",
        "mov eax, [{mailbox_cr3_low_at}]",
        "mov cr3, eax",
        "mov ecx, 0xC0000080", // IA32_EFER
        "rdmsr",
        "or eax, 0x900", // LME | NXE
        "wrmsr",
        // INIT leaves the AP with CR0.CD=1 and CR0.NW=1. Keep caches disabled
        // through the long-mode entry; the AP-local qualification path first
        // installs the BSP's validated PAT/MTRR state, then enables normal caching.
        "mov eax, cr0",
        "or eax, 0x80000001", // PG | PE
        "mov cr0, eax",
        "lea eax, [ebp + .Llong_mode]",
        "mov [.Llm_far_pointer], eax",
        "mov word ptr [.Llm_far_pointer + 4], {sel_code64}",
        "jmp fword ptr [.Llm_far_pointer]",

    ".Lfail_apic_state32:",
        "mov dword ptr [{mailbox_error_at}], {error_apic_state}",
        "mov dword ptr [{mailbox_state_at}], {state_failed}",
        "jmp .Lhalt32",
    ".Lfail_la57_32:",
        "mov dword ptr [{mailbox_error_at}], {error_la57}",
        "mov dword ptr [{mailbox_state_at}], {state_failed}",
    ".Lhalt32:",
        "cli",
        "hlt",
        "jmp .Lhalt32",

        // 64-bit entry. The target kernel root must identity-map this page and must map
        // the supplied entry, stack and CPU-local record before the BSP sends a SIPI.
    ".code64",
    ".Llong_mode:",
        "mov ax, {sel_data64}",
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "mov rbx, rbp", // physical base; trampoline is identity mapped

        // Validate the first stack without using it. No CALL or stack access occurs
        // until its canonicality and 16-byte alignment have been established.
        "mov rax, [rbx + {mailbox_stack_top_at}]",
        "test rax, rax",
        "jz .Lfail_stack64",
        "test rax, 0xF",
        "jnz .Lfail_stack64",
        "mov ecx, [rbx + {mailbox_virtual_address_bits_at}]",
        "cmp ecx, 48",
        "je .Lstack_canonical48",
        "cmp ecx, 57",
        "jne .Lfail_stack64",
        "mov rdx, rax",
        "shl rdx, 7",
        "sar rdx, 7",
        "cmp rdx, rax",
        "jne .Lfail_stack64",
        "jmp .Lstack_canonical_ok",
    ".Lstack_canonical48:",
        "mov rdx, rax",
        "shl rdx, 16",
        "sar rdx, 16",
        "cmp rdx, rax",
        "jne .Lfail_stack64",
    ".Lstack_canonical_ok:",
        "mov rsp, rax",
        "and rsp, -16",
        "sub rsp, 8",
        "mov qword ptr [rsp], 0",

        "mov rax, [rbx + {mailbox_entry_at}]",
        "test rax, rax",
        "jz .Lfail_canonical64",
        "mov ecx, [rbx + {mailbox_virtual_address_bits_at}]",
        "cmp ecx, 48",
        "je .Lentry_canonical48",
        "cmp ecx, 57",
        "jne .Lfail_canonical64",
        "mov rdx, rax",
        "shl rdx, 7",
        "sar rdx, 7",
        "cmp rdx, rax",
        "jne .Lfail_canonical64",
        "jmp .Lentry_canonical_ok",
    ".Lentry_canonical48:",
        "mov rdx, rax",
        "shl rdx, 16",
        "sar rdx, 16",
        "cmp rdx, rax",
        "jne .Lfail_canonical64",
    ".Lentry_canonical_ok:",

        "mov rax, [rbx + {mailbox_cpu_local_at}]",
        "test rax, rax",
        "jz .Lfail_canonical64",
        "mov ecx, [rbx + {mailbox_virtual_address_bits_at}]",
        "cmp ecx, 48",
        "je .Lcpu_local_canonical48",
        "cmp ecx, 57",
        "jne .Lfail_canonical64",
        "mov rdx, rax",
        "shl rdx, 7",
        "sar rdx, 7",
        "cmp rdx, rax",
        "jne .Lfail_canonical64",
        "jmp .Lcpu_local_canonical_ok",
    ".Lcpu_local_canonical48:",
        "mov rdx, rax",
        "shl rdx, 16",
        "sar rdx, 16",
        "cmp rdx, rax",
        "jne .Lfail_canonical64",
    ".Lcpu_local_canonical_ok:",

        "mov dword ptr [rbx + {mailbox_state_at}], {state_long_mode}",
        "mov dword ptr [rbx + {mailbox_error_at}], {error_none}",
        "mov rsp, [rbx + {mailbox_stack_top_at}]",
        "and rsp, -16",
        "sub rsp, 8",
        "mov qword ptr [rsp], 0", // target entry is non-returning, ABI-aligned
        "mov rdi, [rbx + {mailbox_cpu_local_at}]",
        "mov esi, [rbx + {mailbox_apic_id_at}]",
        "mov rdx, [rbx + {mailbox_launch_generation_at}]",
        "mov rcx, [rbx + {mailbox_root_generation_at}]",
        "mov rax, [rbx + {mailbox_entry_at}]",
        "jmp rax",

    ".Lfail_stack64:",
        "mov dword ptr [rbx + {mailbox_error_at}], {error_stack}",
        "jmp .Lfail64",
    ".Lfail_canonical64:",
        "mov dword ptr [rbx + {mailbox_error_at}], {error_canonical}",
    ".Lfail64:",
        "mov dword ptr [rbx + {mailbox_state_at}], {state_failed}",
    ".Lhalt64:",
        "cli",
        "hlt",
        "jmp .Lhalt64",

        // Scratch far pointer is addressed through the trampoline-based data segment in
        // protected mode. Its target is a physical linear address for the long-mode jump.
    ".Llm_far_pointer:",
        ".long 0",
        ".word {sel_code64}",

        // Fill the page. The build fails if the code is too long.
        ".org .Lstart + {image_size}",
    ".code64",
    ".popsection",
    apic_base_msr = const APIC_BASE_MSR,
    apic_mode_x2apic = const APIC_MODE_X2APIC,
    apic_mode_xapic = const APIC_MODE_XAPIC,
    entry_offset = const ENTRY_OFFSET,
    error_apic_state = const ERROR_APIC_STATE,
    error_canonical = const ERROR_CANONICAL,
    error_cpu_feature = const ERROR_CPU_FEATURE,
    error_cr3 = const ERROR_CR3,
    error_header = const ERROR_HEADER,
    error_la57 = const ERROR_LA57,
    error_mailbox = const ERROR_MAILBOX,
    error_none = const ERROR_NONE,
    error_stack = const ERROR_STACK,
    flag_nxe = const FLAG_NXE,
    flags_unknown = const !FLAG_NXE,
    header_entry_offset_at = const HEADER_OFFSET + header::ENTRY_OFFSET,
    header_flags = const HEADER_FLAGS,
    header_flags_at = const HEADER_OFFSET + header::FLAGS,
    header_image_size_at = const HEADER_OFFSET + header::IMAGE_SIZE,
    header_magic_at = const HEADER_OFFSET + header::MAGIC,
    header_mailbox_offset_at = const HEADER_OFFSET + header::MAILBOX_OFFSET,
    header_mailbox_size_at = const HEADER_OFFSET + header::MAILBOX_SIZE,
    header_reserved_at = const HEADER_OFFSET + header::RESERVED,
    header_size = const HEADER_SIZE,
    header_size_at = const HEADER_OFFSET + header::HEADER_SIZE,
    header_version_at = const HEADER_OFFSET + header::VERSION,
    image_size = const IMAGE_SIZE,
    magic = const MAGIC,
    mailbox_apic_id_at = const MAILBOX_OFFSET + mailbox::APIC_ID,
    mailbox_cpu_local_at = const MAILBOX_OFFSET + mailbox::CPU_LOCAL,
    mailbox_cr3_low_at = const MAILBOX_OFFSET + mailbox::CR3_LOW,
    mailbox_entry_at = const MAILBOX_OFFSET + mailbox::ENTRY,
    mailbox_error_at = const MAILBOX_OFFSET + mailbox::ERROR,
    mailbox_flags_at = const MAILBOX_OFFSET + mailbox::FLAGS,
    mailbox_launch_generation_at = const MAILBOX_OFFSET + mailbox::LAUNCH_GENERATION,
    mailbox_local_apic_base_at = const MAILBOX_OFFSET + mailbox::LOCAL_APIC_BASE,
    mailbox_mode_at = const MAILBOX_OFFSET + mailbox::MODE,
    mailbox_offset = const MAILBOX_OFFSET,
    mailbox_reserved_at = const MAILBOX_OFFSET + mailbox::RESERVED,
    mailbox_root_generation_at = const MAILBOX_OFFSET + mailbox::ROOT_GENERATION,
    mailbox_size = const MAILBOX_SIZE,
    mailbox_stack_top_at = const MAILBOX_OFFSET + mailbox::STACK_TOP,
    mailbox_state_at = const MAILBOX_OFFSET + mailbox::STATE,
    mailbox_virtual_address_bits_at = const MAILBOX_OFFSET + mailbox::VIRTUAL_ADDRESS_BITS,
    sel_code32 = const SEL_CODE32,
    sel_code64 = const SEL_CODE64,
    sel_data32 = const SEL_DATA32,
    sel_data64 = const SEL_DATA64,
    state_claimed = const STATE_CLAIMED,
    state_failed = const STATE_FAILED,
    state_long_mode = const STATE_LONG_MODE,
    state_ready = const STATE_READY,
    version = const VERSION,
    header_offset = const HEADER_OFFSET,
);
