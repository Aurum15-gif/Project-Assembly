; Project Assembly - x86-64 CPU feature discovery.
;
; This routine only reads CPUID. It deliberately does not execute XGETBV,
; enable CR4.OSXSAVE, change control registers, or use optional instructions.
; That work belongs to later, explicitly validated CPU initialization stages.
;
; Internal ABI (System V AMD64 register convention):
;   RDI = writable 64-byte CPU_INFO record
;   EAX = 0 on completion
;
; Clobbers: RAX, RCX, RDX, R8, R9, R10, flags.
; Preserves: RBX, RBP, RDI, RSI, R12-R15.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"

SECTION .text
GLOBAL cpu_detect

cpu_detect:
    push rbx
    push rdi
    mov  r8, rdi

    ; Zero the complete output record so unsupported leaves stay deterministic.
    mov  rdi, r8
    xor  eax, eax
    mov  ecx, CPU_INFO_size / 8
    cld
    rep  stosq
    mov  rdi, r8
    xor  r9d, r9d                 ; feature bitset

    ; Standard CPUID maximum and vendor ID (EBX, EDX, ECX ordering).
    xor  eax, eax
    cpuid
    mov  [r8 + CPU_INFO.max_basic_leaf], eax
    mov  [r8 + CPU_INFO.vendor + 0], ebx
    mov  [r8 + CPU_INFO.vendor + 4], edx
    mov  [r8 + CPU_INFO.vendor + 8], ecx

    ; Basic leaf 1: processor features and logical-processor count.
    cmp  dword [r8 + CPU_INFO.max_basic_leaf], 1
    jb   .extended_max
    mov  eax, 1
    xor  ecx, ecx
    cpuid
    mov  [r8 + CPU_INFO.leaf1_ecx], ecx
    mov  [r8 + CPU_INFO.leaf1_edx], edx
    mov  eax, ebx
    shr  eax, 16
    and  eax, 0xff
    mov  [r8 + CPU_INFO.logical_processors], eax

    ; EDX feature flags from leaf 1.
    test edx, (1 << 0)
    jz   .no_fpu
    bts  r9, CPU_FEAT_FPU
.no_fpu:
    test edx, (1 << 4)
    jz   .no_tsc
    bts  r9, CPU_FEAT_TSC
.no_tsc:
    test edx, (1 << 5)
    jz   .no_msr
    bts  r9, CPU_FEAT_MSR
.no_msr:
    test edx, (1 << 6)
    jz   .no_pae
    bts  r9, CPU_FEAT_PAE
.no_pae:
    test edx, (1 << 9)
    jz   .no_apic
    bts  r9, CPU_FEAT_APIC
.no_apic:
    test edx, (1 << 12)
    jz   .no_mtrr
    bts  r9, CPU_FEAT_MTRR
.no_mtrr:
    test edx, (1 << 16)
    jz   .no_pat
    bts  r9, CPU_FEAT_PAT
.no_pat:
    test edx, (1 << 26)
    jz   .no_sse2
    bts  r9, CPU_FEAT_SSE2
.no_sse2:
    test edx, (1 << 28)
    jz   .no_htt
    bts  r9, CPU_FEAT_HTT
.no_htt:

    ; ECX feature flags from leaf 1.
    test ecx, (1 << 21)
    jz   .no_x2apic
    bts  r9, CPU_FEAT_X2APIC
.no_x2apic:
    test ecx, (1 << 26)
    jz   .no_xsave
    bts  r9, CPU_FEAT_XSAVE
.no_xsave:
    test ecx, (1 << 27)
    jz   .no_osxsave
    bts  r9, CPU_FEAT_OSXSAVE
.no_osxsave:
    test ecx, (1 << 28)
    jz   .no_avx
    bts  r9, CPU_FEAT_AVX
.no_avx:

    ; Leaf 7, subleaf 0: AVX2 and later structured features.
    cmp  dword [r8 + CPU_INFO.max_basic_leaf], 7
    jb   .extended_max
    xor  eax, eax
    mov  eax, 7
    xor  ecx, ecx
    cpuid
    mov  [r8 + CPU_INFO.leaf7_ebx], ebx
    test ebx, (1 << 5)
    jz   .extended_max
    bts  r9, CPU_FEAT_AVX2

.extended_max:
    ; Extended maximum leaf.
    mov  eax, 0x80000000
    cpuid
    mov  [r8 + CPU_INFO.max_extended_leaf], eax

    ; Extended leaf 0x80000001.
    cmp  eax, 0x80000001
    jb   .extended_leaf7
    mov  eax, 0x80000001
    xor  ecx, ecx
    cpuid
    mov  [r8 + CPU_INFO.ext1_ecx], ecx
    mov  [r8 + CPU_INFO.ext1_edx], edx

    test edx, (1 << 11)
    jz   .no_syscall
    bts  r9, CPU_FEAT_SYSCALL
.no_syscall:
    test edx, (1 << 20)
    jz   .no_nx
    bts  r9, CPU_FEAT_NX
.no_nx:
    test edx, (1 << 26)
    jz   .no_1g
    bts  r9, CPU_FEAT_PAGE_1G
.no_1g:
    test edx, (1 << 27)
    jz   .no_rdtscp
    bts  r9, CPU_FEAT_RDTSCP
.no_rdtscp:
    test edx, (1 << 29)
    jz   .extended_leaf7
    bts  r9, CPU_FEAT_LONG_MODE

.extended_leaf7:
    ; Extended leaf 0x80000007: invariant TSC.
    cmp  dword [r8 + CPU_INFO.max_extended_leaf], 0x80000007
    jb   .extended_leaf8
    mov  eax, 0x80000007
    xor  ecx, ecx
    cpuid
    mov  [r8 + CPU_INFO.ext7_edx], edx
    test edx, (1 << 8)
    jz   .extended_leaf8
    bts  r9, CPU_FEAT_INVARIANT_TSC

.extended_leaf8:
    ; Extended leaf 0x80000008: physical and virtual address widths.
    cmp  dword [r8 + CPU_INFO.max_extended_leaf], 0x80000008
    jb   .finish
    mov  eax, 0x80000008
    xor  ecx, ecx
    cpuid
    mov  [r8 + CPU_INFO.physical_address_bits], al
    ; AH cannot be encoded with the REX prefix required by an R8-based address.
    movzx ecx, ah
    mov  [r8 + CPU_INFO.virtual_address_bits], cl

.finish:
    mov  [r8 + CPU_INFO.features], r9
    xor  eax, eax
    pop  rdi
    pop  rbx
    ret
