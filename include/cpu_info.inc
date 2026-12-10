; Project Assembly CPU capability record.
; Internal kernel ABI: cpu_detect(RDI = pointer to CPU_INFO), returns EAX=0.
; All offsets are byte offsets. Keep this layout synchronized with the docs.

%define CPU_FEAT_FPU             0
%define CPU_FEAT_TSC             1
%define CPU_FEAT_MSR             2
%define CPU_FEAT_PAE             3
%define CPU_FEAT_APIC            4
%define CPU_FEAT_SSE2            5
%define CPU_FEAT_HTT             6
%define CPU_FEAT_X2APIC          7
%define CPU_FEAT_XSAVE           8
%define CPU_FEAT_OSXSAVE         9
%define CPU_FEAT_AVX             10
%define CPU_FEAT_AVX2            11
%define CPU_FEAT_SYSCALL         12
%define CPU_FEAT_NX              13
%define CPU_FEAT_PAGE_1G         14
%define CPU_FEAT_RDTSCP          15
%define CPU_FEAT_LONG_MODE       16
%define CPU_FEAT_INVARIANT_TSC   17
%define CPU_FEAT_MTRR             18
%define CPU_FEAT_PAT              19

struc CPU_INFO
    .vendor:                 resb 12
    .max_basic_leaf:         resd 1
    .max_extended_leaf:     resd 1
    .leaf1_ecx:              resd 1
    .leaf1_edx:              resd 1
    .leaf7_ebx:              resd 1
    .ext1_ecx:               resd 1
    .ext1_edx:               resd 1
    .ext7_edx:               resd 1
    .logical_processors:     resd 1
    .physical_address_bits:  resb 1
    .virtual_address_bits:   resb 1
    .reserved:               resw 1
    .features:               resq 1
    .padding:                resd 1
endstruc

%if CPU_INFO_size != 64
    %error "CPU_INFO must remain exactly 64 bytes"
%endif
