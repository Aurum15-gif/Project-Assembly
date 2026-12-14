; Minimal, bounded ELF64 static-executable load-plan ABI.
; Stage 4 initially validates PT_LOAD ranges; mapping and privilege transition
; are separate milestones and must consume only a VALID plan.

%define ELF64_EHDR_SIZE                 64
%define ELF64_PHDR_SIZE                 56
%define ELF64_MAX_PHDRS                 16
%define ELF64_MAX_LOAD_SEGMENTS         16

%define ELF64_ET_EXEC                   2
%define ELF64_EM_X86_64                 62
%define ELF64_EV_CURRENT                1

%define ELF64_PT_NULL                   0
%define ELF64_PT_LOAD                   1
%define ELF64_PT_DYNAMIC                2
%define ELF64_PT_INTERP                 3
%define ELF64_PT_TLS                    7

%define ELF64_PF_X                      1
%define ELF64_PF_W                      2
%define ELF64_PF_R                      4

%define ELF64_USER_MIN_ADDRESS          0x0000000000010000
%define ELF64_USER_ADDRESS_LIMIT        0x0000800000000000

%define ELF64_PLAN_FLAG_VALID           1

%define ELF64_STATUS_OK                 0
%define ELF64_STATUS_INVALID            1
%define ELF64_STATUS_BOUNDS             2
%define ELF64_STATUS_UNSUPPORTED        3
%define ELF64_STATUS_CAPACITY           4

%define ELF64_EHDR_TYPE                 16
%define ELF64_EHDR_MACHINE              18
%define ELF64_EHDR_VERSION              20
%define ELF64_EHDR_ENTRY                24
%define ELF64_EHDR_PHOFF                32
%define ELF64_EHDR_FLAGS                48
%define ELF64_EHDR_SIZE                 52
%define ELF64_EHDR_PHENTSIZE            54
%define ELF64_EHDR_PHNUM                56

%define ELF64_PHDR_TYPE                 0
%define ELF64_PHDR_FLAGS                4
%define ELF64_PHDR_OFFSET               8
%define ELF64_PHDR_VADDR                16
%define ELF64_PHDR_FILESZ               32
%define ELF64_PHDR_MEMSZ                40
%define ELF64_PHDR_ALIGN                48

struc ELF64_LOAD_SEGMENT
    .file_offset:       resq 1
    .virtual_address:   resq 1
    .file_size:         resq 1
    .memory_size:       resq 1
    .flags:             resd 1
    .reserved:          resd 1
    .alignment:         resq 1
endstruc

struc ELF64_LOAD_PLAN
    .image_size:        resq 1
    .entry_point:       resq 1
    .segment_count:     resd 1
    .flags:             resd 1
    .reserved:          resq 1
    .segments:          resb ELF64_MAX_LOAD_SEGMENTS * ELF64_LOAD_SEGMENT_size
endstruc

%if ELF64_LOAD_SEGMENT_size != 48
    %error "ELF64 load-segment ABI changed"
%endif
%if ELF64_LOAD_PLAN.segments != 32 || ELF64_LOAD_PLAN_size != 800
    %error "ELF64 load-plan ABI changed"
%endif
%if ELF64_MAX_PHDRS != ELF64_MAX_LOAD_SEGMENTS
    %error "M205 bounded program-header and load-segment capacities must match"
%endif
