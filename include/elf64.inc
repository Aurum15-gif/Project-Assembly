; Bounded ELF64 static and PIE load-plan ABI.
; PT_LOAD ranges and dynamic metadata are validated separately from image
; materialization, interpreter mapping, and privilege transition.

%define ELF64_EHDR_SIZE                 64
%define ELF64_PHDR_SIZE                 56
%define ELF64_MAX_PHDRS                 32
%define ELF64_MAX_LOAD_SEGMENTS         16

%define ELF64_ET_EXEC                   2
%define ELF64_ET_DYN                    3
%define ELF64_DYN_LOAD_BASE             0x0000000040000000
; Main PIEs occupy the low arena; the dynamic linker is rebased above the
; main image and its fixed brk heap, below the process mmap arena.
%define ELF64_INTERP_LOAD_BASE          0x0000001000000000
%define ELF64_DYN_MAX_ALIGNMENT         0x40000000
%define ELF64_MAX_INTERPRETER_BYTES     4096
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

; M206 converts validated byte ranges into disjoint 4-KiB user mapping extents.
%define ELF64_PAGE_PLAN_FLAG_VALID       1
%define ELF64_PAGE_MAP_USER              (1 << 0)
%define ELF64_PAGE_MAP_WRITE             (1 << 1)
%define ELF64_PAGE_MAP_NX                (1 << 2)
%define ELF64_PAGE_SIZE                  4096
%define ELF64_PAGE_MASK                  (ELF64_PAGE_SIZE - 1)
%define ELF64_MAX_USER_PAGES             65536

; M210 bootstrap fixture: a 16-KiB user stack with one absent lower guard page.
; The stack is a dedicated zero-fill PT_LOAD in the static smoke image so the
; existing allocator/populator and private-root mapper exercise real backing.
%define ELF64_BOOTSTRAP_STACK_BASE          0x0000000070000000
%define ELF64_BOOTSTRAP_STACK_PAGE_COUNT    4
%define ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX 2
; M238: a fixed 64-KiB zero-fill heap reserve right after the BSS page; brk
; moves the program break inside it. Pages are mapped at load time.
%define ELF64_BOOTSTRAP_HEAP_SEGMENT_INDEX  3
%define ELF64_BOOTSTRAP_HEAP_BASE           0x0000000000402000
%define ELF64_BOOTSTRAP_HEAP_PAGE_COUNT     16
%define ELF64_BOOTSTRAP_HEAP_LIMIT          (ELF64_BOOTSTRAP_HEAP_BASE + (ELF64_BOOTSTRAP_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE))
; M239: a fixed 256-KiB zero-fill reserve that anonymous mmap carves pages from.
%define ELF64_BOOTSTRAP_MMAP_SEGMENT_INDEX  4
%define ELF64_BOOTSTRAP_MMAP_BASE           0x0000000010000000
%define ELF64_BOOTSTRAP_MMAP_PAGE_COUNT     64
%define ELF64_BOOTSTRAP_MMAP_LIMIT          (ELF64_BOOTSTRAP_MMAP_BASE + (ELF64_BOOTSTRAP_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE))
%define ELF64_BOOTSTRAP_SEGMENT_COUNT       5
%define ELF64_BOOTSTRAP_TOTAL_PAGES         (2 + ELF64_BOOTSTRAP_STACK_PAGE_COUNT + ELF64_BOOTSTRAP_HEAP_PAGE_COUNT + ELF64_BOOTSTRAP_MMAP_PAGE_COUNT)
%define ELF64_BOOTSTRAP_STACK_GUARD_BASE    (ELF64_BOOTSTRAP_STACK_BASE - ELF64_PAGE_SIZE)
%define ELF64_BOOTSTRAP_STACK_TOP           (ELF64_BOOTSTRAP_STACK_BASE + (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE))
%define ELF64_BOOTSTRAP_STACK_FRAME_BYTES    80
%define ELF64_BOOTSTRAP_STACK_FRAME_OFFSET   ((ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE) - 96)
%define ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET   ((ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE) - 16)
%define ELF64_OSABI_SYSV                     0
%define ELF64_OSABI_GNU                      3
%define ELF64_AT_NULL                        0
%define ELF64_AT_PHDR                        3
%define ELF64_AT_PHENT                       4
%define ELF64_AT_PHNUM                       5
%define ELF64_AT_PAGESZ                      6
%define ELF64_AT_BASE                        7
%define ELF64_AT_FLAGS                       8
%define ELF64_AT_ENTRY                       9
%define ELF64_AT_UID                         11
%define ELF64_AT_EUID                        12
%define ELF64_AT_GID                         13
%define ELF64_AT_EGID                        14
%define ELF64_AT_PLATFORM                    15
%define ELF64_AT_HWCAP                       16
%define ELF64_AT_CLKTCK                      17
%define ELF64_AT_SECURE                      23
%define ELF64_AT_RANDOM                      25
%define ELF64_AT_HWCAP2                      26
%define ELF64_AT_EXECFN                      31

; M470: the first process started from the ext4 snapshot gets a Linux-like
; layout. Its own PT_LOADs come first; three zero-fill reserves follow in the
; load plan: a stack whose lower guard page stays unmapped, a brk heap that
; starts at the first page after the image, and an anonymous mmap arena.
%define ELF64_PROCESS_STACK_TOP          0x00007FFFFFFFF000
%define ELF64_PROCESS_STACK_PAGE_COUNT   64
%define ELF64_PROCESS_HEAP_PAGE_COUNT    256
%define ELF64_PROCESS_MMAP_LIMIT         0x00007FFF00000000
%define ELF64_PROCESS_MMAP_PAGE_COUNT    256
%define ELF64_PROCESS_RESERVE_COUNT      3
%define ELF64_PROCESS_STACK_BASE         (ELF64_PROCESS_STACK_TOP - (ELF64_PROCESS_STACK_PAGE_COUNT * ELF64_PAGE_SIZE))
%define ELF64_PROCESS_MMAP_BASE          (ELF64_PROCESS_MMAP_LIMIT - (ELF64_PROCESS_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE))
%if (ELF64_INTERP_LOAD_BASE & (ELF64_DYN_MAX_ALIGNMENT - 1)) != 0
    %error "interpreter arena must satisfy the maximum supported PT_LOAD alignment"
%endif
%if (ELF64_INTERP_LOAD_BASE + (ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE)) >= ELF64_PROCESS_MMAP_BASE
    %error "interpreter arena must leave the mmap and stack reservations disjoint"
%endif
; Linux bounds: argv and envp strings may use at most a quarter of the stack.
%define ELF64_EXEC_MAX_STRINGS           64
%define ELF64_EXEC_MAX_STRING_BYTES      ((ELF64_PROCESS_STACK_PAGE_COUNT * ELF64_PAGE_SIZE) / 4)
%define ELF64_EXEC_AUXV_PAIRS            19

%if ELF64_PROCESS_MMAP_LIMIT >= (ELF64_PROCESS_STACK_BASE - ELF64_PAGE_SIZE)
    %error "process mmap arena must end below the stack guard page"
%endif

; Per-process layout published by kernel_elf64_append_process_reserves.
struc ELF64_PROCESS_LAYOUT
    .image_segment_count: resd 1
    .stack_segment_index: resd 1
    .stack_base:          resq 1
    .stack_top:           resq 1
    .heap_base:           resq 1
    .heap_limit:          resq 1
    .mmap_base:           resq 1
    .mmap_limit:          resq 1
endstruc
%if ELF64_PROCESS_LAYOUT_size != 56
    %error "ELF64 process-layout ABI changed"
%endif

; Inputs of kernel_elf64_prepare_linux_stack. Strings are kernel pointers to
; NUL-terminated bytes; every user address in the frame is derived from the
; stack segment's virtual base, never dereferenced by the kernel.
struc ELF64_EXEC_ARGS
    .stack_segment_index: resd 1
    .argc:                resd 1
    .envc:                resd 1
    .reserved:            resd 1
    .argv:                resq 1
    .envp:                resq 1
    .execfn:              resq 1
    .entry:               resq 1
    .phdr:                resq 1
    .phnum:               resq 1
    .interp_base:         resq 1
    .hwcap:               resq 1
    .uid:                 resd 1
    .euid:                resd 1
    .gid:                 resd 1
    .egid:                resd 1
    .random:              resb 16
endstruc
%if ELF64_EXEC_ARGS_size != 112
    %error "ELF64 exec-argument ABI changed"
%endif

; M212's fixed ET_EXEC fixture uses a deliberately narrow vector-0x80 ABI:
; write the known read-only hello buffer once, then exit with status 42.
%define ELF64_BOOTSTRAP_TEST_ENTRY_VA            0x0000000000400000
%define ELF64_BOOTSTRAP_TEST_WRITE_SYSCALL       1
%define ELF64_BOOTSTRAP_TEST_WRITE_RETURN_RIP    (ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x16)
%define ELF64_BOOTSTRAP_TEST_STDOUT_FD           1
%define ELF64_BOOTSTRAP_TEST_HELLO_VA            (ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x800)
%define ELF64_BOOTSTRAP_TEST_HELLO_LENGTH        7
%define ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES    8 ; "hello CR LF NUL"
%define ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH    49
%define ELF64_BOOTSTRAP_TEST_PATH_VA             (ELF64_BOOTSTRAP_TEST_HELLO_VA + ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES)
%define ELF64_BOOTSTRAP_TEST_FILE_VA             (ELF64_BOOTSTRAP_TEST_PATH_VA + 11)
%define ELF64_BOOTSTRAP_TEST_FILE_MARKER_VA      (ELF64_BOOTSTRAP_TEST_FILE_VA + ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH)
%define ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH  59
%define ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL        60
%define ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP     (ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x5B5)
%define ELF64_BOOTSTRAP_TEST_EXIT_CODE           42
%define ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE      (0x800 + ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES + 11 + ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH + ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH + 0x780)

%if (ELF64_BOOTSTRAP_STACK_BASE & ELF64_PAGE_MASK) != 0
    %error "bootstrap user-stack base must be page-aligned"
%endif
%if ELF64_BOOTSTRAP_STACK_GUARD_BASE < ELF64_USER_MIN_ADDRESS
    %error "bootstrap user-stack guard is below the supported user range"
%endif
%if ELF64_BOOTSTRAP_STACK_TOP >= ELF64_USER_ADDRESS_LIMIT
    %error "bootstrap user-stack top exceeds the canonical lower-half range"
%endif
%if (ELF64_BOOTSTRAP_STACK_TOP & 15) != 0
    %error "bootstrap user-stack top must be 16-byte aligned"
%endif
%if (ELF64_BOOTSTRAP_STACK_FRAME_OFFSET & 15) != 0
    %error "initial process RSP must be 16-byte aligned"
%endif
%if (ELF64_BOOTSTRAP_STACK_FRAME_OFFSET + ELF64_BOOTSTRAP_STACK_FRAME_BYTES) != ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET
    %error "initial stack frame and argv[0] string must be adjacent"
%endif

%define ELF64_STATUS_OK                 0
%define ELF64_STATUS_INVALID            1
%define ELF64_STATUS_BOUNDS             2
%define ELF64_STATUS_UNSUPPORTED        3
%define ELF64_STATUS_CAPACITY           4

; M606: bounded x86-64 dynamic relocation subset.
%define ELF64_DT_NULL       0
%define ELF64_DT_PLTRELSZ   2
%define ELF64_DT_RELA       7
%define ELF64_DT_RELASZ     8
%define ELF64_DT_RELAENT    9
%define ELF64_DT_REL        17
%define ELF64_DT_RELSZ      18
%define ELF64_DT_RELENT     19
%define ELF64_DT_PLTREL     20
%define ELF64_DT_TEXTREL    22
%define ELF64_DT_JMPREL     23
%define ELF64_DT_RELRSZ     35
%define ELF64_DT_RELR       36
%define ELF64_DT_RELRENT    37
%define ELF64_DT_RELACOUNT  0x6FFFFFF9
%define ELF64_R_X86_64_RELATIVE 8
%define ELF64_RELA_ENTRY_SIZE 24
%define ELF64_MAX_RELATIVE_RELOCATIONS 4096
%define ELF64_MAX_DYNAMIC_ENTRIES 256

%define ELF64_EHDR_TYPE                 16
%define ELF64_EHDR_MACHINE              18
%define ELF64_EHDR_VERSION              20
%define ELF64_EHDR_ENTRY                24
%define ELF64_EHDR_PHOFF                32
%define ELF64_EHDR_FLAGS                48
%define ELF64_EHDR_EHSIZE                52
%define ELF64_EHDR_PHENTSIZE            54
%define ELF64_EHDR_PHNUM                56

%if ELF64_EHDR_SIZE != 64 || ELF64_EHDR_EHSIZE != 52
    %error "ELF64 header size/field-offset ABI changed"
%endif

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
    .image_size:            resq 1
    .entry_point:           resq 1
    .segment_count:         resd 1
    .flags:                 resd 1
    .image_type:            resd 1
    .reserved:              resd 1
    .load_bias:             resq 1
    .interpreter_offset:    resq 1
    .interpreter_size:      resq 1
    .dynamic_offset:        resq 1
    .dynamic_size:          resq 1
    .dynamic_virtual_address: resq 1
    .segments:              resb ELF64_MAX_LOAD_SEGMENTS * ELF64_LOAD_SEGMENT_size
endstruc

; A page-granular translation of the byte-range plan. Each descriptor retains
; the original byte extents so a later loader can zero pages then copy file data.
struc ELF64_PAGE_SEGMENT
    .virtual_page_base: resq 1
    .page_count:        resq 1
    .file_offset:       resq 1
    .file_size:         resq 1
    .virtual_address:   resq 1
    .memory_size:       resq 1
    .first_page_offset: resd 1
    .map_flags:         resd 1
    ; Index into ELF64_BACKING_SOURCE_TABLE; zero is the main executable.
    .source_index:      resd 1
    .reserved:          resd 1
endstruc

struc ELF64_PAGE_PLAN
    .image_size:        resq 1
    .entry_point:       resq 1
    .total_page_count:  resq 1
    .segment_count:     resd 1
    .flags:             resd 1
    .reserved:          resq 1
    .reserved2:         resq 1
    .segments:          resb ELF64_MAX_LOAD_SEGMENTS * ELF64_PAGE_SEGMENT_size
endstruc

%if ELF64_LOAD_SEGMENT_size != 48
    %error "ELF64 load-segment ABI changed"
%endif
%if ELF64_LOAD_PLAN.segments != 80 || ELF64_LOAD_PLAN_size != 848
    %error "ELF64 load-plan ABI changed"
%endif
%if ELF64_PAGE_SEGMENT_size != 64
    %error "ELF64 page-segment ABI changed"
%endif
%if ELF64_PAGE_PLAN.segments != 48 || ELF64_PAGE_PLAN_size != 1072
    %error "ELF64 page-plan ABI changed"
%endif

; Materialized physical backing for each page-plan segment. Page contents are
; populated through verified supervisor direct-map aliases, never user VAs.
%define ELF64_BACKING_PLAN_FLAG_VALID  1
%define ELF64_BACKING_SEGMENT_FLAG_VALID 1
%define ELF64_BACKING_CONTEXT_VALID      1

%define ELF64_BACKING_STATUS_OK          0
%define ELF64_BACKING_STATUS_INPUT       1
%define ELF64_BACKING_STATUS_PLAN        2
%define ELF64_BACKING_STATUS_ALLOC       3
%define ELF64_BACKING_STATUS_ALIAS       4
%define ELF64_BACKING_STATUS_ACCESS      5
%define ELF64_BACKING_STATUS_ZERO        6
%define ELF64_BACKING_STATUS_POPULATE    7

%define ELF64_STACK_STATUS_OK             0
%define ELF64_STACK_STATUS_INVALID        1
%define ELF64_STACK_STATUS_PLAN           2
%define ELF64_STACK_STATUS_BACKING        3
%define ELF64_STACK_STATUS_ALIAS          4
%define ELF64_STACK_STATUS_VERIFY         5
%define ELF64_STACK_STATUS_STATE          6
%define ELF64_STACK_STATUS_LOCK           7
%define ELF64_STACK_STATUS_CAPACITY       8

struc ELF64_BACKING_SEGMENT
    .physical_base:     resq 1
    .page_count:        resq 1
    .virtual_page_base: resq 1
    .flags:             resd 1
    .reserved:          resd 1
endstruc

struc ELF64_BACKING_PLAN
    .image_size:        resq 1
    .entry_point:       resq 1
    .total_page_count:  resq 1
    .segment_count:     resd 1
    .flags:             resd 1
    .reserved:          resq 1
    .reserved2:         resq 1
    .segments:          resb ELF64_MAX_LOAD_SEGMENTS * ELF64_BACKING_SEGMENT_size
endstruc

%if ELF64_BACKING_SEGMENT_size != 32 || ELF64_BACKING_SEGMENT.reserved != 28 || ELF64_BACKING_SEGMENT.physical_base != 0
    %error "ELF64 backing-segment ABI changed"
%endif
%if ELF64_BACKING_PLAN.segments != 48 || ELF64_BACKING_PLAN_size != 560
    %error "ELF64 backing-plan ABI changed"
%endif

struc ELF64_BACKING_CONTEXT
    .allocator_info:        resq 1
    .page_access_info:      resq 1
    .page_access_ranges:    resq 1
    .direct_alias_context:  resq 1
    .page_access_capacity:  resd 1
    .flags:                 resd 1
    .reserved:              resq 1
endstruc

%if ELF64_BACKING_CONTEXT_size != 48
    %error "ELF64 backing-context ABI changed"
%endif

; Optional two-image source table for a combined main/interpreter page plan.
; Source index 0 is the main executable; index 1 is the dynamic interpreter.
%define ELF64_BACKING_SOURCE_TABLE_VALID 1
%define ELF64_BACKING_SOURCE_COUNT 2

struc ELF64_BACKING_SOURCE
    .image_base: resq 1
    .image_size: resq 1
endstruc

struc ELF64_BACKING_SOURCE_TABLE
    .source_count: resd 1
    .flags:        resd 1
    .reserved:     resq 1
    .sources:      resb ELF64_BACKING_SOURCE_COUNT * ELF64_BACKING_SOURCE_size
endstruc

%if ELF64_BACKING_SOURCE_size != 16 || ELF64_BACKING_SOURCE_TABLE_size != 48
    %error "ELF64 backing-source ABI changed"
%endif

; M209 process-root mapping smoke inputs. All pointers refer to kernel-owned
; metadata; the process root is created and destroyed by the kernel routine.
%define ELF64_PROCESS_MAP_CONTEXT_VALID       (1 << 0)
%define ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT   (1 << 1)

%define ELF64_PROCESS_STATE_FLAG_VALID          (1 << 0)
%define ELF64_PROCESS_STATE_FLAG_ROOT_RETAINED   (1 << 1)
%define ELF64_PROCESS_STATE_FLAG_IMAGE_MAPPED    (1 << 2)
%define ELF64_PROCESS_STATE_FLAG_STACK_VALID     (1 << 3)
; A retained process root is inventory-owned and has verified supervisor
; mappings, but is not safe to load until a validated CPL3 return path exists.
%define ELF64_PROCESS_STATE_FLAG_NOT_ACTIVATION_READY (1 << 4)
%define ELF64_PROCESS_STATE_FLAG_KERNEL_MAPPINGS_VALID (1 << 5)
%define ELF64_PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID (1 << 6)
%define ELF64_PROCESS_STATE_RETAINED_FLAGS       (ELF64_PROCESS_STATE_FLAG_VALID | ELF64_PROCESS_STATE_FLAG_ROOT_RETAINED | ELF64_PROCESS_STATE_FLAG_IMAGE_MAPPED | ELF64_PROCESS_STATE_FLAG_STACK_VALID | ELF64_PROCESS_STATE_FLAG_NOT_ACTIVATION_READY | ELF64_PROCESS_STATE_FLAG_KERNEL_MAPPINGS_VALID)
%define ELF64_PROCESS_STATE_ROUNDTRIP_FLAGS      (ELF64_PROCESS_STATE_RETAINED_FLAGS | ELF64_PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID)

struc ELF64_PROCESS_STATE
    .flags:               resd 1
    .reserved:            resd 1
    .root_physical:       resq 1
    .root_set_generation: resq 1
    .entry_point:         resq 1
    .initial_rsp:         resq 1
    .stack_base:          resq 1
    .stack_top:           resq 1
    .paging_info:         resq 1
    .root_set:            resq 1
    .space_info:          resq 1
    .space_context:       resq 1
    .kernel_root_physical: resq 1
    .kernel_build_context: resq 1
endstruc

%if ELF64_PROCESS_STATE_size != 104
    %error "ELF64 retained-process state ABI changed"
%endif

%define ELF64_PROCESS_MAP_STATUS_OK       0
%define ELF64_PROCESS_MAP_STATUS_INPUT    1
%define ELF64_PROCESS_MAP_STATUS_ALLOC    2
%define ELF64_PROCESS_MAP_STATUS_ALIAS    3
%define ELF64_PROCESS_MAP_STATUS_ROOT     4
%define ELF64_PROCESS_MAP_STATUS_SPACE    5
%define ELF64_PROCESS_MAP_STATUS_PLAN     6
%define ELF64_PROCESS_MAP_STATUS_COMMIT   7
%define ELF64_PROCESS_MAP_STATUS_LEDGER   8
%define ELF64_PROCESS_MAP_STATUS_WALK     9
%define ELF64_PROCESS_MAP_STATUS_UNMAP    10
%define ELF64_PROCESS_MAP_STATUS_FINALIZE 11
%define ELF64_PROCESS_MAP_STATUS_OWNER    12
%define ELF64_PROCESS_MAP_STATUS_ACCESS   13
%define ELF64_PROCESS_MAP_STATUS_KERNEL_MAP 14

struc ELF64_PROCESS_MAP_CONTEXT
    .allocator_info:        resq 1
    .root_set:              resq 1
    .active_paging_info:    resq 1
    .direct_map_context:    resq 1
    .direct_alias_context:  resq 1
    .mmio_registry:         resq 1
    .cache_policy:          resq 1
    .page_access_info:      resq 1
    .page_access_ranges:    resq 1
    .flags:                 resd 1
    .reserved:              resd 1
    ; M470: the plan segment holding the guarded stack (2 for the smoke).
    .stack_segment_index:   resd 1
    .reserved2:             resd 1
endstruc

%if ELF64_PROCESS_MAP_CONTEXT_size != 88
    %error "ELF64 process-map context ABI changed"
%endif

; M228: Linux x86-64 system-call numbers and errno values used so far.
%define LINUX_SYS_WRITE        1
%define LINUX_SYS_EXIT         60
%define LINUX_SYS_EXIT_GROUP   231
%define LINUX_SYS_BRK          12
%define LINUX_SYS_UNAME        63
%define LINUX_UTSNAME_FIELD    65
%define LINUX_UTSNAME_SIZE     (6 * LINUX_UTSNAME_FIELD)
%define LINUX_SYS_ARCH_PRCTL   158
%define LINUX_ARCH_SET_FS      0x1002
%define LINUX_ARCH_GET_FS      0x1003
%define LINUX_EPERM            1
%define LINUX_EACCES          13
%define LINUX_EIO              5
%define LINUX_EROFS            30
%define LINUX_E2BIG            7
%define LINUX_EXDEV 18
%define LINUX_EINVAL           22
%define LINUX_EOVERFLOW        75
%define LINUX_ENAMETOOLONG     36
%define LINUX_PATH_MAX         4096
%define LINUX_BINPRM_BUF_SIZE  256    ; M472: bytes of a #! line Linux reads
%define LINUX_NAME_MAX         255
%define LINUX_EBUSY            16
%define LINUX_ENOTEMPTY        39
%define LINUX_ENOSPC           28
%define LINUX_EMLINK           31
%define LINUX_MSR_FS_BASE      0xC0000100
%define LINUX_SYS_CLOCK_GETTIME 228
%define LINUX_SYS_CLOCK_SETTIME 227
%define LINUX_CAP_SYS_TIME     25
%define LINUX_CLOCK_REALTIME   0
%define LINUX_CLOCK_MONOTONIC  1
%define FIXTURE_MIN_EPOCH_SECONDS 1700000000 ; 2023-11-14, sanity floor only
%define RTC_UIP_POLL_BUDGET    1000000
%define LINUX_CLOCK_MONOTONIC_RAW 4
%define LINUX_CLOCK_BOOTTIME   7
%define LINUX_NSEC_PER_SEC     1000000000
%define TSC_CALIBRATION_PIT_TICKS 59659 ; 50 ms of the 1.193182 MHz PIT
%define TSC_CALIBRATION_PER_SECOND 20
%define TSC_CALIBRATION_POLL_BUDGET 100000000
%define LINUX_SYS_SET_TID_ADDRESS 218
%define LINUX_SYS_SET_ROBUST_LIST 273
%define LINUX_ROBUST_LIST_HEAD_SIZE 24
%define LINUX_SYS_GETRANDOM    318
%define LINUX_GRND_VALID_FLAGS 7 ; NONBLOCK | RANDOM | INSECURE
%define LINUX_EAGAIN           11
%define CPUID1_ECX_RDRAND      (1 << 30)
%define RDRAND_RETRY_LIMIT     10
%define FIXTURE_RANDOM_BYTES   16
%define LINUX_SYS_MMAP         9
%define LINUX_SYS_MUNMAP       11
%define LINUX_PROT_RW_MASK     3 ; PROT_READ | PROT_WRITE
%define LINUX_MAP_PRIVATE      0x02
%define LINUX_MAP_ANONYMOUS    0x20
%define LINUX_ENOMEM           12
%define LINUX_SYS_IOCTL        16
%define LINUX_SYS_WRITEV       20
%define LINUX_IOV_MAX          1024
%define LINUX_SYS_KILL         62
%define LINUX_SYS_TKILL        200
%define LINUX_SYS_TGKILL       234
%define LINUX_SYS_DUP          32
%define LINUX_SYS_DUP2         33
%define LINUX_SYS_DUP3         292
%define LINUX_SYS_RT_SIGPENDING 127
%define LINUX_SIGSET_BYTES     8
%define LINUX_SYS_GETPRIORITY  140
%define LINUX_SYS_SETPRIORITY  141
%define LINUX_PRIO_USER        2
%define LINUX_NICE_MIN         -20
%define LINUX_NICE_MAX         19
%define LINUX_SYS_SCHED_GETPARAM 143
%define LINUX_SYS_SCHED_GETSCHEDULER 145
%define LINUX_SYS_SCHED_GET_PRIORITY_MAX 146
%define LINUX_SYS_SCHED_GET_PRIORITY_MIN 147
%define LINUX_SCHED_RR         2
%define LINUX_SCHED_IDLE       5
%define LINUX_RT_PRIORITY_MAX  99
%define LINUX_SYS_PRCTL        157
%define LINUX_PR_SET_NAME      15
%define LINUX_PR_GET_NAME      16
%define LINUX_TASK_COMM_LEN    16
%define LINUX_SYS_GETGROUPS    115
%define LINUX_SYS_GETRESUID    118
%define LINUX_SYS_GETRESGID    120
%define LINUX_SYS_GETRLIMIT    97
%define LINUX_SYS_SETRLIMIT    160
%define LINUX_SYS_WAIT4        61
%define LINUX_SYS_WAITID       247
%define LINUX_ECHILD           10
%define LINUX_WAIT4_VALID_OPTIONS 0xE000000B
%define LINUX_WAITID_VALID_OPTIONS 0xE100000F
%define LINUX_WAITID_EVENT_OPTIONS 0x0000000E
%define LINUX_P_PIDFD          3
%define LINUX_SYS_NEWFSTATAT   262
%define LINUX_AT_SYMLINK_NOFOLLOW 0x100
%define LINUX_AT_EMPTY_PATH    0x1000
%define LINUX_NEWFSTATAT_VALID_FLAGS 0x1900
%define LINUX_SYS_STATX        332
%define LINUX_STATX_SIZE       256
%define LINUX_STATX_VALID_FLAGS 0x7900
%define LINUX_AT_STATX_SYNC_TYPE 0x6000
%define LINUX_STATX_RESERVED   0x80000000
%define LINUX_STATX_BASIC_STATS 0x7FF
%define LINUX_TTY_RDEV_MAJOR   136
%define LINUX_SYS_GETCPU       309
%define LINUX_SYS_MEMBARRIER   324
%define LINUX_MEMBARRIER_CMD_GLOBAL 1
%define LINUX_MEMBARRIER_CMD_PRIVATE_EXPEDITED 8
%define LINUX_MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED 16
%define LINUX_MEMBARRIER_SUPPORTED 25
%define LINUX_SYS_SCHED_SETAFFINITY 203
%define LINUX_SYS_SCHED_SETPARAM 142
%define LINUX_SYS_SCHED_SETSCHEDULER 144
%define LINUX_SCHED_RESET_ON_FORK 0x40000000
%define LINUX_SYS_SETPGID      109
%define LINUX_SYS_SETSID       112
%define LINUX_SYS_PERSONALITY  135
%define LINUX_SYS_FLOCK        73
%define LINUX_SYS_CHDIR        80
%define LINUX_SYS_FCHDIR       81
%define LINUX_SYS_SCHED_RR_GET_INTERVAL 148
%define LINUX_SYS_IOPRIO_SET    251
%define LINUX_SYS_IOPRIO_GET    252
%define LINUX_SYS_GET_ROBUST_LIST 274
%define LINUX_SYS_SETUID       105
%define LINUX_SYS_SETGID       106
%define LINUX_SYS_SETGROUPS    116
%define LINUX_SYS_SETREUID    113
%define LINUX_SYS_SETREGID    114
%define LINUX_SYS_SETRESUID   117
%define LINUX_SYS_SETRESGID   119
%define LINUX_SYS_SETFSUID    122
%define LINUX_SYS_SETFSGID    123
%define LINUX_SYS_RSEQ        334
%define LINUX_SYS_PREADV      295
%define LINUX_SYS_PWRITEV     296
%define LINUX_SYS_CLOSE_RANGE 436
%define LINUX_SYS_PKEY_MPROTECT 329
%define LINUX_SYS_PKEY_ALLOC 330
%define LINUX_SYS_PKEY_FREE 331
%define LINUX_CLOSE_RANGE_UNSHARE 2
%define LINUX_CLOSE_RANGE_CLOEXEC 4
%define LINUX_GROUPS_CAPACITY  32
%define LINUX_CAP_SETGID       6
%define LINUX_CAP_SYS_ADMIN    21
%define LINUX_CAP_SYSLOG       34
%define LINUX_CAP_SYS_TTY_CONFIG 26
%define LINUX_SYS_VHANGUP      153
%define LINUX_SYS_ACCT         163
%define LINUX_SYS_UMOUNT2      166
%define LINUX_SYS_PIVOT_ROOT   155
%define LINUX_SYS_CHROOT       161
%define LINUX_SYS_READAHEAD    187
%define LINUX_SYS_FADVISE64    221
%define LINUX_SYS_SYNC_FILE_RANGE 277
%define LINUX_SYS_FALLOCATE    285
%define LINUX_SYS_UNSHARE      272
%define LINUX_SYS_INIT_MODULE  175
%define LINUX_SYS_REBOOT       169
%define LINUX_SYS_MKNOD        133
%define LINUX_SYS_MKNODAT      259
%define LINUX_CAP_SYS_BOOT     22
%define LINUX_CAP_SYS_PTRACE   19
%define LINUX_REBOOT_MAGIC1    0xFEE1DEAD
%define LINUX_REBOOT_CMD_CAD_ON  0x89ABCDEF
%define LINUX_REBOOT_CMD_KEXEC   0x45584543
%define LINUX_REBOOT_CMD_SW_SUSPEND 0xD000FCE2
%define LINUX_SYS_DELETE_MODULE 176
%define LINUX_SYS_FINIT_MODULE 313
%define LINUX_CAP_SYS_MODULE   16
%define LINUX_ENOEXEC          8
%define LINUX_SYS_SETNS        308
; M322: CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM: no-ops for one process.
%define LINUX_UNSHARE_NOOP_FLAGS 0x00050F00
%define LINUX_SYS_SWAPON       167
%define LINUX_SYS_SWAPOFF      168
%define LINUX_UMOUNT_FLAGS     15
%define LINUX_CAP_SYS_PACCT    20
%define LINUX_SYS_SYSLOG       103
%define LINUX_SYSLOG_BUFFER    4096
%define LINUX_SYS_SETHOSTNAME   170
%define LINUX_SYS_SETDOMAINNAME 171
%define LINUX_UTS_NAME_MAX      64
%define LINUX_CAP_SETUID       7
%define LINUX_ENOTDIR          20
%define LINUX_ELOOP            40
%define LINUX_EISDIR            21
%define LINUX_SYS_FTRUNCATE    77
%define LINUX_SYS_MINCORE      27
%define LINUX_SYS_FSYNC        74
%define LINUX_SYS_FDATASYNC    75
%define LINUX_SYS_SYNC         162
%define LINUX_SYS_SYNCFS       306
%define LINUX_PERSONALITY_QUERY 0xFFFFFFFF
%define LINUX_SYS_MLOCK        149
%define LINUX_SYS_MUNLOCK      150
%define LINUX_SYS_MLOCKALL     151
%define LINUX_SYS_MUNLOCKALL   152
%define LINUX_SYS_MLOCK2       325
%define LINUX_MCL_CURRENT      1
%define LINUX_MCL_FUTURE       2
%define LINUX_MCL_ONFAULT      4
%define LINUX_MLOCK_ONFAULT    1
%define LINUX_SYS_MSYNC        26
%define LINUX_MS_ASYNC         1
%define LINUX_MS_SYNC          4
%define LINUX_MS_VALID_FLAGS   7
%define LINUX_SYS_CAPGET       125
%define LINUX_CAPABILITY_VERSION_3 0x20080522
%define LINUX_CAP_LOW_ALL      0xFFFFFFFF
%define LINUX_CAP_HIGH_ALL     0x000001FF
%define LINUX_SYS_CAPSET       126
%define LINUX_CAP_SETPCAP      8
%define LINUX_PR_SET_PDEATHSIG 1
%define LINUX_PR_GET_PDEATHSIG 2
%define LINUX_PR_GET_DUMPABLE  3
%define LINUX_PR_SET_DUMPABLE  4
%define LINUX_PR_GET_KEEPCAPS  7
%define LINUX_PR_SET_KEEPCAPS  8
%define LINUX_PR_GET_SECCOMP   21
%define LINUX_PR_CAPBSET_READ  23
%define LINUX_PR_SET_THP_DISABLE 41
%define LINUX_PR_GET_THP_DISABLE 42
%define LINUX_PR_SET_TIMERSLACK 29
%define LINUX_PR_GET_TIMERSLACK 30
%define LINUX_PR_SET_CHILD_SUBREAPER 36
%define LINUX_PR_GET_CHILD_SUBREAPER 37
%define LINUX_TIMER_SLACK_DEFAULT 50000
%define LINUX_PR_SET_NO_NEW_PRIVS 38
%define LINUX_PR_GET_NO_NEW_PRIVS 39
%define LINUX_CAP_LAST_CAP     40
%define LINUX_SIGNAL_MAX       64
%define LINUX_TCGETS           0x5401
%define LINUX_TCSETS           0x5402
%define LINUX_TCSETSF          0x5404
%define LINUX_TIOCGPGRP        0x540F
%define LINUX_TIOCGWINSZ       0x5413
%define LINUX_TERMIOS_SIZE     36
%define LINUX_WINSIZE_SIZE     8
%define LINUX_CONSOLE_ROWS     24
%define LINUX_CONSOLE_COLS     80
%define LINUX_TIOCSPGRP        0x5410
%define LINUX_TIOCSWINSZ       0x5414
%define LINUX_FIONREAD         0x541B
%define LINUX_TIOCGSID         0x5429
%define LINUX_F_DUPFD          0
%define LINUX_F_DUPFD_CLOEXEC  1030
%define LINUX_FD_CLOEXEC       1
%define LINUX_FD_CONSOLE       1
%define LINUX_FD_CLOEXEC_STATE 0x80
%define LINUX_FD_TYPE_MASK     0x7F
%define LINUX_FD_EXT4_READ     0x08
%define LINUX_FD_EXT4_DIR      0x04
%define LINUX_EXT4_FD_COUNT    8
%define LINUX_EXT4_DIR_FD_COUNT 4
%define LINUX_EXT4_FILE_FD_BASE 4
%define LINUX_EXT4_FILE_FD_COUNT 4
%define LINUX_FD_EXT4_DIR_INDEX_MASK 3
%define LINUX_EXT4_FD_SIZE     32
%define LINUX_EXT4_FD_OFFSET   0
%define LINUX_EXT4_FD_DIR_NODE 0 ; directory row pointer, overlaps regular-file offset
%define LINUX_EXT4_FD_DIR_POS  24
%define LINUX_EXT4_FD_NODE     24 ; regular file only; overlaps directory cookie
%define LINUX_EXT4_FD_REFS     8
%define LINUX_EXT4_FD_IN_USE   12
%define LINUX_EXT4_FD_FLAGS    16
%define LINUX_FD_PIPE_READ     0x10
%define LINUX_FD_PIPE_WRITE    0x20
%define LINUX_FD_PIPE_INDEX_MASK 7

%if LINUX_EXT4_DIR_FD_COUNT != (LINUX_FD_EXT4_DIR_INDEX_MASK + 1)
    %error "ext4 directory descriptor index mask does not cover its reserved rows"
%endif
%if LINUX_EXT4_FILE_FD_BASE != LINUX_EXT4_DIR_FD_COUNT
    %error "ext4 regular-file rows must follow the directory rows"
%endif
%if (LINUX_EXT4_FILE_FD_BASE + LINUX_EXT4_FILE_FD_COUNT) != LINUX_EXT4_FD_COUNT
    %error "ext4 directory/file descriptor partitions must cover the shared table"
%endif
%if LINUX_EXT4_FD_COUNT > (LINUX_FD_PIPE_INDEX_MASK + 1)
    %error "ext4 descriptor indices exceed the encoded slot width"
%endif
%if LINUX_EXT4_FD_SIZE < (LINUX_EXT4_FD_FLAGS + 4)
    %error "ext4 open-description rows do not contain status flags"
%endif
%if LINUX_EXT4_FD_SIZE < (LINUX_EXT4_FD_DIR_POS + 8)
    %error "ext4 directory rows do not contain a shared directory cursor"
%endif
%define LINUX_SYS_PIPE         22
%define LINUX_SYS_PIPE2        293
%define LINUX_O_NONBLOCK       0x800
%define LINUX_EPIPE            32
%define LINUX_ENFILE           23
%define LINUX_SIGPIPE          13
%define LINUX_PIPE_COUNT       8
%define LINUX_PIPE_CAPACITY    4096
%define LINUX_PIPE_HEAD_OFFSET 4096
%define LINUX_PIPE_COUNT_OFFSET 4100
%define LINUX_PIPE_READERS_OFFSET 4104
%define LINUX_PIPE_WRITERS_OFFSET 4105
%define LINUX_PIPE_FLAGS_OFFSET 4106
%define LINUX_PIPE_IN_USE_OFFSET 4107
%define LINUX_PIPE_SIZE        4112
%define LINUX_PIPE_NONBLOCK_READ 1
%define LINUX_PIPE_NONBLOCK_WRITE 2
%define LINUX_O_CLOEXEC        0x80000
%define LINUX_O_LARGEFILE      0x8000
%define LINUX_O_NOCTTY         0x100
%define LINUX_O_DIRECTORY      0x10000
%define LINUX_O_NOFOLLOW       0x20000
%define LINUX_AT_FDCWD          -100
%define LINUX_NSIG             64
%define LINUX_SIG_IGN          1
%define LINUX_SIGNAL_EXIT_BASE 128
; Default action ignore (SIGCHLD 17, SIGCONT 18, SIGURG 23, SIGWINCH 28) or
; stop (SIGSTOP 19, SIGTSTP 20, SIGTTIN 21, SIGTTOU 22: no job control yet).
%define LINUX_DEFAULT_NO_TERMINATE_MASK ((1 << 16) | (1 << 17) | (1 << 22) | (1 << 27) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21))
%define LINUX_IOVEC_SIZE       16
%define LINUX_ENOTTY           25
%define LINUX_SYS_RT_SIGACTION  13
%define LINUX_SYS_RT_SIGPROCMASK 14
%define LINUX_NSIG             64
%define LINUX_SIGSET_SIZE      8
%define LINUX_SIGACTION_SIZE   32 ; handler, flags, restorer, mask
%define LINUX_SIGKILL          9
%define LINUX_SIGSTOP          19
%define LINUX_SIG_BLOCK        0
%define LINUX_SIG_UNBLOCK      1
%define LINUX_SIG_SETMASK      2
%define LINUX_UNBLOCKABLE_MASK ((1 << (LINUX_SIGKILL - 1)) | (1 << (LINUX_SIGSTOP - 1)))
%define LINUX_SYS_SCHED_YIELD  24
%define LINUX_SYS_NANOSLEEP    35
%define LINUX_SLEEP_MAX_SECONDS 1000000000
%define FIXTURE_SLEEP_NSEC     1000000 ; 1 ms
%define LINUX_SYS_GETPID       39
%define LINUX_SYS_KCMP         312
%define LINUX_SYS_GET_MEMPOLICY 239
%define LINUX_SYS_SET_MEMPOLICY 238
%define LINUX_SYS_MBIND         237
%define LINUX_SYS_MIGRATE_PAGES 256
%define LINUX_SYS_MOVE_PAGES    279
%define LINUX_SYS_MSEAL         462
%define LINUX_SYS_QUOTACTL      179
%define LINUX_SYS_USELIB        134
%define LINUX_SYS_USTAT         136
%define LINUX_SYS_SYSFS         139
%define LINUX_SYS_FACCESSAT2    439
%define LINUX_SYS_FCHMODAT2     452
%define LINUX_SYS_MOUNT_SETATTR 442
%define LINUX_SYS_OPENAT2       437
%define LINUX_SYS_STATMOUNT     457
%define LINUX_SYS_FUTEX_WAKE    454
%define LINUX_SYS_FUTEX_REQUEUE 456
%define LINUX_SYS_PROCESS_MADVISE 440
%define LINUX_SYS_CACHESTAT     451
%define LINUX_SYS_MAP_SHADOW_STACK 453
%define LINUX_SYS_COPY_FILE_RANGE 326
%define LINUX_SYS_PERF_EVENT_OPEN 298
%define LINUX_SYS_KEXEC_LOAD 246
%define LINUX_SYS_KEXEC_FILE_LOAD 320
%define LINUX_SYS_PROCESS_VM_READV 310
%define LINUX_SYS_PROCESS_VM_WRITEV 311
%define LINUX_SYS_USERFAULTFD 323
%define LINUX_SYS_REMAP_FILE_PAGES 216
%define LINUX_SYS_PREADV2 327
%define LINUX_SYS_PWRITEV2 328
%define LINUX_SYS_EPOLL_CREATE 213
%define LINUX_SYS_EPOLL_CREATE1 291
%define LINUX_SYS_EPOLL_CTL 233
%define LINUX_SYS_EPOLL_WAIT 232
%define LINUX_SYS_EPOLL_PWAIT 281
%define LINUX_SYS_EPOLL_PWAIT2 441
%define LINUX_SYS_INOTIFY_INIT 253
%define LINUX_SYS_INOTIFY_INIT1 294
%define LINUX_SYS_INOTIFY_ADD_WATCH 254
%define LINUX_SYS_INOTIFY_RM_WATCH 255
%define LINUX_SYS_FANOTIFY_INIT 300
%define LINUX_SYS_FANOTIFY_MARK 301
%define LINUX_SYS_PIDFD_OPEN 434
%define LINUX_SYS_CLONE3 435
%define LINUX_SYS_CLONE 56
%define LINUX_SYS_FORK 57
%define LINUX_SYS_VFORK 58
%define LINUX_SYS_SETXATTR 188
%define LINUX_SYS_FSETXATTR 190
%define LINUX_SYS_FGETXATTR 193
%define LINUX_SYS_FLISTXATTR 196
%define LINUX_SYS_FREMOVEXATTR 199
%define LINUX_SYS_SETXATTRAT 463
%define LINUX_SYS_LISTXATTRAT 465
%define LINUX_SYS_REMOVEXATTRAT 466
%define LINUX_SYS_BPF 321
%define LINUX_SYS_IO_URING_SETUP 425
%define LINUX_SYS_IO_URING_ENTER 426
%define LINUX_SYS_IO_URING_REGISTER 427
%define LINUX_SYS_ADD_KEY 248
%define LINUX_SYS_REQUEST_KEY 249
%define LINUX_SYS_KEYCTL 250
%define LINUX_SYS_FUTEX2_WAIT 455
%define LINUX_SYS_FUTEX_WAITV 449
%define LINUX_SYS_SHMGET 29
%define LINUX_SYS_SHMAT 30
%define LINUX_SYS_SHMCTL 31
%define LINUX_SYS_SEMGET 64
%define LINUX_SYS_SEMOP 65
%define LINUX_SYS_SEMCTL 66
%define LINUX_SYS_SHMDT 67
%define LINUX_SYS_MSGGET 68
%define LINUX_SYS_MSGSND 69
%define LINUX_SYS_MSGRCV 70
%define LINUX_SYS_MSGCTL 71
%define LINUX_SYS_SEMTIMEDOP 220
%define LINUX_SYS_MQ_OPEN 240
%define LINUX_SYS_MQ_UNLINK 241
%define LINUX_SYS_MQ_TIMEDSEND 242
%define LINUX_SYS_MQ_TIMEDRECEIVE 243
%define LINUX_SYS_MQ_NOTIFY 244
%define LINUX_SYS_MQ_GETSETATTR 245
%define LINUX_SYS_SOCKET 41
%define LINUX_SYS_SOCKETPAIR 53
%define LINUX_SYS_CONNECT 42
%define LINUX_SYS_ACCEPT 43
%define LINUX_SYS_SENDTO 44
%define LINUX_SYS_RECVFROM 45
%define LINUX_SYS_SENDMSG 46
%define LINUX_SYS_RECVMSG 47
%define LINUX_SYS_SHUTDOWN 48
%define LINUX_SYS_BIND 49
%define LINUX_SYS_LISTEN 50
%define LINUX_SYS_GETSOCKNAME 51
%define LINUX_SYS_GETPEERNAME 52
%define LINUX_SYS_SETSOCKOPT 54
%define LINUX_SYS_GETSOCKOPT 55
%define LINUX_SYS_ACCEPT4 288
%define LINUX_SYS_RECVMMSG 299
%define LINUX_SYS_SENDMMSG 307
%define LINUX_SYS_IOPL 172
%define LINUX_SYS_IOPERM 173
%define LINUX_CAP_SYS_RAWIO 17
%define LINUX_SYS_TRUNCATE 76
%define LINUX_SYS_RENAME 82
%define LINUX_SYS_MKDIR 83
%define LINUX_SYS_RMDIR 84
%define LINUX_SYS_LINK 86
%define LINUX_SYS_UNLINK 87
%define LINUX_SYS_CHMOD 90
%define LINUX_SYS_CHOWN 92
%define LINUX_SYS_LCHOWN 94
%define LINUX_SYS_SYMLINK 88
%define LINUX_SYS_MKDIRAT 258
%define LINUX_SYS_FCHOWNAT 260
%define LINUX_SYS_UNLINKAT 263
%define LINUX_SYS_RENAMEAT 264
%define LINUX_SYS_LINKAT 265
%define LINUX_SYS_SYMLINKAT 266
%define LINUX_SYS_FCHMODAT 268
%define LINUX_SYS_RENAMEAT2 316
%define LINUX_SYS_UTIME 132
%define LINUX_SYS_UTIMES 235
%define LINUX_SYS_FUTIMESAT 261
%define LINUX_SYS_UTIMENSAT 280
%define LINUX_SYS_FCHMOD 91
%define LINUX_SYS_FCHOWN 93
%define LINUX_SYS_CREAT 85
%define LINUX_SYS_STAT 4
%define LINUX_SYS_LSTAT 6
%define LINUX_SYS_GETITIMER 36
%define LINUX_ENOTSOCK 88
%define LINUX_EAFNOSUPPORT 97
%define LINUX_CAP_BPF 39
%define LINUX_SYS_LANDLOCK_CREATE_RULESET 444
%define LINUX_SYS_LANDLOCK_RESTRICT_SELF 446
%define LINUX_SYS_LISTMOUNT     458
%define LINUX_SYS_LSM_GET_SELF_ATTR 459
%define LINUX_SYS_LSM_LIST_MODULES 461
%define LINUX_SYS_NAME_TO_HANDLE_AT 303
%define LINUX_SYS_OPEN_BY_HANDLE_AT 304
%define LINUX_CAP_CHOWN 0
%define LINUX_CAP_DAC_OVERRIDE 1
%define LINUX_CAP_DAC_READ_SEARCH 2
%define LINUX_CAP_FOWNER 3
%define LINUX_CAP_FSETID 4
%define LINUX_ESTALE           116
%define LINUX_SYS_PIDFD_SEND_SIGNAL 424
%define LINUX_SYS_PIDFD_GETFD   438
%define LINUX_SYS_PROCESS_MRELEASE 448
%define LINUX_SYS_SET_MEMPOLICY_HOME_NODE 450
%define LINUX_CAP_SYS_NICE     23
%define LINUX_MPOL_MODE_FLAGS  0xE000
%define LINUX_MPOL_MAX         6
%define LINUX_KCMP_TYPES       8
%define LINUX_SYS_GETUID       102
%define LINUX_SYS_GETGID       104
%define LINUX_SYS_GETEUID      107
%define LINUX_SYS_GETEGID      108
%define LINUX_SYS_GETPPID      110
%define LINUX_SYS_GETTID       186
%define LINUX_INIT_PID         1

; M610: immutable identity record for the bootstrap task. Future process
; creation will allocate mutable per-task records from this layout.
struc LINUX_TASK_IDENTITY
    .pid:   resd 1
    .tid:   resd 1
    .ppid:  resd 1
    .pgid:  resd 1
    .sid:   resd 1
endstruc
%if LINUX_TASK_IDENTITY.pid != 0 || LINUX_TASK_IDENTITY.tid != 4 || LINUX_TASK_IDENTITY.ppid != 8 || LINUX_TASK_IDENTITY.pgid != 12 || LINUX_TASK_IDENTITY.sid != 16 || LINUX_TASK_IDENTITY_size != 20
    %error "Linux task-identity ABI changed"
%endif
%define LINUX_SYS_PRLIMIT64    302
%define LINUX_SYS_GETCWD       79
%define LINUX_ENOENT           2
%define LINUX_SYS_OPEN         2
%define LINUX_SYS_CLOSE        3
%define LINUX_SYS_READ         0
%define LINUX_SYS_FUTEX        202
%define LINUX_SYS_SIGALTSTACK  131
%define LINUX_SYS_POLL         7
%define LINUX_SYS_GETRUSAGE    98
%define LINUX_SYS_FCNTL        72
%define LINUX_SYS_SYSINFO      99
%define LINUX_SYS_TIMES        100
%define LINUX_SYS_CLOCK_GETRES 229
%define LINUX_SYS_TIME         201
%define LINUX_SYS_GETTIMEOFDAY 96
%define LINUX_SYS_SETTIMEOFDAY 164
%define LINUX_SYS_ADJTIMEX     159
%define LINUX_SYS_CLOCK_ADJTIME 305
%define LINUX_TIMEX_SIZE       208
%define LINUX_TIME_ERROR       5
%define LINUX_USEC_PER_SEC     1000000
%define LINUX_SYS_CLOCK_NANOSLEEP 230
%define LINUX_SYS_PREAD64      17
%define LINUX_SYS_PWRITE64     18
%define LINUX_SYS_READV        19
%define LINUX_IOV_MAX          1024
%define LINUX_TIMER_ABSTIME    1
%define LINUX_NSEC_PER_USEC    1000
%define LINUX_USER_HZ          100
%define LINUX_TMS_SIZE         32
%define LINUX_SYS_GETPGRP      111
%define LINUX_SYS_GETPGID      121
%define LINUX_SYS_GETSID       124
%define LINUX_SYSINFO_SIZE     112
%define LINUX_SYSINFO_TOTALRAM_OFFSET 32
%define LINUX_SYSINFO_FREERAM_OFFSET  40
%define LINUX_SYSINFO_PROCS_OFFSET    80
%define LINUX_SYSINFO_MEM_UNIT_OFFSET 104
%define LINUX_F_GETFD          1
%define LINUX_F_SETFD          2
%define LINUX_F_GETFL          3
%define LINUX_O_RDWR           2
%define LINUX_O_TRUNC          0x200
%define LINUX_O_CREAT          0x40
%define LINUX_O_EXCL           0x80
%define LINUX_EEXIST           17
%define LINUX_SYS_UMASK        95
%define LINUX_DEFAULT_UMASK    0o022
%define LINUX_RUSAGE_SIZE      144
%define LINUX_SYS_SCHED_GETAFFINITY 204
%define LINUX_CPUMASK_BYTES    8
%define LINUX_POLLOUT          0x4
%define LINUX_POLLNVAL         0x20
%define LINUX_POLLIN           0x1
%define LINUX_POLLERR          0x8
%define LINUX_POLLHUP          0x10
%define LINUX_F_SETFL          4
%define LINUX_FIFO_MODE        0o010600
%define LINUX_ANON_INODE_MODE  0o600
%define LINUX_SYS_EVENTFD      284
%define LINUX_SYS_EVENTFD2     290
%define LINUX_EFD_SEMAPHORE    1
%define LINUX_FD_EVENTFD       0x40
%define LINUX_EVENTFD_COUNT    8
%define LINUX_EVENTFD_COUNTER_OFFSET 0
%define LINUX_EVENTFD_REFS_OFFSET 8
%define LINUX_EVENTFD_FLAGS_OFFSET 12
%define LINUX_EVENTFD_IN_USE_OFFSET 13
%define LINUX_EVENTFD_SIZE     16
%define LINUX_EVENTFD_SEMAPHORE_FLAG 1
%define LINUX_EVENTFD_NONBLOCK_FLAG 2
%define LINUX_POLL_MAX_FDS     1024
%define LINUX_SS_DISABLE       2
%define LINUX_MINSIGSTKSZ      2048
%define LINUX_STACK_T_SIZE     24
%define LINUX_FUTEX_WAIT       0
%define LINUX_FUTEX_WAKE       1
%define LINUX_FUTEX_CMD_MASK   0x7F
%define LINUX_FUTEX_PRIVATE_FLAG 128
%define LINUX_ETIMEDOUT        110
%define LINUX_SYS_MPROTECT     10
%define LINUX_SYS_MADVISE      28
%define LINUX_SYS_FSTAT        5
%define LINUX_SYS_LSEEK        8
%define LINUX_SYS_GETDENTS64   217
%define LINUX_DT_UNKNOWN       0
%define LINUX_DT_FIFO          1
%define LINUX_DT_CHR           2
%define LINUX_DT_DIR           4
%define LINUX_DT_BLK           6
%define LINUX_DT_REG           8
%define LINUX_DT_LNK           10
%define LINUX_DT_SOCK          12
%define LINUX_SEEK_SET         0
%define LINUX_SEEK_CUR         1
%define LINUX_SEEK_END         2
%define LINUX_ESPIPE           29
%define LINUX_ENODEV           19
%define LINUX_EOPNOTSUPP       95
%define LINUX_STAT_SIZE        144
%define LINUX_STAT_INO_OFFSET     8
%define LINUX_STAT_NLINK_OFFSET   16
%define LINUX_STAT_MODE_OFFSET    24
%define LINUX_STAT_UID_OFFSET     28
%define LINUX_STAT_GID_OFFSET     32
%define LINUX_STAT_RDEV_OFFSET    40
%define LINUX_STAT_SIZE_OFFSET    48
%define LINUX_STAT_BLKSIZE_OFFSET 56
%define LINUX_STAT_BLOCKS_OFFSET  64
%define LINUX_TTY_MODE         0o020620
%define LINUX_TTY_RDEV         0x8800
%define LINUX_TTY_BLKSIZE      1024
%define LINUX_SYS_ACCESS       21
%define LINUX_SYS_READLINK     89
%define LINUX_SYS_OPENAT       257
%define LINUX_SYS_READLINKAT   267
%define LINUX_SYS_FACCESSAT    269
%define LINUX_ERANGE           34
%define LINUX_ESRCH            3
%define LINUX_RLIM_NLIMITS     16
%define LINUX_RLIMIT_STACK     3
%define LINUX_RLIMIT_NOFILE    7
%define LINUX_NOFILE_LIMIT     1024
%define LINUX_EBADF            9
%define LINUX_EMFILE           24
%define LINUX_EFAULT           14
%define LINUX_ENOSYS           38
%define LINUX_WRITE_MAX_BYTES  4096
