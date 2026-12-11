; Project Assembly physical-memory inventory ABI.
; This is a read-only snapshot of the UEFI memory map. Conventional ranges are
; candidates for a future allocator, not pages that this milestone allocates.
; Five explicit boot-owned overlays include the low AP SIPI trampoline page.

%define MEMORY_MAP_MAX_RANGES          512
%define MEMORY_MAP_MAX_BYTES           0x00100000
%define MEMORY_MAP_BUFFER_CAPACITY     0x00100000
%define MEMORY_MAP_DESCRIPTOR_VERSION 1
%define MEMORY_MAP_DESCRIPTOR_MIN      40
%define MEMORY_MAP_DESCRIPTOR_MAX      4096
%define MEMORY_MAP_PAGE_SHIFT          12
%define MEMORY_MAP_MAX_RESERVATIONS    5

%define MEMORY_MAP_FLAG_VALID              (1 << 0)
%define MEMORY_MAP_FLAG_PARTIAL            (1 << 1)
%define MEMORY_MAP_FLAG_TRUNCATED          (1 << 2)
%define MEMORY_MAP_FLAG_ENTRY_REJECTED     (1 << 3)
%define MEMORY_MAP_FLAG_COUNTER_OVERFLOW   (1 << 4)
%define MEMORY_MAP_FLAG_RESERVATION_REJECTED (1 << 5)

%define MEMORY_RANGE_FLAG_VALID        (1 << 0)
%define MEMORY_RANGE_FLAG_CONVENTIONAL (1 << 1)
%define MEMORY_RANGE_FLAG_RESERVED     (1 << 2)
%define MEMORY_RANGE_FLAG_UNUSABLE     (1 << 3)
%define MEMORY_RANGE_FLAG_MMIO         (1 << 4)
%define MEMORY_RANGE_FLAG_ACPI         (1 << 5)
%define MEMORY_RANGE_FLAG_PERSISTENT    (1 << 6)
%define MEMORY_RANGE_FLAG_UNACCEPTED    (1 << 7)
%define MEMORY_RANGE_FLAG_RUNTIME      (1 << 8)
%define MEMORY_RANGE_FLAG_MAP_INELIGIBLE (1 << 9)

%define MEMORY_RESERVATION_FLAG_VALID  (1 << 0)
%define MEMORY_RESERVATION_KERNEL     1
%define MEMORY_RESERVATION_BOOTINFO   2
%define MEMORY_RESERVATION_MEMORY_MAP 3
%define MEMORY_RESERVATION_FRAMEBUFFER 4
%define MEMORY_RESERVATION_AP_TRAMPOLINE 5

%define EFI_RESERVED_MEMORY_TYPE          0
%define EFI_LOADER_CODE                   1
%define EFI_LOADER_DATA                   2
%define EFI_BOOT_SERVICES_CODE             3
%define EFI_BOOT_SERVICES_DATA             4
%define EFI_RUNTIME_SERVICES_CODE          5
%define EFI_RUNTIME_SERVICES_DATA          6
%define EFI_CONVENTIONAL_MEMORY            7
%define EFI_UNUSABLE_MEMORY                8
%define EFI_ACPI_RECLAIM_MEMORY            9
%define EFI_ACPI_MEMORY_NVS                10
%define EFI_MEMORY_MAPPED_IO               11
%define EFI_MEMORY_MAPPED_IO_PORT_SPACE    12
%define EFI_PAL_CODE                       13
%define EFI_PERSISTENT_MEMORY              14
%define EFI_UNACCEPTED_MEMORY              15

; UEFI memory descriptor attributes. These are descriptor capabilities, not
; necessarily the active settings. Paging uses WB only as an eligibility filter.
%define EFI_MEMORY_UC                       (1 << 0)
%define EFI_MEMORY_WC                       (1 << 1)
%define EFI_MEMORY_WT                       (1 << 2)
%define EFI_MEMORY_WB                       (1 << 3)
%define EFI_MEMORY_UCE                      (1 << 4)
%define EFI_MEMORY_WP                       (1 << 8)
%define EFI_MEMORY_XP                       (1 << 10)
%define EFI_MEMORY_NV                       (1 << 11)
%define EFI_MEMORY_MORE_RELIABLE             (1 << 12)
%define EFI_MEMORY_RO                       (1 << 13)
%define EFI_MEMORY_RP                       (1 << 9)
%define EFI_MEMORY_SP                       (1 << 14)
%define EFI_MEMORY_CPU_CRYPTO               (1 << 15)
%define EFI_MEMORY_HOT_PLUGGABLE             (1 << 16)
%define EFI_MEMORY_ISA_VALID                (1 << 62)

struc MEMORY_RANGE
    .type:          resd 1
    .flags:         resd 1
    .base:          resq 1
    .length:        resq 1
    .attributes:    resq 1
endstruc

%if MEMORY_RANGE_size != 32
    %error "MEMORY_RANGE layout changed without ABI review"
%endif

struc MEMORY_RESERVATION
    .kind:          resd 1
    .flags:         resd 1
    .base:          resq 1
    .length:        resq 1
endstruc

%if MEMORY_RESERVATION_size != 24
    %error "MEMORY_RESERVATION layout changed without ABI review"
%endif

struc MEMORY_MAP_INFO
    .flags:                     resd 1
    .descriptor_count:          resd 1
    .valid_count:               resd 1
    .rejected_count:            resd 1
    .stored_count:              resd 1
    .truncated_count:           resd 1
    .conventional_count:        resd 1
    .reserved_count:            resd 1
    .conventional_bytes:        resq 1
    .reserved_bytes:            resq 1
    .unusable_bytes:            resq 1
    .mmio_bytes:                resq 1
    .highest_physical_end:      resq 1
    .ranges_pointer:            resq 1
    .reservations_pointer:      resq 1
    .ranges_capacity:           resd 1
    .reservation_count:         resd 1
    .reservations_capacity:     resd 1
    .reserved0:                 resd 1
endstruc

%if MEMORY_MAP_INFO_size != 104
    %error "MEMORY_MAP_INFO layout changed without ABI review"
%endif

; Canonical page-aligned candidate ranges after removing every reserved type and
; boot-owned overlay. This remains a plan only; no physical page is allocated.
%define MEMORY_USABLE_MAX_RANGES          1024
%define MEMORY_USABLE_FLAG_VALID          (1 << 0)
%define MEMORY_USABLE_FLAG_CAPACITY       (1 << 1)
%define MEMORY_USABLE_FLAG_OVERLAP        (1 << 2)
%define MEMORY_USABLE_FLAG_INPUT_INVALID  (1 << 3)
%define MEMORY_USABLE_FLAG_OVERFLOW       (1 << 4)

struc MEMORY_USABLE_RANGE
    .base:          resq 1
    .length:        resq 1
endstruc

%if MEMORY_USABLE_RANGE_size != 16
    %error "MEMORY_USABLE_RANGE layout changed without ABI review"
%endif

struc MEMORY_USABLE_INFO
    .flags:                 resd 1
    .candidate_count:       resd 1
    .blocked_count:         resd 1
    .output_count:          resd 1
    .usable_bytes:          resq 1
    .page_count:            resq 1
    .ranges_pointer:        resq 1
    .ranges_capacity:       resd 1
    .reserved0:             resd 1
endstruc

%if MEMORY_USABLE_INFO_size != 48
    %error "MEMORY_USABLE_INFO layout changed without ABI review"
%endif
