; Project Assembly - UEFI x64 bootloader
; Assembled with NASM -f win64 and linked as a PE32+ EFI application.
;
; The first bootstrap intentionally loads a flat, position-independent
; KERNEL.BIN. This is a provisional transport format, not a commitment to
; the final executable format. The boot information block is versioned.

bits 64
default rel

%include "bootinfo.inc"
%include "include/ap_trampoline.inc"

%define EFI_SUCCESS                    0
%define EFI_ERROR_BIT                  0x8000000000000000
%define EFI_ALLOCATE_ANY_PAGES         0
%define EFI_ALLOCATE_MAX_ADDRESS        1
%define EFI_LOADER_DATA                2
%define EFI_FILE_MODE_READ             1
%define KERNEL_MAX_BYTES               (4 * 1024 * 1024)
%define KERNEL_PAGE_COUNT              (KERNEL_MAX_BYTES / 4096)
%define AP_TRAMPOLINE_PAGE_MIN          0x1000
%define AP_TRAMPOLINE_PAGE_MAX          0xFF000
%define MEMORY_MAP_CAPACITY            (1024 * 1024)

section .text align=16

global efi_main

efi_main:
    cld
    ; Microsoft x64 ABI is used by UEFI. Preserve nonvolatile registers and
    ; keep 32 bytes of shadow space plus room for the fifth stack argument.
    push rbp
    mov rbp, rsp
    push r12
    push r13
    push r14
    push r15
    push rbx
    push rsi
    push rdi
    sub rsp, 40

    mov [rel g_image_handle], rcx
    mov [rel g_system_table], rdx
    mov r12, rdx
    mov r13, [r12 + 96]                 ; EFI_SYSTEM_TABLE.BootServices
    mov rax, [r12 + 64]                 ; EFI_SYSTEM_TABLE.ConOut
    mov [rel g_con_out], rax

    lea rdx, [rel msg_boot]
    call print_utf16

    ; Locate this EFI image's device handle.
    mov rcx, [rel g_image_handle]
    lea rdx, [rel guid_loaded_image]
    lea r8, [rel g_loaded_image]
    mov rax, [r13 + 152]                ; EFI_BOOT_SERVICES.HandleProtocol
    call rax
    test rax, rax
    js .fail_loaded_image

    ; Locate the filesystem on the same device as BOOTX64.EFI.
    mov r14, [rel g_loaded_image]
    test r14, r14
    jz .fail_loaded_image
    mov rcx, [r14 + 24]                 ; EFI_LOADED_IMAGE_PROTOCOL.DeviceHandle
    lea rdx, [rel guid_simple_fs]
    lea r8, [rel g_file_system]
    mov rax, [r13 + 152]
    call rax
    test rax, rax
    js .fail_filesystem

    ; Open the volume root and then EFI\PROJECT\KERNEL.BIN.
    mov r15, [rel g_file_system]
    mov rcx, r15
    lea rdx, [rel g_root]
    mov rax, [r15 + 8]                  ; EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.OpenVolume
    call rax
    test rax, rax
    js .fail_volume

    mov rcx, [rel g_root]
    lea rdx, [rel g_kernel_file]
    lea r8, [rel kernel_path]
    mov r9, EFI_FILE_MODE_READ
    mov qword [rsp + 32], 0             ; Open() attributes, fifth argument
    mov rax, [rcx + 8]                  ; EFI_FILE_PROTOCOL.Open
    call rax
    test rax, rax
    js .fail_kernel_open

    ; Allocate a bounded 4 MiB region. Pages returned by UEFI are page aligned.
    mov rcx, EFI_ALLOCATE_ANY_PAGES
    mov rdx, EFI_LOADER_DATA
    mov r8, KERNEL_PAGE_COUNT
    lea r9, [rel g_kernel_base]
    mov rax, [r13 + 40]                 ; EFI_BOOT_SERVICES.AllocatePages
    call rax
    test rax, rax
    js .fail_kernel_memory

    ; Read until EOF rather than assuming one EFI_FILE_PROTOCOL.Read fills
    ; the request. Some firmware/filesystem implementations may return a
    ; short successful read; accumulate it without exposing an uninitialized
    ; tail to the kernel. A file reaching the 4 MiB ceiling is rejected.
    mov qword [rel g_kernel_read_size], 0
.read_kernel_chunk:
    mov rax, KERNEL_MAX_BYTES
    sub rax, [rel g_kernel_read_size]
    test rax, rax
    jz .fail_kernel_too_large
    mov [rel g_kernel_read_request], rax
    mov [rel g_kernel_read_chunk], rax
    mov rcx, [rel g_kernel_file]
    lea rdx, [rel g_kernel_read_chunk]
    mov r8, [rel g_kernel_base]
    add r8, [rel g_kernel_read_size]
    mov rax, [rcx + 32]                 ; EFI_FILE_PROTOCOL.Read
    call rax
    test rax, rax
    js .fail_kernel_read
    mov rax, [rel g_kernel_read_chunk]  ; actual bytes returned
    cmp rax, [rel g_kernel_read_request]
    ja .fail_kernel_read
    test rax, rax
    jz .kernel_read_complete            ; zero bytes means EOF
    add [rel g_kernel_read_size], rax
    jmp .read_kernel_chunk

.kernel_read_complete:
    cmp qword [rel g_kernel_read_size], 0
    je .fail_kernel_empty

    ; Validate the kernel image header before trusting its entry offset.
    mov rax, [rel g_kernel_base]
    mov rdx, KERNEL_IMAGE_MAGIC
    cmp [rax], rdx
    jne .fail_kernel_header
    cmp dword [rax + 8], KERNEL_IMAGE_VERSION
    jne .fail_kernel_header
    cmp dword [rax + 12], KERNEL_IMAGE_HEADER_SIZE
    jne .fail_kernel_header
    mov rdx, [rax + 16]
    cmp rdx, KERNEL_IMAGE_HEADER_SIZE
    jb .fail_kernel_header
    cmp rdx, [rel g_kernel_read_size]
    jae .fail_kernel_header
    mov [rel g_kernel_entry_offset], rdx
    mov rdx, [rax + 24]                 ; total image memory size including BSS
    cmp rdx, [rel g_kernel_read_size]
    jb .fail_kernel_header
    cmp rdx, KERNEL_MAX_BYTES
    ja .fail_kernel_header

    ; Open the separately packaged AP trampoline. It is copied into a single
    ; UEFI-allocated SIPI page below 1 MiB, but is not prepared or started here.
    mov rcx, [rel g_root]
    lea rdx, [rel g_ap_trampoline_file]
    lea r8, [rel ap_trampoline_path]
    mov r9, EFI_FILE_MODE_READ
    mov qword [rsp + 32], 0
    mov rax, [rcx + 8]                  ; EFI_FILE_PROTOCOL.Open
    call rax
    test rax, rax
    js .fail_ap_trampoline_open

    ; AllocateMaxAddress returns a page at or below the supplied maximum.
    ; A SIPI vector is the physical page number, so zero and >0xFF000 are
    ; rejected before the page is ever exposed to the kernel.
    mov ecx, EFI_ALLOCATE_MAX_ADDRESS
    mov edx, EFI_LOADER_DATA
    mov r8d, 1
    mov qword [rel g_ap_trampoline_base], 0xFFFFF
    lea r9, [rel g_ap_trampoline_base]
    mov rax, [r13 + 40]                 ; EFI_BOOT_SERVICES.AllocatePages
    call rax
    test rax, rax
    js .fail_ap_trampoline_memory
    mov rax, [rel g_ap_trampoline_base]
    cmp rax, AP_TRAMPOLINE_PAGE_MIN
    jb .fail_ap_trampoline_memory
    test rax, 0xFFF
    jnz .fail_ap_trampoline_memory
    cmp rax, AP_TRAMPOLINE_PAGE_MAX
    ja .fail_ap_trampoline_memory

    ; Accumulate short successful reads. Reject EOF before 4096 bytes and
    ; probe one extra byte after the image to require an exact-size artifact.
    mov qword [rel g_ap_trampoline_read_size], 0
.read_ap_trampoline_chunk:
    mov rax, AP_TRAMPOLINE_IMAGE_SIZE
    sub rax, [rel g_ap_trampoline_read_size]
    test rax, rax
    jz .ap_trampoline_read_complete
    mov [rel g_ap_trampoline_read_request], rax
    mov [rel g_ap_trampoline_read_chunk], rax
    mov rcx, [rel g_ap_trampoline_file]
    lea rdx, [rel g_ap_trampoline_read_chunk]
    mov r8, [rel g_ap_trampoline_base]
    add r8, [rel g_ap_trampoline_read_size]
    mov rax, [rcx + 32]                 ; EFI_FILE_PROTOCOL.Read
    call rax
    test rax, rax
    js .fail_ap_trampoline_read
    mov rax, [rel g_ap_trampoline_read_chunk]
    cmp rax, [rel g_ap_trampoline_read_request]
    ja .fail_ap_trampoline_read
    test rax, rax
    jz .fail_ap_trampoline_read         ; premature EOF
    add [rel g_ap_trampoline_read_size], rax
    jmp .read_ap_trampoline_chunk

.ap_trampoline_read_complete:
    mov qword [rel g_ap_trampoline_read_request], 1
    mov qword [rel g_ap_trampoline_read_chunk], 1
    mov byte [rel g_ap_trampoline_probe], 0
    mov rcx, [rel g_ap_trampoline_file]
    lea rdx, [rel g_ap_trampoline_read_chunk]
    lea r8, [rel g_ap_trampoline_probe]
    mov rax, [rcx + 32]
    call rax
    test rax, rax
    js .fail_ap_trampoline_read
    cmp qword [rel g_ap_trampoline_read_chunk], 0
    jne .fail_ap_trampoline_read        ; file contains bytes beyond 4096

    ; Validate the immutable image header and canonical empty mailbox before
    ; accepting the firmware-loaded bytes as the future SIPI template.
    mov rax, [rel g_ap_trampoline_base]
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.magic], AP_TRAMPOLINE_MAGIC
    jne .fail_ap_trampoline_read
    cmp word [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.version], AP_TRAMPOLINE_VERSION
    jne .fail_ap_trampoline_read
    cmp word [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.header_size], AP_TRAMPOLINE_IMAGE_HEADER_size
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.image_size], AP_TRAMPOLINE_IMAGE_SIZE
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_offset], AP_TRAMPOLINE_MAILBOX_OFFSET
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.mailbox_size], AP_TRAMPOLINE_MAILBOX_size
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.entry_offset], (AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX_size)
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.flags], AP_TRAMPOLINE_HEADER_FLAGS
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_HEADER_OFFSET + AP_TRAMPOLINE_IMAGE_HEADER.reserved], 0
    jne .fail_ap_trampoline_read
    ; The on-disk image must carry the exact canonical EMPTY mailbox. Only
    ; the immutable NXE policy bit is preset; every launch-specific field is 0.
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_EMPTY
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_NONE
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.apic_id], 0
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.mode], 0
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.cr3_low], 0
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.virtual_address_bits], 0
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.flags], AP_TRAMPOLINE_FLAG_NXE
    jne .fail_ap_trampoline_read
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.reserved], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.stack_top], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.entry], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.cpu_local], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.launch_generation], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.root_generation], 0
    jne .fail_ap_trampoline_read
    cmp qword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.local_apic_base], 0
    jne .fail_ap_trampoline_read

    ; No application processor is launched by this loader milestone.
    mov rcx, [rel g_ap_trampoline_file]
    mov rax, [rcx + 16]                 ; EFI_FILE_PROTOCOL.Close
    call rax
    mov qword [rel g_ap_trampoline_file], 0

    ; Discover and validate the Graphics Output Protocol required by this
    ; framebuffer-only kernel milestone.
    lea rcx, [rel guid_gop]
    xor edx, edx                        ; Registration = NULL
    lea r8, [rel g_gop]                 ; Interface output
    mov rax, [r13 + 320]                ; EFI_BOOT_SERVICES.LocateProtocol
    call rax
    test rax, rax
    js .fail_gop
    call capture_gop
    ; The first kernel milestone depends on a directly addressable GOP
    ; framebuffer in one of the two standard 32-bit RGB/BGR formats.
    cmp qword [rel g_fb_base], 0
    je .fail_gop
    cmp dword [rel g_fb_width], 0
    je .fail_gop
    cmp dword [rel g_fb_height], 0
    je .fail_gop
    mov eax, [rel g_fb_stride]
    cmp eax, [rel g_fb_width]
    jb .fail_gop
    mov eax, [rel g_fb_pixel_format]
    cmp eax, 0
    je .gop_format_ok
    cmp eax, 1
    jne .fail_gop
.gop_format_ok:
    mov eax, [rel g_fb_stride]
    mul dword [rel g_fb_height]
    test rdx, rdx
    jnz .fail_gop
    mov rcx, 0x3FFFFFFFFFFFFFFF
    cmp rax, rcx
    ja .fail_gop
    shl rax, 2
    cmp rax, [rel g_fb_size]
    ja .fail_gop

    ; Find the ACPI 2.0 RSDP in the UEFI configuration table.
    call find_acpi_rsdp

    ; Allocate and clear the versioned boot information block.
    mov rcx, EFI_ALLOCATE_ANY_PAGES
    mov rdx, EFI_LOADER_DATA
    mov r8, 1
    lea r9, [rel g_boot_info]
    mov rax, [r13 + 40]
    call rax
    test rax, rax
    js .fail_boot_info

    mov rdi, [rel g_boot_info]
    xor eax, eax
    mov ecx, 512
    rep stosq

    mov rdi, [rel g_boot_info]
    mov rax, BOOTINFO_MAGIC
    mov [rdi + BI_MAGIC], rax
    mov dword [rdi + BI_VERSION], BOOTINFO_VERSION
    mov dword [rdi + BI_SIZE], BOOTINFO_SIZE
    mov rax, [rel g_memory_map]
    mov [rdi + BI_MEMORY_MAP], rax
    mov rax, [rel g_memory_map_size]
    mov [rdi + BI_MEMORY_MAP_SIZE], rax
    mov rax, [rel g_descriptor_size]
    mov [rdi + BI_MEMORY_DESCRIPTOR_SIZE], rax
    mov eax, [rel g_descriptor_version]
    mov [rdi + BI_MEMORY_DESCRIPTOR_VERSION], eax
    mov rax, [rel g_fb_base]
    mov [rdi + BI_FRAMEBUFFER_BASE], rax
    mov rax, [rel g_fb_size]
    mov [rdi + BI_FRAMEBUFFER_SIZE], rax
    mov eax, [rel g_fb_width]
    mov [rdi + BI_FRAMEBUFFER_WIDTH], eax
    mov eax, [rel g_fb_height]
    mov [rdi + BI_FRAMEBUFFER_HEIGHT], eax
    mov eax, [rel g_fb_stride]
    mov [rdi + BI_FRAMEBUFFER_STRIDE], eax
    mov eax, [rel g_fb_pixel_format]
    mov [rdi + BI_FRAMEBUFFER_PIXEL_FORMAT], eax
    mov rax, [rel g_acpi_rsdp]
    mov [rdi + BI_ACPI_RSDP], rax
    mov rax, [rel g_kernel_base]
    mov [rdi + BI_KERNEL_BASE], rax
    mov rdx, [rax + 24]                 ; validated complete footprint including BSS
    mov [rdi + BI_KERNEL_SIZE], rdx
    mov rax, [rel g_ap_trampoline_base]
    mov [rdi + BI_AP_TRAMPOLINE_BASE], rax
    mov qword [rdi + BI_AP_TRAMPOLINE_SIZE], AP_TRAMPOLINE_IMAGE_SIZE
    or qword [rdi + BI_FLAGS], BOOTINFO_FLAG_AP_TRAMPOLINE

    mov rax, [rel g_fb_base]
    test rax, rax
    jz .skip_fb_flag
    or qword [rdi + BI_FLAGS], BOOTINFO_FLAG_FRAMEBUFFER
.skip_fb_flag:
    mov rax, [rel g_acpi_rsdp]
    test rax, rax
    jz .skip_acpi_flag
    or qword [rdi + BI_FLAGS], BOOTINFO_FLAG_ACPI_20
.skip_acpi_flag:

    ; Close the filesystem handles before the final memory-map capture.
    mov rcx, [rel g_kernel_file]
    test rcx, rcx
    jz .skip_kernel_close
    mov rax, [rcx + 16]                 ; EFI_FILE_PROTOCOL.Close
    call rax
.skip_kernel_close:
    mov rcx, [rel g_root]
    test rcx, rcx
    jz .skip_root_close
    mov rax, [rcx + 16]
    call rax
.skip_root_close:

    ; Disable the firmware watchdog so it cannot reset the machine while the
    ; developing kernel is running without a watchdog service of its own.
    xor ecx, ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov rax, [r13 + 256]                ; EFI_BOOT_SERVICES.SetWatchdogTimer
    call rax

    ; Allocate a generously sized map buffer before the final map query.
    mov rcx, EFI_LOADER_DATA
    mov rdx, MEMORY_MAP_CAPACITY
    lea r8, [rel g_memory_map]
    mov rax, [r13 + 64]                 ; EFI_BOOT_SERVICES.AllocatePool
    call rax
    test rax, rax
    js .fail_memory_map_buffer

    ; ExitBootServices can reject a stale map key. Retry the map query a small
    ; number of times; no further allocations are made in this section.
    mov r15d, 3
.get_map_and_exit:
    mov qword [rel g_memory_map_size], MEMORY_MAP_CAPACITY
    lea rcx, [rel g_memory_map_size]
    mov rdx, [rel g_memory_map]
    lea r8, [rel g_memory_map_key]
    lea r9, [rel g_descriptor_size]
    lea rax, [rel g_descriptor_version]
    mov [rsp + 32], rax
    mov rax, [r13 + 56]                 ; EFI_BOOT_SERVICES.GetMemoryMap
    call rax
    test rax, rax
    js .fail_memory_map

    ; Refresh values that the kernel will use. Do this before ExitBootServices.
    mov rdi, [rel g_boot_info]
    mov rax, [rel g_memory_map]
    mov [rdi + BI_MEMORY_MAP], rax
    mov rax, [rel g_memory_map_size]
    mov [rdi + BI_MEMORY_MAP_SIZE], rax
    mov rax, [rel g_descriptor_size]
    mov [rdi + BI_MEMORY_DESCRIPTOR_SIZE], rax
    mov eax, [rel g_descriptor_version]
    mov [rdi + BI_MEMORY_DESCRIPTOR_VERSION], eax

    mov rcx, [rel g_image_handle]
    mov rdx, [rel g_memory_map_key]
    mov rax, [r13 + 232]                ; EFI_BOOT_SERVICES.ExitBootServices
    call rax
    test rax, rax
    jz .boot_services_exited
    dec r15d
    jnz .get_map_and_exit
    jmp .halt_after_exit_failure

.boot_services_exited:
    ; Custom kernel-entry convention: RDI = boot information pointer.
    ; The kernel must establish its own stack and interrupt state.
    cli
    cld
    mov rdi, [rel g_boot_info]
    mov rax, [rel g_kernel_base]
    add rax, [rel g_kernel_entry_offset]
    xor rbp, rbp
    jmp rax

.fail_loaded_image:
    lea rdx, [rel msg_loaded_image_error]
    jmp fatal
.fail_filesystem:
    lea rdx, [rel msg_filesystem_error]
    jmp fatal
.fail_volume:
    lea rdx, [rel msg_volume_error]
    jmp fatal
.fail_kernel_open:
    lea rdx, [rel msg_kernel_open_error]
    jmp fatal
.fail_ap_trampoline_open:
    lea rdx, [rel msg_ap_trampoline_open_error]
    jmp fatal
.fail_ap_trampoline_memory:
    lea rdx, [rel msg_ap_trampoline_memory_error]
    jmp fatal
.fail_ap_trampoline_read:
    lea rdx, [rel msg_ap_trampoline_read_error]
    jmp fatal
.fail_kernel_memory:
    lea rdx, [rel msg_kernel_memory_error]
    jmp fatal
.fail_kernel_read:
    lea rdx, [rel msg_kernel_read_error]
    jmp fatal
.fail_kernel_empty:
    lea rdx, [rel msg_kernel_empty_error]
    jmp fatal
.fail_kernel_too_large:
    lea rdx, [rel msg_kernel_size_error]
    jmp fatal
.fail_kernel_header:
    lea rdx, [rel msg_kernel_header_error]
    jmp fatal
.fail_gop:
    lea rdx, [rel msg_gop_error]
    jmp fatal
.fail_boot_info:
    lea rdx, [rel msg_boot_info_error]
    jmp fatal
.fail_memory_map_buffer:
    lea rdx, [rel msg_map_buffer_error]
    jmp fatal
.fail_memory_map:
    lea rdx, [rel msg_map_error]
    jmp fatal
.halt_after_exit_failure:
    ; Firmware boot services are no longer safe to use after this point.
    cli
.halt_loop:
    hlt
    jmp .halt_loop

fatal:
    call print_utf16
    cli
.fatal_loop:
    hlt
    jmp .fatal_loop

; Input: RDX = NUL-terminated UTF-16 string.
print_utf16:
    cmp qword [rel g_con_out], 0
    je .done
    mov rcx, [rel g_con_out]
    mov rax, [rcx + 8]                  ; EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL.OutputString
    sub rsp, 40
    call rax
    add rsp, 40
.done:
    ret

capture_gop:
    mov rax, [rel g_gop]
    test rax, rax
    jz .done
    mov rax, [rax + 24]                 ; GOP.Mode
    test rax, rax
    jz .done
    cmp qword [rax + 16], 36            ; SizeOfInfo >= sizeof mode info
    jb .done
    mov rbx, [rax + 8]                  ; GOP_MODE.Info
    test rbx, rbx
    jz .done
    mov ecx, [rbx + 4]                  ; HorizontalResolution
    mov [rel g_fb_width], ecx
    mov ecx, [rbx + 8]                  ; VerticalResolution
    mov [rel g_fb_height], ecx
    mov ecx, [rbx + 12]                 ; PixelFormat
    mov [rel g_fb_pixel_format], ecx
    mov ecx, [rbx + 32]                 ; PixelsPerScanLine
    mov [rel g_fb_stride], ecx
    mov rax, [rel g_gop]
    mov rax, [rax + 24]
    mov rdx, [rax + 24]                 ; FrameBufferBase
    mov [rel g_fb_base], rdx
    mov rdx, [rax + 32]                 ; FrameBufferSize
    mov [rel g_fb_size], rdx
.done:
    ret

find_acpi_rsdp:
    mov rax, [r12 + 104]                ; NumberOfTableEntries
    mov rsi, [r12 + 112]                ; ConfigurationTable
    test rax, rax
    jz .done
    test rsi, rsi
    jz .done
    mov rcx, rax
.loop:
    mov rax, [rsi]
    cmp rax, [rel guid_acpi20]
    jne .next
    mov rax, [rsi + 8]
    cmp rax, [rel guid_acpi20 + 8]
    jne .next
    mov rax, [rsi + 16]
    mov [rel g_acpi_rsdp], rax
    ret
.next:
    add rsi, 24                         ; EFI_CONFIGURATION_TABLE is 24 bytes
    loop .loop
.done:
    ret

section .rdata align=8

kernel_path:
    dw 0x005C, 'E', 'F', 'I', 0x005C, 'P', 'R', 'O', 'J', 'E', 'C', 'T', 0x005C
    dw 'K', 'E', 'R', 'N', 'E', 'L', '.', 'B', 'I', 'N', 0
; UTF-16 path: EFI\PROJECT\APTRAMP.BIN
ap_trampoline_path:
    dw 0x005C, 'E', 'F', 'I', 0x005C, 'P', 'R', 'O', 'J', 'E', 'C', 'T', 0x005C
    dw 'A', 'P', 'T', 'R', 'A', 'M', 'P', '.', 'B', 'I', 'N', 0

msg_boot:
    dw 'P', 'r', 'o', 'j', 'e', 'c', 't', ' ', 'A', 's', 's', 'e', 'm', 'b', 'l', 'y', 13, 10
    dw 'L', 'o', 'a', 'd', 'i', 'n', 'g', ' ', 'k', 'e', 'r', 'n', 'e', 'l', '.', '.', '.', 13, 10, 0
msg_loaded_image_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'i', 'd', 'e', 'n', 't', 'i', 'f', 'y', ' ', 'b', 'o', 'o', 't', ' ', 'd', 'e', 'v', 'i', 'c', 'e', '.', 0
msg_filesystem_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'B', 'o', 'o', 't', ' ', 'd', 'e', 'v', 'i', 'c', 'e', ' ', 'h', 'a', 's', ' ', 'n', 'o', ' ', 's', 'u', 'p', 'p', 'o', 'r', 't', 'e', 'd', ' ', 'f', 'i', 'l', 'e', 's', 'y', 's', 't', 'e', 'm', '.', 0
msg_volume_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'o', 'p', 'e', 'n', ' ', 'b', 'o', 'o', 't', ' ', 'v', 'o', 'l', 'u', 'm', 'e', '.', 0
msg_kernel_open_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'M', 'i', 's', 's', 'i', 'n', 'g', ' ', 'E', 'F', 'I', 0x005C, 'P', 'R', 'O', 'J', 'E', 'C', 'T', 0x005C, 'K', 'E', 'R', 'N', 'E', 'L', '.', 'B', 'I', 'N', '.', 0
msg_ap_trampoline_open_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'M', 'i', 's', 's', 'i', 'n', 'g', ' ', 'E', 'F', 'I', 0x005C, 'P', 'R', 'O', 'J', 'E', 'C', 'T', 0x005C, 'A', 'P', 'T', 'R', 'A', 'M', 'P', '.', 'B', 'I', 'N', '.', 0
msg_ap_trampoline_memory_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'a', 'l', 'l', 'o', 'c', 'a', 't', 'e', ' ', 'S', 'I', 'P', 'I', ' ', 'p', 'a', 'g', 'e', ' ', 'b', 'e', 'l', 'o', 'w', ' ', '1', ' ', 'M', 'i', 'B', '.', 0
msg_ap_trampoline_read_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'I', 'n', 'v', 'a', 'l', 'i', 'd', ' ', 'A', 'P', ' ', 't', 'r', 'a', 'm', 'p', 'o', 'l', 'i', 'n', 'e', ' ', 'i', 'm', 'a', 'g', 'e', '.', 0
msg_kernel_memory_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'a', 'l', 'l', 'o', 'c', 'a', 't', 'e', ' ', 'k', 'e', 'r', 'n', 'e', 'l', ' ', 'm', 'e', 'm', 'o', 'r', 'y', '.', 0
msg_kernel_read_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'r', 'e', 'a', 'd', ' ', 'k', 'e', 'r', 'n', 'e', 'l', ' ', 'i', 'm', 'a', 'g', 'e', '.', 0
msg_kernel_empty_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'K', 'E', 'R', 'N', 'E', 'L', '.', 'B', 'I', 'N', ' ', 'i', 's', ' ', 'e', 'm', 'p', 't', 'y', '.', 0
msg_kernel_size_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'K', 'E', 'R', 'N', 'E', 'L', '.', 'B', 'I', 'N', ' ', 'e', 'x', 'c', 'e', 'e', 'd', 's', ' ', '4', ' ', 'M', 'i', 'B', '.', 0
msg_kernel_header_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'K', 'E', 'R', 'N', 'E', 'L', '.', 'B', 'I', 'N', ' ', 'h', 'e', 'a', 'd', 'e', 'r', ' ', 'i', 's', ' ', 'i', 'n', 'v', 'a', 'l', 'i', 'd', '.', 0
msg_gop_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'N', 'o', ' ', 's', 'u', 'p', 'p', 'o', 'r', 't', 'e', 'd', ' ', 'G', 'O', 'P', ' ', 'f', 'r', 'a', 'm', 'e', 'b', 'u', 'f', 'f', 'e', 'r', '.', 0
msg_boot_info_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'a', 'l', 'l', 'o', 'c', 'a', 't', 'e', ' ', 'b', 'o', 'o', 't', ' ', 'i', 'n', 'f', 'o', '.', 0
msg_map_buffer_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'a', 'l', 'l', 'o', 'c', 'a', 't', 'e', ' ', 'm', 'e', 'm', 'o', 'r', 'y', ' ', 'm', 'a', 'p', '.', 0
msg_map_error:
    dw 'E', 'R', 'R', 'O', 'R', ':', ' ', 'C', 'a', 'n', 'n', 'o', 't', ' ', 'r', 'e', 't', 'r', 'i', 'e', 'v', 'e', ' ', 'm', 'e', 'm', 'o', 'r', 'y', ' ', 'm', 'a', 'p', '.', 0

; EFI GUIDs are stored in their in-memory little-endian representation.
guid_loaded_image:
    dd 0x5B1B31A1
    dw 0x9562, 0x11D2
    db 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B

guid_simple_fs:
    dd 0x964E5B22
    dw 0x6459, 0x11D2
    db 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B

guid_gop:
    dd 0x9042A9DE
    dw 0x23DC, 0x4A38
    db 0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A

guid_acpi20:
    dd 0xEB9D2D30
    dw 0x2D88, 0x11D3
    db 0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D

section .data align=8

g_image_handle:       dq 0
g_system_table:       dq 0
g_con_out:            dq 0
g_loaded_image:       dq 0
g_file_system:        dq 0
g_root:               dq 0
g_kernel_file:        dq 0
g_ap_trampoline_file: dq 0
g_ap_trampoline_base: dq 0
g_ap_trampoline_read_size: dq 0
g_ap_trampoline_read_request: dq 0
g_ap_trampoline_read_chunk: dq 0
g_ap_trampoline_probe: db 0
g_kernel_base:        dq 0
g_kernel_read_size:   dq 0
g_kernel_read_request: dq 0
g_kernel_read_chunk:  dq 0
g_kernel_entry_offset: dq 0
g_gop:                dq 0
g_fb_base:            dq 0
g_fb_size:            dq 0
g_fb_width:           dd 0
g_fb_height:          dd 0
g_fb_stride:          dd 0
g_fb_pixel_format:    dd 0
g_acpi_rsdp:          dq 0
g_boot_info:          dq 0
g_memory_map:         dq 0
g_memory_map_size:    dq 0
g_memory_map_key:     dq 0
g_descriptor_size:   dq 0
g_descriptor_version: dd 0
