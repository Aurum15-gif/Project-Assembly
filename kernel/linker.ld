/*
 * Flat, position-independent x86-64 kernel image.
 *
 * The first 32 bytes are the versioned transport header. Every protection
 * class begins on a 4-KiB boundary so an inactive address space can preserve
 * W^X at page granularity when it adds the kernel identity mappings.
 */
ENTRY(kernel_entry)
SECTIONS
{
    . = 0;
    __image_start = .;

    .kernel_header ALIGN(4096) :
    {
        __kernel_header_start = .;
        KEEP(*(.kernel_header))
        __kernel_header_end = .;
    }

    .text ALIGN(4096) :
    {
        __kernel_text_start = .;
        /* The entry point is the first byte of the code. */
        KEEP(*(.kernel_entry))
        *(.text*)
        /* The verifier rewalks the full fatal dispatcher and both writers. */
        KEEP(*(.exception_dispatch))
        kernel_exception_dispatch_end = .;
        KEEP(*(.serial_write))
        KEEP(*(.serial_hex))
        arch_serial_write_end = .;
        __kernel_text_end = .;
    }

    .rodata ALIGN(4096) :
    {
        __kernel_rodata_start = .;
        KEEP(*(.bootstrap_image))
        kernel_elf64_test_image_end = .;
        KEEP(*(.exception_halt_message))
        exception_halt_message_end = .;
        KEEP(*(.exception_cs_diagnostic))
        KEEP(*(.exception_labels))
        exception_cs_diagnostic_end = .;
        KEEP(*(.nmi_exception_message))
        nmi_exception_message_end = .;
        KEEP(*(.mce_exception_message))
        mce_exception_message_end = .;
        KEEP(*(.double_fault_exception_message))
        double_fault_exception_message_end = .;
        *(.rdata*) *(.rodata*)
        __kernel_rodata_end = .;
    }

    .data ALIGN(4096) :
    {
        __kernel_data_start = .;
        *(.data*)
        __kernel_data_end = .;
    }

    /* Flat binary output ends at the last populated file-backed section.
       An empty aligned .data or .rodata section must not extend the file end
       merely because its output-section address advanced to a page boundary. */
    __image_file_end = SIZEOF(.data) > 0 ? __kernel_data_end :
                       (SIZEOF(.rodata) > 0 ? __kernel_rodata_end : __kernel_text_end);

    .bss ALIGN(4096) (NOLOAD) :
    {
        __bss_start = .;
        KEEP(*(.bss.serial_ready))
        serial_ready_end = .;
        . = ALIGN(8);
        fault_diagnostics_start = .;
        KEEP(*(.bss.fault_armed))
        KEEP(*(.bss.fault_record))
        fault_diagnostics_end = .;
        /* One copy per process, saved in a page while another one runs. The
           part in front has one copy per thread. */
        . = ALIGN(16);
        kernel_user_process_state_start = .;
        KEEP(*(.bss.thread_state))
        . = ALIGN(16);
        kernel_user_thread_state_end = .;
        KEEP(*(.bss.process_state))
        kernel_user_process_state_end = .;
        /* tools/verify_artifacts.py checks these ends and their order. */
        . = ALIGN(16);
        KEEP(*(.bss.boot_map_plan_info))
        boot_map_plan_info_record_end = .;
        . = ALIGN(16);
        KEEP(*(.bss.boot_map_context))
        boot_map_context_record_end = .;
        . = ALIGN(16);
        KEEP(*(.bss.boot_map_ranges))
        boot_map_ranges_end = .;
        . = ALIGN(16);
        KEEP(*(.bss.kernel_stack))
        kernel_stack_top = .;
        *(.bss*) *(COMMON)
        __bss_end = .;
    }

    /* Runtime-filled TSS slot and one-past stack pointers for the BSP. */
    gdt_tss_descriptor = gdt64 + 40;
    privilege_stack_top = privilege_stack_bottom + 16384;
    double_fault_stack_top = double_fault_stack_bottom + 16384;
    nmi_stack_top = nmi_stack_bottom + 16384;
    machine_check_stack_top = machine_check_stack_bottom + 16384;

    __kernel_memory_end = __bss_end;
    __kernel_memory_size = __kernel_memory_end - __image_start;

    /* Fail the link if the boot protocol's flat-image and protection layout
       assumptions stop matching the actual output-section addresses. */
    ASSERT(kernel_exception_dispatch_end > kernel_exception_dispatch,
           "exception dispatcher must have a nonempty verified extent")
    ASSERT(fault_diagnostics_end - fault_diagnostics_start == 88,
           "fault storage must cover the armed byte and ten aligned words")
    ASSERT(arch_serial_write_end > arch_serial_write,
           "fatal UART routine must have a nonempty verified extent")
    ASSERT(kernel_user_process_state_end - kernel_user_process_state_start <= 4096,
           "the state of one process must fit into a page")
    ASSERT(kernel_user_thread_state_end - kernel_user_process_state_start <= 1024,
           "the state of one thread must fit behind its registers")
    ASSERT(serial_ready_end - serial_ready == 1,
           "serial readiness must occupy one BSS byte")
    ASSERT(__kernel_header_start == 0,
           "kernel transport header must begin at image offset zero")
    ASSERT(__kernel_header_end - __kernel_header_start == 32,
           "kernel transport header must be exactly 32 bytes")
    ASSERT(__kernel_header_end <= __kernel_text_start,
           "kernel header must precede executable text")
    ASSERT(__kernel_text_start % 4096 == 0,
           "kernel text must begin on a page boundary")
    ASSERT(__kernel_text_end <= __kernel_rodata_start,
           "kernel text must precede read-only data")
    ASSERT(__kernel_rodata_start % 4096 == 0,
           "kernel rodata must begin on a page boundary")
    ASSERT(kernel_elf64_test_image_end - kernel_elf64_test_image == 0x1fff,
           "bootstrap ELF must contain the header page and 4095 text bytes")
    ASSERT(__kernel_rodata_end <= __kernel_data_start,
           "kernel rodata must precede writable data")
    ASSERT(__kernel_data_start % 4096 == 0,
           "kernel data must begin on a page boundary")
    ASSERT(__kernel_data_end <= __bss_start,
           "kernel data must precede BSS")
    ASSERT(__bss_start % 4096 == 0,
           "kernel BSS must begin on a page boundary")
    ASSERT(__image_file_end <= __bss_start,
           "file-backed kernel bytes must end before BSS")
    ASSERT(__kernel_memory_size <= 8 * 1024 * 1024,
           "kernel runtime image exceeds the bootloader's 8 MiB allocation")

    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
