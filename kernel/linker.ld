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
        *(.text*)
        __kernel_text_end = .;
    }

    .rodata ALIGN(4096) :
    {
        __kernel_rodata_start = .;
        *(.rdata*) *(.rodata*)
        __kernel_rodata_end = .;
    }

    .data ALIGN(4096) :
    {
        __kernel_data_start = .;
        *(.data*)
        __kernel_data_end = .;
    }

    __image_file_end = .;

    .bss ALIGN(4096) (NOLOAD) :
    {
        __bss_start = .;
        *(.bss*) *(COMMON)
        __bss_end = .;
    }

    __kernel_memory_end = __bss_end;
    __kernel_memory_size = __kernel_memory_end - __image_start;

    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
