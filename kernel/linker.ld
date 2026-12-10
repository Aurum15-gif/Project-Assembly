/*
 * Link the first kernel as a flat, position-independent binary.
 * The bootloader allocates aligned pages and loads this byte stream at the
 * returned physical address. All code/data references must remain RIP-relative.
 * The first 32 bytes are a versioned image header; executable code follows.
 */
ENTRY(kernel_entry)
SECTIONS
{
    . = 0;
    __image_start = .;
    .kernel_header ALIGN(8) : { KEEP(*(.kernel_header)) }
    .text ALIGN(16) : { *(.text*) }
    .rodata ALIGN(16) : { *(.rdata*) *(.rodata*) }
    .data ALIGN(16) : { *(.data*) }
    __image_file_end = .;
    .bss ALIGN(16) :
    {
        __bss_start = .;
        *(.bss*) *(COMMON)
        __bss_end = .;
    }
    __kernel_memory_size = __bss_end - __image_start;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
