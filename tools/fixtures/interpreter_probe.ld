/* Only the code, with its first instruction at the start. */
SECTIONS {
    . = 0;
    .code : { *(.start) *(.text .text.*) *(.rodata .rodata.*) }
    .unexpected : { *(.data* .bss* .got* .tdata* .tbss*) }
    /DISCARD/ : { *(.eh_frame* .comment .note*) }
    ASSERT(SIZEOF(.unexpected) == 0, "the loader code needs writable or relocated storage")
}
