/* One RX segment. The negative QEMU tests patch the entry and exit
   instructions. The loader and Python reference model fix the message VAs. */
ENTRY(_start)
SECTIONS {
    .start 0x400000 : {
        KEEP(*(.entry))
        *(.exercise .process .root .walk .cwd .close .stat)
    }
    .end 0x4005a9 : {
        KEEP(*(.exit))
        *(.paths .nested)
        *(.rodata.cst* .rodata..Lanon*)
    }
    .strings 0x400800 : { KEEP(*(.messages)) }
    .rest 0x40087f : {
        *(.mapped .writeback .create .growth .regular)
        *(.text .text.* .rodata .rodata.*)
    }
    .unexpected : { *(.data* .bss* .got* .tdata* .tbss*) }
    /DISCARD/ : { *(.eh_frame* .comment .note*) }
    ASSERT(SIZEOF(.start) <= 0x5a9, "bootstrap code overlaps exit")
    ASSERT(SIZEOF(.end) <= 0x257, "bootstrap code overlaps messages")
    ASSERT(SIZEOF(.strings) == 127, "bootstrap message layout changed")
    ASSERT(ADDR(.rest) + SIZEOF(.rest) <= 0x400fff, "bootstrap code exceeds RX extent")
    ASSERT(SIZEOF(.unexpected) == 0, "bootstrap code requires writable or relocated storage")
}
