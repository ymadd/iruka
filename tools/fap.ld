/* A single section reduces the bookkeeping memory the loader uses per section */
ENTRY(_start)
SECTIONS
{
    .text 0 : ALIGN(8) { *(.text .text.*) *(.rodata .rodata.*) *(.data .data.*) *(.bss .bss.*) }
    .fapmeta 0 (INFO) : { KEEP(*(.fapmeta)) }
    /DISCARD/ : { *(.ARM.*) *(.comment) *(.note.*) *(.llvmbc .llvmcmd) }
}
