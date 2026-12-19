OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(0x05); /* r-x */
    rodata PT_LOAD FLAGS(0x04); /* r-- */
    data   PT_LOAD FLAGS(0x06); /* rw- */
}

SECTIONS
{
    /* Limine maps the kernel physical base at this virtual base. */
    . = 0xffffffff80000000;

    .text : {
        *(.text .text.*)
    } :text
    . = ALIGN(4096);

    .rodata : {
        *(.rodata .rodata.* .srodata .srodata.*)
    } :rodata
    . = ALIGN(4096);

    .data : {
        /* Boot protocol hand-off: the bootloader scans the loaded image
           for these markers, so they must survive linking. */
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
        *(.data .data.* .sdata .sdata.*)
        *(.got .got.*)
    } :data

    .bss : {
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
    } :data
    . = ALIGN(4096);

    /* One past the last image byte; the kernel subtracts the virtual
       base from this to get its own physical size. */
    __kernel_virt_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.interp)
        *(.comment)
    }
}
