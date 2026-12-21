ENTRY(_start)

SECTIONS {
    # must match STAGE_4_DST address in bios/stage-2/src/main.rs
    . = 0x00130000;

    .start : {
        *(.start)
    }
    .text : {
        *(.text .text.*)
    }
    .rodata : {
        *(.rodata .rodata.*)
    }
    .data : {
        *(.data .data.*)
    }
    .bss : {
        *(.bss .bss.*)
    }
    # WSOS: the stack, see _start. Not in the flat binary: the memory up to
    # KERNEL_DST (16 MiB) is free.
    .stack (NOLOAD) : ALIGN(4096) {
        . += 0x40000;
        __stack_top = .;
    }
}
