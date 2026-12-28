ENTRY(_start)

/* Higher-half kernel: every section is linked at KBASE + its physical load address (the kernel's
   TTBR1 linear map, see libs/kvm) and loaded at that physical address. The boot code runs at the
   physical address until it has turned the MMU on and jumped to the virtual address. */
KBASE = 0xFFFFFF8000000000;
PHYS_START = 0x40080000;
__kbase = KBASE;

SECTIONS
{
    . = KBASE + PHYS_START;
    __kernel_start = .;

    .text : AT(ADDR(.text) - KBASE) ALIGN(4K) {
        __text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4K);
        __text_end = .;
    }
    .rodata : AT(ADDR(.rodata) - KBASE) ALIGN(4K) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4K);
        __rodata_end = .;
    }
    .data : AT(ADDR(.data) - KBASE) ALIGN(4K) { *(.data .data.*) }
    .bss : AT(ADDR(.bss) - KBASE) ALIGN(4K) {
        __bss_start = .;
        *(.bss .bss.*) *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4K);
    __boot_guard = .;
    . += 0x1000; /* unmapped guard page below the boot stack (mmu) */
    . += 0x40000; /* 256 KiB boot stack */
    __stack_top = .;
    . = ALIGN(4K);
    __kernel_end = .;
    __image_size = __kernel_end - __kernel_start;

    /* the image and its slack must fit the 4 KiB-page window the page tables map at the RAM base
       (kvm::IMAGE_WINDOW = 16 MiB) */
    ASSERT(__kernel_end - KBASE <= 0x40000000 + 0x1000000, "kernel image does not fit the 16 MiB image window")

    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
