ENTRY(_pvh_entry)

PHDRS
{
  text PT_LOAD FLAGS(5); /* PF_R | PF_X */
  data PT_LOAD FLAGS(6); /* PF_R | PF_W */
  note PT_NOTE FLAGS(4); /* PF_R */
}

SECTIONS
{
  . = 0x100000;

  .text : ALIGN(4K) {
    *(.text32)
    *(.text .text.*)
  } :text

  .note.Xen : ALIGN(4) {
    *(.note.Xen)
  } :text :note

  .rodata : ALIGN(4K) {
    *(.rodata .rodata.*)
  } :data

  .data : ALIGN(4K) {
    *(.data .data.*)
  } :data

  .bss (NOLOAD) : ALIGN(4K) {
    __bss_start = .;
    *(COMMON)
    *(.bss .bss.*)
    . = ALIGN(4K);
    __bss_end = .;
  } :data
}
