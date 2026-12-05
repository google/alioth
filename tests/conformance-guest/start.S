/* Bare-metal x86-64 PVH entry, 64-bit IDT stubs, FPU save/restore check, and SMP AP trampoline. */

.section .note.Xen, "a", @note
    .p2align 2
    .long 4                 /* namesz ("Xen\0") */
    .long 4                 /* descsz (u32 phys32 entry) */
    .long 18                /* XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .p2align 2
    .long _pvh_entry

.section .text32, "ax", @progbits
.code32
.globl _pvh_entry
_pvh_entry:
    cli
    movl $_bsp_stack_top, %esp

    /* Zero BSS (`__bss_start .. __bss_end`). */
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    shrl $2, %ecx
    xorl %eax, %eax
    cld
    rep stosl

    /* Build identity map for 0 .. 4 GiB using 2 MiB pages at 0x10000..0x16000:
     *   0x10000: PML4 (entry 0 -> 0x11003)
     *   0x11000: PDPT (entries 0..3 -> 0x12003, 0x13003, 0x14003, 0x15003)
     *   0x12000..0x15000: 4 x 512 2 MiB PDEs (flags 0x83 = P | RW | PS)
     */
    movl $0x10000, %edi
    movl $(6 * 1024), %ecx
    xorl %eax, %eax
    rep stosl

    movl $0x11003, 0x10000
    movl $0x12003, 0x11000
    movl $0x13003, 0x11008
    movl $0x14003, 0x11010
    movl $0x15003, 0x11018

    movl $0x12000, %edi
    xorl %eax, %eax
    xorl %edx, %edx
    movl $2048, %ecx
1:
    movl %eax, %esi
    orl  $0x83, %esi        /* Present | Writable | PageSize(2M) */
    movl %esi, (%edi)
    movl %edx, 4(%edi)
    addl $0x200000, %eax
    adcl $0, %edx
    addl $8, %edi
    loop 1b

    lgdt _gdt_desc

    /* Enable PAE (CR4.PAE = bit 5). */
    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    /* Load PML4 into CR3. */
    movl $0x10000, %eax
    movl %eax, %cr3

    /* Enable Long Mode (IA32_EFER.LME = bit 8). */
    movl $0xc0000080, %ecx
    rdmsr
    orl  $(1 << 8), %eax
    wrmsr

    /* Enable Paging + Protection + WriteProtect + MP + NE (CR0 = 0x80010023). */
    movl $0x80010023, %eax
    movl %eax, %cr0

    ljmpl $0x08, $_start64

.section .text, "ax", @progbits
.code64
_start64:
    movw $0x18, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movq $_bsp_stack_top, %rsp
    andq $-16, %rsp
    call bsp_main
2:
    cli
    hlt
    jmp 2b

/* Shared 64-bit GDT placed below 4 GiB so both BSP and 16-bit/32-bit AP trampoline can load it. */
.section .data, "aw", @progbits
.p2align 4
.globl _gdt_table
_gdt_table:
    .quad 0x0000000000000000    /* 0x00: null */
    .quad 0x00af9a000000ffff    /* 0x08: 64-bit code */
    .quad 0x00cf9a000000ffff    /* 0x10: 32-bit flat code */
    .quad 0x00cf92000000ffff    /* 0x18: 64/32-bit flat data */
_gdt_end:

.globl _gdt_desc
_gdt_desc:
    .word (_gdt_end - _gdt_table - 1)
    .quad _gdt_table

/* 16-bit Real Mode -> 32-bit Protected -> 64-bit Long Mode AP SIPI trampoline (copied to 0x8000). */
.section .text, "ax", @progbits
.code16
.globl ap_trampoline_start
.globl ap_trampoline_end
ap_trampoline_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    lgdtl %cs:(ap_gdt_desc - ap_trampoline_start)
    movl %cr0, %eax
    orl  $1, %eax
    movl %eax, %cr0
    ljmpl $0x10, $(0x8000 + ap_pm32 - ap_trampoline_start)

.code32
ap_pm32:
    movw $0x18, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    movl $0x10000, %eax
    movl %eax, %cr3

    movl $0xc0000080, %ecx
    rdmsr
    orl  $(1 << 8), %eax
    wrmsr

    movl $0x80010023, %eax
    movl %eax, %cr0
    ljmpl $0x08, $(0x8000 + ap_lm64 - ap_trampoline_start)

.code64
ap_lm64:
    movw $0x18, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movq $_ap_stack_top, %rsp
    andq $-16, %rsp
    movabsq $ap_main, %rax
    call *%rax
3:
    cli
    hlt
    jmp 3b

.p2align 4
ap_gdt_desc:
    .word (_gdt_end - _gdt_table - 1)
    .long _gdt_table
ap_trampoline_end:

/* IDT interrupt stubs (`vector 13 = #GP` with error code; vectors 0x40..0x47 without error code). */
.section .text, "ax", @progbits
.code64
.macro PUSH_ALL
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
.endm

.macro POP_ALL
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
.endm

.globl isr_gp_stub
isr_gp_stub:
    /* Stack on entry: [err_code, rip, cs, rflags, rsp, ss] */
    PUSH_ALL
    movq %rsp, %rdi         /* pointer to saved regs + interrupt frame */
    call handle_gp_fault
    POP_ALL
    addq $8, %rsp           /* discard #GP error code */
    iretq

.macro INTR_NOERR vec, name
.globl \name
\name:
    PUSH_ALL
    movl $\vec, %edi
    call handle_irq_vector
    POP_ALL
    iretq
.endm

INTR_NOERR 0x40, isr_vec_40
INTR_NOERR 0x42, isr_vec_42
INTR_NOERR 0x44, isr_vec_44
INTR_NOERR 0x45, isr_vec_45
INTR_NOERR 0x46, isr_vec_46
INTR_NOERR 0x47, isr_vec_47
INTR_NOERR 0x60, isr_vec_60

/* Atomic FPU isolation test: loads pattern into xmm0..xmm7, performs CPUID + OUT 0x80 + RDMSR,
 * and stores xmm0..xmm7 out without returning to C in between so GCC never clobbers XMM regs.
 * void run_fpu_exit_test(const uint64_t in_qwords[16], uint64_t out_qwords[16], uint32_t msr);
 */
.globl run_fpu_exit_test
run_fpu_exit_test:
    pushq %rbx
    /* rdi = in_qwords, rsi = out_qwords, edx = msr */
    movl %edx, %r8d
    movdqu   0(%rdi), %xmm0
    movdqu  16(%rdi), %xmm1
    movdqu  32(%rdi), %xmm2
    movdqu  48(%rdi), %xmm3
    movdqu  64(%rdi), %xmm4
    movdqu  80(%rdi), %xmm5
    movdqu  96(%rdi), %xmm6
    movdqu 112(%rdi), %xmm7

    /* 1. CPUID exit (leaf 1) */
    movl $1, %eax
    xorl %ecx, %ecx
    cpuid

    /* 2. PIO OUT exit (port 0x80 -> slow-path Wasm exit in Airlock + KVM) */
    movb $0x42, %al
    outb %al, $0x80

    /* 3. RDMSR exit */
    movl %r8d, %ecx
    rdmsr

    movdqu %xmm0,   0(%rsi)
    movdqu %xmm1,  16(%rsi)
    movdqu %xmm2,  32(%rsi)
    movdqu %xmm3,  48(%rsi)
    movdqu %xmm4,  64(%rsi)
    movdqu %xmm5,  80(%rsi)
    movdqu %xmm6,  96(%rsi)
    movdqu %xmm7, 112(%rsi)
    popq %rbx
    ret

.section .bss, "aw", @nobits
.p2align 4
_bsp_stack_bottom:
    .skip 16384
_bsp_stack_top:
_ap_stack_bottom:
    .skip 16384
_ap_stack_top:
