/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/errno.h>
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/alternative.h>
#include <asm/asm.h>
#include <asm/cpufeatures.h>
#include <asm/ibt.h>
#include <asm/nospec-branch.h>
#include <asm/segment.h>

.section .noinstr.text, "ax"

/*
 * int airlock_vmx_vmenter(u64 *gprs, int launched, u64 *cached_host_rsp)
 *   %rdi = gprs ([u64; 16] in ModRM order; RSP lives in VMCS GUEST_RSP)
 *   %esi = launched (0 -> vmlaunch, non-zero -> vmresume)
 *   %rdx = cached_host_rsp (per-slot cached %rsp; 0 -> force HOST_RSP VMWRITE)
 *
 * Caller holds local IRQs disabled and has already `vmptrld`'d the active VMCS
 * and programmed `HOST_RIP` (`airlock_vmx_vmexit_entry`).
 * Returns:
 *   0       = guest entered and exited via `airlock_vmx_vmexit_entry`
 *   1       = VMfailValid (CF=0, ZF=1; VM_INSTRUCTION_ERROR 0x4400 holds reason)
 *   2       = VMfailInvalid (CF=1)
 *   -EFAULT = fault caught by _ASM_EXTABLE on VMX instruction
 */
SYM_FUNC_START(airlock_vmx_vmenter)
	push %rbp
	mov  %rsp, %rbp
	push %r15
	push %r14
	push %r13
	push %r12
	push %rbx
	push %rdi		/* [rsp + 8] = gprs     */
	push %rsi		/* [rsp + 0] = launched */

	/* Update HOST_RSP (0x6c14) only when stack pointer differs from cache. */
	cmpq (%rdx), %rsp
	je   .Lhost_rsp_ok
	mov  $0x6c14, %eax
1:	vmwrite %rsp, %rax
	jna  .Lvmx_fail
	mov  %rsp, (%rdx)
.Lhost_rsp_ok:

	mov    0(%rdi), %rax
	mov    8(%rdi), %rcx
	mov   16(%rdi), %rdx
	mov   24(%rdi), %rbx
	mov   40(%rdi), %rbp
	mov   48(%rdi), %rsi
	mov   64(%rdi), %r8
	mov   72(%rdi), %r9
	mov   80(%rdi), %r10
	mov   88(%rdi), %r11
	mov   96(%rdi), %r12
	mov  104(%rdi), %r13
	mov  112(%rdi), %r14
	mov  120(%rdi), %r15
	mov   56(%rdi), %rdi

#ifdef X86_FEATURE_CLEAR_CPU_BUF_VM_MMIO
	ALTERNATIVE_2 "", \
		"verw .Lairlock_vmx_verw_sel(%rip)", X86_FEATURE_CLEAR_CPU_BUF_VM_MMIO, \
		"verw .Lairlock_vmx_verw_sel(%rip)", X86_FEATURE_CLEAR_CPU_BUF_VM
#else
	ALTERNATIVE "", "verw .Lairlock_vmx_verw_sel(%rip)", X86_FEATURE_CLEAR_CPU_BUF_VM
#endif

	cmpl $0, (%rsp)
	jz   .Ldo_vmlaunch
2:	vmresume
	jmp  .Lvmx_fail
.Ldo_vmlaunch:
3:	vmlaunch
.Lvmx_fail:
	jc   .Lvmx_fail_invalid
	mov  $1, %ebx
	jmp  .Lvmx_out
.Lvmx_fail_invalid:
	mov  $2, %ebx
	jmp  .Lvmx_out
.Lvmx_fault:
	mov  $-EFAULT, %ebx
	jmp  .Lvmx_out

.Lvmx_vmexit:
SYM_INNER_LABEL(airlock_vmx_vmexit_entry, SYM_L_GLOBAL)
	ENDBR
	push %rdi
	mov  16(%rsp), %rdi
	mov  %rax,   0(%rdi)
	mov  %rcx,   8(%rdi)
	mov  %rdx,  16(%rdi)
	mov  %rbx,  24(%rdi)
	mov  %rbp,  40(%rdi)
	mov  %rsi,  48(%rdi)
	mov  %r8,   64(%rdi)
	mov  %r9,   72(%rdi)
	mov  %r10,  80(%rdi)
	mov  %r11,  88(%rdi)
	mov  %r12,  96(%rdi)
	mov  %r13, 104(%rdi)
	mov  %r14, 112(%rdi)
	mov  %r15, 120(%rdi)
	pop  %rax
	mov  %rax,  56(%rdi)

	xor  %ebx, %ebx
.Lvmx_out:
	FILL_RETURN_BUFFER %rax, RSB_CLEAR_LOOPS, X86_FEATURE_RSB_VMEXIT, X86_FEATURE_RSB_VMEXIT_LITE
	VALIDATE_UNRET_END
	CALL_UNTRAIN_RET
#ifdef AIRLOCK_HAS_VIRT_ARBITER
	CLEAR_BRANCH_HISTORY_VMEXIT
#endif

	/*
	 * Zero all guest GPRs (including RAX and callee-saved RBX/RBP/R12..R15;
	 * EBX temporarily carries the return code until restored) before
	 * popping host callee-saved registers.
	 */
	xor  %eax, %eax
	xor  %ecx, %ecx
	xor  %edx, %edx
	xor  %ebp, %ebp
	xor  %esi, %esi
	xor  %edi, %edi
	xor  %r8d, %r8d
	xor  %r9d, %r9d
	xor  %r10d, %r10d
	xor  %r11d, %r11d
	xor  %r12d, %r12d
	xor  %r13d, %r13d
	xor  %r14d, %r14d
	xor  %r15d, %r15d

	mov  %ebx, %eax

	add  $16, %rsp
	pop  %rbx
	pop  %r12
	pop  %r13
	pop  %r14
	pop  %r15
	pop  %rbp
	RET

	_ASM_EXTABLE(1b, .Lvmx_fault)
	_ASM_EXTABLE(2b, .Lvmx_fault)
	_ASM_EXTABLE(3b, .Lvmx_fault)
SYM_FUNC_END(airlock_vmx_vmenter)
STACK_FRAME_NON_STANDARD airlock_vmx_vmenter

.pushsection .rodata, "a"
.align 2
.Lairlock_vmx_verw_sel:
	.word __KERNEL_DS
.popsection
