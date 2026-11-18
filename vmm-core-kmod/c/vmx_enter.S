/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/asm.h>
#include <asm/ibt.h>
#include <asm/nospec-branch.h>

.section .noinstr.text, "ax"

/*
 * int airlock_vmx_vmenter(u64 *gprs, int launched)
 *   %rdi = gprs ([u64; 16] in ModRM order; RSP lives in VMCS GUEST_RSP)
 *   %esi = launched (0 -> vmlaunch, non-zero -> vmresume)
 *
 * Caller holds local IRQs disabled and has already `vmptrld`'d the active VMCS.
 * Returns:
 *   0 = guest entered and exited via `.Lvmx_vmexit`
 *   1 = VMfailValid (CF=0, ZF=1; VM_INSTRUCTION_ERROR 0x4400 holds reason)
 *   2 = VMfailInvalid (CF=1)
 */
SYM_FUNC_START(airlock_vmx_vmenter)
	push %rbp
	mov  %rsp, %rbp
	push %r15
	push %r14
	push %r13
	push %r12
	push %rbx
	push %rdi		/* [rsp + 0] = gprs */

	/* HOST_RSP (0x6c14) = %rsp, HOST_RIP (0x6c16) = .Lvmx_vmexit */
	mov  $0x6c14, %eax
	vmwrite %rsp, %rax
	lea  .Lvmx_vmexit(%rip), %rcx
	mov  $0x6c16, %eax
	vmwrite %rcx, %rax

	test %esi, %esi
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

	jz   .Ldo_vmlaunch
	vmresume
	jmp  .Lvmx_fail
.Ldo_vmlaunch:
	vmlaunch
.Lvmx_fail:
	jc   .Lvmx_fail_invalid
	mov  $1, %eax
	jmp  .Lvmx_out
.Lvmx_fail_invalid:
	mov  $2, %eax
	jmp  .Lvmx_out

.Lvmx_vmexit:
	ENDBR
	push %rdi
	mov   8(%rsp), %rdi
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

	FILL_RETURN_BUFFER %rax, RSB_CLEAR_LOOPS, X86_FEATURE_RSB_VMEXIT
	VALIDATE_UNRET_END
	CALL_UNTRAIN_RET

	xor  %eax, %eax
.Lvmx_out:
	xor  %ecx, %ecx
	xor  %edx, %edx
	xor  %esi, %esi
	xor  %edi, %edi
	xor  %r8d, %r8d
	xor  %r9d, %r9d
	xor  %r10d, %r10d
	xor  %r11d, %r11d

	add  $8, %rsp
	pop  %rbx
	pop  %r12
	pop  %r13
	pop  %r14
	pop  %r15
	pop  %rbp
	RET
SYM_FUNC_END(airlock_vmx_vmenter)
STACK_FRAME_NON_STANDARD airlock_vmx_vmenter
