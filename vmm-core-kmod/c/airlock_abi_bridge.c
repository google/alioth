// SPDX-License-Identifier: GPL-2.0
/*
 * Stack-alignment ABI bridge between 8-byte-aligned Linux kernel C
 * (`-mpreferred-stack-boundary=3`) and 16-byte SysV-aligned Ring-0 Rust +
 * Wasmtime/Cranelift (`-S128`).
 *
 * Compiled with `-mincoming-stack-boundary=3 -mpreferred-stack-boundary=4` so
 * every wrapper dynamically realigns `%rsp` before calling into Rust/Wasmtime,
 * ensuring `%rsp % 16 == 8` on callee entry and `%rbp % 16 == 0` across Wasm
 * activations. `barrier()` after each call prevents sibling tail-call `jmp`
 * optimization that would skip realignment.
 */

#include <linux/compiler.h>

#include "airlock_kapi.h"

noinline int airlock_abi_rust_init(void)
{
    int ret = airlock_rust_init();

    barrier();
    return ret;
}

noinline void airlock_abi_rust_exit(void)
{
    airlock_rust_exit();
    barrier();
}

noinline u32 airlock_abi_rust_get_caps(void)
{
    u32 caps = airlock_rust_get_caps();

    barrier();
    return caps;
}

noinline int airlock_abi_rust_vm_create(const struct airlock_create_vm *req, void **out_vm)
{
    int ret = airlock_rust_vm_create(req, out_vm);

    barrier();
    return ret;
}

noinline void airlock_abi_rust_vm_destroy(void *vm)
{
    airlock_rust_vm_destroy(vm);
    barrier();
}

noinline void airlock_abi_rust_on_msix_irq(uintptr_t hv_ptr, u64 guest_addr, u32 guest_data)
{
    airlock_rust_on_msix_irq(hv_ptr, guest_addr, guest_data);
    barrier();
}

noinline void airlock_abi_call_kthread(airlock_kthread_fn_t fn, void *opaque)
{
    fn(opaque);
    barrier();
}

noinline void airlock_abi_call_eventfd_cb(airlock_eventfd_cb_t cb, void *opaque)
{
    cb(opaque);
    barrier();
}
