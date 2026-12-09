/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AIRLOCK_KAPI_H_
#define _AIRLOCK_KAPI_H_

#include <linux/types.h>
#include <asm/fpu/api.h>
#include "airlock_uapi.h"

/* =========================================================================
 * Narrow C <-> Rust Kernel FFI Contract
 * ========================================================================= */

/* Logging */
void airlock_kapi_log_info(const char *msg, size_t len);
void airlock_kapi_log_err(const char *msg, size_t len);

/* Heap allocation for Rust `#[global_allocator]` */
void *airlock_kapi_alloc(size_t size, size_t align, bool zeroed);
void airlock_kapi_free(void *ptr);

/* CPU / SMP / Task / Time */
u32 airlock_kapi_num_possible_cpus(void);
u32 airlock_kapi_raw_smp_processor_id(void);
uintptr_t airlock_kapi_current_task(void);
u64 airlock_kapi_ktime_get_ns(void);
u64 airlock_kapi_ktime_get_real_ns(void);
u32 airlock_kapi_tsc_khz(void);
void airlock_kapi_send_reschedule(u32 cpu);
void airlock_kapi_cond_resched(void);
bool airlock_kapi_signal_pending(void);
bool airlock_kapi_need_resched(void);

/* Hoisted per-vCPU guest FPU/XCR0/PKRU & `MSR_TSC_AUX` context across Ring-0 exits */
struct airlock_guest_fpu_ctx {
#ifdef X86_KERNEL_FPU_GUEST_API
    struct kernel_fpu_guest_ctx kctx;
#else
    int last_cpu;
#endif
    u32 guest_pkru;
};

void airlock_kapi_guest_fpu_ctx_init(struct airlock_guest_fpu_ctx *ctx);
void airlock_kapi_guest_fpu_ctx_invalidate(struct airlock_guest_fpu_ctx *ctx);
void airlock_kapi_guest_fpu_load(void *fpu_buf, struct airlock_guest_fpu_ctx *fpu_ctx,
                                 u64 guest_xcr0, u64 guest_tsc_aux,
                                 u64 *out_host_xcr0, u64 *out_host_tsc_aux,
                                 u32 *out_host_pkru);
void airlock_kapi_guest_fpu_put(void *fpu_buf, struct airlock_guest_fpu_ctx *fpu_ctx,
                                u64 host_xcr0, u64 host_tsc_aux, u64 guest_tsc_aux,
                                u32 host_pkru, bool keep_vmx_hoist);
u64 airlock_kapi_host_xcr0_allow_mask(void);
u64 airlock_kapi_host_arch_caps(void);

struct airlock_vcpu_preempt_storage {
    u64 raw[8];
};

bool airlock_kapi_vcpu_preempt_register(void *storage);
void airlock_kapi_vcpu_preempt_unregister(void *storage);
void airlock_kapi_vmx_hoist_flush(void);

void airlock_kapi_halt_poll_params(u64 *out_max_ns, u64 *out_grow_start_ns,
                                   u32 *out_grow, u32 *out_shrink);
bool airlock_kapi_can_halt_poll(void);
void airlock_kapi_halt_poll_record(bool hit);

/* Physical 4 KiB page allocation (for VMCBs, FPU areas, IOPM/MSRPM, Stage-2 NPT tables) */
int airlock_kapi_alloc_contig_pages(u32 order, int nid, u64 *out_phys, void **out_virt);
void airlock_kapi_free_contig_pages(u64 phys, u32 order);
void *airlock_kapi_phys_to_virt(u64 phys);

/* Real Linux mutex & spinlock primitives with per-class Lockdep keys */
#define AIRLOCK_LOCK_CLASS_MAX 16

struct airlock_mutex;
struct airlock_mutex *airlock_kapi_mutex_alloc(u32 lock_class, const char *name);
u64 airlock_kapi_mutex_lock(struct airlock_mutex *m);
void airlock_kapi_mutex_unlock(struct airlock_mutex *m, u64 wasm_saved);
void airlock_kapi_mutex_free(struct airlock_mutex *m);

struct airlock_spinlock;
struct airlock_spinlock *airlock_kapi_spin_alloc(u32 lock_class, const char *name);
void airlock_kapi_spin_lock(struct airlock_spinlock *s);
void airlock_kapi_spin_unlock(struct airlock_spinlock *s);
u64 airlock_kapi_spin_lock_irqsave(struct airlock_spinlock *s);
void airlock_kapi_spin_unlock_irqrestore(struct airlock_spinlock *s, u64 flags);
void airlock_kapi_spin_free(struct airlock_spinlock *s);

/* Waitqueue + nanosecond hrtimer sleep (for blocking guest `HLT`, AP pre-SIPI, and RX worker) */
struct airlock_wq;
struct airlock_wq *airlock_kapi_wq_alloc(void);
void airlock_kapi_wq_wake(struct airlock_wq *wq);
void airlock_kapi_wq_clear_kicked(struct airlock_wq *wq);
/* `timeout_ns == U64_MAX` waits indefinitely until woken, signal, or kthread_stop. */
int airlock_kapi_wq_wait_ns(struct airlock_wq *wq, u64 timeout_ns);
void airlock_kapi_wq_free(struct airlock_wq *wq);

/* Kernel threads (`airlock-vcpu/%u` and `airlock-rx`) */
struct airlock_kthread;
struct airlock_vcpu_sched_hint {
    u32 clash_streak;
    u32 nudges_done;
    u64 last_nudge_jiffies;
};
typedef void (*airlock_kthread_fn_t)(void *opaque);
int airlock_kapi_kthread_spawn(airlock_kthread_fn_t fn, void *opaque,
                               const char *name, size_t name_len,
                               struct airlock_kthread **out_kt);
bool airlock_kapi_kthread_should_stop(void);
void airlock_kapi_kthread_stop(struct airlock_kthread *kt);
void airlock_kapi_vcpu_idle_wakeup_hint(struct airlock_vcpu_sched_hint *hint);

/*
 * KVM-independent per-slice SVM guest entry (caller must hold guest FPU/`TSC_AUX`
 * via `airlock_kapi_guest_fpu_load`).
 * Returns:
 *   0 = `VMRUN` executed and exited normally (exit details in VMCB)
 *   1 = pre-entry abort (`need_resched`, `signal_pending`, `kthread_should_stop`, or `*kick_flag`)
 *   2 = yield hoisted guest FPU session (CPU virt ownership lost)
 *  <0 = hardware/reboot SVM failure (fault caught by `_ASM_EXTABLE` or host rebooting)
 */
int airlock_kapi_svm_asid_range(u32 *out_min, u32 *out_max);
int airlock_kapi_svm_run_slice(u64 *gprs, u64 vmcb_pa, void *vmcb_va,
                               const u32 *kick_flag, u32 *on_cpu_slot,
                               u32 *last_pcpu, u64 vcpu_uid);

/*
 * KVM-independent Intel VT-x (`VMX` + `EPT`) state & per-slice guest entry.
 */
struct airlock_vmx_seg {
    u64 base;
    u32 limit;
    u32 ar;
    u16 selector;
    u16 _pad[3];
};

#define AIRLOCK_VMX_DIRTY_INIT        (1U << 0)
#define AIRLOCK_VMX_DIRTY_RIP         (1U << 1)
#define AIRLOCK_VMX_DIRTY_RFLAGS      (1U << 2)
#define AIRLOCK_VMX_DIRTY_RSP         (1U << 3)
#define AIRLOCK_VMX_DIRTY_CRS         (1U << 4)
#define AIRLOCK_VMX_DIRTY_DR7         (1U << 5)
#define AIRLOCK_VMX_DIRTY_SEGS        (1U << 6)
#define AIRLOCK_VMX_DIRTY_DT          (1U << 7)
#define AIRLOCK_VMX_DIRTY_MSRS        (1U << 8)
#define AIRLOCK_VMX_DIRTY_TSC_OFFSET  (1U << 9)
#define AIRLOCK_VMX_DIRTY_EPTP        (1U << 10)
#define AIRLOCK_VMX_DIRTY_APICV_MODE  (1U << 11)
#define AIRLOCK_VMX_DIRTY_INTR_STATE  (1U << 12)
#define AIRLOCK_VMX_DIRTY_ALL         0x1fffU

#define AIRLOCK_VMX_STALE_SEGS        (1U << 0)
#define AIRLOCK_VMX_STALE_DT          (1U << 1)
#define AIRLOCK_VMX_STALE_SYSENTER    (1U << 2)
#define AIRLOCK_VMX_STALE_CRS         (1U << 3)
#define AIRLOCK_VMX_STALE_CS_AR       (1U << 4)
#define AIRLOCK_VMX_STALE_RSP         (1U << 5)
#define AIRLOCK_VMX_STALE_RFLAGS      (1U << 6)
#define AIRLOCK_VMX_STALE_RIP         (1U << 7)
#define AIRLOCK_VMX_STALE_INTR_STATE  (1U << 8)
#define AIRLOCK_VMX_STALE_DR7         (1U << 9)
#define AIRLOCK_VMX_STALE_ALL         0x03ffU

struct airlock_vmx_state {
    u64 gprs[16];
    u64 rip;
    u64 rflags;

    u64 cr0;
    u64 cr2;
    u64 cr3;
    u64 cr4;
    u64 dr6;
    u64 dr7;
    u64 efer;
    u64 pat;
    u64 sysenter_cs;
    u64 sysenter_esp;
    u64 sysenter_eip;
    u64 star;
    u64 lstar;
    u64 cstar;
    u64 sfmask;
    u64 kernel_gs_base;
    u64 tsc_aux;
    u64 tsc_offset;

    struct airlock_vmx_seg cs;
    struct airlock_vmx_seg ss;
    struct airlock_vmx_seg ds;
    struct airlock_vmx_seg es;
    struct airlock_vmx_seg fs;
    struct airlock_vmx_seg gs;
    struct airlock_vmx_seg tr;
    struct airlock_vmx_seg ldtr;

    u64 gdtr_base;
    u32 gdtr_limit;
    u32 _pad_gdtr;
    u64 idtr_base;
    u32 idtr_limit;
    u32 _pad_idtr;

    u64 eptp;
    u64 msr_bitmap_pa;
    u64 vcpu_uid;
    u32 pin_ctls;
    u32 proc_ctls;
    u32 proc2_ctls;
    u32 exit_ctls;
    u32 entry_ctls_base;
    u16 vpid;
    u8  flush_ept;
    u8  irq_window_exit;
    u32 interruptibility_state;
    u32 activity_state;
    u32 entry_intr_info;
    u32 entry_exception_err;
    u32 entry_insn_len;
    u32 dirty_mask;
    u32 vmcs_stale_mask;
    u32 _pad_stale;
    u64 vapic_page_pa;
    u16 guest_intr_status;
    u8  apicv_enabled;
    u8  _pad_apicv[5];

    /* Outputs populated on VM-exit */
    u32 exit_reason;
    u32 exit_intr_info;
    u32 exit_intr_err;
    u32 idt_vectoring_info;
    u32 idt_vectoring_err;
    u32 exit_insn_len;
    u32 exit_insn_info;
    u32 vmx_insn_err;
    u64 exit_qual;
    u64 guest_phys_addr;
    u64 guest_linear_addr;
};

/*
 * Returns:
 *   0 = guest entered and exited normally (`state->exit_reason` populated)
 *   1 = pre-entry abort (`need_resched`, `signal_pending`, `kthread_should_stop`, or `*kick_flag`)
 *   2 = yield hoisted guest FPU session (CPU virt ownership lost or cross-CPU VMCS detach needed)
 *  <0 = hardware VMX failure (`VMXON` / `VMPTRLD` / `VMLAUNCH`)
 * Caller must hold guest FPU/`TSC_AUX` via `airlock_kapi_guest_fpu_load`.
 */
struct airlock_vmx_vmcs_slot;
u16 airlock_kapi_vmx_alloc_vpid(void);
void airlock_kapi_vmx_free_vpid(u16 vpid);
struct airlock_vmx_vmcs_slot *airlock_kapi_vmx_vmcs_alloc(u64 vmcs_pa, void *vmcs_va);
void airlock_kapi_vmx_prepare_cpu(struct airlock_vmx_vmcs_slot *slot);
void airlock_kapi_vmx_vmcs_destroy(struct airlock_vmx_vmcs_slot *slot);
void airlock_kapi_vmx_sync_guest_state(struct airlock_vmx_state *state,
                                       struct airlock_vmx_vmcs_slot *slot,
                                       u32 mask);

int airlock_kapi_vmx_run_slice(struct airlock_vmx_state *state,
                               u64 vmcs_pa, void *vmcs_va,
                               const u32 *kick_flag, u32 *on_cpu_slot,
                               u8 *vmcs_initialized,
                               struct airlock_vmx_vmcs_slot *vmcs_slot,
                               u64 timer_host_tsc_deadline);

/* Executable `.cwasm` W^X code backing (`vmap` + `lookup_address` PAGE_KERNEL_ROX) */
struct airlock_exec_buf;
struct file;
int airlock_kapi_copy_from_user(void *dst, u64 uaddr, size_t len);
void airlock_kapi_cwasm_cache_lock(void);
void airlock_kapi_cwasm_cache_unlock(void);
void airlock_kapi_inc_cwasm_cache(bool hit);
int airlock_kapi_exec_alloc_from_user(const void __user *uptr, size_t byte_len,
                                      struct airlock_exec_buf **out_buf,
                                      void **out_ro_ptr);
int airlock_kapi_exec_alloc_from_kernel(const void *src, size_t byte_len,
                                        struct airlock_exec_buf **out_buf,
                                        void **out_ro_ptr);
int airlock_kapi_exec_alloc_from_file(struct file *file, size_t byte_len,
                                      struct airlock_exec_buf **out_buf,
                                      void **out_ro_ptr);
int airlock_kapi_exec_set_rx(struct airlock_exec_buf *buf, size_t offset,
                             size_t len, bool executable);
void airlock_kapi_exec_free(struct airlock_exec_buf *buf);

/* Grow-on-demand Wasm linear memory (`vmap` VA reservation + `ZERO_PAGE` RO placeholders) */
struct airlock_linmem;
int airlock_kapi_linmem_alloc(size_t initial_bytes, size_t max_bytes,
                              struct airlock_linmem **out_mem, void **out_va);
int airlock_kapi_linmem_grow(struct airlock_linmem *mem, size_t new_bytes);
void airlock_kapi_linmem_free(struct airlock_linmem *mem);

/* IBT (`MSR_IA32_S_CET`) guard around Cranelift `.cwasm` calls */
u64 airlock_kapi_wasm_call_enter(void);
void airlock_kapi_wasm_call_exit(u64 saved_state);

/* Pinned / lazy-faulted user memory (`BridgeShm`, Guest RAM, Boot Payload) */
struct airlock_pinned_mem;
int airlock_kapi_pin_user_mem(u64 uaddr, u64 byte_len, bool writable, bool map_kva,
                              struct airlock_pinned_mem **out_mem, void **out_kva);
int airlock_kapi_lazy_user_mem(u64 uaddr, u64 byte_len, bool writable,
                               struct airlock_pinned_mem **out_mem);
u64 airlock_kapi_pinned_num_pages(const struct airlock_pinned_mem *mem);
u64 airlock_kapi_pinned_page_phys(const struct airlock_pinned_mem *mem, u64 page_idx);
u64 airlock_kapi_fault_page_phys(struct airlock_pinned_mem *mem, u64 page_idx);
int airlock_kapi_fault_page_or_2m_phys(struct airlock_pinned_mem *mem,
                                       unsigned long page_idx,
                                       bool allow_2m,
                                       u64 *out_phys,
                                       bool *out_is_2m);
int airlock_kapi_fault_range(struct airlock_pinned_mem *mem, u64 start_page, u64 nr_pages);
void airlock_kapi_inc_stage2_fault(bool is_2m);
int airlock_kapi_copy_from_pinned(const struct airlock_pinned_mem *mem, u64 offset,
                                  void *dst, size_t len);
void airlock_kapi_unpin_user_mem(struct airlock_pinned_mem *mem);

/* Read-only kernel file backing for shared guest payloads (bzImage / initramfs) and .cwasm */
struct airlock_file_id {
    u64 sb_ptr;
    u64 ino;
    u64 size;
    s64 ctime_sec;
    s64 ctime_nsec;
    s64 mtime_sec;
    s64 mtime_nsec;
    u64 i_version;
    u8  open_for_write;
    u8  _pad[7];
};

int airlock_kapi_file_get(int fd, struct file **out_file, u64 *out_size);
int airlock_kapi_file_stat(struct file *file, struct airlock_file_id *out_id);
ssize_t airlock_kapi_file_read(struct file *file, u64 offset, void *dst, size_t len);
void airlock_kapi_file_put(struct file *file);

/* Eventfd doorbells (`c2i` signal & `i2c` wakeup callback) */
struct airlock_eventfd;
typedef void (*airlock_eventfd_cb_t)(void *opaque);
int airlock_kapi_eventfd_bind(int fd, airlock_eventfd_cb_t cb, void *opaque,
                              struct airlock_eventfd **out_efd);
void airlock_kapi_eventfd_signal(struct airlock_eventfd *efd);
void airlock_kapi_eventfd_unbind(struct airlock_eventfd *efd);

/* IOMMU domain & PCI endpoint passthrough (Sub-steps `(l.5)` & `(l.6)`) */
struct airlock_kapi_bar_desc {
    u64 phys_start;
    u64 size;
    u8  kind;         /* 0 = Empty, 1 = Io, 2 = Mem32, 3 = Mem64 */
    u8  prefetchable;
    u8  _pad[6];
};

struct airlock_iommu_ctx;
struct airlock_pci_dev;

int airlock_kapi_iommu_alloc_for_bdf(u16 bdf, struct airlock_iommu_ctx **out_ctx);
int airlock_kapi_iommu_map(struct airlock_iommu_ctx *ctx, u64 iova, u64 paddr,
                           u64 size, bool readable, bool writable);
void airlock_kapi_iommu_unmap(struct airlock_iommu_ctx *ctx, u64 iova, u64 size);
void airlock_kapi_iommu_free(struct airlock_iommu_ctx *ctx);

int airlock_kapi_pci_open(u16 bdf, struct airlock_iommu_ctx *iommu_ctx,
                          uintptr_t hv_ptr,
                          struct airlock_kapi_bar_desc out_bars[6],
                          struct airlock_pci_dev **out_dev);
void airlock_kapi_pci_close(struct airlock_pci_dev *adev);
int airlock_kapi_pci_set_iommu(struct airlock_pci_dev *adev,
                               struct airlock_iommu_ctx *new_ctx);
int airlock_kapi_pci_reset(struct airlock_pci_dev *adev);
int airlock_kapi_pci_read_config(struct airlock_pci_dev *adev, u16 offset,
                                 u8 size, u32 *out_val);
int airlock_kapi_pci_write_config(struct airlock_pci_dev *adev, u16 offset,
                                  u8 size, u32 val);
int airlock_kapi_pci_bar_io(struct airlock_pci_dev *adev, u8 bar_idx, u64 offset,
                            u8 size, bool is_write, u64 write_val, u64 *out_val);
int airlock_kapi_pci_configure_msix(struct airlock_pci_dev *adev, u16 entry_idx,
                                    bool enabled, u64 guest_addr, u32 guest_data);

/* Rust entrypoints called exclusively via `c/airlock_abi_bridge.c` */
int airlock_rust_init(void);
void airlock_rust_exit(void);
u32 airlock_rust_get_caps(void);
int airlock_rust_vm_create(const struct airlock_create_vm *req, void **out_vm);
void airlock_rust_vm_destroy(void *vm);
void airlock_rust_on_msix_irq(uintptr_t hv_ptr, u64 guest_addr, u32 guest_data);

/* 16-byte SysV ABI stack-realigning bridge wrappers (`c/airlock_abi_bridge.c`) */
int airlock_abi_rust_init(void);
void airlock_abi_rust_exit(void);
u32 airlock_abi_rust_get_caps(void);
int airlock_abi_rust_vm_create(const struct airlock_create_vm *req, void **out_vm);
void airlock_abi_rust_vm_destroy(void *vm);
void airlock_abi_rust_on_msix_irq(uintptr_t hv_ptr, u64 guest_addr, u32 guest_data);
void airlock_abi_call_kthread(airlock_kthread_fn_t fn, void *opaque);
void airlock_abi_call_eventfd_cb(airlock_eventfd_cb_t cb, void *opaque);

#endif /* _AIRLOCK_KAPI_H_ */
